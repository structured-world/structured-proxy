//! External authorization via the Envoy ext_authz gRPC contract.
//!
//! Before a transcoded request is forwarded upstream, the proxy calls the
//! configured ext_authz server's `envoy.service.auth.v3.Authorization/Check`
//! with the request's HTTP attributes. An OK status allows the request (and may
//! inject response headers); anything else denies it. This is the same contract
//! OPA's Envoy plugin and any ext_authz server implement.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::header::{HeaderName, HeaderValue, HOST};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tonic::transport::Channel;

use envoy_types::pb::envoy::config::core::v3::HeaderValueOption;
use envoy_types::pb::envoy::service::auth::v3::{
    attribute_context::{HttpRequest, Request as AttrRequest},
    authorization_client::AuthorizationClient,
    check_response::HttpResponse as EnvoyHttpResponse,
    AttributeContext, CheckRequest, CheckResponse, DeniedHttpResponse,
};

use crate::config::AuthzConfig;
use crate::guard::{http_to_grpc_code, mark_rejection, reject};

/// A configured ext_authz client.
pub struct Authz {
    channel: Channel,
    timeout: Duration,
    failure_mode_allow: bool,
    /// Headers an allowed check may not set beyond the client-address ones:
    /// those the proxy's client-address forwarding writes.
    reserved: Arc<[HeaderName]>,
}

impl Authz {
    /// Build the authz client, or `None` when authz is disabled.
    ///
    /// # Errors
    /// Returns an error when `endpoint` is not a valid gRPC URL.
    pub fn build(config: &AuthzConfig) -> Result<Option<Arc<Self>>, String> {
        Self::build_reserving(config, Arc::from([]))
    }

    /// [`build`](Self::build), keeping the check's OK headers off `reserved`.
    pub(crate) fn build_reserving(
        config: &AuthzConfig,
        reserved: Arc<[HeaderName]>,
    ) -> Result<Option<Arc<Self>>, String> {
        if !config.enabled {
            return Ok(None);
        }
        let channel = Channel::from_shared(config.endpoint.clone())
            .map_err(|e| format!("invalid authz endpoint: {e}"))?
            .connect_lazy();
        Ok(Some(Arc::new(Self {
            channel,
            timeout: Duration::from_millis(config.timeout_ms),
            failure_mode_allow: config.failure_mode_allow,
            reserved,
        })))
    }
}

/// Axum middleware gating proxied requests through the ext_authz server.
pub async fn middleware(
    State(authz): State<Arc<Authz>>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let check = build_check_request(request.headers(), request.method().as_str(), request.uri());
    let mut client = AuthorizationClient::new(authz.channel.clone());
    let mut grpc_req = tonic::Request::new(check);
    grpc_req.set_timeout(authz.timeout);

    match client.check(grpc_req).await {
        Ok(resp) => match evaluate(resp.into_inner()) {
            Decision::Allow(headers) => {
                apply_headers(request.headers_mut(), headers, &authz.reserved);
                next.run(request).await
            }
            Decision::Deny(response) => response,
        },
        // The authz call itself failed (unreachable / timeout): fail open or
        // closed per config. Fail-closed is a 503, distinct from a policy 403.
        Err(status) if authz.failure_mode_allow => {
            tracing::warn!(error = %status, "authz check failed; failing open");
            next.run(request).await
        }
        Err(status) => {
            tracing::warn!(error = %status, "authz check failed; failing closed");
            reject(
                tonic::Code::Unavailable,
                "authorization service unavailable",
            )
        }
    }
}

/// The result of an authorization check.
enum Decision {
    /// Allowed; add these headers (from the OK response) to the upstream request.
    Allow(Vec<(HeaderName, HeaderValue)>),
    /// Denied; return this response to the client.
    Deny(Response),
}

/// Build a `CheckRequest` from the incoming request's HTTP attributes.
fn build_check_request(headers: &HeaderMap, method: &str, uri: &Uri) -> CheckRequest {
    let mut header_map = std::collections::HashMap::new();
    for (name, value) in headers {
        if let Ok(v) = value.to_str() {
            header_map.insert(name.as_str().to_string(), v.to_string());
        }
    }
    let host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http")
        .to_string();

    // The envoy messages are non-exhaustive: each is built from its default
    // and the fields the check fills.
    let mut http = HttpRequest::default();
    http.method = method.to_string();
    http.path = uri.path().to_string();
    http.query = uri.query().unwrap_or_default().to_string();
    http.host = host;
    http.scheme = scheme;
    http.headers = header_map;
    let mut request = AttrRequest::default();
    request.http = Some(http);
    let mut attributes = AttributeContext::default();
    attributes.request = Some(request);
    let mut check = CheckRequest::default();
    check.attributes = Some(attributes);
    check
}

/// Interpret a `CheckResponse`: an OK `rpc.Status` (code 0) allows the request.
fn evaluate(resp: CheckResponse) -> Decision {
    let allowed = resp.status.as_ref().map(|s| s.code == 0).unwrap_or(false);
    if allowed {
        let headers = match resp.http_response {
            Some(EnvoyHttpResponse::OkResponse(ok)) => {
                ok.headers.into_iter().filter_map(header_kv).collect()
            }
            _ => Vec::new(),
        };
        Decision::Allow(headers)
    } else {
        let response = match resp.http_response {
            Some(EnvoyHttpResponse::DeniedResponse(denied))
            | Some(EnvoyHttpResponse::ErrorResponse(denied)) => {
                let response = denied_to_response(denied);
                // A gRPC caller gets the Check's own status, the decision in
                // gRPC terms; a Check that sets no code maps the HTTP one.
                let code = match resp.status.as_ref().map(|s| s.code) {
                    Some(code) if code != 0 => tonic::Code::from_i32(code),
                    _ => http_to_grpc_code(response.status()),
                };
                let message = resp
                    .status
                    .map(|s| s.message)
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| DENIED.to_string());
                mark_rejection(response, code, message)
            }
            _ => reject(tonic::Code::PermissionDenied, DENIED),
        };
        Decision::Deny(response)
    }
}

/// The message of a denial that carries none of its own.
const DENIED: &str = "forbidden by authorization policy";

/// Append the headers an allowed check adds to the upstream request,
/// preserving multiple values for the same name (e.g. several `Set-Cookie`)
/// instead of overwriting all but the last. A client-address header, or one
/// in `reserved` the client-address forwarding writes, is not applied: the
/// proxy sets those from the resolved address alone.
fn apply_headers(
    dst: &mut HeaderMap,
    headers: Vec<(HeaderName, HeaderValue)>,
    reserved: &[HeaderName],
) {
    for (name, value) in headers {
        if crate::client_address::owns(name.as_str()) || reserved.contains(&name) {
            tracing::warn!(header = %name, "ext_authz header ignored: the proxy sets it from the client address");
            continue;
        }
        dst.append(name, value);
    }
}

/// Convert an Envoy `HeaderValueOption` into an axum header pair.
fn header_kv(opt: HeaderValueOption) -> Option<(HeaderName, HeaderValue)> {
    let header = opt.header?;
    let name = HeaderName::try_from(header.key).ok()?;
    let value = HeaderValue::try_from(header.value).ok()?;
    Some((name, value))
}

/// Render a denied ext_authz response as an HTTP response (default 403).
fn denied_to_response(denied: DeniedHttpResponse) -> Response {
    // Envoy's HttpStatus.code carries the numeric HTTP status directly.
    let status = denied
        .status
        .and_then(|s| u16::try_from(s.code).ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(StatusCode::FORBIDDEN);
    // The denial's own headers go to the client as they are.
    let mut headers = HeaderMap::new();
    for (name, value) in denied.headers.into_iter().filter_map(header_kv) {
        headers.append(name, value);
    }
    (status, headers, denied.body).into_response()
}

#[cfg(test)]
mod tests;
