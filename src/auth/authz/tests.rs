use super::*;
use envoy_types::pb::envoy::config::core::v3::HeaderValue as EnvoyHeaderValue;
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::envoy::service::auth::v3::{CheckResponse, OkHttpResponse};
use envoy_types::pb::google::rpc::Status as RpcStatus;

fn hvo(key: &str, value: &str) -> HeaderValueOption {
    let mut header = EnvoyHeaderValue::default();
    header.key = key.to_string();
    header.value = value.to_string();
    let mut option = HeaderValueOption::default();
    option.header = Some(header);
    option
}

/// An rpc.Status with `code`.
fn status(code: i32) -> RpcStatus {
    let mut status = RpcStatus::default();
    status.code = code;
    status
}

#[test]
fn build_check_request_maps_http_attributes() {
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_static("api.example.com"));
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    headers.insert("x-forwarded-user", HeaderValue::from_static("alice"));
    let uri: Uri = "/v1/things?page=2".parse().unwrap();

    let check = build_check_request(&headers, "POST", &uri);
    let http = check.attributes.unwrap().request.unwrap().http.unwrap();
    assert_eq!(http.method, "POST");
    assert_eq!(http.path, "/v1/things");
    assert_eq!(http.query, "page=2");
    assert_eq!(http.host, "api.example.com");
    assert_eq!(http.scheme, "https");
    // The verified identity header is forwarded for the policy to use.
    assert_eq!(http.headers.get("x-forwarded-user").unwrap(), "alice");
}

#[test]
fn scheme_defaults_to_http() {
    let headers = HeaderMap::new();
    let uri: Uri = "/x".parse().unwrap();
    let check = build_check_request(&headers, "GET", &uri);
    let http = check.attributes.unwrap().request.unwrap().http.unwrap();
    assert_eq!(http.scheme, "http");
}

#[test]
fn ok_status_allows_and_collects_headers() {
    let mut ok = OkHttpResponse::default();
    ok.headers = vec![hvo("x-authz-decision", "allow")];
    let mut resp = CheckResponse::default();
    resp.status = Some(status(0));
    resp.http_response = Some(EnvoyHttpResponse::OkResponse(ok));
    match evaluate(resp) {
        Decision::Allow(headers) => {
            assert_eq!(headers.len(), 1);
            assert_eq!(headers[0].0.as_str(), "x-authz-decision");
            assert_eq!(headers[0].1, "allow");
        }
        Decision::Deny(_) => panic!("expected allow"),
    }
}

#[test]
fn apply_headers_preserves_duplicate_names() {
    // Multiple authz headers with the same name (e.g. Set-Cookie) must all
    // survive, not collapse to the last one.
    let mut dst = HeaderMap::new();
    apply_headers(
        &mut dst,
        vec![
            (
                HeaderName::from_static("set-cookie"),
                HeaderValue::from_static("a=1"),
            ),
            (
                HeaderName::from_static("set-cookie"),
                HeaderValue::from_static("b=2"),
            ),
        ],
        &[],
    );
    let values: Vec<_> = dst
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(values, vec!["a=1", "b=2"]);
}

#[test]
fn an_allowed_check_cannot_set_the_client_address_headers() {
    // The proxy writes these from the resolved client address: an
    // ext_authz server's OK headers must not replace it upstream.
    let mut dst = HeaderMap::new();
    dst.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
    dst.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.7"));
    apply_headers(
        &mut dst,
        [
            ("x-forwarded-for", "198.51.100.1"),
            ("X-Real-IP", "198.51.100.2"),
            ("forwarded", "for=198.51.100.3"),
            // A header the configured forwarding writes.
            ("cf-connecting-ip", "198.51.100.4"),
            ("x-authz-decision", "allow"),
        ]
        .into_iter()
        .map(|(n, v)| {
            (
                HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_static(v),
            )
        })
        .collect(),
        &[HeaderName::from_static("cf-connecting-ip")],
    );
    assert_eq!(dst["cf-connecting-ip"], "203.0.113.7");
    assert_eq!(
        dst.get_all("x-forwarded-for").iter().collect::<Vec<_>>(),
        ["203.0.113.7"]
    );
    assert!(dst.get("x-real-ip").is_none());
    assert!(dst.get("forwarded").is_none());
    assert_eq!(dst["x-authz-decision"], "allow");
}

#[test]
fn missing_status_denies() {
    // An empty CheckResponse (no OK status) must deny, never leak through.
    let resp = CheckResponse::default();
    match evaluate(resp) {
        Decision::Deny(response) => assert_eq!(response.status(), StatusCode::FORBIDDEN),
        Decision::Allow(_) => panic!("expected deny"),
    }
}

#[test]
fn denied_response_uses_its_status() {
    let mut http_status = HttpStatus::default();
    http_status.code = 401;
    let mut denied = DeniedHttpResponse::default();
    denied.status = Some(http_status);
    denied.body = "nope".to_string();
    let mut resp = CheckResponse::default();
    resp.status = Some(status(7)); // PermissionDenied
    resp.http_response = Some(EnvoyHttpResponse::DeniedResponse(denied));
    match evaluate(resp) {
        Decision::Deny(response) => assert_eq!(response.status(), StatusCode::UNAUTHORIZED),
        Decision::Allow(_) => panic!("expected deny"),
    }
}

#[tokio::test]
async fn fail_closed_returns_503_when_authz_unreachable() {
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    let authz = Authz::build(&AuthzConfig {
        enabled: true,
        endpoint: "http://127.0.0.1:1".into(),
        timeout_ms: 100,
        failure_mode_allow: false,
        scope: None,
    })
    .unwrap()
    .unwrap();
    let app: Router = Router::new()
        .route("/x", get(|| async { "upstream" }))
        .layer(axum::middleware::from_fn_with_state(authz, middleware));
    let resp = app
        .oneshot(
            axum::http::Request::get("/x")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn fail_open_passes_through_when_authz_unreachable() {
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    let authz = Authz::build(&AuthzConfig {
        enabled: true,
        endpoint: "http://127.0.0.1:1".into(),
        timeout_ms: 100,
        failure_mode_allow: true,
        scope: None,
    })
    .unwrap()
    .unwrap();
    let app: Router = Router::new()
        .route("/x", get(|| async { "upstream" }))
        .layer(axum::middleware::from_fn_with_state(authz, middleware));
    let resp = app
        .oneshot(
            axum::http::Request::get("/x")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
