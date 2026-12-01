//! Forwarded request headers reach a real tonic upstream as the client sent
//! them: every value, in order, over the actual HTTP/2 stream and in process.

#[macro_use]
mod common;

use std::convert::Infallible;
use std::future::{ready, Ready};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::body::Body;
use http::{HeaderName, HeaderValue, StatusCode};
use prost_reflect::{DescriptorPool, DynamicMessage, Value as PbValue};
use structured_proxy::hooks::{ForwardedHeaderRefusal, RequestParts, RouteResponse};
use structured_proxy::transcode::codec::DynamicCodec;
use structured_proxy::transcode::error::ErrorDetailsPolicy;
use structured_proxy::ProxyServer;

const HEADERS_PROTO: &str = r#"
syntax = "proto3";
package test.v1;
import "google/api/annotations.proto";

message Req {}
message Reply {
  string name = 1;
}

service Headers {
  rpc Seen(Req) returns (Reply) {
    option (google.api.http) = { get: "/v1/seen" };
  }
}
"#;

fn pool() -> DescriptorPool {
    common::compile("test/v1/headers.proto", HEADERS_PROTO)
}

/// Answers with the `dpop` values it received, joined by `|`, counting its
/// calls.
#[derive(Clone)]
struct Seen {
    pool: DescriptorPool,
    calls: Arc<AtomicUsize>,
}

impl Seen {
    fn new() -> Self {
        Self {
            pool: pool(),
            calls: Arc::default(),
        }
    }
}

impl tonic::server::NamedService for Seen {
    const NAME: &'static str = "test.v1.Headers";
}

impl tonic::server::UnaryService<DynamicMessage> for Seen {
    type Response = DynamicMessage;
    type Future = Ready<Result<tonic::Response<DynamicMessage>, tonic::Status>>;

    fn call(&mut self, request: tonic::Request<DynamicMessage>) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let seen: Vec<String> = request
            .metadata()
            .get_all("dpop")
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_encoded_bytes()).into_owned())
            .collect();
        let mut reply =
            DynamicMessage::new(self.pool.get_message_by_name("test.v1.Reply").unwrap());
        reply.set_field_by_name("name", PbValue::String(seen.join("|")));
        ready(Ok(tonic::Response::new(reply)))
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for Seen {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let service = self.clone();
        Box::pin(async move {
            let method = service
                .pool
                .get_service_by_name("test.v1.Headers")
                .unwrap()
                .methods()
                .find(|m| m.name() == "Seen")
                .unwrap();
            let mut grpc = tonic::server::Grpc::new(DynamicCodec::new(method.input()));
            Ok(grpc.unary(service, req).await)
        })
    }
}

async fn proxy(upstream: common::Upstream) -> common::App {
    common::proxy(upstream, Seen::new(), pool(), ErrorDetailsPolicy::default()).await
}

/// What a [`Refusal`] saw of one refused request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Refused {
    method: http::Method,
    path: String,
    query: Option<String>,
    header: HeaderName,
}

/// Answers a refused `dpop` as RFC 9449 §5 asks for an invalid proof, and
/// leaves any other refused header to the proxy; records what it was handed.
#[derive(Default)]
struct Refusal {
    seen: Mutex<Vec<Refused>>,
}

impl ForwardedHeaderRefusal for Refusal {
    fn respond(&self, request: &RequestParts<'_>, header: &HeaderName) -> Option<RouteResponse> {
        self.seen.lock().unwrap().push(Refused {
            method: request.method.clone(),
            path: request.path.to_owned(),
            query: request.query.map(str::to_owned),
            header: header.clone(),
        });
        if header != "dpop" {
            return None;
        }
        let mut response =
            RouteResponse::new(StatusCode::BAD_REQUEST, r#"{"error":"invalid_dpop_proof"}"#);
        response.headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        Some(response)
    }
}

/// The proxy in front of `seen`, forwarding `dpop` and `x-proof`, with
/// `refusal` deciding the answer to a refused one.
async fn proxy_with_refusal(
    upstream: common::Upstream,
    seen: Seen,
    refusal: Arc<Refusal>,
) -> common::App {
    common::app(upstream, seen, |yaml| {
        ProxyServer::from_yaml_str(yaml)
            .unwrap()
            .with_descriptors(pool())
            .with_forwarded_headers(["dpop", "x-proof"])
            .with_forwarded_header_refusal(refusal)
    })
    .await
}

/// The request to `/v1/seen?client=a` with `name` set to each of `values`.
fn request_with(name: &str, values: &[HeaderValue]) -> http::Request<Body> {
    let mut request = http::Request::get("/v1/seen?client=a");
    for value in values {
        request = request.header(name, value.clone());
    }
    request.body(Body::empty()).unwrap()
}

/// The values gRPC metadata cannot carry under a text key: an empty one and
/// one outside visible ASCII.
fn uncarriable() -> [HeaderValue; 2] {
    [
        HeaderValue::from_static(""),
        HeaderValue::from_bytes(b"caf\xe9").unwrap(),
    ]
}

upstream_tests! {
async fn every_value_of_a_repeated_header_reaches_the_upstream_in_order() {
    // RFC 9449 §4.3 has the server reject a request with two DPoP headers;
    // behind the proxy it can only do that if both arrive.
    let app = proxy(UPSTREAM).await;
    let request = http::Request::get("/v1/seen")
        .header("dpop", "proof-a")
        .header("dpop", "proof-b")
        .body(Body::empty())
        .unwrap();
    let (status, body) = common::send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["name"],
        "proof-a|proof-b"
    );
}

async fn a_value_grpc_metadata_cannot_carry_is_refused() {
    // gRPC lets a receiver drop an ASCII metadata value outside %x20-%x7E, which
    // would change how many DPoP headers the upstream counts; the request is
    // refused instead of reaching it altered.
    let app = proxy(UPSTREAM).await;
    let request = http::Request::get("/v1/seen")
        .header("dpop", "proof-a")
        .header("dpop", HeaderValue::from_bytes(b"caf\xe9").unwrap())
        .body(Body::empty())
        .unwrap();
    let (status, body) = common::send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["error"], "INVALID_ARGUMENT");
    assert!(body["message"].as_str().unwrap().contains("dpop"), "{body}");
}

async fn without_a_refusal_hook_an_uncarriable_value_gets_the_generic_answer() {
    // The default answer, for an empty value and a non-ASCII one alike: the
    // transcoding error body naming the header, the upstream never called.
    for value in uncarriable() {
        let seen = Seen::new();
        let calls = seen.calls.clone();
        let app = common::proxy(UPSTREAM, seen, pool(), ErrorDetailsPolicy::default()).await;
        let (status, body) = common::send(&app, request_with("dpop", std::slice::from_ref(&value))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value:?}: {body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "error": "INVALID_ARGUMENT",
                "message": "header `dpop` has a value gRPC metadata cannot carry",
                "code": 3,
                "details": [],
            }),
            "{value:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{value:?}");
    }
}

async fn a_refusal_hook_answers_an_uncarriable_value_in_its_own_format() {
    // RFC 9449 §5 / RFC 6749 §5.2: an invalid DPoP proof is answered 400 with
    // `invalid_dpop_proof`. The hook's answer goes out as it gave it, and the
    // request still never reaches the upstream.
    for value in uncarriable() {
        let seen = Seen::new();
        let calls = seen.calls.clone();
        let refusal = Arc::new(Refusal::default());
        let app = proxy_with_refusal(UPSTREAM, seen, refusal.clone()).await;
        let response = tower::ServiceExt::oneshot(
            app,
            request_with("dpop", &[HeaderValue::from_static("proof-a"), value.clone()]),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{value:?}");
        assert_eq!(
            response.headers()[http::header::CONTENT_TYPE],
            "application/json",
            "{value:?}"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], br#"{"error":"invalid_dpop_proof"}"#, "{value:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{value:?}");
        // It saw the refused header's name and the request line, query apart.
        assert_eq!(
            *refusal.seen.lock().unwrap(),
            [Refused {
                method: http::Method::GET,
                path: "/v1/seen".to_owned(),
                query: Some("client=a".to_owned()),
                header: HeaderName::from_static("dpop"),
            }],
            "{value:?}"
        );
    }
}

async fn a_refusal_hook_that_declines_leaves_the_generic_answer() {
    // The hook answers `dpop` only: a refused `x-proof` is handed to it, it
    // returns nothing, and the client gets the default body naming `x-proof`.
    let seen = Seen::new();
    let calls = seen.calls.clone();
    let refusal = Arc::new(Refusal::default());
    let app = proxy_with_refusal(UPSTREAM, seen, refusal.clone()).await;
    let (status, body) = common::send(&app, request_with("x-proof", &[HeaderValue::from_static("")])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["error"], "INVALID_ARGUMENT");
    assert_eq!(
        body["message"],
        "header `x-proof` has a value gRPC metadata cannot carry"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let seen = refusal.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].header, "x-proof");
}

async fn a_refusal_hook_is_not_asked_about_carriable_values() {
    // Values gRPC metadata carries are forwarded as before, the hook set or
    // not: it is never consulted, and the upstream sees every value.
    let seen = Seen::new();
    let calls = seen.calls.clone();
    let refusal = Arc::new(Refusal::default());
    let app = proxy_with_refusal(UPSTREAM, seen, refusal.clone()).await;
    let request = request_with(
        "dpop",
        &[HeaderValue::from_static("proof-a"), HeaderValue::from_static("proof-b")],
    );
    let (status, body) = common::send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["name"],
        "proof-a|proof-b"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(refusal.seen.lock().unwrap().is_empty());
}

async fn a_single_value_is_unchanged() {
    let app = proxy(UPSTREAM).await;
    let request = http::Request::get("/v1/seen")
        .header("dpop", "proof-a")
        .body(Body::empty())
        .unwrap();
    let (status, body) = common::send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["name"],
        "proof-a"
    );
}
}

#[tokio::test]
async fn a_forwarded_name_grpc_cannot_carry_is_a_config_error() {
    // `+` is a valid HTTP field-name character but not a gRPC key one, so an
    // upstream may reject the call: the proxy refuses to start instead.
    let config = structured_proxy::config::ProxyConfig::from_yaml_str(
        "upstream:\n  default: \"http://127.0.0.1:1\"\nforwarded_headers: [\"x+proof\"]\n",
    )
    .unwrap();
    let Err(err) = structured_proxy::ProxyServer::from_config(config)
        .with_descriptors(pool())
        .router()
    else {
        panic!("a forwarded header outside the gRPC key grammar must be rejected");
    };
    assert!(err.to_string().contains("x+proof"), "{err}");
}
