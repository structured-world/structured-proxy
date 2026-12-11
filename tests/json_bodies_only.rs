//! `transcode.json_bodies_only`: a route whose body maps to a message takes
//! only a JSON body, so what a cross-site HTML form can send without a CORS
//! preflight (`text/plain`, `application/x-www-form-urlencoded`,
//! `multipart/form-data`, with fields or without) never reaches the upstream.
//! Raw `google.api.HttpBody` routes keep every body and its `Content-Type`.
//!
//! The upstream answers with the request it received and counts its calls,
//! so each test sees both what reached it and whether anything did. Every
//! case runs against a remote and an in-process upstream.

#[macro_use]
mod common;

use std::convert::Infallible;
use std::future::{ready, Ready};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use http::StatusCode;
use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::{json, Value};
use structured_proxy::transcode::codec::DynamicCodec;
use structured_proxy::ProxyServer;

const PROTO: &str = r#"
syntax = "proto3";
package test.v1;
import "google/api/annotations.proto";
import "google/api/httpbody.proto";
import "google/protobuf/wrappers.proto";

message Item {
  string name = 1;
  google.protobuf.StringValue note = 2;
}

message Attachment {
  string name = 1;
  google.api.HttpBody file = 2;
}

service Items {
  rpc Echo(Item) returns (Item) {
    option (google.api.http) = {
      post: "/v1/items" body: "*"
      additional_bindings { post: "/v1/items/{name}/note" body: "note" }
      additional_bindings { get: "/v1/items/{name}" }
    };
  }
  rpc Upload(google.api.HttpBody) returns (google.api.HttpBody) {
    option (google.api.http) = { post: "/v1/uploads" body: "*" };
  }
  rpc Attach(Attachment) returns (Attachment) {
    option (google.api.http) = { post: "/v1/items/{name}/attachment" body: "file" };
  }
}
"#;

/// Answers with the request it was called with.
#[derive(Clone)]
struct Echo;

impl tonic::server::UnaryService<DynamicMessage> for Echo {
    type Response = DynamicMessage;
    type Future = Ready<Result<tonic::Response<DynamicMessage>, tonic::Status>>;

    fn call(&mut self, request: tonic::Request<DynamicMessage>) -> Self::Future {
        ready(Ok(tonic::Response::new(request.into_inner())))
    }
}

/// The `test.v1.Items` service: every method echoes its request; `calls`
/// counts the calls that reached it.
#[derive(Clone)]
struct Items {
    pool: DescriptorPool,
    calls: Arc<AtomicUsize>,
}

impl tonic::server::NamedService for Items {
    const NAME: &'static str = "test.v1.Items";
}

impl tower::Service<http::Request<tonic::body::Body>> for Items {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let method = req
            .uri()
            .path()
            .rsplit('/')
            .next()
            .expect("a gRPC path names its method");
        let input = self
            .pool
            .get_service_by_name("test.v1.Items")
            .and_then(|service| service.methods().find(|m| m.name() == method))
            .expect("the proxy calls a method of the service")
            .input();
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(DynamicCodec::new(input));
            Ok(grpc.unary(Echo, req).await)
        })
    }
}

/// A proxy the YAML `config` configures, in front of a fresh `Items`, with
/// the counter of the calls that reach it.
async fn proxy(upstream: common::Upstream, config: &str) -> (common::App, Arc<AtomicUsize>) {
    let config = config.to_owned();
    with_server(upstream, move |yaml| {
        ProxyServer::from_yaml_str(&format!("{yaml}{config}")).unwrap()
    })
    .await
}

/// The proxy `configure` builds from the YAML naming the upstream, in front of
/// a fresh `Items`, with the counter of the calls that reach it.
async fn with_server(
    upstream: common::Upstream,
    configure: impl FnOnce(&str) -> ProxyServer,
) -> (common::App, Arc<AtomicUsize>) {
    let pool = common::compile("test/v1/items.proto", PROTO);
    let calls = Arc::new(AtomicUsize::new(0));
    let items = Items {
        pool: pool.clone(),
        calls: calls.clone(),
    };
    let app = common::app(upstream, items, |yaml| {
        configure(yaml).with_descriptors(pool)
    })
    .await;
    (app, calls)
}

const JSON_ONLY: &str = "transcode:\n  json_bodies_only: true\n";

/// POST `body` to `uri` with `content_type` (none when `None`).
async fn post(
    app: &common::App,
    uri: &str,
    content_type: Option<&str>,
    body: &'static str,
) -> (StatusCode, String) {
    let mut request = http::Request::post(uri);
    if let Some(content_type) = content_type {
        request = request.header("content-type", content_type);
    }
    common::send(app, request.body(Body::from(body)).unwrap()).await
}

fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

upstream_tests! {
async fn a_form_or_text_body_to_a_message_route_is_refused_before_the_upstream() {
    // Each of these is a body a cross-site HTML form (or a `no-cors` fetch)
    // can send without a preflight, plus the other non-JSON forms: none may
    // reach a route that binds a message.
    let (app, calls) = proxy(UPSTREAM, JSON_ONLY).await;
    let cases = [
        ("/v1/items", Some("text/plain"), r#"{"name":"forged"}"#),
        ("/v1/items", Some("text/plain;charset=UTF-8"), r#"{"":""}"#),
        ("/v1/items", Some("application/x-www-form-urlencoded"), "name=forged"),
        (
            "/v1/items",
            Some("multipart/form-data; boundary=x"),
            "--x\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nforged\r\n--x--\r\n",
        ),
        ("/v1/items", Some("application/xml"), "<item/>"),
        // A body with no media type is no JSON body either (RFC 9110 §8.3:
        // the recipient may take it for `application/octet-stream`).
        ("/v1/items", None, r#"{"name":"forged"}"#),
        // `body: "note"` binds a message field: the same rule holds.
        ("/v1/items/a/note", Some("text/plain"), r#""forged""#),
        ("/v1/items/a/note", Some("application/x-www-form-urlencoded"), "value=forged"),
    ];
    for (uri, content_type, body) in cases {
        let (status, text) = post(&app, uri, content_type, body).await;
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{uri} {content_type:?}: {text}"
        );
        // The transcoder's usual error body, so a client reads it like any
        // other refusal.
        let body = json(&text);
        assert_eq!(body["code"], 3, "{uri} {content_type:?}: {text}");
        assert_eq!(body["error"], "INVALID_ARGUMENT", "{uri} {content_type:?}");
        assert!(
            body["message"].as_str().is_some_and(|m| m.contains("JSON")),
            "{uri} {content_type:?}: {text}"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no refused body reached the upstream");
}

async fn a_json_body_to_a_message_route_still_passes() {
    // `application/json` and every `+json` structured syntax suffix (RFC 6839
    // §3.1), with parameters and in any letter case (RFC 9110 §8.3.1).
    let (app, calls) = proxy(UPSTREAM, JSON_ONLY).await;
    let cases = [
        "application/json",
        "application/json; charset=utf-8",
        "Application/JSON",
        "application/problem+json",
        "application/merge-patch+json ; charset=utf-8",
        "application/vnd.acme.item+JSON",
    ];
    for content_type in cases {
        let (status, text) = post(&app, "/v1/items", Some(content_type), r#"{"name":"a"}"#).await;
        assert_eq!(status, StatusCode::OK, "{content_type}: {text}");
        assert_eq!(json(&text), json!({"name": "a"}), "{content_type}");
    }
    let (status, text) = post(&app, "/v1/items/b/note", Some("application/json"), r#""hi""#).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(json(&text), json!({"name": "b", "note": "hi"}));
    assert_eq!(calls.load(Ordering::SeqCst), cases.len() + 1);
}

async fn a_type_that_only_resembles_json_is_refused() {
    // Only `json` itself or a `+json` suffix names JSON: a subtype that merely
    // contains the word, another top-level type, or a suffix with no name
    // before it does not.
    let (app, calls) = proxy(UPSTREAM, JSON_ONLY).await;
    for content_type in [
        "application/jsonx",
        "application/json-seq",
        "application/x-json-stream",
        "text/json",
        "application/+json",
        "application/vnd.acme+json+xml",
        "application",
    ] {
        let (status, text) = post(&app, "/v1/items", Some(content_type), r#"{"name":"a"}"#).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{content_type}: {text}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

async fn an_empty_form_to_a_message_route_is_refused_before_the_upstream() {
    // A cross-site form with no fields sends an empty body under its form
    // type: on a method taking `google.protobuf.Empty` that is the whole
    // attack, so an explicit non-JSON type is refused with no body too.
    let (app, calls) = proxy(UPSTREAM, JSON_ONLY).await;
    for content_type in [
        "application/x-www-form-urlencoded",
        "text/plain",
        "multipart/form-data; boundary=x",
    ] {
        let (status, text) = post(&app, "/v1/items", Some(content_type), "").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{content_type}: {text}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

async fn a_request_with_no_body_and_no_type_or_a_json_type_is_empty() {
    // No body and no media type is `{}`, as is an empty body under a JSON
    // type; a route that reads no body ignores both body and type.
    let (app, calls) = proxy(UPSTREAM, JSON_ONLY).await;
    for content_type in [None, Some("application/json"), Some("application/problem+json")] {
        let (status, text) = post(&app, "/v1/items", content_type, "").await;
        assert_eq!(status, StatusCode::OK, "{content_type:?}: {text}");
        assert_eq!(json(&text), json!({"name": ""}), "{content_type:?}");
    }
    let request = http::Request::get("/v1/items/c")
        .header("content-type", "text/plain")
        .body(Body::from("ignored"))
        .unwrap();
    let (status, text) = common::send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(json(&text)["name"], "c");
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

async fn an_http_body_route_keeps_any_body_and_its_content_type() {
    // A raw body is the method's to read: an OAuth token endpoint takes a
    // urlencoded form legitimately. It arrives with its full Content-Type.
    let (app, _) = proxy(UPSTREAM, JSON_ONLY).await;
    let content_type = "application/x-www-form-urlencoded; charset=utf-8";
    let request = http::Request::post("/v1/uploads")
        .header("content-type", content_type)
        .body(Body::from("grant_type=client_credentials"))
        .unwrap();
    let resp = tower::ServiceExt::oneshot(app.clone(), request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], content_type);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&bytes[..], b"grant_type=client_credentials");
    // An empty form is the method's to read as well.
    let (status, text) = post(
        &app,
        "/v1/uploads",
        Some("application/x-www-form-urlencoded"),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");

    // `body: "file"` naming an HttpBody field is a raw body too.
    let (status, text) =
        post(&app, "/v1/items/d/attachment", Some("text/plain"), "plain text").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let body = json(&text);
    assert_eq!(body["name"], "d");
    assert_eq!(body["file"]["contentType"], "text/plain");
    assert_eq!(body["file"]["data"], "cGxhaW4gdGV4dA==");
}

async fn with_the_setting_off_a_form_or_text_body_binds_as_before() {
    // The proxy every other test file builds, with no setting of its own.
    let pool = common::compile("test/v1/items.proto", PROTO);
    let calls = Arc::new(AtomicUsize::new(0));
    let items = Items {
        pool: pool.clone(),
        calls: calls.clone(),
    };
    let app = common::proxy(UPSTREAM, items, pool, Default::default()).await;
    let (status, text) = post(&app, "/v1/items", Some("text/plain"), r#"{"name":"a"}"#).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(json(&text), json!({"name": "a"}));
    let (status, text) =
        post(&app, "/v1/items", Some("application/x-www-form-urlencoded"), "name=b").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(json(&text), json!({"name": "b"}));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

async fn an_embedder_turns_the_setting_on_with_the_builder() {
    let (app, calls) = with_server(UPSTREAM, |yaml| {
        ProxyServer::from_yaml_str(yaml)
            .unwrap()
            .with_json_bodies_only(true)
    })
    .await;
    let (status, text) = post(&app, "/v1/items", Some("text/plain"), r#"{"name":"a"}"#).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{text}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
}
