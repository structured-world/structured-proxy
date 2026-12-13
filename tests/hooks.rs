//! End-to-end test of the embedded Tier-2 hooks through the public API.
//!
//! Acceptance-criterion guard: the hook implementations below are written using
//! only `http`, `bytes`, `serde_json`, and `async-trait` (the crates a real
//! embedder uses), and reference **no `axum` type**. The proxy wires them into
//! its router via [`ProxyServer`]; the test then drives that router with axum +
//! tower purely as the assertion harness (that is the proxy's concern, not the
//! embedder's).

use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderMap, Method, StatusCode};
use structured_proxy::config::ProxyConfig;
use structured_proxy::hooks::{
    AuthDecider, CorsOrigins, Decision, ExtraRoute, ExtraRouteHandler, MetadataDocument,
    OidcBackend, RequestParts, RouteRequest, RouteResponse, TokenVerifier,
};
use structured_proxy::ProxyServer;

// --- embedder-supplied hook impls (axum-free) ----------------------------

/// Allows `/v1/public/**`, injects a verified `x-user` for everything else, and
/// redirects an explicit `/login`. Mirrors a real PDP shape (path + headers in,
/// decision out) without any framework types.
struct DemoDecider;

#[async_trait]
impl AuthDecider for DemoDecider {
    async fn decide(&self, req: &RequestParts<'_>) -> Decision {
        if req.path == "/login" {
            return Decision::Redirect {
                location: "https://login.example.com".to_string(),
            };
        }
        if req.path.starts_with("/v1/public/") {
            return Decision::Allow {
                inject_headers: HeaderMap::new(),
            };
        }
        if req.headers.get("authorization").is_some() {
            let mut h = HeaderMap::new();
            h.insert("x-user", "verified-user".parse().unwrap());
            Decision::Allow { inject_headers: h }
        } else {
            Decision::Deny {
                status: StatusCode::UNAUTHORIZED,
                body: bytes::Bytes::from_static(b"{\"error\":\"unauthenticated\"}"),
            }
        }
    }
}

struct DemoOidc;

#[async_trait]
impl OidcBackend for DemoOidc {
    fn metadata_documents(&self) -> Vec<MetadataDocument> {
        vec![MetadataDocument::new(
            "/.well-known/openid-configuration",
            serde_json::json!({ "issuer": "https://idp.example.com" }),
        )]
    }
    fn jwks(&self) -> MetadataDocument {
        MetadataDocument::new("/.well-known/jwks.json", serde_json::json!({ "keys": [] }))
    }
    async fn userinfo(&self, bearer: &str) -> Option<serde_json::Value> {
        (bearer == "token-123").then(|| serde_json::json!({ "sub": "user-1", "email": "u@x" }))
    }
}

/// Stands in for an embedder's own JWT verification (a validated crypto module,
/// an HSM, a verifier it already owns): the proxy never sees a key, only the
/// verdict and the claims.
struct EmbedderVerifier;

#[async_trait]
impl TokenVerifier for EmbedderVerifier {
    async fn verify(&self, token: &str) -> Option<serde_json::Value> {
        (token == "embedder-token")
            .then(|| serde_json::json!({ "sub": "embedded-user", "roles": ["admin"] }))
    }
}

struct PingHandler;

#[async_trait]
impl ExtraRouteHandler for PingHandler {
    async fn handle(&self, _req: RouteRequest) -> RouteResponse {
        RouteResponse::new(StatusCode::OK, bytes::Bytes::from_static(b"pong"))
    }
}

/// The console origin an embedder's own settings name.
struct ConsoleOrigin;

impl CorsOrigins for ConsoleOrigin {
    fn admits(&self, origin: &str) -> bool {
        origin == "https://console.example.com"
    }
}

// --- harness (axum + tower) ----------------------------------------------

use axum::body::Body;
use tower::ServiceExt;

fn server() -> ProxyServer {
    let config = ProxyConfig::from_yaml_str(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
service:
  name: "hooks-test"
"#,
    )
    .unwrap();

    ProxyServer::from_config(config)
        .with_auth_decider(Arc::new(DemoDecider))
        .with_oidc_backend(Arc::new(DemoOidc))
        .with_verify_path("/auth/verify")
        .with_extra_routes([ExtraRoute::new(Method::GET, "/ping", Arc::new(PingHandler))])
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

// With no `cors.origins` the server's CORS is the permissive development
// default; a CorsOrigins hook makes it the credentialed policy, so the origin
// it admits gets credentials and any other origin gets nothing, never `*`.
#[tokio::test]
async fn a_cors_origins_hook_gives_its_origin_credentials_and_others_nothing() {
    let app = server()
        .with_cors_origins(Arc::new(ConsoleOrigin))
        .router()
        .unwrap();
    let preflight = |origin: &str| {
        axum::http::Request::builder()
            .method(Method::OPTIONS)
            .uri("/ping")
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap()
    };
    let admitted = app
        .clone()
        .oneshot(preflight("https://console.example.com"))
        .await
        .unwrap();
    assert_eq!(
        admitted.headers()["access-control-allow-origin"],
        "https://console.example.com"
    );
    assert_eq!(
        admitted.headers()["access-control-allow-credentials"],
        "true"
    );
    let other = app
        .oneshot(preflight("https://other.example.com"))
        .await
        .unwrap();
    assert!(other.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn verify_endpoint_is_backed_by_the_decider() {
    let app = server().router().unwrap();

    // Authenticated original request → 200 with the injected identity.
    let ok = app
        .clone()
        .oneshot(
            axum::http::Request::get("/auth/verify")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-uri", "/v1/things")
                .header("authorization", "Bearer whatever")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(ok.headers()["x-user"], "verified-user");

    // No credentials → the decider denies.
    let denied = app
        .oneshot(
            axum::http::Request::get("/auth/verify")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-uri", "/v1/things")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn options_verify_request_is_decided_not_answered_by_cors() {
    // A forward-auth sub-request carries the original request's method. An
    // OPTIONS without `Access-Control-Request-Method` is not a CORS preflight
    // (Fetch standard, CORS-preflight request), so the CORS layer must not
    // answer it with 200: that would let an unauthenticated OPTIONS through
    // the gate. It reaches the decider, which denies it.
    let app = server().router().unwrap();
    let resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::OPTIONS)
                .uri("/auth/verify")
                .header("origin", "https://app.example.com")
                .header("x-forwarded-method", "OPTIONS")
                .header("x-forwarded-uri", "/v1/things")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    // Still a CORS response: the browser may read it.
    assert!(resp.headers().contains_key("access-control-allow-origin"));

    // A real preflight is still answered by the CORS layer.
    let preflight = app
        .oneshot(
            axum::http::Request::builder()
                .method(Method::OPTIONS)
                .uri("/auth/verify")
                .header("origin", "https://app.example.com")
                .header("access-control-request-method", "POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::OK);
    assert!(preflight
        .headers()
        .contains_key("access-control-allow-methods"));
}

#[tokio::test]
async fn verify_redirect_becomes_401_with_location() {
    let app = server().router().unwrap();
    let resp = app
        .oneshot(
            axum::http::Request::get("/auth/verify")
                .header("x-forwarded-method", "GET")
                .header("x-forwarded-uri", "/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.headers()["location"], "https://login.example.com");
}

#[tokio::test]
async fn oidc_backend_surface_is_served() {
    let app = server().router().unwrap();

    let disc = app
        .clone()
        .oneshot(
            axum::http::Request::get("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc.status(), StatusCode::OK);
    assert!(body_string(disc).await.contains("idp.example.com"));

    let jwks = app
        .clone()
        .oneshot(
            axum::http::Request::get("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(jwks.status(), StatusCode::OK);
    assert_eq!(jwks.headers()["content-type"], "application/jwk-set+json");

    let userinfo = app
        .oneshot(
            axum::http::Request::get("/userinfo")
                .header("authorization", "Bearer token-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(userinfo.status(), StatusCode::OK);
    assert!(body_string(userinfo).await.contains("user-1"));
}

#[tokio::test]
async fn verify_path_defaults_when_not_configured() {
    // No with_verify_path and no JWT forward_auth config: the decider still
    // answers at the default /auth/verify.
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let app = ProxyServer::from_config(config)
        .with_auth_decider(Arc::new(DemoDecider))
        .router()
        .unwrap();
    let resp = app
        .oneshot(
            axum::http::Request::get("/auth/verify")
                .header("x-forwarded-uri", "/v1/public/info")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_verify_endpoint_answers_every_method_only_for_its_own_traffic() {
    // The verify endpoint answers every method, but a scope over transcoded
    // traffic never sees it: a method no transcoded route answers is still a
    // typo there.
    let config = ProxyConfig::from_yaml_str(
        "upstream:\n  default: \"http://127.0.0.1:50051\"\nmaintenance:\n  enabled: true\n  scope:\n    traffic: [transcoded]\n    methods: [\"PSOT\"]\n",
    )
    .unwrap();
    let err = ProxyServer::from_config(config)
        .with_auth_decider(Arc::new(DemoDecider))
        .router()
        .expect_err("PSOT is answered by no route a transcoded scope covers");
    assert!(err.to_string().contains("\"PSOT\""), "{err}");
}

#[tokio::test]
async fn health_and_metrics_paths_are_configurable() {
    // Relocate the probes and metrics, and confirm the defaults no longer exist.
    let config = ProxyConfig::from_yaml_str(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
health:
  path: "/internal/health"
  live_path: "/internal/health/live"
metrics:
  path: "/internal/metrics"
"#,
    )
    .unwrap();
    let app = ProxyServer::from_config(config).router().unwrap();

    for path in [
        "/internal/health",
        "/internal/health/live",
        "/internal/metrics",
    ] {
        let resp = app
            .clone()
            .oneshot(axum::http::Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected route at {path}");
    }

    // The default paths are gone now that they were relocated.
    let default_health = app
        .oneshot(
            axum::http::Request::get("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(default_health.status(), StatusCode::NOT_FOUND);
}

/// The metrics endpoint renders what an embedder registered in the process-wide
/// default registry in the Prometheus text format; an encoder that lost the
/// metric or its value would still answer 200.
#[tokio::test]
async fn metrics_endpoint_renders_the_default_registry() {
    let counter = prometheus::IntCounter::new(
        "hooks_test_embedder_requests_total",
        "Requests counted by an embedder",
    )
    .unwrap();
    prometheus::register(Box::new(counter.clone())).unwrap();
    counter.inc_by(3);

    let config = ProxyConfig::from_yaml_str(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
"#,
    )
    .unwrap();
    let app = ProxyServer::from_config(config).router().unwrap();
    let resp = app
        .oneshot(
            axum::http::Request::get("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[http::header::CONTENT_TYPE],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.contains("# TYPE hooks_test_embedder_requests_total counter\n"),
        "{text}"
    );
    assert!(
        text.contains("\nhooks_test_embedder_requests_total 3\n"),
        "{text}"
    );
}

#[tokio::test]
async fn health_and_metrics_can_be_disabled() {
    let config = ProxyConfig::from_yaml_str(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
health:
  enabled: false
metrics:
  enabled: false
"#,
    )
    .unwrap();
    let app = ProxyServer::from_config(config).router().unwrap();

    for path in ["/health", "/health/live", "/metrics"] {
        let resp = app
            .clone()
            .oneshot(axum::http::Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{path} should be unmounted when disabled"
        );
    }
}

#[tokio::test]
async fn config_forward_auth_path_colliding_with_probe_is_a_clean_error() {
    // The same collision guard must cover plain JWT forward-auth (no decider):
    // a forward_auth.path equal to a built-in GET path is a clean error, not an
    // axum duplicate-route panic.
    const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEARCMxEnaM2/dblLuPNgBZpTvSUXO5ir+XQ1nyzJm4CFw=\n\
        -----END PUBLIC KEY-----\n";
    let pem_path = std::env::temp_dir().join(format!("sp_hooks_fa_{}.pem", std::process::id()));
    std::fs::write(&pem_path, PUB_PEM).unwrap();

    let config = ProxyConfig::from_yaml_str(&format!(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
auth:
  mode: "jwt"
  jwt:
    public_key_pem_file: "{}"
  forward_auth:
    enabled: true
    path: "/health"
"#,
        // Forward slashes are valid in file paths on every platform and, unlike
        // Windows backslashes, are not escape sequences in a double-quoted YAML
        // scalar, so the generated config parses on Windows runners too.
        pem_path.display().to_string().replace('\\', "/")
    ))
    .unwrap();
    let result = ProxyServer::from_config(config).router();
    let _ = std::fs::remove_file(&pem_path);
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("registered by more than one endpoint"));
}

#[tokio::test]
async fn verify_path_colliding_with_openapi_docs_is_a_clean_error() {
    // The collision guard must cover every built-in GET route mounted before
    // verify, including the OpenAPI spec/docs paths (not just health/metrics).
    let config = ProxyConfig::from_yaml_str(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
openapi:
  enabled: true
"#,
    )
    .unwrap();
    let result = ProxyServer::from_config(config)
        .with_auth_decider(Arc::new(DemoDecider))
        .with_verify_path("/docs")
        .router();
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("registered by more than one endpoint"));
}

#[tokio::test]
async fn verify_path_colliding_with_oidc_route_is_a_clean_error() {
    // The reserved-path set must include OIDC backend routes; a verify path on
    // top of the discovery document is a clean error, not a panic.
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let result = ProxyServer::from_config(config)
        .with_oidc_backend(Arc::new(DemoOidc))
        .with_auth_decider(Arc::new(DemoDecider))
        .with_verify_path("/.well-known/openid-configuration")
        .router();
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("registered by more than one endpoint"));
}

#[tokio::test]
async fn extra_route_colliding_with_builtin_is_a_clean_error() {
    // A collision BETWEEN mounted routes (here an extra route over the health
    // endpoint), not involving verify, is also a clean error rather than a panic.
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let result = ProxyServer::from_config(config)
        .with_extra_routes([ExtraRoute::new(
            Method::GET,
            "/health",
            Arc::new(PingHandler),
        )])
        .router();
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("registered by more than one endpoint"));
}

#[tokio::test]
async fn extra_routes_sharing_a_path_with_different_methods_are_allowed() {
    // GET /c and POST /c are a legal shape (the adapter merges them by method);
    // the collision guard must key on (method, path) and NOT reject them.
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let app = ProxyServer::from_config(config)
        .with_extra_routes([
            ExtraRoute::new(Method::GET, "/c", Arc::new(PingHandler)),
            ExtraRoute::new(Method::POST, "/c", Arc::new(PingHandler)),
        ])
        .router()
        .unwrap();
    for method in [Method::GET, Method::POST] {
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method.clone())
                    .uri("/c")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{method} /c should be served"
        );
    }
}

#[tokio::test]
async fn structurally_identical_dynamic_routes_are_a_clean_error() {
    // `/x/{a}` and `/x/{b}` are the same shape to axum/matchit (differ only in
    // param name) and would panic when merged. The guard normalizes shape, so
    // this is a clean build error.
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let result = ProxyServer::from_config(config)
        .with_extra_routes([
            ExtraRoute::new(Method::GET, "/x/{a}", Arc::new(PingHandler)),
            ExtraRoute::new(Method::GET, "/x/{b}", Arc::new(PingHandler)),
        ])
        .router();
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("registered by more than one endpoint"));
}

#[tokio::test]
async fn malformed_extra_route_path_is_a_clean_error() {
    // A consumer-supplied path without a leading '/' (here an extra route) would
    // panic axum at registration; it must be a clean build error instead.
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let result = ProxyServer::from_config(config)
        .with_extra_routes([ExtraRoute::new(Method::GET, "ping", Arc::new(PingHandler))])
        .router();
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("must start with '/'"));
}

#[tokio::test]
async fn malformed_verify_path_is_a_clean_error() {
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let result = ProxyServer::from_config(config)
        .with_auth_decider(Arc::new(DemoDecider))
        .with_verify_path("auth/verify") // missing leading '/'
        .router();
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("must start with '/'"));
}

#[tokio::test]
async fn config_forward_auth_guard_uses_config_path_not_override() {
    // With no decider, config-driven JWT forward-auth mounts at
    // auth.forward_auth.path; the with_verify_path override does NOT apply there.
    // The guard must validate the CONFIG path (which collides with /health), not
    // be fooled by the override pointing somewhere harmless.
    const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEARCMxEnaM2/dblLuPNgBZpTvSUXO5ir+XQ1nyzJm4CFw=\n\
        -----END PUBLIC KEY-----\n";
    let pem_path = std::env::temp_dir().join(format!("sp_hooks_ov_{}.pem", std::process::id()));
    std::fs::write(&pem_path, PUB_PEM).unwrap();

    let config = ProxyConfig::from_yaml_str(&format!(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
auth:
  mode: "jwt"
  jwt:
    public_key_pem_file: "{}"
  forward_auth:
    enabled: true
    path: "/health"
"#,
        // Forward slashes are valid in file paths on every platform and, unlike
        // Windows backslashes, are not escape sequences in a double-quoted YAML
        // scalar, so the generated config parses on Windows runners too.
        pem_path.display().to_string().replace('\\', "/")
    ))
    .unwrap();
    // Override points elsewhere, but it is ignored for config-driven forward-auth.
    let result = ProxyServer::from_config(config)
        .with_verify_path("/elsewhere")
        .router();
    let _ = std::fs::remove_file(&pem_path);
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("registered by more than one endpoint"));
}

#[tokio::test]
async fn verify_path_colliding_with_probe_is_a_clean_error() {
    // A verify path that collides with a built-in GET route must surface a
    // config error, not an axum duplicate-route panic.
    let config =
        ProxyConfig::from_yaml_str("upstream:\n  default: \"http://127.0.0.1:50051\"\n").unwrap();
    let result = ProxyServer::from_config(config)
        .with_auth_decider(Arc::new(DemoDecider))
        .with_verify_path("/health")
        .router();
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("registered by more than one endpoint"));
}

#[tokio::test]
async fn relocated_paths_stay_exempt_under_maintenance() {
    // With maintenance enabled, relocated probe / metrics / verify paths must
    // stay reachable (they were exempt at their default locations).
    let config = ProxyConfig::from_yaml_str(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
maintenance:
  enabled: true
health:
  path: "/internal/health"
metrics:
  path: "/internal/metrics"
"#,
    )
    .unwrap();
    let app = ProxyServer::from_config(config)
        .with_auth_decider(Arc::new(DemoDecider))
        .with_verify_path("/internal/verify")
        .router()
        .unwrap();

    // Probe + metrics reachable despite maintenance.
    for path in ["/internal/health", "/internal/metrics"] {
        let resp = app
            .clone()
            .oneshot(axum::http::Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{path} blocked by maintenance"
        );
    }

    // Relocated verify endpoint is exempt and answers the decider's decision.
    let verify = app
        .clone()
        .oneshot(
            axum::http::Request::get("/internal/verify")
                .header("x-forwarded-uri", "/v1/public/info")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify.status(), StatusCode::OK);

    // A non-exempt proxied path still gets the 503 maintenance response.
    let blocked = app
        .oneshot(
            axum::http::Request::get("/v1/anything")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// The JWT surface backed by an injected verifier, exercised through the
/// forward-auth endpoint. The config names no key source at all, which the
/// built-in verifier would reject: the verifier is the key source now, and the
/// build links no JWT crypto of its own when no backend feature is enabled.
#[tokio::test]
async fn injected_token_verifier_backs_the_jwt_surface() {
    let config = ProxyConfig::from_yaml_str(
        r#"
upstream:
  default: "http://127.0.0.1:50051"
service:
  name: "verifier-test"
auth:
  mode: "jwt"
  jwt:
    claims_headers:
      sub: "x-user-id"
  forward_auth:
    enabled: true
    path: "/auth/verify"
    policies:
      - path: "/v1/admin/**"
        methods: ["*"]
        require_auth: true
        required_roles: ["admin"]
"#,
    )
    .unwrap();

    let app = ProxyServer::from_config(config)
        .with_token_verifier(Arc::new(EmbedderVerifier))
        .router()
        .unwrap();

    let verify = |token: Option<&str>| {
        let mut req = axum::http::Request::get("/auth/verify")
            .header("x-forwarded-method", "GET")
            .header("x-forwarded-uri", "/v1/admin/things");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        app.clone().oneshot(req.body(Body::empty()).unwrap())
    };

    // The token the embedder's verifier accepts passes, and the claims it
    // returned drive both the role policy and the forwarded identity header.
    let ok = verify(Some("embedder-token")).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(ok.headers()["x-user-id"], "embedded-user");

    // A token it rejects is a 401, not a pass-through.
    let bad = verify(Some("forged-token")).await.unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // And the policy still requires authentication when no token is presented.
    let anon = verify(None).await.unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn extra_route_is_mounted() {
    let app = server().router().unwrap();
    let resp = app
        .oneshot(
            axum::http::Request::get("/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_string(resp).await, "pong");
}
