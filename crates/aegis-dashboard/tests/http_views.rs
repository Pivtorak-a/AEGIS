//! Automated Phase 6 HTTP SSR Dashboard & XSS Escaping Integration Tests.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_dashboard::{build_router, escape_html, StatusSummary};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("aegis-p6-{name}-{}-{id}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap();
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

async fn get_path(app: axum::Router, uri: &str) -> (StatusCode, String) {
    let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[test]
fn positive_p6_all_dashboard_routes_and_svg_graph() {
    let root = workspace_root();
    rt().block_on(async move {
        for uri in [
            "/",
            "/graph",
            "/gates",
            "/requirements",
            "/tests",
            "/api/status",
        ] {
            let app = build_router(root.clone());
            let (status, body) = get_path(app, uri).await;
            assert_eq!(status, StatusCode::OK, "GET {uri} failed");
            assert!(!body.is_empty(), "GET {uri} returned empty body");
            match uri {
                "/" => {
                    assert!(body.contains("Project: aegis"));
                    assert!(!body.contains("<script"));
                }
                "/graph" => {
                    assert!(body.contains("<svg"), "/graph must render inline SVG");
                    assert!(body.contains("aegis-core"));
                }
                "/gates" => {
                    assert!(body.contains("Validation Gate Results"));
                }
                "/requirements" => {
                    assert!(body.contains("REQ-001"));
                    assert!(body.contains("ALG-001"));
                }
                "/tests" => {
                    assert!(body.contains("Indexed Test Functions"));
                }
                "/api/status" => {
                    let parsed: StatusSummary = serde_json::from_str(&body).unwrap();
                    assert_eq!(parsed.project_name, "aegis");
                    assert!(parsed.crate_count >= 8);
                    assert!(parsed.requirement_count >= 11);
                }
                _ => {}
            }
        }
    });
}

#[test]
fn neg_p6_01_unknown_route_returns_404() {
    let root = workspace_root();
    rt().block_on(async move {
        let app = build_router(root);
        let (status, _) = get_path(app, "/nonexistent-route").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    });
}

#[test]
fn neg_p6_02_html_xss_payload_is_escaped() {
    let raw = "<script>alert('xss')</script>&\"";
    let escaped = escape_html(raw);
    assert_eq!(
        escaped,
        "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;&amp;&quot;"
    );

    let dir = temp_dir("xss");
    let toml = r#"[project]
name = "xss-<img src=x onerror=alert(1)>"
description = "Untrusted <script>alert('xss')</script>"

[policy]
version = "1.0.0"
strict_lint = true

[[language_policy.allowed]]
language = "rust"
extensions = ["rs"]
justification = "Core"
"#;
    fs::write(dir.join("aegis.toml"), toml).unwrap();

    rt().block_on(async {
        let app = build_router(dir.clone());
        let (status, body) = get_path(app, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains("<script>alert"));
        assert!(!body.contains("<img src=x"));
        assert!(body.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
        assert!(body.contains("&lt;img src=x onerror=alert(1)&gt;"));
    });
    let _ = fs::remove_dir_all(&dir);
}
