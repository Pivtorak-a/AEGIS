//! Pure-Rust HTML5 server-side views, Axum router, and local HTTP server.

use crate::error::DashboardError;
use crate::model::{escape_html, DashboardSnapshot};
use crate::svg::render_crate_graph_svg;
use aegis_core::{GateStatus, ReportEffectiveStatus};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use axum::Router;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
struct AppState {
    workspace_root: Arc<PathBuf>,
}

/// Builds the read-only Axum router for `workspace_root`.
pub fn build_router(workspace_root: PathBuf) -> Router {
    let state = AppState {
        workspace_root: Arc::new(workspace_root),
    };
    Router::new()
        .route("/", get(handle_overview))
        .route("/graph", get(handle_graph))
        .route("/gates", get(handle_gates))
        .route("/requirements", get(handle_requirements))
        .route("/tests", get(handle_tests))
        .route("/api/status", get(handle_api_status))
        .with_state(state)
}

/// Binds and serves the read-only AEGIS dashboard on `bind_addr` (e.g., `127.0.0.1:8080`).
pub fn serve_dashboard(workspace_root: &Path, bind_addr: &str) -> Result<(), DashboardError> {
    if !bind_addr.starts_with("127.0.0.1:") && !bind_addr.starts_with("[::1]:") {
        eprintln!(
            "AEGIS WARNING: binding dashboard on non-loopback address `{bind_addr}`; no authentication middleware is enabled"
        );
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| DashboardError::Server(e.to_string()))?;

    let router = build_router(workspace_root.to_path_buf());
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(bind_addr)
            .await
            .map_err(|source| DashboardError::Io {
                path: bind_addr.to_string(),
                source,
            })?;
        println!("AEGIS Dashboard listening at http://{bind_addr}");
        axum::serve(listener, router)
            .await
            .map_err(|e| DashboardError::Server(e.to_string()))?;
        Ok(())
    })
}

async fn handle_overview(State(st): State<AppState>) -> Response {
    match DashboardSnapshot::load(&st.workspace_root) {
        Ok(snap) => Html(render_overview_html(&snap)).into_response(),
        Err(err) => render_error_response(&err),
    }
}

async fn handle_graph(State(st): State<AppState>) -> Response {
    match DashboardSnapshot::load(&st.workspace_root) {
        Ok(snap) => Html(render_graph_html(&snap)).into_response(),
        Err(err) => render_error_response(&err),
    }
}

async fn handle_gates(State(st): State<AppState>) -> Response {
    match DashboardSnapshot::load(&st.workspace_root) {
        Ok(snap) => Html(render_gates_html(&snap)).into_response(),
        Err(err) => render_error_response(&err),
    }
}

async fn handle_requirements(State(st): State<AppState>) -> Response {
    match DashboardSnapshot::load(&st.workspace_root) {
        Ok(snap) => Html(render_requirements_html(&snap)).into_response(),
        Err(err) => render_error_response(&err),
    }
}

async fn handle_tests(State(st): State<AppState>) -> Response {
    match DashboardSnapshot::load(&st.workspace_root) {
        Ok(snap) => Html(render_tests_html(&snap)).into_response(),
        Err(err) => render_error_response(&err),
    }
}

async fn handle_api_status(State(st): State<AppState>) -> Response {
    match DashboardSnapshot::load(&st.workspace_root) {
        Ok(snap) => Json(snap.summary()).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            escape_html(&err.to_string()),
        )
            .into_response(),
    }
}

fn render_error_response(err: &DashboardError) -> Response {
    let msg = escape_html(&err.to_string());
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Html(layout_page(
            "Error",
            &format!("<h1>Dashboard Snapshot Error</h1><pre>{msg}</pre>"),
        )),
    )
        .into_response()
}

fn layout_page(title: &str, body_html: &str) -> String {
    let safe_title = escape_html(title);
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>AEGIS — {safe_title}</title>\
         <style>\
         body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:24px;line-height:1.5;}}\
         nav{{display:flex;gap:16px;padding:12px 16px;background:#1e293b;border-radius:8px;margin-bottom:24px;flex-wrap:wrap;}}\
         nav a{{color:#38bdf8;text-decoration:none;font-weight:600;}}\
         .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:24px;}}\
         .card{{background:#1e293b;padding:14px;border-radius:8px;border:1px solid #334155;}}\
         .card .label{{color:#94a3b8;font-size:12px;text-transform:uppercase;}}\
         .card .val{{font-size:22px;font-weight:700;margin-top:4px;}}\
         table{{width:100%;border-collapse:collapse;background:#111827;border-radius:8px;overflow:hidden;margin-bottom:24px;}}\
         th,td{{padding:10px 12px;border-bottom:1px solid #1e293b;text-align:left;vertical-align:top;font-size:14px;}}\
         th{{background:#1e293b;color:#93c5fd;}}\
         .badge-pass{{color:#4ade80;font-weight:700;}}\
         .badge-fail{{color:#f87171;font-weight:700;}}\
         .badge-warn{{color:#fbbf24;font-weight:700;}}\
         code{{background:#1e293b;padding:2px 5px;border-radius:4px;font-size:13px;}}\
         </style></head><body>\
         <nav>\
         <a href=\"/\">Overview</a>\
         <a href=\"/graph\">Dependency Graph</a>\
         <a href=\"/gates\">Gates</a>\
         <a href=\"/requirements\">Requirements &amp; Algorithms</a>\
         <a href=\"/tests\">Tests &amp; Deep Verify</a>\
         <a href=\"/api/status\">JSON Status</a>\
         </nav>\
         {body_html}\
         </body></html>"
    )
}

/// Renders HTML overview page from an already-loaded `DashboardSnapshot`.
#[must_use]
pub fn render_overview_html(snap: &DashboardSnapshot) -> String {
    let summary = snap.summary();
    let rule_esc = escape_html(&summary.report_rule_id);
    let status_badge = match summary.report_validity {
        ReportEffectiveStatus::Pass => "<span class=\"badge-pass\">PASS</span>".to_string(),
        ReportEffectiveStatus::Fail => "<span class=\"badge-fail\">FAIL</span>".to_string(),
        ReportEffectiveStatus::Error => "<span class=\"badge-fail\">ERROR</span>".to_string(),
        ReportEffectiveStatus::Stale => {
            format!("<span class=\"badge-warn\">STALE ({rule_esc})</span>")
        }
        ReportEffectiveStatus::Invalid => {
            format!("<span class=\"badge-fail\">INVALID ({rule_esc})</span>")
        }
        ReportEffectiveStatus::Missing => "<span class=\"badge-warn\">NO REPORT</span>".to_string(),
    };
    let clean_label = if snap.worktree_clean {
        "clean"
    } else {
        "dirty"
    };
    let boot_phase = escape_html(snap.bootstrap_phase.as_deref().unwrap_or("none"));
    let boot_sha = escape_html(snap.bootstrap_sha256.as_deref().unwrap_or("none"));

    let mut body = String::new();
    let _ = write!(
        body,
        "<h1>Project: {}</h1><p>{}</p>\
         <div class=\"cards\">\
           <div class=\"card\"><div class=\"label\">Validation Status</div><div class=\"val\">{status_badge}</div></div>\
           <div class=\"card\"><div class=\"label\">HEAD Commit</div><div class=\"val\"><code>{}</code> ({clean_label})</div></div>\
           <div class=\"card\"><div class=\"label\">Workspace Crates</div><div class=\"val\">{}</div></div>\
           <div class=\"card\"><div class=\"label\">Indexed Symbols</div><div class=\"val\">{}</div></div>\
           <div class=\"card\"><div class=\"label\">Dependency Cycles</div><div class=\"val\">{}</div></div>\
           <div class=\"card\"><div class=\"label\">Active Requirements</div><div class=\"val\">{}</div></div>\
         </div>\
         <h2>Trust &amp; Governance Metadata</h2>\
         <table>\
           <tr><th>Policy Version</th><td><code>{}</code></td></tr>\
           <tr><th>Report Validity</th><td><code>{:?}</code> (<code>{rule_esc}</code>)</td></tr>\
           <tr><th>Frozen Bootstrap Phase</th><td><code>{boot_phase}</code></td></tr>\
           <tr><th>Bootstrap Binary SHA-256</th><td><code>{boot_sha}</code></td></tr>\
           <tr><th>AST #[test] Symbols Indexed (static)</th><td>{}</td></tr>\
         </table>",
        escape_html(&snap.project_name),
        escape_html(&snap.project_description),
        escape_html(&snap.head_commit),
        summary.crate_count,
        summary.symbol_count,
        summary.cycle_count,
        summary.requirement_count,
        escape_html(&snap.policy_version),
        summary.report_validity,
        summary.test_symbol_count
    );
    layout_page("Overview", &body)
}

/// Renders dependency graph + inline SVG HTML page.
#[must_use]
pub fn render_graph_html(snap: &DashboardSnapshot) -> String {
    let mut body = format!(
        "<h1>Dependency Graph &amp; Provenance</h1>\
         <p>Tarjan SCC dependency cycles: <strong>{}</strong></p>",
        snap.cycle_count
    );
    if let Some(ref map) = snap.project_map {
        body.push_str(&render_crate_graph_svg(map));
        body.push_str(
            "<h2>Edge Provenance Counts</h2><table><tr><th>Confidence</th><th>Count</th></tr>",
        );
        for (conf, count) in &snap.edge_confidence_counts {
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td>{count}</td></tr>",
                escape_html(conf)
            );
        }
        body.push_str("</table><h2>Workspace Crate Edges</h2><table><tr><th>From</th><th>To</th><th>Kind</th><th>Confidence</th></tr>");
        for e in &map.crate_edges {
            if !e.is_workspace_member {
                continue;
            }
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{:?}</td></tr>",
                escape_html(&e.from_crate),
                escape_html(&e.to_crate),
                escape_html(&e.dep_kind),
                e.confidence
            );
        }
        body.push_str("</table>");
    } else {
        body.push_str("<p>No <code>PROJECT_MAP.json</code> found. Run <code>aegis map</code>.</p>");
    }
    layout_page("Dependency Graph", &body)
}

/// Renders latest validation gate execution HTML page.
#[must_use]
pub fn render_gates_html(snap: &DashboardSnapshot) -> String {
    let mut body = String::from("<h1>Validation Gate Results</h1>");
    if let Some(ref rep) = snap.latest_report {
        let _ = write!(
            body,
            "<p>Commit: <code>{}</code> | Tree SHA-256: <code>{}</code> | Integrity SHA-256: <code>{}</code></p>\
             <table><tr><th>Gate</th><th>Status</th><th>Required</th><th>Rule ID</th><th>Duration (ms)</th><th>Message</th></tr>",
            escape_html(&rep.head_commit),
            escape_html(&rep.tree_sha256),
            escape_html(&rep.report_integrity_sha256)
        );
        for g in &rep.gates {
            let badge = match g.status {
                GateStatus::Pass => "badge-pass",
                GateStatus::Fail | GateStatus::Error => "badge-fail",
                GateStatus::Warning | GateStatus::Skipped | GateStatus::NotApplicable => {
                    "badge-warn"
                }
            };
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td class=\"{badge}\">{:?}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                escape_html(&g.gate),
                g.status,
                g.required,
                escape_html(&g.rule_id),
                g.evidence.duration_ms,
                escape_html(&g.message)
            );
        }
        body.push_str("</table>");
    } else {
        body.push_str("<p>No validation report recorded yet. Run <code>aegis validate</code>.</p>");
    }
    layout_page("Gates", &body)
}

/// Renders requirements & algorithms traceability HTML page.
#[must_use]
pub fn render_requirements_html(snap: &DashboardSnapshot) -> String {
    let mut body = String::from("<h1>Requirements &amp; Algorithm Contracts</h1>");
    body.push_str("<h2>Requirements (<code>specs/requirements.toml</code>)</h2>");
    body.push_str("<table><tr><th>ID</th><th>Title</th><th>Status</th><th>Linked Symbols</th><th>Linked Tests</th></tr>");
    for req in &snap.requirements {
        let syms: Vec<String> = req
            .linked_symbols
            .iter()
            .map(|s| format!("<code>{}</code>", escape_html(s)))
            .collect();
        let tests: Vec<String> = req
            .linked_tests
            .iter()
            .map(|t| format!("<code>{}</code>", escape_html(t)))
            .collect();
        let _ = write!(
            body,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&req.id),
            escape_html(&req.title),
            escape_html(&req.status),
            syms.join("<br>"),
            tests.join("<br>")
        );
    }
    body.push_str("</table><h2>Algorithm Contracts (<code>specs/algorithms.toml</code>)</h2>");
    body.push_str(
        "<table><tr><th>ID</th><th>Name</th><th>Invariants</th><th>Explicit Limitations</th></tr>",
    );
    for alg in &snap.algorithms {
        let invs: Vec<String> = alg.invariants.iter().map(|i| escape_html(i)).collect();
        let lims: Vec<String> = alg.limitations.iter().map(|l| escape_html(l)).collect();
        let _ = write!(
            body,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&alg.id),
            escape_html(&alg.name),
            invs.join("<br>"),
            lims.join("<br>")
        );
    }
    body.push_str("</table>");
    layout_page("Requirements", &body)
}

/// Renders test inventory & deep verification evidence HTML page.
#[must_use]
pub fn render_tests_html(snap: &DashboardSnapshot) -> String {
    let mut body = String::from("<h1>Tests &amp; Deep Verification Evidence</h1>");
    if let Some(ref dv) = snap.deep_verify {
        let _ = write!(
            body,
            "<h2>Deep Verification (<code>{}</code>)</h2>\
             <table><tr><th>Check</th><th>Status</th><th>Exit</th><th>Duration (ms)</th><th>Scope / Limitation</th></tr>",
            escape_html(&dv.head_commit)
        );
        for c in &dv.checks {
            let badge = match c.status {
                GateStatus::Pass => "badge-pass",
                GateStatus::Fail | GateStatus::Error => "badge-fail",
                GateStatus::Warning | GateStatus::Skipped | GateStatus::NotApplicable => {
                    "badge-warn"
                }
            };
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td class=\"{badge}\">{:?}</td><td>{:?}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&c.check),
                c.status,
                c.exit_code,
                c.duration_ms,
                escape_html(&c.scope_limitation)
            );
        }
        body.push_str("</table>");
    } else {
        body.push_str("<p>No deep verification run archived for <code>HEAD</code> yet. Run <code>aegis verify --fuzz --kani</code>.</p>");
    }

    body.push_str("<h2>Indexed Test Functions</h2><table><tr><th>Crate</th><th>Test Function</th><th>File</th></tr>");
    if let Some(ref map) = snap.project_map {
        for sym in map.symbols.iter().filter(|s| s.is_test) {
            let _ = write!(
                body,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}:{}</code></td></tr>",
                escape_html(&sym.crate_name),
                escape_html(&sym.qualified_name),
                escape_html(&sym.file),
                sym.line_start
            );
        }
    }
    body.push_str("</table>");
    layout_page("Tests", &body)
}
