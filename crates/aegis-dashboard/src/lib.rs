//! Minimal pure-Rust Axum SSR web dashboard and inline SVG dependency viewer for AEGIS.

/// Dashboard error definitions.
pub mod error;
/// Workspace snapshot data aggregator and HTML sanitizer.
pub mod model;
/// Deterministic inline SVG dependency graph renderer.
pub mod svg;
/// Pure-Rust HTML5 route handlers and server entrypoint.
pub mod views;

pub use error::DashboardError;
pub use model::{escape_html, DashboardSnapshot, StatusSummary};
pub use svg::render_crate_graph_svg;
pub use views::{build_router, serve_dashboard};
