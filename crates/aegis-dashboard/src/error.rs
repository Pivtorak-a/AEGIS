//! Error types for the pure-Rust AEGIS dashboard.

use thiserror::Error;

/// Failures encountered while loading dashboard state or serving HTTP views.
#[derive(Debug, Error)]
pub enum DashboardError {
    /// Failed reading workspace metadata or binding TCP listener.
    #[error("I/O error at `{path}`: {source}")]
    Io {
        /// File path or socket address.
        path: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed deserializing JSON state files.
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    /// Upstream policy validation or loading failure.
    #[error("Policy error: {0}")]
    Policy(#[from] aegis_policy::PolicyError),
    /// Upstream git/report failure.
    #[error("Core error: {0}")]
    Core(#[from] aegis_core::CoreError),
    /// Upstream code intelligence failure.
    #[error("Code intelligence error: {0}")]
    CodeIntel(#[from] aegis_codeintel::CodeIntelError),
    /// Upstream governance specs loading failure.
    #[error("Governance error: {0}")]
    Governance(#[from] aegis_governance::GovernanceError),
    /// HTTP server runtime failure.
    #[error("HTTP server error: {0}")]
    Server(String),
}
