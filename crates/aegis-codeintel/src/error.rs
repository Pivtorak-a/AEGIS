//! Error types for `aegis-codeintel`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors returned during code-intelligence extraction, SCIP parsing, or architecture checks.
#[derive(Debug, Error)]
pub enum CodeIntelError {
    /// Core infrastructure error.
    #[error(transparent)]
    Core(#[from] aegis_core::CoreError),

    /// I/O error.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Affected file path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON parse or encode failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// `cargo metadata` failed.
    #[error("cargo metadata failed: {0}")]
    CargoMetadata(String),

    /// Required external tool (`rust-analyzer`, `cargo`, etc.) missing from PATH.
    #[error("required code-intelligence tool `{0}` not found in PATH")]
    ToolMissing(String),

    /// External tool exited abnormally or crashed.
    #[error("code-intelligence tool `{tool}` failed: {message}")]
    ToolExecution {
        /// Tool name.
        tool: String,
        /// Captured stderr/stdout details.
        message: String,
    },

    /// SCIP protobuf decoding failed.
    #[error("failed decoding SCIP index: {0}")]
    ScipDecode(String),

    /// Glob compilation failure in architecture policy.
    #[error("invalid architecture glob `{pattern}`: {source}")]
    Glob {
        /// Pattern text.
        pattern: String,
        /// Underlying error.
        #[source]
        source: globset::Error,
    },
}
