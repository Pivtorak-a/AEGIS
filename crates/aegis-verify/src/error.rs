//! Error types for `aegis-verify`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors raised during deep verification, performance analysis, or SBOM checks.
#[derive(Debug, Error)]
pub enum VerifyError {
    /// Core workspace error.
    #[error(transparent)]
    Core(#[from] aegis_core::CoreError),

    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON parse/encode error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid SPDX license expression in SBOM.
    #[error("invalid SPDX expression `{expr}`: {reason}")]
    InvalidSpdx {
        /// Raw SPDX string.
        expr: String,
        /// Parser failure reason.
        reason: String,
    },
}
