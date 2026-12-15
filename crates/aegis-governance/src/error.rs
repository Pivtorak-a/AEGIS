//! Error types for `aegis-governance`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors raised during governance specification checking, security checks, or evidence writing.
#[derive(Debug, Error)]
pub enum GovernanceError {
    /// Core workspace error.
    #[error(transparent)]
    Core(#[from] aegis_core::CoreError),

    /// Code intelligence error.
    #[error(transparent)]
    CodeIntel(#[from] aegis_codeintel::CodeIntelError),

    /// Policy error.
    #[error(transparent)]
    Policy(#[from] aegis_policy::PolicyError),

    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// TOML parse failure.
    #[error("invalid governance TOML specification: {0}")]
    Toml(#[from] toml::de::Error),

    /// JSON parse or serialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
