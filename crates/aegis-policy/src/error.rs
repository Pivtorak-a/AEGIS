//! Error types for `aegis-policy`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors emitted when loading or evaluating AEGIS policy configuration.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Core infrastructure error.
    #[error(transparent)]
    Core(#[from] aegis_core::CoreError),

    /// Configuration file I/O failure.
    #[error("failed reading policy file {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Invalid TOML syntax or schema mismatch.
    #[error("invalid aegis.toml policy configuration: {0}")]
    Toml(#[from] toml::de::Error),

    /// Invalid glob pattern in policy.
    #[error("invalid glob pattern `{pattern}`: {source}")]
    Glob {
        /// Pattern string.
        pattern: String,
        /// Glob compilation error.
        #[source]
        source: globset::Error,
    },

    /// Semantic policy rule violation inside `aegis.toml`.
    #[error("invalid policy rule: {0}")]
    InvalidRule(String),

    /// JSON parse/serialize error during OPA integration.
    #[error("JSON error during policy evaluation: {0}")]
    Json(#[from] serde_json::Error),
}
