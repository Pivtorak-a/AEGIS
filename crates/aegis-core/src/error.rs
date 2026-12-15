//! Error types for `aegis-core`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors emitted by core AEGIS infrastructure.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path associated with the failure.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization or deserialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Git command invocation failed.
    #[error("git command `{command}` failed: {message}")]
    Git {
        /// Executed git command.
        command: String,
        /// Error details from git stderr.
        message: String,
    },

    /// Path escaped the configured workspace root.
    #[error("path `{0}` escapes workspace root")]
    PathTraversal(PathBuf),
}
