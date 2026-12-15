//! Error types for `aegis-gates`.

use thiserror::Error;

/// Errors raised during gate setup or pipeline execution.
#[derive(Debug, Error)]
pub enum GateError {
    /// Core workspace or git error.
    #[error(transparent)]
    Core(#[from] aegis_core::CoreError),

    /// Policy parsing or rule configuration error.
    #[error(transparent)]
    Policy(#[from] aegis_policy::PolicyError),

    /// Code intelligence extraction or SCIP failure.
    #[error(transparent)]
    CodeIntel(#[from] aegis_codeintel::CodeIntelError),

    /// Engineering governance specification, security, or ratchet failure.
    #[error(transparent)]
    Governance(#[from] aegis_governance::GovernanceError),

    /// Deep verification, performance, or SBOM failure.
    #[error(transparent)]
    Verify(#[from] aegis_verify::VerifyError),

    /// Invalid glob pattern in CLI scope or protected configuration.
    #[error("invalid glob `{pattern}`: {source}")]
    Glob {
        /// Pattern string.
        pattern: String,
        /// Underlying glob error.
        #[source]
        source: globset::Error,
    },

    /// Workspace path I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Base commit policy requirement failed (missing, unresolvable, or non-ancestor `--require-base`).
    #[error("invalid base commit policy: {0}")]
    InvalidBaseCommit(String),
}
