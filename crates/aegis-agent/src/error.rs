//! Error definitions for `aegis-agent`.

use std::path::PathBuf;
use thiserror::Error;

/// Errors raised by Context Engine, MCP server, Gateway, ConcurrencyController, or Sandbox.
#[derive(Debug, Error)]
pub enum AgentError {
    /// Core workspace error.
    #[error(transparent)]
    Core(#[from] aegis_core::CoreError),

    /// Policy error.
    #[error(transparent)]
    Policy(#[from] aegis_policy::PolicyError),

    /// Code intelligence error.
    #[error(transparent)]
    CodeIntel(#[from] aegis_codeintel::CodeIntelError),

    /// Governance error.
    #[error(transparent)]
    Governance(#[from] aegis_governance::GovernanceError),

    /// Validation gate error.
    #[error(transparent)]
    Gate(#[from] aegis_gates::GateError),

    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Affected path.
        path: PathBuf,
        /// OS error.
        #[source]
        source: std::io::Error,
    },

    /// TOML parse error.
    #[error("invalid TOML task spec: {0}")]
    Toml(#[from] toml::de::Error),

    /// JSON error.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Context access denied (secret file, traversal, or symlink escape).
    #[error("ACCESS_DENIED: {0}")]
    AccessDenied(String),

    /// Context budget too small to encode mandatory metadata.
    #[error("CONTEXT_BUDGET_EXCEEDED: {0}")]
    BudgetExceeded(String),

    /// Agent exceeded maximum allowed fix attempts (default 3).
    #[error("ATTEMPT_LIMIT_EXCEEDED: {0}")]
    AttemptLimitExceeded(String),

    /// Overlapping task write scopes across parallel agent sessions.
    #[error("PARALLEL_SCOPE_CONFLICT: {0}")]
    ScopeConflict(String),

    /// Sandbox bypass or missing rootless safety guarantee.
    #[error("SANDBOX_VIOLATION: {0}")]
    SandboxViolation(String),

    /// External runtime command failed.
    #[error("command execution failed: {0}")]
    CommandFailed(String),
}
