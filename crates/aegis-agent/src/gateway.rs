//! Provider-agnostic Agent Gateway traits and bounded 3-attempt execution enforcement.

use crate::context::{ContextPackage, TaskSpec};
use crate::AgentError;
use aegis_core::ValidationReport;
use serde::{Deserialize, Serialize};

/// Input prompt/objective forwarded to an `AgentProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRequest {
    /// Task identifier.
    pub task_id: String,
    /// Structured instruction for the provider.
    pub instruction: String,
}

/// Untrusted change proposal produced by an `AgentProvider` (never trusted without `ValidationReport`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionProposal {
    /// Provider identifier.
    pub provider_name: String,
    /// Relative paths proposed for modification.
    pub touched_files: Vec<String>,
    /// Concise patch summary.
    pub summary: String,
}

/// Provider-agnostic trait decoupling AEGIS orchestration from any specific LLM vendor.
pub trait AgentProvider {
    /// Canonical provider name.
    fn provider_name(&self) -> &str;

    /// Generates an untrusted proposal given a bounded `ContextPackage`.
    fn propose_changes(
        &self,
        context: &ContextPackage,
        request: &TaskRequest,
    ) -> Result<ExecutionProposal, AgentError>;
}

/// Verification contract evaluating an agent proposal against real deterministic evidence.
pub trait AgentExecutionContract {
    /// Verifies that proposed touched files stay within `TaskSpec.allowed_files` and returns evidence.
    fn verify_proposal(
        &self,
        task: &TaskSpec,
        proposal: &ExecutionProposal,
        report: &ValidationReport,
    ) -> Result<(), AgentError>;
}

/// Enforces maximum retry count (`max_attempts`, default 3) preventing infinite fix loops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptTracker {
    /// Maximum allowed attempts.
    pub max_attempts: u32,
    /// Attempts consumed so far.
    pub attempts_used: u32,
}

impl AttemptTracker {
    /// Creates a new tracker bounded to `max_attempts`.
    ///
    /// ```
    /// let mut attempts = aegis_agent::AttemptTracker::new(1);
    /// assert!(attempts.record_attempt().is_ok());
    /// assert!(attempts.record_attempt().is_err());
    /// ```
    #[must_use]
    pub const fn new(max_attempts: u32) -> Self {
        Self {
            max_attempts: if max_attempts > 3 { 3 } else { max_attempts },
            attempts_used: 0,
        }
    }

    /// Consumes one attempt, returning `Err(AgentError::AttemptLimitExceeded)` if exhausted.
    pub fn record_attempt(&mut self) -> Result<u32, AgentError> {
        if self.attempts_used >= self.max_attempts.min(3) {
            return Err(AgentError::AttemptLimitExceeded(format!(
                "exhausted {}/{} allowed fix attempts; escalate blocker",
                self.attempts_used, self.max_attempts
            )));
        }
        self.attempts_used += 1;
        Ok(self.attempts_used)
    }
}

/// Offline deterministic provider implementation for local verification and zero network lock-in.
#[derive(Debug, Clone, Default)]
pub struct LocalDeterministicProvider;

impl AgentProvider for LocalDeterministicProvider {
    fn provider_name(&self) -> &str {
        "local-deterministic"
    }

    fn propose_changes(
        &self,
        context: &ContextPackage,
        request: &TaskRequest,
    ) -> Result<ExecutionProposal, AgentError> {
        Ok(ExecutionProposal {
            provider_name: self.provider_name().to_string(),
            touched_files: context.allowed_files.clone(),
            summary: format!(
                "Proposed scoped change for task `{}`: {}",
                request.task_id, request.instruction
            ),
        })
    }
}

impl AgentExecutionContract for LocalDeterministicProvider {
    fn verify_proposal(
        &self,
        task: &TaskSpec,
        proposal: &ExecutionProposal,
        report: &ValidationReport,
    ) -> Result<(), AgentError> {
        for f in &proposal.touched_files {
            if !task.allowed_files.iter().any(|allowed| allowed == f) {
                return Err(AgentError::ScopeConflict(format!(
                    "proposal touched `{f}` outside task allowed_files"
                )));
            }
        }
        if !report.verify_integrity()?
            || report.gates.is_empty()
            || !report.worktree_clean
            || report.base_commit.as_deref() != Some(task.base_commit.as_str())
            || report.exit_code() != 0
        {
            return Err(AgentError::CommandFailed(format!(
                "validation report exited {} ({:?})",
                report.exit_code(),
                report.overall_status
            )));
        }
        Ok(())
    }
}
