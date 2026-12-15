//! Core types, verified pure kernel, canonical SHA-256 reporting, secret redaction,
//! subprocess runner, and git inspection for AEGIS.

/// Error definitions for core operations.
pub mod error;
/// Git repository state inspection and path-traversal guards.
pub mod git;
/// Shared pure decision kernel verified with Miri, Loom, Kani, and cargo-mutants.
pub mod kernel;
/// Commit-bound validation reports and canonical SHA-256 integrity sealing.
pub mod report;
/// Deterministic subprocess runner separating missing/crashed tools (`ERROR`) from `FAIL`.
pub mod runner;
/// Shared secret scanning and redaction utilities.
pub mod secrets;

pub use error::CoreError;
pub use git::{ChangeKind, ChangedFile, GitInspector};
pub use kernel::{
    eval_perf_regression, has_back_edge_cycle, verify_ratchet_step, vertex_reaches_self,
    ScopeLockTable,
};
pub use report::{
    compute_sha256_bytes, compute_sha256_file, generate_run_id, persist_validation_report,
    verify_report_against_workspace, GateEvidence, GateFinding, GateResult, GateStatus,
    OverallStatus, ReportEffectiveStatus, ReportVerification, ValidationReport,
};
pub use runner::{ToolOutput, ToolRunner};
pub use secrets::{redact_secrets, scan_secrets_in_text};
