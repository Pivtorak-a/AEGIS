//! Deterministic verification gates and validation pipeline for AEGIS.

/// Phase 2 Code Intelligence, Architecture, Documentation, Signature, and Dependency gates.
pub mod codeintel_gates;
/// Gate pipeline error definitions.
pub mod error;
/// Language Policy Gate (`LANG_FORBIDDEN`).
pub mod language;
/// End-to-end validation pipeline orchestrator.
pub mod pipeline;
/// Protected Files Gate (`PROTECTED_FILE_MODIFIED`).
pub mod protected;
/// Task/repository write-scope enforcement (`OUT_OF_SCOPE_WRITE`).
pub mod scope;
/// AST Test Integrity Gate (`TEST_DELETED`, `TEST_IGNORED`, `TEST_ASSERTION_MUTATED`).
pub mod test_integrity;
mod test_surface;
/// Toolchain gates (`rustfmt`, `cargo check`, `clippy` prod/test profiles, `cargo-nextest`).
pub mod toolchain;

pub use codeintel_gates::{build_workspace_code_snapshot, SnapshotRustFile, WorkspaceCodeSnapshot};
pub use error::GateError;
pub use pipeline::{validate_workspace, validate_workspace_raw, ValidateOptions};
