//! Deep verification suite: critical decision kernel, Criterion PerformanceGate,
//! CycloneDX + SPDX SBOM gate, and Miri/Loom/Mutants/Fuzz/Kani orchestrator.

/// Deep verification error definitions.
pub mod error;
#[cfg(kani)]
mod kani_harnesses;
/// Pure critical decision kernel (targets `cargo-mutants`, Miri, and Loom).
pub mod kernel;
/// Criterion benchmark baseline comparator and statistical noise-floor `PerformanceGate`.
pub mod perf;
/// Deep verification CLI runner (`aegis verify`).
pub mod runner;
/// CycloneDX SBOM generator and SPDX expression validator (`SbomGate`).
pub mod sbom;

pub use error::VerifyError;
pub use kernel::{eval_perf_regression, has_back_edge_cycle, verify_ratchet_step, ScopeLockTable};
pub use perf::{
    capture_criterion_estimates, evaluate_perf_against_baseline, load_perf_baseline,
    run_performance_gate, save_perf_baseline, PerfBaseline, PerfEstimate, PerformancePolicy,
};
pub use runner::{run_deep_verification, DeepVerifyReport, ToolCheckRecord};
pub use sbom::{run_sbom_gate, validate_cyclonedx_sbom};
