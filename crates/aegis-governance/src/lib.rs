//! Engineering governance: requirement specs, algorithm contracts, security gate, evidence store, and ratchet baseline.

/// Engineering governance error types.
pub mod error;
/// Structured Evidence Store emitters (JSON, SARIF v2.1.0, JUnit XML).
pub mod evidence;
/// Non-destructive legacy repository onboarding and debt-ratchet comparator.
pub mod ratchet;
/// Security Gate (`cargo-audit`, secret scanning, untrusted `build.rs` and `proc-macro` guard).
pub mod security;
/// Requirement specification & critical algorithm contract traceability verification.
pub mod specs;

pub use error::GovernanceError;
pub use evidence::{write_evidence_bundle, EvidenceBundlePaths};
pub use ratchet::{
    apply_ratchet_to_gates, compute_ratchet_counts, compute_ratchet_fingerprints,
    is_ratchetable_gate, load_baseline, save_baseline, tighten_baseline_counts, RatchetBaseline,
    RatchetOutcome, RATCHETABLE_GATES,
};
pub use security::run_security_gate;
pub use specs::{
    load_algorithms_file, load_requirements_file, run_algorithm_contract_gate,
    run_requirement_traceability_gate, AlgorithmExample, AlgorithmSpec, AlgorithmsFile,
    RequirementSpec, RequirementsFile,
};
