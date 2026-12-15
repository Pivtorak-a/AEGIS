//! Forward-compatible policy configuration (`aegis.toml`) and OPA/Rego evaluation.

/// Typed policy schema and `aegis.toml` canonical hashing.
pub mod config;
/// Policy configuration and evaluation error types.
pub mod error;
/// External OPA/Rego policy evaluator (`opa eval --format json`).
pub mod opa;

pub use config::{
    AegisConfig, AllowedLanguage, ArchitectureLayer, ArchitectureSection, CodeIntelSection,
    DependenciesSection, ForbiddenModuleImport, GatesSection, GovernanceSection,
    LanguagePolicySection, OpaSection, PerformanceSection, PolicySection, ProjectSection,
    ProtectedApproval, ProtectedFilesSection, RatchetSection, SbomSection, ScopeSection,
    SecuritySection,
};
pub use error::PolicyError;
pub use opa::{evaluate_opa_policies, OpaDecision};
