//! Parsing, validation, and canonical hashing of `aegis.toml`.

use crate::PolicyError;
use aegis_core::{compute_sha256_bytes, GitInspector};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Root configuration loaded from `aegis.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AegisConfig {
    /// Project identity metadata.
    pub project: ProjectSection,
    /// Global policy enforcement metadata.
    pub policy: PolicySection,
    /// Allowed programming languages and mandatory justifications.
    pub language_policy: LanguagePolicySection,
    /// Optional task/repository write-scope rules.
    #[serde(default)]
    pub scope: Option<ScopeSection>,
    /// Protected files requiring explicit human approval to modify.
    #[serde(default)]
    pub protected_files: ProtectedFilesSection,
    /// Enabled/required gate overrides.
    #[serde(default)]
    pub gates: GatesSection,
    /// Optional external OPA/Rego policy files.
    #[serde(default)]
    pub opa: Option<OpaSection>,
    /// Optional Code Intelligence settings (`[code_intel]`).
    #[serde(default)]
    pub code_intel: Option<CodeIntelSection>,
    /// Optional Architecture boundary rules (`[architecture]`).
    #[serde(default)]
    pub architecture: Option<ArchitectureSection>,
    /// Optional Dependency allowlist/denylist rules (`[dependencies]`).
    #[serde(default)]
    pub dependencies: Option<DependenciesSection>,
    /// Optional Engineering Governance settings (`[governance]`).
    #[serde(default)]
    pub governance: Option<GovernanceSection>,
    /// Optional Security Gate settings (`[security]`).
    #[serde(default)]
    pub security: Option<SecuritySection>,
    /// Optional Ratchet baseline settings (`[ratchet]`).
    #[serde(default)]
    pub ratchet: Option<RatchetSection>,
    /// Optional Performance Gate settings (`[performance]`).
    #[serde(default)]
    pub performance: Option<PerformanceSection>,
    /// Optional SBOM Gate settings (`[sbom]`).
    #[serde(default)]
    pub sbom: Option<SbomSection>,
    /// Forward-compatible container for Phase 6+ sections (`[dashboard]`, etc.)
    /// so earlier frozen bootstrap binaries remain schema-compatible.
    #[serde(flatten)]
    pub extra_sections: BTreeMap<String, toml::Value>,
}

/// Performance benchmark regression settings (`[performance]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerformanceSection {
    /// Whether `PerformanceGate` is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Relative path to `.aegis/perf-baseline.json`.
    #[serde(default = "default_perf_baseline_path")]
    pub baseline_path: String,
    /// Maximum allowed regression percentage above baseline 95% CI upper bound.
    #[serde(default = "default_max_regression_pct")]
    pub max_regression_pct: f64,
    /// Absolute statistical noise floor in nanoseconds.
    #[serde(default = "default_noise_floor_ns")]
    pub noise_floor_ns: f64,
}

/// CycloneDX + SPDX SBOM settings (`[sbom]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SbomSection {
    /// Whether `SbomGate` is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Workspace-relative Cargo.toml path to generate SBOM for.
    #[serde(default = "default_sbom_manifest")]
    pub manifest_path: String,
}

fn default_perf_baseline_path() -> String {
    ".aegis/perf-baseline.json".to_string()
}

const fn default_max_regression_pct() -> f64 {
    25.0
}

const fn default_noise_floor_ns() -> f64 {
    50_000.0
}

fn default_sbom_manifest() -> String {
    "crates/aegis-cli/Cargo.toml".to_string()
}

/// Engineering governance specs & evidence settings (`[governance]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GovernanceSection {
    /// Path to requirements TOML file (e.g., `specs/requirements.toml`).
    #[serde(default)]
    pub requirements_path: Option<String>,
    /// Path to critical algorithms TOML file (e.g., `specs/algorithms.toml`).
    #[serde(default)]
    pub algorithms_path: Option<String>,
    /// Emit structured evidence artifacts (JSON, SARIF v2.1.0, JUnit XML) under `.aegis/evidence/`.
    #[serde(default)]
    pub emit_evidence: bool,
}

/// Security Gate settings (`[security]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SecuritySection {
    /// Run `cargo-audit --no-fetch --json`.
    #[serde(default)]
    pub enable_cargo_audit: bool,
    /// Scan workspace text files for high-confidence secret signatures.
    #[serde(default = "default_true")]
    pub scan_secrets: bool,
    /// Workspace crate names explicitly approved to contain a `build.rs` script.
    #[serde(default)]
    pub approved_build_scripts: Vec<String>,
    /// Workspace crate names explicitly approved to define `proc-macro = true`.
    #[serde(default)]
    pub approved_proc_macros: Vec<String>,
    /// Optional explicit allowlist of external crates permitted to define `custom-build` (`build.rs`).
    #[serde(default)]
    pub approved_external_build_scripts: Option<Vec<String>>,
    /// Optional explicit allowlist of external crates permitted to define `proc-macro = true`.
    #[serde(default)]
    pub approved_external_proc_macros: Option<Vec<String>>,
    /// When `true`, code-executing validation stages require an available isolated sandbox (`F01`).
    #[serde(default)]
    pub require_sandbox: bool,
}

/// Baseline & Ratchet settings for `aegis adopt` (`[ratchet]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RatchetSection {
    /// Whether baseline debt ratcheting is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Relative path to baseline JSON file (default `.aegis/baseline.json`).
    #[serde(default = "default_baseline_path")]
    pub baseline_path: String,
}

fn default_baseline_path() -> String {
    ".aegis/baseline.json".to_string()
}

/// Code Intelligence settings (`[code_intel]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CodeIntelSection {
    /// Whether `PROJECT_MAP.json` must exist and match current workspace state.
    #[serde(default)]
    pub require_map: bool,
    /// Whether `rust-analyzer scip` semantic indexing is enabled (default `true`).
    #[serde(default = "default_true")]
    pub use_scip: bool,
    /// Whether `cargo-semver-checks` runs on modified library crates.
    #[serde(default)]
    pub enable_semver_checks: bool,
}

/// Architecture layer grouping workspace crates from outer (index 0) to core (last index).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureLayer {
    /// Layer name (e.g., `cli`, `gates`, `core`).
    pub name: String,
    /// Workspace crate names belonging to this layer.
    #[serde(default)]
    pub crates: Vec<String>,
}

/// Forbidden intra-crate or cross-crate module import pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForbiddenModuleImport {
    /// Glob matching source file or source module path.
    pub from_glob: String,
    /// Glob matching forbidden imported `use` path.
    pub to_glob: String,
    /// Architectural justification for blocking this edge.
    #[serde(default)]
    pub reason: String,
}

/// Architecture boundaries & cycle enforcement (`[architecture]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArchitectureSection {
    /// Ordered layers (index 0 may depend on >= 0; lower layer may NOT depend on higher layer).
    #[serde(default)]
    pub layers: Vec<ArchitectureLayer>,
    /// Explicit `[from, to]` allowed workspace crate dependency pairs.
    #[serde(default)]
    pub allowed_crate_edges: Vec<[String; 2]>,
    /// Explicit `[from, to]` forbidden workspace crate dependency pairs.
    #[serde(default)]
    pub forbidden_crate_edges: Vec<[String; 2]>,
    /// Forbidden AST import patterns (`from_glob` -> `to_glob`).
    #[serde(default)]
    pub forbidden_module_imports: Vec<ForbiddenModuleImport>,
    /// Whether to include `dev-dependencies` in workspace cycle detection (default `true`).
    #[serde(default = "default_true")]
    pub check_dev_cycles: bool,
    /// Whether to run Tarjan SCC on intra-crate module `use` edges (default `true`).
    #[serde(default = "default_true")]
    pub check_module_cycles: bool,
}

/// Dependency allowlist/denylist and cargo-deny integration (`[dependencies]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DependenciesSection {
    /// Whether `cargo-deny` must pass offline checks.
    #[serde(default)]
    pub require_cargo_deny: bool,
    /// Optional explicit allowlist of approved external crate names.
    #[serde(default)]
    pub allowlist: Option<Vec<String>>,
    /// Explicitly banned external crate names.
    #[serde(default)]
    pub denylist: Vec<String>,
}

/// Project identification block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSection {
    /// Project name.
    pub name: String,
    /// Optional short description.
    #[serde(default)]
    pub description: String,
}

/// Policy version & strictness settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    /// Monotonic policy version string.
    pub version: String,
    /// Whether strict production lint profile is mandatory.
    #[serde(default = "default_true")]
    pub strict_lint: bool,
    /// Default base commit for diff-based integrity checks when `--base-commit` is omitted.
    #[serde(default)]
    pub default_base_rev: Option<String>,
}

/// Language Policy Gate configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguagePolicySection {
    /// Allowed languages and extensions with mandatory engineering justification.
    #[serde(default)]
    pub allowed: Vec<AllowedLanguage>,
}

/// Single allowed language entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedLanguage {
    /// Canonical language identifier (e.g., `rust`, `toml`, `markdown`).
    pub language: String,
    /// File extensions without leading dot (e.g., `["rs"]`).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Exact filenames without extension (e.g., `["Cargo.lock", "Dockerfile"]`).
    #[serde(default)]
    pub filenames: Vec<String>,
    /// Non-empty rationale explaining why this language is permitted.
    pub justification: String,
}

/// Write scope restriction settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScopeSection {
    /// Allowed relative path globs when scope enforcement is active.
    #[serde(default)]
    pub allowed_globs: Vec<String>,
    /// Explicitly forbidden relative path globs.
    #[serde(default)]
    pub forbidden_globs: Vec<String>,
}

/// Protected files configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedFilesSection {
    /// Workspace-relative glob patterns protected against unapproved modification.
    #[serde(default = "default_protected_paths")]
    pub paths: Vec<String>,
    /// Explicit human approvals binding path + target file SHA-256.
    #[serde(default)]
    pub approvals: Vec<ProtectedApproval>,
}

impl Default for ProtectedFilesSection {
    fn default() -> Self {
        Self {
            paths: default_protected_paths(),
            approvals: Vec::new(),
        }
    }
}

/// Recorded human approval for a specific protected file revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedApproval {
    /// Normalized workspace-relative file path.
    pub path: String,
    /// Approved lowercase hex SHA-256 of the file contents.
    pub approved_sha256: String,
    /// Human reviewer identifier.
    pub approved_by: String,
    /// Justification for the approved modification.
    pub reason: String,
}

/// Gate enablement configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatesSection {
    /// Additional gate names configured as required.
    #[serde(default)]
    pub extra_required: Vec<String>,
    /// Optional gates disabled explicitly (built-in core gates cannot be disabled).
    #[serde(default)]
    pub disabled_optional: Vec<String>,
}

/// OPA/Rego policy evaluation section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaSection {
    /// Relative paths to `.rego` policy files.
    #[serde(default)]
    pub policy_paths: Vec<String>,
    /// Rego query returning boolean or `{ "allow": bool, "violations": [...] }`.
    #[serde(default = "default_opa_query")]
    pub query: String,
}

const fn default_true() -> bool {
    true
}

fn default_opa_query() -> String {
    "data.aegis.policy.result".to_string()
}

fn default_protected_paths() -> Vec<String> {
    vec![
        "aegis.toml".to_string(),
        "clippy.toml".to_string(),
        "rustfmt.toml".to_string(),
        "deny.toml".to_string(),
        ".github/workflows/**".to_string(),
        ".aegis/bootstrap/**".to_string(),
        ".config/nextest.toml".to_string(),
        "specs/**".to_string(),
        "crates/aegis-cli/tests/phase*_negative.rs".to_string(),
        "crates/aegis-cli/tests/phase*_governance.rs".to_string(),
    ]
}

impl AegisConfig {
    /// Loads and validates `aegis.toml` from `workspace_root`.
    pub fn load(workspace_root: &Path) -> Result<(Self, String), PolicyError> {
        let path = GitInspector::new(workspace_root).safe_join_within_root("aegis.toml")?;
        let raw = fs::read_to_string(&path).map_err(|source| PolicyError::Io {
            path: path.clone(),
            source,
        })?;
        let config: Self = toml::from_str(&raw)?;
        config.validate()?;
        let policy_hash = compute_policy_sha256(workspace_root, &raw, &config)?;
        Ok((config, policy_hash))
    }

    /// Validates semantic invariants on loaded configuration.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.project.name.trim().is_empty() {
            return Err(PolicyError::InvalidRule(
                "project.name must not be empty".to_string(),
            ));
        }
        if self.policy.version.trim().is_empty() {
            return Err(PolicyError::InvalidRule(
                "policy.version must not be empty".to_string(),
            ));
        }
        if !self.policy.strict_lint || !self.gates.disabled_optional.is_empty() {
            return Err(PolicyError::InvalidRule(
                "strict_lint=false and disabled_optional overrides are unsupported".into(),
            ));
        }
        for lang in &self.language_policy.allowed {
            if lang.justification.trim().is_empty() {
                return Err(PolicyError::InvalidRule(format!(
                    "language `{}` requires a non-empty justification",
                    lang.language
                )));
            }
        }
        Ok(())
    }

    /// Renders a default strict Rust `aegis.toml` template for `aegis init`.
    #[must_use]
    pub fn default_toml(project_name: &str) -> String {
        format!(
            r#"[project]
name = "{project_name}"
description = "AEGIS-governed Rust workspace"

[policy]
version = "1.0.0"
strict_lint = true

[[language_policy.allowed]]
language = "rust"
extensions = ["rs"]
justification = "Core language for safe deterministic verification"

[[language_policy.allowed]]
language = "toml"
extensions = ["toml"]
filenames = ["Cargo.lock"]
justification = "Cargo manifests, lockfiles, and policy configuration"

[[language_policy.allowed]]
language = "markdown"
extensions = ["md"]
justification = "Architecture, security, and continuity documentation"

[[language_policy.allowed]]
language = "json"
extensions = ["json"]
justification = "Structured evidence and project map artifacts"

[[language_policy.allowed]]
language = "yaml"
extensions = ["yml", "yaml"]
justification = "CI workflow adapter manifests"

[[language_policy.allowed]]
language = "shell"
extensions = ["sh"]
justification = "Bootstrap and deterministic verification scripts"

[[language_policy.allowed]]
language = "gitignore"
filenames = [".gitignore", "LICENSE", "LICENSE-APACHE", "LICENSE-MIT", "NOTICE"]
justification = "Repository ignore rules"

[protected_files]
paths = [
    "aegis.toml",
    "clippy.toml",
    "rustfmt.toml",
    "deny.toml",
    ".github/workflows/**",
    ".aegis/bootstrap/**",
    ".config/nextest.toml",
    "specs/**",
    "AGENTS.md",
    "crates/aegis-cli/tests/phase*_negative.rs",
    "crates/aegis-cli/tests/phase*_governance.rs",
]
"#
        )
    }
}

fn compute_policy_sha256(
    workspace_root: &Path,
    raw_toml: &str,
    config: &AegisConfig,
) -> Result<String, PolicyError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"aegis.toml\0");
    buf.extend_from_slice(raw_toml.as_bytes());
    buf.push(b'\n');
    if let Some(opa) = &config.opa {
        let inspector = GitInspector::new(workspace_root);
        let mut paths = opa.policy_paths.clone();
        paths.sort();
        for rel in paths {
            let full = inspector
                .safe_join_within_root(&rel)
                .map_err(|e| PolicyError::InvalidRule(e.to_string()))?;
            let content =
                fs::read(&full).map_err(|source| PolicyError::Io { path: full, source })?;
            buf.extend_from_slice(rel.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&content);
            buf.push(b'\n');
        }
    }
    Ok(compute_sha256_bytes(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_template_parses_and_allows_extra_future_sections() {
        let mut raw = AegisConfig::default_toml("demo");
        raw.push_str("\n[future_extension]\nenabled = true\n");
        let parsed: AegisConfig = toml::from_str(&raw).unwrap();
        parsed.validate().unwrap();
        assert!(parsed.extra_sections.contains_key("future_extension"));
    }

    #[test]
    fn empty_language_justification_is_rejected() {
        let raw = r#"
[project]
name = "demo"

[policy]
version = "1"

[[language_policy.allowed]]
language = "python"
extensions = ["py"]
justification = "   "
"#;
        let parsed: AegisConfig = toml::from_str(raw).unwrap();
        assert!(parsed.validate().is_err());
    }
}
