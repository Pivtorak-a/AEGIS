//! Commit-bound validation reports, canonical SHA-256 integrity sealing,
//! unified freshness verification across CLI/MCP/Dashboard, and atomic report persistence.

use crate::{CoreError, GitInspector};
use hex::encode as hex_encode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Current validation report schema version.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Generates a deterministic unique per-invocation `run_id`.
#[must_use]
pub fn generate_run_id() -> String {
    let seq = RUN_SEQ.fetch_add(1, Ordering::SeqCst);
    format!(
        "{}-{}-{seq}",
        std::process::id(),
        jiff::Timestamp::now().as_millisecond()
    )
}

/// Canonical exit codes defined by AEGIS architecture.
pub mod exit_codes {
    /// All required gates passed (or emitted only warnings / not-applicable).
    pub const PASS: i32 = 0;
    /// One or more required gates failed or were unexpectedly skipped.
    pub const FAIL: i32 = 1;
    /// A required external tool was missing, crashed, or configuration failed.
    pub const ERROR: i32 = 2;
    /// Report verification failed due to commit mismatch, dirty tree, policy drift, or tampering.
    pub const STALE_OR_TAMPERED: i32 = 3;
}

/// Gate execution status per AEGIS specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateStatus {
    /// Gate passed all checks.
    Pass,
    /// Gate detected a deterministic policy or quality violation.
    Fail,
    /// Non-blocking warning (e.g., adopted baseline debt).
    Warning,
    /// Gate was skipped. Blocking if `required == true`.
    Skipped,
    /// External tool missing, crashed, or execution error. Blocking.
    Error,
    /// Gate does not apply to this repository/invocation.
    NotApplicable,
}

impl GateStatus {
    /// Returns `true` if this status blocks gate approval when `required` is `true`.
    #[must_use]
    pub const fn is_blocking(self, required: bool) -> bool {
        if matches!(self, Self::Error) {
            return true;
        }
        if !required {
            return false;
        }
        matches!(self, Self::Fail | Self::Skipped)
    }
}

/// Overall aggregated validation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OverallStatus {
    /// All required gates passed without error.
    Pass,
    /// At least one required gate failed or was skipped.
    Fail,
    /// At least one gate encountered a tool or system error.
    Error,
}

/// Unified effective report state shared identically by CLI, MCP, and Dashboard (`F04`, `F22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReportEffectiveStatus {
    /// Report is authentic, matches `HEAD`, clean tree, policy SHA, and `overall_status == Pass`.
    Pass,
    /// Report is authentic and bound to current clean workspace, and `overall_status == Fail`.
    Fail,
    /// Report is authentic and bound to current clean workspace, and `overall_status == Error`.
    Error,
    /// Report integrity holds, but workspace `HEAD`, tree, policy, or clean state drifted.
    Stale,
    /// Report failed schema, integrity hash, status aggregation, gate coverage, or validator trust check.
    Invalid,
    /// No validation report exists at the expected location.
    Missing,
}

/// Concrete command execution evidence attached to a gate result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateEvidence {
    /// Exact command line executed (or internal check identifier).
    pub command: String,
    /// Process exit code, or `None` if terminated by signal / missing / internal / timeout.
    pub exit_code: Option<i32>,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// Truncated secret-redacted standard output excerpt.
    pub stdout_excerpt: String,
    /// Truncated secret-redacted standard error excerpt.
    pub stderr_excerpt: String,
    /// Optional additional subcommands executed during this gate (`F26`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subcommands: Vec<GateEvidence>,
}

impl GateEvidence {
    /// Builds evidence for an in-process deterministic check.
    #[must_use]
    pub fn internal(check_name: impl Into<String>, duration_ms: u64) -> Self {
        Self {
            command: check_name.into(),
            exit_code: Some(0),
            duration_ms,
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
            subcommands: Vec::new(),
        }
    }

    /// Combines primary evidence with recorded subcommand transcripts (`F26`).
    #[must_use]
    pub fn combine(mut primary: Self, extras: Vec<Self>) -> Self {
        primary.subcommands = std::iter::once(primary.clone()).chain(extras).collect();
        primary.duration_ms = primary.subcommands.iter().map(|x| x.duration_ms).sum();
        primary
    }
}

/// Individual finding reported by a gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateFinding {
    /// Stable rule identifier (e.g. `LANG_FORBIDDEN`).
    pub rule_id: String,
    /// Workspace-relative file path, if applicable.
    pub file: Option<String>,
    /// 1-based line number, if applicable.
    pub line: Option<u32>,
    /// Human-readable description of the violation.
    pub message: String,
    /// Actionable remediation hint.
    pub suggestion: Option<String>,
}

/// Standardized result emitted by every AEGIS gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResult {
    /// Gate identifier.
    pub gate: String,
    /// Gate outcome.
    pub status: GateStatus,
    /// Whether this gate blocks approval on `FAIL` or `SKIPPED`.
    pub required: bool,
    /// Primary rule identifier.
    pub rule_id: String,
    /// Representative workspace-relative file path, if applicable.
    pub file: Option<String>,
    /// Concise summary message.
    pub message: String,
    /// Remediation suggestion, if any.
    pub suggestion: Option<String>,
    /// Detailed findings emitted by this gate.
    #[serde(default)]
    pub findings: Vec<GateFinding>,
    /// Command/tool execution evidence.
    pub evidence: GateEvidence,
}

/// Commit-bound, tamper-evident validation report emitted by `aegis validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Schema version.
    pub schema_version: u32,
    /// Unique per-validation run identifier (`F22`).
    #[serde(default)]
    pub run_id: String,
    /// Git commit SHA at validation time.
    pub head_commit: String,
    /// Base commit used for diff-based gates (such as test integrity & protected files).
    pub base_commit: Option<String>,
    /// Whether the working tree was clean (ignoring `.aegis/reports` & `.aegis/evidence`).
    pub worktree_clean: bool,
    /// Deterministic SHA-256 digest of workspace file paths & contents.
    pub tree_sha256: String,
    /// Policy version string from `aegis.toml`.
    pub policy_version: String,
    /// SHA-256 digest of `aegis.toml` and active `.rego` policy files.
    pub policy_sha256: String,
    /// Validator binary package version.
    pub validator_version: String,
    /// SHA-256 digest of the running `aegis` executable itself.
    pub validator_binary_sha256: String,
    /// Aggregated status across all gates.
    pub overall_status: OverallStatus,
    /// Individual gate outcomes.
    pub gates: Vec<GateResult>,
    /// RFC 3339 UTC timestamp.
    pub generated_at_utc: String,
    /// SHA-256 over canonical unsealed payload fields.
    pub report_integrity_sha256: String,
}

/// Result of verifying a `ValidationReport` against live workspace Git/tree/policy state (`F04`, `F22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportVerification {
    /// `true` iff authentic, unmodified, and still bound to the current clean workspace state.
    pub valid: bool,
    /// Effective trust status (`PASS`/`FAIL`/`ERROR` only when `valid == true`; else `STALE`/`INVALID`/`MISSING`).
    pub effective_status: ReportEffectiveStatus,
    /// Stable verification rule ID (e.g., `REPORT_VALID`, `REPORT_DIRTY_TREE`, `REPORT_TAMPERED`).
    pub rule_id: String,
    /// Human-readable verification explanation.
    pub reason: String,
    /// Commit recorded inside the report, if any.
    pub report_head_commit: Option<String>,
    /// Live workspace `HEAD` commit.
    pub current_head_commit: String,
    /// Live workspace `worktree_clean` state.
    pub current_worktree_clean: bool,
    /// SHA-256 of the validator binary recorded inside the report, if any.
    pub validator_binary_sha256: Option<String>,
    /// `run_id` recorded in the report, if any.
    pub run_id: Option<String>,
}

#[derive(Serialize)]
struct CanonicalReportPayload<'a> {
    schema_version: u32,
    run_id: &'a str,
    head_commit: &'a str,
    base_commit: &'a Option<String>,
    worktree_clean: bool,
    tree_sha256: &'a str,
    policy_version: &'a str,
    policy_sha256: &'a str,
    validator_version: &'a str,
    validator_binary_sha256: &'a str,
    overall_status: OverallStatus,
    gates: &'a [GateResult],
    generated_at_utc: &'a str,
}

impl ValidationReport {
    /// Aggregates gate results into an overall status.
    #[must_use]
    pub fn aggregate_status(gates: &[GateResult]) -> OverallStatus {
        let mut has_error = false;
        let mut has_fail = false;
        for g in gates {
            if matches!(g.status, GateStatus::Error) {
                has_error = true;
            } else if g.status.is_blocking(g.required) {
                has_fail = true;
            }
        }
        if has_error {
            OverallStatus::Error
        } else if has_fail {
            OverallStatus::Fail
        } else {
            OverallStatus::Pass
        }
    }

    /// Returns the deterministic CLI exit code for this report.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self.overall_status {
            OverallStatus::Pass => exit_codes::PASS,
            OverallStatus::Fail => exit_codes::FAIL,
            OverallStatus::Error => exit_codes::ERROR,
        }
    }

    /// Computes canonical SHA-256 digest over all report fields excluding `report_integrity_sha256`.
    pub fn compute_integrity_digest(&self) -> Result<String, CoreError> {
        let payload = CanonicalReportPayload {
            schema_version: self.schema_version,
            run_id: &self.run_id,
            head_commit: &self.head_commit,
            base_commit: &self.base_commit,
            worktree_clean: self.worktree_clean,
            tree_sha256: &self.tree_sha256,
            policy_version: &self.policy_version,
            policy_sha256: &self.policy_sha256,
            validator_version: &self.validator_version,
            validator_binary_sha256: &self.validator_binary_sha256,
            overall_status: self.overall_status,
            gates: &self.gates,
            generated_at_utc: &self.generated_at_utc,
        };
        let bytes = serde_json::to_vec(&payload)?;
        Ok(compute_sha256_bytes(&bytes))
    }

    /// Seals `report_integrity_sha256` on this report.
    pub fn seal(&mut self) -> Result<(), CoreError> {
        self.overall_status = Self::aggregate_status(&self.gates);
        self.report_integrity_sha256 = self.compute_integrity_digest()?;
        Ok(())
    }

    /// Verifies that `report_integrity_sha256` matches the canonical report payload.
    pub fn verify_integrity(&self) -> Result<bool, CoreError> {
        let expected = self.compute_integrity_digest()?;
        Ok(self.report_integrity_sha256 == expected)
    }
}

const CORE_REQUIRED_GATES: &[&str] = &[
    "language_policy",
    "protected_files",
    "security",
    "format",
    "compile",
    "lint",
    "test",
    "test_integrity",
];

/// Verifies integrity, status consistency, core gate coverage, optional trusted binary digest,
/// and live workspace currency (`HEAD`, tree SHA, policy SHA, clean worktree) in one shared function.
pub fn verify_report_against_workspace(
    inspector: &GitInspector,
    report: &ValidationReport,
    current_policy_sha: &str,
    trusted_validator_sha256: Option<&str>,
) -> Result<ReportVerification, CoreError> {
    let current_head = inspector.head_commit()?;
    let current_clean = inspector.is_worktree_clean()?;
    let current_tree = inspector.compute_workspace_tree_sha256()?;

    let run_id_opt = (!report.run_id.is_empty()).then(|| report.run_id.clone());
    let bin_sha_opt = Some(report.validator_binary_sha256.clone());

    let mk =
        |valid: bool, effective_status: ReportEffectiveStatus, rule_id: &str, reason: String| {
            ReportVerification {
                valid,
                effective_status,
                rule_id: rule_id.to_string(),
                reason,
                report_head_commit: Some(report.head_commit.clone()),
                current_head_commit: current_head.clone(),
                current_worktree_clean: current_clean,
                validator_binary_sha256: bin_sha_opt.clone(),
                run_id: run_id_opt.clone(),
            }
        };

    if report.schema_version != REPORT_SCHEMA_VERSION {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Invalid,
            "REPORT_SCHEMA_UNSUPPORTED",
            format!(
                "Unsupported report schema_version={}",
                report.schema_version
            ),
        ));
    }

    if !report.verify_integrity()? {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Invalid,
            "REPORT_TAMPERED",
            "report_integrity_sha256 verification failed".to_string(),
        ));
    }

    let recomputed_status = ValidationReport::aggregate_status(&report.gates);
    if recomputed_status != report.overall_status {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Invalid,
            "REPORT_STATUS_MISMATCH",
            format!(
                "overall_status={:?} does not match recomputed gate aggregate={recomputed_status:?}",
                report.overall_status
            ),
        ));
    }

    let mut names = std::collections::BTreeSet::new();
    if report.gates.iter().any(|g| !names.insert(&g.gate)) {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Invalid,
            "REPORT_DUPLICATE_GATE",
            "Duplicate gate name".into(),
        ));
    }
    for req_gate in CORE_REQUIRED_GATES {
        if !report
            .gates
            .iter()
            .any(|g| g.gate == *req_gate && g.required && g.status != GateStatus::NotApplicable)
        {
            return Ok(mk(
                false,
                ReportEffectiveStatus::Invalid,
                "REPORT_INCOMPLETE_GATES",
                format!("Report is missing mandatory gate `{req_gate}`"),
            ));
        }
    }

    if let Some(expected_bin_sha) = trusted_validator_sha256 {
        if report.validator_binary_sha256 != expected_bin_sha {
            return Ok(mk(
                false,
                ReportEffectiveStatus::Invalid,
                "REPORT_UNTRUSTED_VALIDATOR",
                format!(
                    "Report validator_binary_sha256 `{}` does not match trusted `{expected_bin_sha}`",
                    report.validator_binary_sha256
                ),
            ));
        }
    }

    if report.head_commit != current_head {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Stale,
            "REPORT_COMMIT_MISMATCH",
            format!(
                "Report belongs to commit {}, current HEAD is {}",
                report.head_commit, current_head
            ),
        ));
    }

    if report.tree_sha256 != current_tree {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Stale,
            "REPORT_TREE_MISMATCH",
            "Workspace files changed since report was generated".to_string(),
        ));
    }

    if report.policy_sha256 != current_policy_sha {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Stale,
            "REPORT_POLICY_MISMATCH",
            "Policy configuration changed since report was generated".to_string(),
        ));
    }

    if !current_clean {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Stale,
            "REPORT_DIRTY_TREE",
            "Working tree is dirty; approval invalidated".to_string(),
        ));
    }

    if !report.worktree_clean {
        return Ok(mk(
            false,
            ReportEffectiveStatus::Stale,
            "REPORT_GENERATED_DIRTY",
            "Report was generated on a dirty tree and cannot approve clean acceptance".to_string(),
        ));
    }

    let eff = match report.overall_status {
        OverallStatus::Pass => ReportEffectiveStatus::Pass,
        OverallStatus::Fail => ReportEffectiveStatus::Fail,
        OverallStatus::Error => ReportEffectiveStatus::Error,
    };

    Ok(mk(
        true,
        eff,
        "REPORT_VALID",
        format!(
            "Report is cryptographically bound to HEAD {} ({:?})",
            current_head, report.overall_status
        ),
    ))
}

/// Atomically persists a `ValidationReport` into `.aegis/reports/runs/<run_id>.json`,
/// `.aegis/reports/<head_commit>.json`, and `.aegis/reports/latest.json`.
pub fn persist_validation_report(
    workspace_root: &Path,
    report: &ValidationReport,
) -> Result<PathBuf, CoreError> {
    let serialized = serde_json::to_string_pretty(report)?;
    let inspector = GitInspector::new(workspace_root);
    let reports_dir = inspector.safe_join_within_root(".aegis/reports")?;
    let runs_dir = inspector.safe_join_within_root(".aegis/reports/runs")?;
    for id in [&report.run_id, &report.head_commit] {
        if id.contains(['/', '\\']) {
            return Err(CoreError::PathTraversal(id.into()));
        }
    }
    fs::create_dir_all(&runs_dir).map_err(|source| CoreError::Io {
        path: runs_dir.clone(),
        source,
    })?;

    if !report.run_id.is_empty() {
        let run_path = runs_dir.join(format!("{}.json", report.run_id));
        atomic_write_string(&run_path, &serialized)?;
    }

    let commit_path = reports_dir.join(format!("{}.json", report.head_commit));
    atomic_write_string(&commit_path, &serialized)?;

    let latest_path = reports_dir.join("latest.json");
    atomic_write_string(&latest_path, &serialized)?;

    Ok(commit_path)
}

fn atomic_write_string(target: &Path, content: &str) -> Result<(), CoreError> {
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("report");
    let tmp = target.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    std::fs::File::create_new(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{content}\n").as_bytes()))
        .map_err(|source| CoreError::Io {
            path: tmp.clone(),
            source,
        })?;
    fs::rename(&tmp, target).map_err(|source| CoreError::Io {
        path: target.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Computes lowercase hex SHA-256 of an in-memory byte slice.
///
/// ```
/// assert_eq!(aegis_core::compute_sha256_bytes(b"abc").len(), 64);
/// ```
#[must_use]
pub fn compute_sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(hasher.finalize())
}

/// Computes lowercase hex SHA-256 of a file on disk using buffered streaming.
pub fn compute_sha256_file(path: &Path) -> Result<String, CoreError> {
    let mut file = File::open(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 65_536];
    loop {
        let read = file.read(&mut buf).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex_encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gate(status: GateStatus, required: bool) -> GateResult {
        GateResult {
            gate: "sample".to_string(),
            status,
            required,
            rule_id: "SAMPLE_RULE".to_string(),
            file: None,
            message: "msg".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal", 1),
        }
    }

    #[test]
    fn seal_and_detect_mutation() {
        let mut report = ValidationReport {
            schema_version: REPORT_SCHEMA_VERSION,
            run_id: "run-1".to_string(),
            head_commit: "abc123".to_string(),
            base_commit: None,
            worktree_clean: true,
            tree_sha256: "tree".to_string(),
            policy_version: "1".to_string(),
            policy_sha256: "pol".to_string(),
            validator_version: "0.1.0".to_string(),
            validator_binary_sha256: "bin".to_string(),
            overall_status: OverallStatus::Pass,
            gates: vec![sample_gate(GateStatus::Pass, true)],
            generated_at_utc: "2026-12-14T00:00:00Z".to_string(),
            report_integrity_sha256: String::new(),
        };
        report.seal().unwrap();
        assert!(report.verify_integrity().unwrap());

        report.head_commit = "tampered".to_string();
        assert!(!report.verify_integrity().unwrap());
    }

    #[test]
    fn required_skipped_blocks_and_error_wins() {
        assert_eq!(
            ValidationReport::aggregate_status(&[sample_gate(GateStatus::Skipped, true)]),
            OverallStatus::Fail
        );
        assert_eq!(
            ValidationReport::aggregate_status(&[
                sample_gate(GateStatus::Fail, true),
                sample_gate(GateStatus::Error, false),
            ]),
            OverallStatus::Error
        );
        assert_eq!(
            ValidationReport::aggregate_status(&[sample_gate(GateStatus::Warning, true)]),
            OverallStatus::Pass
        );
    }
}
