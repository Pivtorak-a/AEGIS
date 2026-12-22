//! Protected Files Gate: blocks unauthorized edits to policies, lint configs, CI, and specs.

use crate::GateError;
use aegis_core::{
    compute_sha256_file, ChangeKind, GateEvidence, GateFinding, GateResult, GateStatus,
    GitInspector,
};
use aegis_policy::{AegisConfig, ProtectedApproval};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::time::Instant;

/// Paths protected in every workspace, whatever its policy lists.
pub const MANDATORY_PROTECTED_PATTERNS: &[&str] = &[
    "aegis.toml",
    "clippy.toml",
    "rustfmt.toml",
    "deny.toml",
    "rust-toolchain.toml",
    ".aegis/baseline.json",
    ".github/workflows/**",
    ".aegis/bootstrap/**",
    ".config/nextest.toml",
    "specs/**",
];

/// Verifies that no protected configuration, CI, bootstrap, or lint definition changed without approval.
pub fn run_protected_files_gate(
    inspector: &GitInspector,
    config: &AegisConfig,
    base_rev: &str,
) -> Result<GateResult, GateError> {
    let start = Instant::now();

    // Load baseline approvals from `base_rev:aegis.toml` if present so an untrusted commit
    // cannot edit `aegis.toml` to self-approve its own protected edits.
    let base_approvals: Vec<ProtectedApproval> =
        if let Some(raw_base) = inspector.file_at_rev(base_rev, "aegis.toml")? {
            toml::from_str::<AegisConfig>(&raw_base)
                .map(|c| c.protected_files.approvals)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

    // Merge baseline protected patterns and current config patterns so removing patterns in a
    // modified `aegis.toml` still triggers protection on `aegis.toml`.
    let mut patterns: Vec<String> = MANDATORY_PROTECTED_PATTERNS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    patterns.extend(config.protected_files.paths.iter().cloned());
    if let Some(ratchet) = &config.ratchet {
        patterns.push(ratchet.baseline_path.clone());
    }
    if let Some(raw_base) = inspector.file_at_rev(base_rev, "aegis.toml")? {
        if let Ok(base_cfg) = toml::from_str::<AegisConfig>(&raw_base) {
            patterns.extend(base_cfg.protected_files.paths);
            if let Some(base_ratchet) = base_cfg.ratchet {
                patterns.push(base_ratchet.baseline_path);
            }
        }
    }
    patterns.sort();
    patterns.dedup();

    let protected_set = build_globset(&patterns)?;
    let changed = inspector.changed_files_since(Some(base_rev))?;
    let mut findings = Vec::new();

    for entry in &changed {
        let mut paths_to_check: Vec<(&str, ChangeKind)> = vec![(&entry.path, entry.kind)];
        if let Some(old) = entry.old_path.as_deref() {
            if old != entry.path {
                paths_to_check.push((old, ChangeKind::Deleted));
            }
        }
        for (candidate_path, candidate_kind) in paths_to_check {
            let is_protected_path = protected_set.is_match(candidate_path);
            let is_lint_tamper =
                candidate_path == "Cargo.toml" && workspace_lints_changed(inspector, base_rev)?;

            if !is_protected_path && !is_lint_tamper {
                continue;
            }

            if is_approved(inspector, candidate_path, candidate_kind, &base_approvals)? {
                continue;
            }

            findings.push(GateFinding {
                rule_id: "PROTECTED_FILE_MODIFIED".to_string(),
                file: Some(candidate_path.to_string()),
                line: None,
                message: format!(
                    "Protected file `{candidate_path}` was modified/renamed/deleted relative to `{base_rev}` without matching human approval"
                ),
                suggestion: Some(
                    "Revert protected file changes or record a matching approved_sha256 in base aegis.toml"
                        .to_string(),
                ),
            });
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!(
            "internal:protected_files (base={base_rev}, {} changed)",
            changed.len()
        ),
        duration_ms,
    );

    if findings.is_empty() {
        Ok(GateResult {
            gate: "protected_files".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "PROTECTED_FILES_INTACT".to_string(),
            file: None,
            message: "No unapproved changes to protected files".to_string(),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "protected_files".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "PROTECTED_FILE_MODIFIED".to_string(),
            file: rep,
            message: format!("Blocked {count} unapproved modification(s) to protected files"),
            suggestion: Some("Restore protected files or obtain signed human approval".to_string()),
            findings,
            evidence,
        })
    }
}

fn is_approved(
    inspector: &GitInspector,
    rel_path: &str,
    kind: ChangeKind,
    approvals: &[ProtectedApproval],
) -> Result<bool, GateError> {
    if matches!(kind, ChangeKind::Deleted) {
        return Ok(false);
    }
    let full = inspector.safe_join_within_root(rel_path)?;
    if !full.is_file() {
        return Ok(false);
    }
    let current_sha = compute_sha256_file(&full)?;
    Ok(approvals
        .iter()
        .any(|a| a.path == rel_path && a.approved_sha256.eq_ignore_ascii_case(&current_sha)))
}

fn workspace_lints_changed(inspector: &GitInspector, base_rev: &str) -> Result<bool, GateError> {
    let Some(base_cargo) = inspector.file_at_rev(base_rev, "Cargo.toml")? else {
        return Ok(false);
    };
    let cur_path = inspector.safe_join_within_root("Cargo.toml")?;
    let Ok(cur_cargo) = std::fs::read_to_string(&cur_path) else {
        return Ok(true);
    };
    let base_lints = extract_workspace_lints(&base_cargo);
    let cur_lints = extract_workspace_lints(&cur_cargo);
    Ok(base_lints != cur_lints)
}

fn extract_workspace_lints(raw_toml: &str) -> Option<toml::Value> {
    let doc: toml::Value = toml::from_str(raw_toml).ok()?;
    doc.get("workspace").and_then(|w| w.get("lints")).cloned()
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, GateError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|source| GateError::Glob {
            pattern: pat.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| GateError::Glob {
        pattern: patterns.join(","),
        source,
    })
}
