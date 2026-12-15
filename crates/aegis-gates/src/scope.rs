//! Scope Gate: enforces allowed/forbidden relative write globs relative to base commit.

use crate::GateError;
use aegis_core::{GateEvidence, GateFinding, GateResult, GateStatus, GitInspector};
use aegis_policy::AegisConfig;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::time::Instant;

/// Evaluates modified/added/deleted paths against CLI `--scope` globs and `[scope]` policy.
pub fn run_scope_gate(
    inspector: &GitInspector,
    config: &AegisConfig,
    base_rev: &str,
    cli_allowed_globs: &[String],
) -> Result<GateResult, GateError> {
    let start = Instant::now();

    let mut allowed_patterns: Vec<String> = Vec::new();
    let mut forbidden_patterns: Vec<String> = Vec::new();

    if !cli_allowed_globs.is_empty() {
        allowed_patterns.extend_from_slice(cli_allowed_globs);
    } else if let Some(sec) = &config.scope {
        allowed_patterns.extend_from_slice(&sec.allowed_globs);
    }
    if let Some(sec) = &config.scope {
        forbidden_patterns.extend_from_slice(&sec.forbidden_globs);
    }

    if allowed_patterns.is_empty() && forbidden_patterns.is_empty() {
        return Ok(GateResult {
            gate: "scope".to_string(),
            status: GateStatus::NotApplicable,
            required: false,
            rule_id: "SCOPE_UNCONSTRAINED".to_string(),
            file: None,
            message: "No task or repository write-scope globs configured".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:scope_gate", 0),
        });
    }

    let allowed_set = build_globset(&allowed_patterns)?;
    let forbidden_set = build_globset(&forbidden_patterns)?;

    let changed = inspector.changed_files_since(Some(base_rev))?;
    let mut findings = Vec::new();

    for entry in &changed {
        let mut candidates = vec![entry.path.as_str()];
        if let Some(old) = entry.old_path.as_deref() {
            if old != entry.path {
                candidates.push(old);
            }
        }
        for candidate in candidates {
            let is_forbidden = !forbidden_patterns.is_empty() && forbidden_set.is_match(candidate);
            let is_allowed = allowed_patterns.is_empty() || allowed_set.is_match(candidate);
            if is_forbidden || !is_allowed {
                findings.push(GateFinding {
                    rule_id: "OUT_OF_SCOPE_WRITE".to_string(),
                    file: Some(candidate.to_string()),
                    line: None,
                    message: format!(
                        "Modified/renamed path `{candidate}` is outside permitted task scope relative to `{base_rev}`"
                    ),
                    suggestion: Some(
                        "Revert out-of-scope changes or request an updated task scope".to_string(),
                    ),
                });
            }
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!(
            "internal:scope_gate (base={base_rev}, {} changed)",
            changed.len()
        ),
        duration_ms,
    );

    if findings.is_empty() {
        Ok(GateResult {
            gate: "scope".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "SCOPE_OK".to_string(),
            file: None,
            message: format!(
                "All {} changed path(s) are within allowed scope",
                changed.len()
            ),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "scope".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "OUT_OF_SCOPE_WRITE".to_string(),
            file: rep,
            message: format!("Detected {count} out-of-scope modification(s)"),
            suggestion: Some("Revert modifications outside the allowed scope".to_string()),
            findings,
            evidence,
        })
    }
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
