//! Non-destructive `aegis adopt` baseline & monotonic Ratchet comparator.

use crate::GovernanceError;
use aegis_core::{verify_ratchet_step, GateEvidence, GateFinding, GateResult, GateStatus};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Exhaustive allowlist of legacy quality/structural gates eligible for `aegis adopt` debt ratcheting.
/// Security, scope, test integrity, compilation, tests, verification, and policy gates are NEVER ratchetable.
pub const RATCHETABLE_GATES: &[&str] = &[
    "language_policy",
    "format",
    "lint",
    "map_freshness",
    "architecture",
    "documentation",
    "signature_change",
    "dependency",
];

/// Baseline snapshot stored at `.aegis/baseline.json` during `aegis adopt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetBaseline {
    /// Baseline schema version.
    pub schema_version: u32,
    /// Git commit SHA at which the baseline was captured or tightened.
    pub baseline_commit: String,
    /// Maximum allowed violation count per `<gate>:<rule_id>` key.
    pub counts_by_rule: BTreeMap<String, usize>,
    /// Per-defect fingerprint ceilings (`<gate>:<rule_id>:<file>:<message>`) preventing equal-count swaps.
    #[serde(default)]
    pub defect_fingerprints: BTreeMap<String, usize>,
    /// Total baselined violations across all ratchetable keys.
    pub total_violations: usize,
}

/// Result of comparing current gate violations against a `RatchetBaseline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetOutcome {
    /// Whether all ratchetable gates remained at or below baseline limits.
    pub within_baseline: bool,
    /// Rule keys whose violation count exceeded baseline (`(key, baseline, current)`).
    pub regressions: Vec<(String, usize, usize)>,
}

/// Loads `.aegis/baseline.json` (or custom relative path).
pub fn load_baseline(path: &Path) -> Result<RatchetBaseline, GovernanceError> {
    let raw = fs::read_to_string(path).map_err(|source| GovernanceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

/// Saves `.aegis/baseline.json`, creating `.aegis/` if needed.
pub fn save_baseline(path: &Path, baseline: &RatchetBaseline) -> Result<(), GovernanceError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| GovernanceError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let json_str = serde_json::to_string_pretty(baseline)?;
    fs::write(path, format!("{json_str}\n")).map_err(|source| GovernanceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Computes current ratchetable violation counts keyed by `<gate>:<rule_id>`.
#[must_use]
pub fn compute_ratchet_counts(gates: &[GateResult]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for g in gates {
        if !is_ratchetable_gate(&g.gate) {
            continue;
        }
        if matches!(g.status, GateStatus::Fail) {
            if g.findings.is_empty() {
                let key = format!("{}:{}", g.gate, g.rule_id);
                *counts.entry(key).or_insert(0) += 1;
            } else {
                for f in &g.findings {
                    let key = format!("{}:{}", g.gate, f.rule_id);
                    *counts.entry(key).or_insert(0) += 1;
                }
            }
        }
    }
    counts
}

/// Computes current per-defect fingerprint counts preventing equal-count debt swaps.
#[must_use]
pub fn compute_ratchet_fingerprints(gates: &[GateResult]) -> BTreeMap<String, usize> {
    let mut fps: BTreeMap<String, usize> = BTreeMap::new();
    for g in gates {
        if !is_ratchetable_gate(&g.gate) || !matches!(g.status, GateStatus::Fail) {
            continue;
        }
        if g.findings.is_empty() {
            let key = format!(
                "{}:{}:{}:{}",
                g.gate,
                g.rule_id,
                g.file.as_deref().unwrap_or(""),
                g.message
            );
            *fps.entry(key).or_insert(0) += 1;
        } else {
            for f in &g.findings {
                let key = format!(
                    "{}:{}:{}:{}",
                    g.gate,
                    f.rule_id,
                    f.file.as_deref().unwrap_or(""),
                    f.message
                );
                *fps.entry(key).or_insert(0) += 1;
            }
        }
    }
    fps
}

/// Compares `current` counts against `baseline` limits using the shared formally verified kernel.
#[must_use]
pub fn compare_against_baseline(
    baseline: &BTreeMap<String, usize>,
    current: &BTreeMap<String, usize>,
) -> RatchetOutcome {
    let mut keys: Vec<&String> = baseline.keys().chain(current.keys()).collect();
    keys.sort();
    keys.dedup();

    let base_vec: Vec<u32> = keys
        .iter()
        .map(|k| u32::try_from(baseline.get(*k).copied().unwrap_or(0)).unwrap_or(u32::MAX))
        .collect();
    let cur_vec: Vec<u32> = keys
        .iter()
        .map(|k| u32::try_from(current.get(*k).copied().unwrap_or(0)).unwrap_or(u32::MAX))
        .collect();

    if verify_ratchet_step(&base_vec, &cur_vec) {
        return RatchetOutcome {
            within_baseline: true,
            regressions: Vec::new(),
        };
    }

    let mut regressions = Vec::new();
    for k in keys {
        let allowed = baseline.get(k).copied().unwrap_or(0);
        let cur = current.get(k).copied().unwrap_or(0);
        if cur > allowed {
            regressions.push((k.clone(), allowed, cur));
        }
    }
    RatchetOutcome {
        within_baseline: regressions.is_empty(),
        regressions,
    }
}

/// Applies monotonic baseline tightening: `new = min(old, current)` dropping zeroed keys.
#[must_use]
pub fn tighten_baseline_counts(
    old: &BTreeMap<String, usize>,
    current: &BTreeMap<String, usize>,
) -> BTreeMap<String, usize> {
    let mut tightened = BTreeMap::new();
    for (key, &old_val) in old {
        let cur_val = current.get(key).copied().unwrap_or(0);
        let next_val = old_val.min(cur_val);
        if next_val > 0 {
            tightened.insert(key.clone(), next_val);
        }
    }
    tightened
}

/// Evaluates `gates` against `baseline`, downgrading baselined failures to `WARNING` only when
/// zero regressions exist (both aggregate counts and per-defect fingerprints) and zero `ERROR`
/// statuses occurred, and returning the `ratchet` `GateResult`.
pub fn apply_ratchet_to_gates(gates: &mut [GateResult], baseline: &RatchetBaseline) -> GateResult {
    let has_error = gates.iter().any(|g| matches!(g.status, GateStatus::Error));
    let current_counts = compute_ratchet_counts(gates);
    let outcome = compare_against_baseline(&baseline.counts_by_rule, &current_counts);
    let current_fps = compute_ratchet_fingerprints(gates);
    let fp_outcome = if baseline.defect_fingerprints.is_empty() {
        RatchetOutcome {
            within_baseline: true,
            regressions: Vec::new(),
        }
    } else {
        compare_against_baseline(&baseline.defect_fingerprints, &current_fps)
    };

    if has_error {
        return GateResult {
            gate: "ratchet".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "RATCHET_BLOCKED_BY_ERROR".to_string(),
            file: None,
            message: "Ratchet evaluation aborted because a required tool returned ERROR"
                .to_string(),
            suggestion: Some("Resolve tool ERROR first".to_string()),
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:ratchet", 0),
        };
    }

    if outcome.within_baseline && fp_outcome.within_baseline {
        let mut downgraded_count = 0usize;
        for g in gates.iter_mut() {
            if is_ratchetable_gate(&g.gate) && matches!(g.status, GateStatus::Fail) {
                g.status = GateStatus::Warning;
                g.message = format!("[BASELINED DEBT] {}", g.message);
                downgraded_count += 1;
            }
        }
        GateResult {
            gate: "ratchet".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "RATCHET_WITHIN_BASELINE".to_string(),
            file: Some(".aegis/baseline.json".to_string()),
            message: format!(
                "Debt did not increase ({downgraded_count} ratchetable gate(s) within baseline of {} total violation(s))",
                baseline.total_violations
            ),
            suggestion: Some("Run `aegis adopt --tighten` after fixing baselined debt".to_string()),
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:ratchet", 0),
        }
    } else {
        let mut findings = Vec::new();
        for (key, allowed, cur) in &outcome.regressions {
            findings.push(GateFinding {
                rule_id: "RATCHET_DEBT_INCREASED".to_string(),
                file: Some(".aegis/baseline.json".to_string()),
                line: None,
                message: format!(
                    "Debt increased for `{key}`: baseline allowed {allowed}, observed {cur}"
                ),
                suggestion: Some("Fix the newly introduced violations".to_string()),
            });
        }
        for (fp_key, allowed, cur) in &fp_outcome.regressions {
            findings.push(GateFinding {
                rule_id: "RATCHET_DEBT_INCREASED".to_string(),
                file: Some(".aegis/baseline.json".to_string()),
                line: None,
                message: format!(
                    "New/swapped defect `{fp_key}` not in baseline: allowed {allowed}, observed {cur}"
                ),
                suggestion: Some("Remove newly introduced defect instead of swapping baselined debt".to_string()),
            });
        }
        GateResult {
            gate: "ratchet".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "RATCHET_DEBT_INCREASED".to_string(),
            file: Some(".aegis/baseline.json".to_string()),
            message: format!(
                "Ratchet blocked validation: {} rule/defect ceiling(s) exceeded",
                findings.len()
            ),
            suggestion: Some("Fix new debt so counts remain <= .aegis/baseline.json".to_string()),
            findings,
            evidence: GateEvidence::internal("internal:ratchet", 0),
        }
    }
}

/// Returns `true` strictly for explicitly allowlisted ratchetable quality gates.
///
/// ```
/// assert!(!aegis_governance::is_ratchetable_gate("test"));
/// ```
#[must_use]
pub fn is_ratchetable_gate(gate_name: &str) -> bool {
    RATCHETABLE_GATES.contains(&gate_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratchet_comparator_rejects_any_increase_and_tightens_monotonically() {
        let mut base = BTreeMap::new();
        base.insert("lint:LINT_CLIPPY_DENIED".to_string(), 3);
        base.insert("format:FORMAT_MISMATCH".to_string(), 1);

        let mut ok_cur = BTreeMap::new();
        ok_cur.insert("lint:LINT_CLIPPY_DENIED".to_string(), 2);
        assert!(compare_against_baseline(&base, &ok_cur).within_baseline);

        let mut bad_cur = BTreeMap::new();
        bad_cur.insert("lint:LINT_CLIPPY_DENIED".to_string(), 4);
        assert!(!compare_against_baseline(&base, &bad_cur).within_baseline);

        let mut new_cat = BTreeMap::new();
        new_cat.insert("language_policy:LANG_FORBIDDEN".to_string(), 1);
        assert!(!compare_against_baseline(&base, &new_cat).within_baseline);

        let tightened = tighten_baseline_counts(&base, &ok_cur);
        assert_eq!(tightened.get("lint:LINT_CLIPPY_DENIED"), Some(&2));
        assert!(!tightened.contains_key("format:FORMAT_MISMATCH"));
    }
}
