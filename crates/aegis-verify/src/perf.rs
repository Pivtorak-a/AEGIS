//! Criterion benchmark baseline loading, comparison, and `PerformanceGate`.

use crate::{eval_perf_regression, VerifyError};
use aegis_core::{generate_run_id, GitInspector, ToolRunner};
use aegis_core::{GateEvidence, GateFinding, GateResult, GateStatus};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Statistical summary extracted from Criterion `estimates.json` (nanoseconds).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfEstimate {
    /// Point estimate of mean execution time in nanoseconds.
    pub mean_ns: f64,
    /// 95% confidence interval lower bound (nanoseconds).
    pub lower_ci_ns: f64,
    /// 95% confidence interval upper bound (nanoseconds).
    pub upper_ci_ns: f64,
}

/// Baseline benchmark snapshots stored at `.aegis/perf-baseline.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfBaseline {
    /// Schema version.
    pub schema_version: u32,
    /// Recorded benchmarks keyed by Criterion benchmark directory name.
    pub benchmarks: BTreeMap<String, PerfEstimate>,
}

/// Statistical tolerance policy preventing shared-VM jitter false positives while catching real regressions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerformancePolicy {
    /// Maximum tolerated percentage increase over `baseline.upper_ci_ns`.
    pub max_regression_pct: f64,
    /// Minimum absolute nanosecond noise floor added to threshold.
    pub noise_floor_ns: f64,
}

impl Default for PerformancePolicy {
    fn default() -> Self {
        Self {
            max_regression_pct: 25.0,
            noise_floor_ns: 50_000.0,
        }
    }
}

/// Loads `.aegis/perf-baseline.json`.
pub fn load_perf_baseline(path: &Path) -> Result<PerfBaseline, VerifyError> {
    let raw = fs::read_to_string(path).map_err(|source| VerifyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

/// Saves `.aegis/perf-baseline.json`.
pub fn save_perf_baseline(path: &Path, baseline: &PerfBaseline) -> Result<(), VerifyError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| VerifyError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let json = serde_json::to_string_pretty(baseline)?;
    fs::write(path, format!("{json}\n")).map_err(|source| VerifyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Discovers Criterion `target/criterion/<bench>/new/estimates.json` snapshots.
pub fn capture_criterion_estimates(
    criterion_dir: &Path,
) -> Result<BTreeMap<String, PerfEstimate>, VerifyError> {
    let mut results = BTreeMap::new();
    if !criterion_dir.is_dir() {
        return Ok(results);
    }
    let entries = fs::read_dir(criterion_dir).map_err(|source| VerifyError::Io {
        path: criterion_dir.to_path_buf(),
        source,
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let est_file = path.join("new/estimates.json");
        if !est_file.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&est_file).map_err(|source| VerifyError::Io {
            path: est_file,
            source,
        })?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        let mean = &val["mean"];
        let ci = &mean["confidence_interval"];
        let number = |v: &serde_json::Value| v.as_f64().unwrap_or(f64::NAN);
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            results.insert(
                name.to_string(),
                PerfEstimate {
                    mean_ns: number(&mean["point_estimate"]),
                    lower_ci_ns: number(&ci["lower_bound"]),
                    upper_ci_ns: number(&ci["upper_bound"]),
                },
            );
        }
    }
    Ok(results)
}

/// Evaluates observed estimates against `baseline` under `policy`.
#[must_use]
pub fn evaluate_perf_against_baseline(
    baseline: &PerfBaseline,
    current: &BTreeMap<String, PerfEstimate>,
    policy: &PerformancePolicy,
) -> GateResult {
    let mut findings = Vec::new();
    if baseline.schema_version != 1
        || current.is_empty()
        || current.keys().ne(baseline.benchmarks.keys())
        || !(0.0..=10000.0).contains(&policy.max_regression_pct)
        || !(0.0..=1e14).contains(&policy.noise_floor_ns)
        || current
            .values()
            .chain(baseline.benchmarks.values())
            .any(|x| {
                !(0.0 < x.lower_ci_ns
                    && x.lower_ci_ns <= x.mean_ns
                    && x.mean_ns <= x.upper_ci_ns
                    && x.upper_ci_ns <= 1e14)
            })
    {
        return GateResult{gate:"performance".into(),status:GateStatus::Error,required:true,rule_id:"PERF_INVALID_SAMPLE".into(),file:None,message:"Require schema 1, equal nonempty benchmark sets, positive ordered intervals and finite tolerances".into(),suggestion:None,findings,evidence:GateEvidence::internal("internal:performance_gate",0)};
    }
    for (name, cur) in current {
        let base = &baseline.benchmarks[name];
        // Preserve fractional policies and nanoseconds. Integer cases use the shared proven kernel.
        let values = [
            base.upper_ci_ns,
            cur.lower_ci_ns,
            policy.max_regression_pct,
            policy.noise_floor_ns,
        ];
        let regression = if values.iter().all(|v| v.fract() == 0.0) {
            eval_perf_regression(
                values[0] as u64,
                values[1] as u64,
                values[2] as u64,
                values[3] as u64,
            )
        } else {
            cur.lower_ci_ns
                > base.upper_ci_ns * (1.0 + policy.max_regression_pct / 100.0)
                    + policy.noise_floor_ns
        };
        if regression {
            findings.push(GateFinding {
                rule_id: "PERF_REGRESSION".to_string(),
                file: Some(".aegis/perf-baseline.json".to_string()),
                line: None,
                message: format!(
                    "Benchmark `{name}` regressed: current 95% CI lower ({:.1} ns) exceeded threshold over baseline upper ({:.1} ns, +{:.1}% + {:.0} ns noise floor)",
                    cur.lower_ci_ns, base.upper_ci_ns, policy.max_regression_pct, policy.noise_floor_ns
                ),
                suggestion: Some("Investigate algorithmic regression or update approved baseline".to_string()),
            });
        }
    }

    if findings.is_empty() {
        GateResult {
            gate: "performance".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "PERF_WITHIN_BASELINE".to_string(),
            file: Some(".aegis/perf-baseline.json".to_string()),
            message: format!(
                "Evaluated {} benchmark(s) within {:.1}% + {:.0}ns statistical noise band",
                current.len(),
                policy.max_regression_pct,
                policy.noise_floor_ns
            ),
            suggestion: None,
            findings,
            evidence: GateEvidence::internal("internal:performance_gate", 0),
        }
    } else {
        let count = findings.len();
        GateResult {
            gate: "performance".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "PERF_REGRESSION".to_string(),
            file: Some(".aegis/perf-baseline.json".to_string()),
            message: format!("Performance gate detected {count} regression(s)"),
            suggestion: Some("Profile and fix performance regressions".to_string()),
            findings,
            evidence: GateEvidence::internal("internal:performance_gate", 0),
        }
    }
}

/// Runs `PerformanceGate` for `workspace_root` using `.aegis/perf-baseline.json` and `target/criterion`.
pub fn run_performance_gate(
    workspace_root: &Path,
    baseline_rel: &str,
    policy: &PerformancePolicy,
) -> Result<GateResult, VerifyError> {
    let inspector = GitInspector::new(workspace_root);
    let baseline_path = inspector.safe_join_within_root(baseline_rel)?;
    if !baseline_path.is_file() {
        return Ok(GateResult {
            gate: "performance".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "PERF_BASELINE_MISSING".to_string(),
            file: Some(baseline_rel.to_string()),
            message: format!("Performance baseline `{baseline_rel}` is missing"),
            suggestion: Some("Generate .aegis/perf-baseline.json via `cargo bench`".to_string()),
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:performance_gate", 0),
        });
    }
    let baseline = load_perf_baseline(&baseline_path)?;
    let criterion_dir =
        inspector.safe_join_within_root(&format!(".aegis/tmp/criterion-{}", generate_run_id()))?;
    let io = |source| VerifyError::Io {
        path: criterion_dir.clone(),
        source,
    };
    fs::create_dir_all(criterion_dir.parent().unwrap_or(workspace_root)).map_err(io)?;
    fs::create_dir(&criterion_dir).map_err(io)?;
    let dir = criterion_dir.canonicalize().map_err(io)?;
    let out = ToolRunner::new(true).run_with_env(
        workspace_root,
        "cargo",
        &["bench", "--workspace", "--benches", "--offline", "--locked"],
        &[("CRITERION_HOME", &dir.to_string_lossy())],
    );
    let current = capture_criterion_estimates(&dir)?;
    let mut res = evaluate_perf_against_baseline(&baseline, &current, policy);
    if !out.is_success() {
        res.status = GateStatus::Error;
        res.rule_id = "PERF_EXECUTION_ERROR".into();
        res.message = "Failed to collect fresh Criterion results".into();
    }
    res.file = Some(baseline_rel.into());
    res.evidence = out.to_evidence();
    res.evidence.command = format!("CRITERION_HOME={} {}", dir.display(), res.evidence.command);
    if res.status != GateStatus::Error {
        res.message.push_str(&format!(
            "; profile=bench estimates={}",
            serde_json::to_string(&current)?
        ));
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fractional_threshold_and_incomplete_samples() {
        let sample = |n: f64| {
            BTreeMap::from([(
                "case".into(),
                PerfEstimate {
                    mean_ns: n,
                    lower_ci_ns: n,
                    upper_ci_ns: n,
                },
            )])
        };
        let base = PerfBaseline {
            schema_version: 1,
            benchmarks: sample(100.0),
        };
        let check = |n| {
            evaluate_perf_against_baseline(
                &base,
                &sample(n),
                &PerformancePolicy {
                    max_regression_pct: 0.25,
                    noise_floor_ns: 0.0,
                },
            )
            .status
        };
        assert_eq!(check(100.25), GateStatus::Pass);
        assert_eq!(check(100.26), GateStatus::Fail);
        assert_eq!(check(f64::NAN), GateStatus::Error);
    }
}
