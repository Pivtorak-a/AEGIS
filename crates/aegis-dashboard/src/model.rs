//! Workspace snapshot loader and HTML entity sanitizer for AEGIS dashboard views.

use crate::error::DashboardError;
use aegis_codeintel::{find_dependency_cycles, load_project_map, ProjectMap};
use aegis_core::{
    verify_report_against_workspace, GitInspector, OverallStatus, ReportEffectiveStatus,
    ReportVerification, ValidationReport,
};
use aegis_governance::{
    load_algorithms_file, load_requirements_file, AlgorithmSpec, RequirementSpec,
};
use aegis_policy::AegisConfig;
use aegis_verify::DeepVerifyReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Escapes HTML5/SVG special characters (`&`, `<`, `>`, `"`, `'`) to mitigate XSS.
///
/// ```
/// assert_eq!(aegis_dashboard::escape_html("<ok>"), "&lt;ok&gt;");
/// ```
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Aggregated read-only workspace snapshot rendered by all dashboard views.
#[derive(Debug, Clone)]
pub struct DashboardSnapshot {
    /// Configured project name (`aegis.toml`).
    pub project_name: String,
    /// Project description (`aegis.toml`).
    pub project_description: String,
    /// Configured policy version.
    pub policy_version: String,
    /// Current `HEAD` commit SHA (or `"unknown"` if non-git).
    pub head_commit: String,
    /// Whether the git working tree is clean.
    pub worktree_clean: bool,
    /// Frozen bootstrap phase label, if `.aegis/bootstrap/bootstrap.json` exists.
    pub bootstrap_phase: Option<String>,
    /// Frozen bootstrap binary SHA-256 digest, if present.
    pub bootstrap_sha256: Option<String>,
    /// Loaded `PROJECT_MAP.json`, if present.
    pub project_map: Option<ProjectMap>,
    /// Number of Tarjan SCC dependency cycles among workspace crates.
    pub cycle_count: usize,
    /// Edge counts grouped by `EdgeConfidence` debug label.
    pub edge_confidence_counts: BTreeMap<String, usize>,
    /// Latest commit-bound `ValidationReport`, if found in `.aegis/reports` or `.aegis/evidence`.
    pub latest_report: Option<ValidationReport>,
    /// Shared workspace-bound freshness/authenticity verification result (`F22`).
    pub report_verification: Option<ReportVerification>,
    /// Loaded requirement specifications.
    pub requirements: Vec<RequirementSpec>,
    /// Loaded algorithm contracts.
    pub algorithms: Vec<AlgorithmSpec>,
    /// Loaded deep verification run report for `HEAD`, if present.
    pub deep_verify: Option<DeepVerifyReport>,
}

/// Compact machine-readable summary returned by `GET /api/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSummary {
    /// Project name.
    pub project_name: String,
    /// Current `HEAD` commit SHA.
    pub head_commit: String,
    /// Clean git tree flag.
    pub worktree_clean: bool,
    /// Overall status of the latest VALID validation report (`None` if stale/tampered/missing).
    pub overall_status: Option<OverallStatus>,
    /// Effective report trust state (`Pass`, `Fail`, `Error`, `Stale`, `Invalid`, or `Missing`).
    pub report_validity: ReportEffectiveStatus,
    /// Stable verification rule ID (e.g. `REPORT_VALID`, `REPORT_DIRTY_TREE`, `REPORT_MISSING`).
    pub report_rule_id: String,
    /// Number of workspace crates in `PROJECT_MAP.json`.
    pub crate_count: usize,
    /// Number of indexed Rust symbols.
    pub symbol_count: usize,
    /// Total directed crate + reference edges.
    pub edge_count: usize,
    /// Number of Tarjan SCC cycles in workspace crate dependencies.
    pub cycle_count: usize,
    /// Number of active/declared requirements.
    pub requirement_count: usize,
    /// Number of documented algorithm contracts.
    pub algorithm_count: usize,
    /// Number of gates in latest validation report.
    pub gate_count: usize,
    /// Number of indexed `#[test]` symbols.
    pub test_symbol_count: usize,
}

impl DashboardSnapshot {
    /// Collects read-only governance, map, report, and requirement state from `workspace_root`.
    pub fn load(workspace_root: &Path) -> Result<Self, DashboardError> {
        let (config, current_policy_sha) = AegisConfig::load(workspace_root)?;
        let inspector = GitInspector::new(workspace_root);
        let head_commit = inspector
            .head_commit()
            .unwrap_or_else(|_| "unknown".to_string());
        let worktree_clean = inspector.is_worktree_clean().unwrap_or(false);

        let (bootstrap_phase, bootstrap_sha256) = read_bootstrap_info(workspace_root);

        let map_path = workspace_root.join("PROJECT_MAP.json");
        let project_map = if map_path.is_file() {
            Some(load_project_map(workspace_root)?)
        } else {
            None
        };

        let mut cycle_count = 0usize;
        let mut edge_confidence_counts: BTreeMap<String, usize> = BTreeMap::new();
        if let Some(ref map) = project_map {
            let nodes: Vec<String> = map.crates.iter().map(|c| c.name.clone()).collect();
            let edges: Vec<(String, String)> = map
                .crate_edges
                .iter()
                .filter(|e| e.is_workspace_member && e.dep_kind != "dev")
                .map(|e| (e.from_crate.clone(), e.to_crate.clone()))
                .collect();
            cycle_count = find_dependency_cycles(&nodes, &edges).len();

            for edge in &map.crate_edges {
                let key = format!("{:?}", edge.confidence).to_ascii_lowercase();
                *edge_confidence_counts.entry(key).or_insert(0) += 1;
            }
            for edge in &map.reference_edges {
                let key = format!("{:?}", edge.confidence).to_ascii_lowercase();
                *edge_confidence_counts.entry(key).or_insert(0) += 1;
            }
        }

        let latest_report = load_latest_report(workspace_root, &head_commit);
        let report_verification = latest_report.as_ref().map(|rep| {
            verify_report_against_workspace(&inspector, rep, &current_policy_sha, None)
                .unwrap_or_else(|err| ReportVerification {
                    valid: false,
                    effective_status: ReportEffectiveStatus::Invalid,
                    rule_id: "REPORT_VERIFICATION_ERROR".to_string(),
                    reason: err.to_string(),
                    report_head_commit: Some(rep.head_commit.clone()),
                    current_head_commit: head_commit.clone(),
                    current_worktree_clean: worktree_clean,
                    validator_binary_sha256: Some(rep.validator_binary_sha256.clone()),
                    run_id: (!rep.run_id.is_empty()).then(|| rep.run_id.clone()),
                })
        });

        let req_rel = config
            .governance
            .as_ref()
            .and_then(|g| g.requirements_path.as_deref())
            .unwrap_or("specs/requirements.toml");
        let req_path = inspector.safe_join_within_root(req_rel)?;
        let requirements = if req_path.is_file() {
            load_requirements_file(&req_path)?.requirements
        } else {
            Vec::new()
        };

        let alg_rel = config
            .governance
            .as_ref()
            .and_then(|g| g.algorithms_path.as_deref())
            .unwrap_or("specs/algorithms.toml");
        let alg_path = inspector.safe_join_within_root(alg_rel)?;
        let algorithms = if alg_path.is_file() {
            load_algorithms_file(&alg_path)?.algorithms
        } else {
            Vec::new()
        };

        let deep_verify = load_deep_verify(workspace_root, &head_commit);

        Ok(Self {
            project_name: config.project.name,
            project_description: config.project.description,
            policy_version: config.policy.version,
            head_commit,
            worktree_clean,
            bootstrap_phase,
            bootstrap_sha256,
            project_map,
            cycle_count,
            edge_confidence_counts,
            latest_report,
            report_verification,
            requirements,
            algorithms,
            deep_verify,
        })
    }

    /// Computes a concise machine-readable status summary.
    #[must_use]
    pub fn summary(&self) -> StatusSummary {
        let (crate_count, symbol_count, edge_count, test_symbol_count) =
            if let Some(ref map) = self.project_map {
                let test_cnt = map.symbols.iter().filter(|s| s.is_test).count();
                (
                    map.crates.len(),
                    map.symbols.len(),
                    map.crate_edges.len() + map.reference_edges.len(),
                    test_cnt,
                )
            } else {
                (0, 0, 0, 0)
            };

        let (overall_status, report_validity, report_rule_id, gate_count) =
            match (&self.latest_report, &self.report_verification) {
                (Some(rep), Some(ver)) if ver.valid => (
                    Some(rep.overall_status),
                    ver.effective_status,
                    ver.rule_id.clone(),
                    rep.gates.len(),
                ),
                (Some(rep), Some(ver)) => (
                    None,
                    ver.effective_status,
                    ver.rule_id.clone(),
                    rep.gates.len(),
                ),
                _ => (
                    None,
                    ReportEffectiveStatus::Missing,
                    "REPORT_MISSING".to_string(),
                    0,
                ),
            };

        StatusSummary {
            project_name: self.project_name.clone(),
            head_commit: self.head_commit.clone(),
            worktree_clean: self.worktree_clean,
            overall_status,
            report_validity,
            report_rule_id,
            crate_count,
            symbol_count,
            edge_count,
            cycle_count: self.cycle_count,
            requirement_count: self.requirements.len(),
            algorithm_count: self.algorithms.len(),
            gate_count,
            test_symbol_count,
        }
    }
}

fn read_bootstrap_info(workspace_root: &Path) -> (Option<String>, Option<String>) {
    let candidates = [
        workspace_root.join(".aegis/bootstrap/manifest.json"),
        workspace_root.join(".aegis/bootstrap/bootstrap.json"),
    ];
    for path in candidates {
        if !inside(workspace_root, &path) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let phase = val
            .get("phase")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let sha = val
            .get("binary_sha256")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        return (phase, sha);
    }
    (None, None)
}

fn load_latest_report(workspace_root: &Path, head: &str) -> Option<ValidationReport> {
    let candidates = [
        workspace_root.join(".aegis/reports/latest.json"),
        workspace_root.join(format!(".aegis/reports/{head}.json")),
        workspace_root.join(format!(".aegis/evidence/{head}/validation-report.json")),
        workspace_root.join(format!(".aegis/evidence/{head}/report.json")),
    ];
    for p in candidates {
        if p.exists() {
            return inside(workspace_root, &p)
                .then(|| try_read_report(&p))
                .flatten();
        }
    }
    None
}

fn try_read_report(path: &Path) -> Option<ValidationReport> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn load_deep_verify(workspace_root: &Path, head: &str) -> Option<DeepVerifyReport> {
    let path = GitInspector::new(workspace_root)
        .safe_join_within_root(&format!(".aegis/evidence/{head}/deep-verification.json"))
        .ok()?;
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn inside(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root)
        .ok()
        .and_then(|p| p.to_str())
        .is_some_and(|rel| GitInspector::new(root).safe_join_within_root(rel).is_ok())
}
