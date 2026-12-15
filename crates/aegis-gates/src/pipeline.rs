//! End-to-end deterministic validation pipeline orchestrating all Phase 1 gates.

use crate::codeintel_gates::{
    build_workspace_code_snapshot, run_architecture_gate_with_snapshot, run_dependency_gate,
    run_documentation_gate_with_snapshot, run_map_freshness_gate,
    run_signature_change_gate_with_snapshot,
};
use crate::language::run_language_policy_gate;
use crate::protected::run_protected_files_gate;
use crate::scope::run_scope_gate;
use crate::test_integrity::run_test_integrity_gate_with_runner;
use crate::toolchain::{
    run_compile_gate, run_format_gate, run_lint_gate, run_test_gate_with_cases,
};
use crate::GateError;
use aegis_core::report::{generate_run_id, REPORT_SCHEMA_VERSION};
use aegis_core::{
    compute_sha256_file, GateEvidence, GateResult, GateStatus, GitInspector, ToolRunner,
    ValidationReport,
};
use aegis_governance::{
    apply_ratchet_to_gates, load_baseline, run_algorithm_contract_gate,
    run_requirement_traceability_gate, run_security_gate, write_evidence_bundle,
};
use aegis_policy::{evaluate_opa_policies, AegisConfig, SecuritySection};
use aegis_verify::{run_performance_gate, run_sbom_gate, PerformancePolicy};
use serde_json::json;
use std::path::PathBuf;

/// Runtime options controlling `validate_workspace`.
#[derive(Debug, Clone)]
pub struct ValidateOptions {
    /// Workspace root directory containing `Cargo.toml` and `aegis.toml`.
    pub workspace_root: PathBuf,
    /// Optional base revision for diff-based integrity/scope/protected checks (defaults to `HEAD`).
    pub base_commit: Option<String>,
    /// Optional allowed write-scope globs overriding `[scope.allowed_globs]`.
    pub scope_globs: Vec<String>,
    /// When `true`, dirty uncommitted working-tree state fails validation.
    pub strict_clean: bool,
    /// When `true`, require an explicit ancestor base commit distinct from `HEAD`.
    pub require_base: bool,
    /// When `true`, require `AEGIS_IN_SANDBOX` isolation before compiling/executing workspace code.
    pub require_sandbox: bool,
    /// Path to running validator binary for SHA-256 provenance binding.
    pub validator_binary_path: Option<PathBuf>,
    /// Validator version string.
    pub validator_version: String,
    /// Offline tool execution mode.
    pub offline: bool,
}

/// Runs the complete validation gate pipeline and returns a sealed `ValidationReport`.
pub fn validate_workspace(opts: &ValidateOptions) -> Result<ValidationReport, GateError> {
    validate_workspace_inner(opts, false)
}

/// Runs validation without applying an existing ratchet baseline (used by `aegis adopt` / `--tighten`).
pub fn validate_workspace_raw(opts: &ValidateOptions) -> Result<ValidationReport, GateError> {
    validate_workspace_inner(opts, true)
}

fn validate_workspace_inner(
    opts: &ValidateOptions,
    ignore_ratchet: bool,
) -> Result<ValidationReport, GateError> {
    let inspector = GitInspector::new(&opts.workspace_root);
    let head_commit = inspector.head_commit()?;
    let worktree_clean = inspector.is_worktree_clean()?;
    let tree_sha256 = inspector.compute_workspace_tree_sha256()?;

    let (config, policy_sha256) = AegisConfig::load(&opts.workspace_root)?;

    let sandbox_missing = (opts.require_sandbox
        || config.security.as_ref().is_some_and(|s| s.require_sandbox))
        && !(std::env::var("AEGIS_IN_SANDBOX").as_deref() == Ok("1")
            && std::path::Path::new("/run/.containerenv").is_file());
    let configured_base = opts
        .base_commit
        .as_deref()
        .or(config.policy.default_base_rev.as_deref());

    let effective_base = match configured_base {
        Some(rev) => {
            let resolved = inspector.resolve_rev(rev)?.ok_or_else(|| {
                GateError::InvalidBaseCommit(format!(
                    "INVALID_BASE_COMMIT: revision `{rev}` could not be resolved"
                ))
            })?;
            if !inspector.is_ancestor(&resolved, &head_commit)? {
                return Err(GateError::InvalidBaseCommit(format!(
                    "INVALID_BASE_COMMIT: `{rev}` ({resolved}) is not an ancestor of HEAD ({head_commit})"
                )));
            }
            if opts.require_base && resolved == head_commit {
                return Err(GateError::InvalidBaseCommit(
                    "INVALID_BASE_COMMIT: --require-base requires an ancestor commit distinct from HEAD"
                        .to_string(),
                ));
            }
            resolved
        }
        None => {
            if opts.require_base {
                return Err(GateError::InvalidBaseCommit(
                    "BASE_COMMIT_REQUIRED: --require-base requires --base-commit or [policy].default_base_rev"
                        .to_string(),
                ));
            }
            head_commit.clone()
        }
    };

    let binary_sha256 = match &opts.validator_binary_path {
        Some(p) if p.is_file() => compute_sha256_file(p)?,
        _ => match std::env::current_exe() {
            Ok(exe) if exe.is_file() => compute_sha256_file(&exe)?,
            _ => "unknown".to_string(),
        },
    };

    let runner = ToolRunner::new(opts.offline);
    let mut gates: Vec<GateResult> = Vec::new();

    // Stage 1: Zero-host-execution Security & Policy Preflight
    if opts.strict_clean {
        gates.push(if worktree_clean {
            GateResult {
                gate: "clean_worktree".to_string(),
                status: GateStatus::Pass,
                required: true,
                rule_id: "WORKTREE_CLEAN".to_string(),
                file: None,
                message: "Git working tree is clean".to_string(),
                suggestion: None,
                findings: Vec::new(),
                evidence: GateEvidence::internal("git status --porcelain", 0),
            }
        } else {
            GateResult {
                gate: "clean_worktree".to_string(),
                status: GateStatus::Fail,
                required: true,
                rule_id: "WORKTREE_DIRTY".to_string(),
                file: None,
                message: "Strict-clean validation requires a clean git working tree".to_string(),
                suggestion: Some("Commit or revert uncommitted modifications".to_string()),
                findings: Vec::new(),
                evidence: GateEvidence::internal("git status --porcelain", 0),
            }
        });
    }

    gates.push(run_language_policy_gate(&inspector, &config)?);
    gates.push(run_scope_gate(
        &inspector,
        &config,
        &effective_base,
        &opts.scope_globs,
    )?);
    gates.push(run_protected_files_gate(
        &inspector,
        &config,
        &effective_base,
    )?);
    if sandbox_missing {
        let mut failure = blocked_by_security_gate("security");
        failure.status = GateStatus::Fail;
        failure.rule_id = "SEC_SANDBOX_REQUIRED".into();
        failure.message = "Validation requires a provisioned Podman container".into();
        gates.push(failure);
        for name in [
            "dependency",
            "format",
            "compile",
            "lint",
            "test",
            "test_integrity",
            "map_freshness",
            "architecture",
            "documentation",
            "signature_change",
            "requirement_traceability",
            "algorithm_contract",
        ] {
            gates.push(blocked_by_security_gate(name));
        }
    } else {
        gates.push(run_dependency_gate(&opts.workspace_root, &config, &runner)?);

        let effective_security = if opts.require_sandbox {
            let mut s = config.security.clone().unwrap_or(SecuritySection {
                enable_cargo_audit: false,
                scan_secrets: true,
                approved_build_scripts: Vec::new(),
                approved_proc_macros: Vec::new(),
                approved_external_build_scripts: None,
                approved_external_proc_macros: None,
                require_sandbox: true,
            });
            s.require_sandbox = true;
            Some(s)
        } else {
            config.security.clone()
        };
        let sec_res = run_security_gate(&inspector, effective_security.as_ref(), &runner)?;
        let security_blocks_host_exec = gates.iter().any(|g| {
            (g.gate == "dependency" || (g.gate == "protected_files" && !ignore_ratchet))
                && matches!(g.status, GateStatus::Fail | GateStatus::Error)
        }) || matches!(sec_res.status, GateStatus::Error)
            || sec_res.findings.iter().any(|f| {
                matches!(
                    f.rule_id.as_str(),
                    "SEC_UNTRUSTED_BUILD_SCRIPT" | "SEC_SANDBOX_REQUIRED" | "SEC_SYMLINK_ESCAPE"
                )
            });
        gates.push(sec_res);

        // Stage 2: Formatting & Static Structural Gates (safe even when build execution is blocked)
        gates.push(run_format_gate(&opts.workspace_root, &runner));

        let mut passed = Vec::new();
        if security_blocks_host_exec {
            for blocked_gate in [
                "compile",
                "lint",
                "test",
                "map_freshness",
                "signature_change",
            ] {
                gates.push(blocked_by_security_gate(blocked_gate));
            }
            gates.push(run_test_integrity_gate_with_runner(
                &inspector,
                &config,
                &effective_base,
                &runner,
                false,
            )?);
            let code_snapshot = build_workspace_code_snapshot(&inspector)?;
            gates.push(run_architecture_gate_with_snapshot(
                &code_snapshot,
                &config,
            )?);
            gates.push(run_documentation_gate_with_snapshot(
                &opts.workspace_root,
                &code_snapshot,
            )?);
            gates.push(run_requirement_traceability_gate(
                &inspector,
                config.governance.as_ref(),
            )?);
            gates.push(run_algorithm_contract_gate(
                &inspector,
                config.governance.as_ref(),
            )?);
            if config.performance.as_ref().is_some_and(|p| p.enabled) {
                gates.push(blocked_by_security_gate("performance"));
            }
            if config.sbom.as_ref().is_some_and(|s| s.enabled) {
                gates.push(blocked_by_security_gate("sbom"));
            }
        } else {
            let compile_res = run_compile_gate(&opts.workspace_root, &runner);
            let compile_failed = matches!(compile_res.status, GateStatus::Fail | GateStatus::Error);
            gates.push(compile_res);
            gates.push(run_lint_gate(&opts.workspace_root, &runner));
            let test_res = if compile_failed {
                GateResult {
                    gate: "test".to_string(),
                    status: GateStatus::Skipped,
                    required: true,
                    rule_id: "BLOCKED_BY_COMPILE_FAILURE".to_string(),
                    file: None,
                    message: "Test execution skipped because compilation gate failed".to_string(),
                    suggestion: Some("Fix compilation failures first".to_string()),
                    findings: Vec::new(),
                    evidence: GateEvidence::internal("cargo-nextest skipped (compile failed)", 0),
                }
            } else {
                run_test_gate_with_cases(&opts.workspace_root, &runner, &mut passed)
            };
            let check_runnable = !compile_failed && !matches!(test_res.status, GateStatus::Error);
            gates.push(test_res);
            gates.push(run_test_integrity_gate_with_runner(
                &inspector,
                &config,
                &effective_base,
                &runner,
                check_runnable,
            )?);

            // Phase 2 Code Intelligence Gates sharing a single WorkspaceCodeSnapshot (`F26`)
            gates.push(run_map_freshness_gate(
                &opts.workspace_root,
                &config,
                &runner,
            )?);
            let code_snapshot = build_workspace_code_snapshot(&inspector)?;
            gates.push(run_architecture_gate_with_snapshot(
                &code_snapshot,
                &config,
            )?);
            gates.push(run_documentation_gate_with_snapshot(
                &opts.workspace_root,
                &code_snapshot,
            )?);
            gates.push(run_signature_change_gate_with_snapshot(
                &inspector,
                &code_snapshot,
                &config,
                &runner,
                &effective_base,
            )?);

            // Phase 3 Engineering Governance Gates
            gates.push(run_requirement_traceability_gate(
                &inspector,
                config.governance.as_ref(),
            )?);
            gates.push(run_algorithm_contract_gate(
                &inspector,
                config.governance.as_ref(),
            )?);

            // Phase 5 Performance & SBOM Gates (when configured)
            if let Some(perf_cfg) = config.performance.as_ref().filter(|p| p.enabled) {
                let policy = PerformancePolicy {
                    max_regression_pct: perf_cfg.max_regression_pct,
                    noise_floor_ns: perf_cfg.noise_floor_ns,
                };
                gates.push(run_performance_gate(
                    &opts.workspace_root,
                    &perf_cfg.baseline_path,
                    &policy,
                )?);
            }
            if let Some(sbom_cfg) = config.sbom.as_ref().filter(|s| s.enabled) {
                gates.push(run_sbom_gate(
                    &opts.workspace_root,
                    &head_commit,
                    &sbom_cfg.manifest_path,
                    &runner,
                )?);
            }
        }

        for gate in &mut gates {
            if gate.status != GateStatus::Pass {
                continue;
            }
            let Some(rel) = gate.file.as_deref() else {
                continue;
            };
            let links: Vec<(String, Vec<String>)> = match gate.gate.as_str() {
                "requirement_traceability" => aegis_governance::load_requirements_file(
                    &inspector.safe_join_within_root(rel)?,
                )?
                .requirements
                .into_iter()
                .filter(|r| {
                    !r.status.eq_ignore_ascii_case("draft")
                        && !r.status.eq_ignore_ascii_case("deprecated")
                })
                .map(|r| (r.id, r.linked_tests))
                .collect(),
                "algorithm_contract" => {
                    aegis_governance::load_algorithms_file(&inspector.safe_join_within_root(rel)?)?
                        .algorithms
                        .into_iter()
                        .map(|r| (r.id, r.linked_tests))
                        .collect()
                }
                _ => continue,
            };
            let mut ids = std::collections::BTreeSet::new();
            for (id, tests) in links {
                if id.trim().is_empty()
                    || !ids.insert(id.clone())
                    || tests.iter().any(|t| {
                        passed
                            .iter()
                            .filter(|case| *case == t || case.ends_with(&format!("::{t}")))
                            .count()
                            != 1
                    })
                {
                    gate.status = GateStatus::Fail;
                    gate.rule_id = "TRACE_UNCONFIRMED".into();
                    gate.message = format!(
                        "Require unique IDs and one passing nextest case per link for {id}"
                    );
                    break;
                }
            }
        }

        if let Some(opa_cfg) = &config.opa {
            let opa_input = json!({
                "project": config.project.name,
                "policy_version": config.policy.version,
                "head_commit": head_commit,
                "worktree_clean": worktree_clean,
                "gates": gates,
            });
            gates.push(evaluate_opa_policies(
                &opts.workspace_root,
                &runner,
                opa_cfg,
                &opa_input,
            )?);
        }

        if !ignore_ratchet {
            if let Some(ratchet_cfg) = &config.ratchet {
                if ratchet_cfg.enabled {
                    let baseline_file =
                        inspector.safe_join_within_root(&ratchet_cfg.baseline_path)?;
                    if baseline_file.is_file() {
                        let baseline = load_baseline(&baseline_file)?;
                        let ratchet_gate = apply_ratchet_to_gates(&mut gates, &baseline);
                        gates.push(ratchet_gate);
                    }
                }
            }
        }
    }
    for name in &config.gates.extra_required {
        let Some(gate) = gates.iter_mut().find(|g| g.gate == *name) else {
            return Err(aegis_policy::PolicyError::InvalidRule(format!(
                "Required gate {name} was not run"
            ))
            .into());
        };
        gate.required = true;
        if gate.status == GateStatus::NotApplicable {
            gate.status = GateStatus::Error;
            gate.rule_id = "REQUIRED_GATE_UNAVAILABLE".into();
        }
    }
    let mut report = ValidationReport {
        schema_version: REPORT_SCHEMA_VERSION,
        run_id: generate_run_id(),
        head_commit,
        base_commit: Some(effective_base),
        worktree_clean,
        tree_sha256,
        policy_version: config.policy.version.clone(),
        policy_sha256,
        validator_version: opts.validator_version.clone(),
        validator_binary_sha256: binary_sha256,
        overall_status: aegis_core::OverallStatus::Pass,
        gates,
        generated_at_utc: jiff::Timestamp::now().to_string(),
        report_integrity_sha256: String::new(),
    };
    report.seal()?;
    if config.governance.as_ref().is_some_and(|g| g.emit_evidence) {
        write_evidence_bundle(&opts.workspace_root, &report)?;
    }
    Ok(report)
}

fn blocked_by_security_gate(gate: &str) -> GateResult {
    GateResult {
        gate: gate.to_string(),
        status: GateStatus::Skipped,
        required: true,
        rule_id: "BLOCKED_BY_SECURITY_PREFLIGHT".to_string(),
        file: None,
        message: format!(
            "Gate `{gate}` blocked prior to host build execution due to security preflight failure"
        ),
        suggestion: Some(
            "Resolve untrusted build scripts, proc-macros, sandbox, or symlink findings first"
                .to_string(),
        ),
        findings: Vec::new(),
        evidence: GateEvidence::internal(
            format!("skipped:{gate} (blocked by security preflight)"),
            0,
        ),
    }
}
