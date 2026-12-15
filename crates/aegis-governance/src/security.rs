//! Security Gate: offline `cargo-audit`, high-confidence secret scan, and untrusted `build.rs` / `proc-macro` guard.

use crate::GovernanceError;
use aegis_codeintel::{extract_crate_graph, extract_external_build_packages};
use aegis_core::{
    scan_secrets_in_text, CoreError, GateEvidence, GateFinding, GateResult, GateStatus,
    GitInspector, ToolRunner,
};
use aegis_policy::SecuritySection;
use serde::Deserialize;
use std::fs;
use std::time::Instant;

#[derive(Deserialize)]
struct CargoAuditReport {
    vulnerabilities: Option<AuditVulnerabilities>,
}

#[derive(Deserialize)]
struct AuditVulnerabilities {
    found: bool,
    count: usize,
}

/// Executes Security Gate checks: `cargo-audit` (offline), secret detection, and build.rs/proc-macro approval.
pub fn run_security_gate(
    inspector: &GitInspector,
    sec: Option<&SecuritySection>,
    runner: &ToolRunner,
) -> Result<GateResult, GovernanceError> {
    let start = Instant::now();
    let workspace_root = inspector.root();
    let enable_audit = sec.is_some_and(|s| s.enable_cargo_audit);
    let scan_secrets = sec.is_none_or(|s| s.scan_secrets);
    let approved_build: Vec<&str> = sec
        .map(|s| {
            s.approved_build_scripts
                .iter()
                .map(String::as_str)
                .collect()
        })
        .unwrap_or_default();
    let approved_proc: Vec<&str> = sec
        .map(|s| s.approved_proc_macros.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let mut findings = Vec::new();
    let mut primary_evidence: Option<GateEvidence> = None;

    // 1. Untrusted `build.rs` / `proc-macro` check across workspace AND resolved external crates
    let (crates, _) = extract_crate_graph(workspace_root)?;
    for c in &crates {
        if c.has_build_script && !approved_build.contains(&c.name.as_str()) {
            findings.push(GateFinding {
                rule_id: "SEC_UNTRUSTED_BUILD_SCRIPT".to_string(),
                file: Some(c.manifest_path.clone()),
                line: None,
                message: format!(
                    "Crate `{}` defines an unapproved build script (`build.rs`); build scripts execute arbitrary host code",
                    c.name
                ),
                suggestion: Some(
                    "Remove build.rs or add crate name to [security.approved_build_scripts] after review"
                        .to_string(),
                ),
            });
        }
        if c.is_proc_macro && !approved_proc.contains(&c.name.as_str()) {
            findings.push(GateFinding {
                rule_id: "SEC_UNTRUSTED_BUILD_SCRIPT".to_string(),
                file: Some(c.manifest_path.clone()),
                line: None,
                message: format!(
                    "Crate `{}` defines an unapproved procedural macro (`proc-macro = true`)",
                    c.name
                ),
                suggestion: Some(
                    "Add crate name to [security.approved_proc_macros] after security review"
                        .to_string(),
                ),
            });
        }
    }

    let approved_ext_build = sec.and_then(|s| s.approved_external_build_scripts.as_ref());
    let approved_ext_proc = sec.and_then(|s| s.approved_external_proc_macros.as_ref());
    let external_pkgs = extract_external_build_packages(workspace_root)?;
    for pkg in &external_pkgs {
        if pkg.has_build_script {
            let allowed = match approved_ext_build {
                Some(list) => list.iter().any(|n| n == &pkg.name),
                None => pkg.is_registry_source,
            };
            if !allowed {
                findings.push(GateFinding {
                    rule_id: "SEC_UNTRUSTED_BUILD_SCRIPT".to_string(),
                    file: Some("Cargo.lock".to_string()),
                    line: None,
                    message: format!(
                        "External dependency `{} v{}` defines an unapproved build script (`is_registry={}`)",
                        pkg.name, pkg.version, pkg.is_registry_source
                    ),
                    suggestion: Some(
                        "Use reviewed registry dependencies or list crate in [security.approved_external_build_scripts]"
                            .to_string(),
                    ),
                });
            }
        }
        if pkg.is_proc_macro {
            let allowed = match approved_ext_proc {
                Some(list) => list.iter().any(|n| n == &pkg.name),
                None => pkg.is_registry_source,
            };
            if !allowed {
                findings.push(GateFinding {
                    rule_id: "SEC_UNTRUSTED_BUILD_SCRIPT".to_string(),
                    file: Some("Cargo.lock".to_string()),
                    line: None,
                    message: format!(
                        "External dependency `{} v{}` defines an unapproved proc-macro (`is_registry={}`)",
                        pkg.name, pkg.version, pkg.is_registry_source
                    ),
                    suggestion: Some(
                        "Use reviewed registry proc-macros or list crate in [security.approved_external_proc_macros]"
                            .to_string(),
                    ),
                });
            }
        }
    }

    if sec.is_some_and(|s| s.require_sandbox)
        && !(std::env::var("AEGIS_IN_SANDBOX").as_deref() == Ok("1")
            && std::path::Path::new("/run/.containerenv").is_file())
    {
        findings.push(GateFinding {
            rule_id: "SEC_SANDBOX_REQUIRED".to_string(),
            file: Some("aegis.toml".to_string()),
            line: None,
            message: "Security policy requires isolated container execution ([security].require_sandbox = true) and no marked Podman container was detected"
                .to_string(),
            suggestion: Some(
                "Run build/test commands inside rootless Podman sandbox or disable require_sandbox only for trusted local development"
                    .to_string(),
            ),
        });
    }

    // 2. High-confidence secret pattern scan with strict canonical symlink confinement
    if scan_secrets {
        let files = inspector.list_workspace_files()?;
        for rel in files {
            if rel == ".aegis/bootstrap/aegis-bootstrap" || rel.ends_with(".sha256") {
                continue;
            }
            let full = match inspector.safe_join_within_root(&rel) {
                Ok(p) => p,
                Err(CoreError::PathTraversal(_)) => {
                    findings.push(GateFinding {
                        rule_id: "SEC_SYMLINK_ESCAPE".to_string(),
                        file: Some(rel.clone()),
                        line: None,
                        message: format!(
                            "File `{rel}` resolves outside the workspace root (blocked symlink escape)"
                        ),
                        suggestion: Some(
                            "Remove symlinks pointing outside the repository root".to_string(),
                        ),
                    });
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let Ok(content) = fs::read_to_string(&full) else {
                continue;
            };
            for (line_num, kind) in scan_secrets_in_text(&content) {
                findings.push(GateFinding {
                    rule_id: "SEC_SECRET_DETECTED".to_string(),
                    file: Some(rel.clone()),
                    line: Some(line_num),
                    message: format!("High-confidence {kind} secret pattern detected in `{rel}`"),
                    suggestion: Some(
                        "Remove secret immediately and rotate exposed credentials".to_string(),
                    ),
                });
            }
        }
    }

    // 3. Offline `cargo-audit` check
    if enable_audit && workspace_root.join("Cargo.lock").is_file() {
        let out = runner.run(
            workspace_root,
            "cargo-audit",
            &[
                "audit",
                "--no-fetch",
                "--stale",
                "--no-yanked",
                "--json",
                "-f",
                "Cargo.lock",
            ],
        );
        if out.not_found {
            return Ok(GateResult {
                gate: "security".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_MISSING".to_string(),
                file: None,
                message: "Required tool `cargo-audit` not found in PATH".to_string(),
                suggestion: Some("Install cargo-audit and cache RustSec advisory DB".to_string()),
                findings,
                evidence: out.to_evidence(),
            });
        }
        if out.crashed {
            return Ok(GateResult {
                gate: "security".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_EXECUTION_ERROR".to_string(),
                file: None,
                message: format!(
                    "cargo-audit terminated abnormally (exit {:?}): {}",
                    out.exit_code, out.stderr
                ),
                suggestion: Some(
                    "Verify ~/.cargo/advisory-db exists for offline --no-fetch mode".to_string(),
                ),
                findings,
                evidence: out.to_evidence(),
            });
        }
        if let Ok(parsed) = serde_json::from_str::<CargoAuditReport>(&out.stdout) {
            if parsed.vulnerabilities.as_ref().is_some_and(|v| v.found) {
                let cnt = parsed.vulnerabilities.map_or(1, |v| v.count);
                findings.push(GateFinding {
                    rule_id: "SEC_ADVISORY_VULNERABILITY".to_string(),
                    file: Some("Cargo.lock".to_string()),
                    line: None,
                    message: format!("cargo-audit reported {cnt} security vulnerability(ies)"),
                    suggestion: Some("Upgrade affected dependency versions".to_string()),
                });
            }
        } else if !out.is_success() {
            return Ok(GateResult {
                gate: "security".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_EXECUTION_ERROR".to_string(),
                file: None,
                message: "cargo-audit failed without valid JSON report".to_string(),
                suggestion: Some("Inspect cargo-audit stderr".to_string()),
                findings,
                evidence: out.to_evidence(),
            });
        }
        primary_evidence = Some(out.to_evidence());
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = primary_evidence
        .unwrap_or_else(|| GateEvidence::internal("internal:security_scan", duration_ms));

    if findings.is_empty() {
        Ok(GateResult {
            gate: "security".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "SECURITY_OK".to_string(),
            file: None,
            message: "No secrets, unapproved build scripts, or known advisories found".to_string(),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let primary_rule = findings
            .first()
            .map_or_else(|| "SECURITY_VIOLATION".to_string(), |f| f.rule_id.clone());
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "security".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: primary_rule,
            file: rep,
            message: format!("Security gate blocked {count} finding(s)"),
            suggestion: Some(
                "Resolve secret exposure, build script approvals, or advisories".to_string(),
            ),
            findings,
            evidence,
        })
    }
}
