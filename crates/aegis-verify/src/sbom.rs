//! CycloneDX SBOM generation (`cargo-cyclonedx`) and SPDX expression verification (`spdx`).

use crate::VerifyError;
use aegis_core::{GateFinding, GateResult, GateStatus, GitInspector, ToolRunner};
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Validates every component license expression in a CycloneDX JSON document using `spdx`.
///
/// ```
/// let (_, issues) = aegis_verify::validate_cyclonedx_sbom("{}")?;
/// assert!(!issues.is_empty());
/// # Ok::<(),aegis_verify::VerifyError>(())
/// ```
pub fn validate_cyclonedx_sbom(sbom_json: &str) -> Result<(usize, Vec<String>), VerifyError> {
    let val: Value = serde_json::from_str(sbom_json)?;
    let mut count = 0usize;
    let mut invalid = Vec::new();

    if val["bomFormat"] != "CycloneDX"
        || val["specVersion"] != "1.5"
        || !val["components"].is_array()
    {
        return Ok((
            0,
            vec!["Expected CycloneDX 1.5 with a components array".into()],
        ));
    }
    if let Some(components) = val.get("components").and_then(|c| c.as_array()) {
        count = components.len();
        for comp in components {
            let name = comp
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("unknown");
            if name.trim().is_empty() || name == "unknown" {
                invalid.push("Component name missing".into());
            }
            let Some(licenses) = comp.get("licenses").and_then(|l| l.as_array()) else {
                invalid.push(format!("{name}: missing licenses"));
                continue;
            };
            if licenses.is_empty() {
                invalid.push(format!("{name}: empty licenses"));
            }
            for lic in licenses {
                if let Some(expr) = lic.get("expression").and_then(|e| e.as_str()) {
                    if let Err(err) = spdx::Expression::parse(expr) {
                        invalid.push(format!("{name}: invalid SPDX `{expr}` ({err})"));
                    }
                } else if let Some(id) = lic
                    .get("license")
                    .and_then(|l| l.get("id"))
                    .and_then(|i| i.as_str())
                {
                    if let Err(err) = spdx::Expression::parse(id) {
                        invalid.push(format!("{name}: invalid SPDX id `{id}` ({err})"));
                    }
                } else {
                    invalid.push(format!("{name}: missing SPDX expression or identifier"));
                }
            }
        }
    }
    Ok((count, invalid))
}

/// Runs `cargo-cyclonedx`, archives the SBOM into `.aegis/evidence/<head_commit>/sbom.cdx.json`,
/// and validates SPDX license expressions.
pub fn run_sbom_gate(
    workspace_root: &Path,
    head_commit: &str,
    manifest_rel: &str,
    runner: &ToolRunner,
) -> Result<GateResult, VerifyError> {
    let inspector = GitInspector::new(workspace_root);
    inspector.safe_join_within_root(manifest_rel)?;
    let dir = inspector.safe_join_within_root(&format!(
        ".aegis/tmp/sbom-{}",
        aegis_core::generate_run_id()
    ))?;
    let io = |source| VerifyError::Io {
        path: dir.clone(),
        source,
    };
    fs::create_dir_all(dir.parent().unwrap_or(workspace_root)).map_err(io)?;
    fs::create_dir(&dir).map_err(io)?;
    // Only copy Cargo inputs. The generator may write into every member directory.
    let files = if workspace_root.join(".git").exists() {
        inspector.list_workspace_files()?
    } else {
        vec![manifest_rel.into(), "lib.rs".into()]
    };
    for rel in files {
        if !(rel.ends_with(".rs") || rel.ends_with("Cargo.toml") || rel == "Cargo.lock") {
            continue;
        }
        let src = inspector.safe_join_within_root(&rel)?;
        if src.is_file() {
            let dest = dir.join(rel);
            fs::create_dir_all(dest.parent().unwrap_or(&dir)).map_err(io)?;
            fs::copy(src, dest).map_err(io)?;
        }
    }
    let manifest_abs = dir.join(manifest_rel);
    let manifest_dir = manifest_abs.parent().unwrap_or(&dir);
    let out = runner.run(
        &dir,
        "cargo-cyclonedx",
        &[
            "cyclonedx",
            "--format",
            "json",
            "--spec-version",
            "1.5",
            "--manifest-path",
            manifest_rel,
            "--override-filename",
            "aegis-sbom",
        ],
    );
    if out.not_found {
        return Ok(GateResult {
            gate: "sbom".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_MISSING".to_string(),
            file: None,
            message: "Required tool `cargo-cyclonedx` not found in PATH".to_string(),
            suggestion: Some("Install cargo-cyclonedx".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        });
    }
    if out.crashed || !out.is_success() {
        return Ok(GateResult {
            gate: "sbom".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_EXECUTION_ERROR".to_string(),
            file: None,
            message: format!("cargo-cyclonedx failed (exit={:?})", out.exit_code),
            suggestion: None,
            findings: Vec::new(),
            evidence: out.to_evidence(),
        });
    }

    let json_candidate = manifest_dir.join("aegis-sbom.json");
    let generated_file = if json_candidate.is_file() {
        json_candidate
    } else {
        manifest_dir.join("aegis-sbom.cdx.json")
    };
    let sbom_res = fs::read_to_string(&generated_file).map_err(|source| VerifyError::Io {
        path: generated_file.clone(),
        source,
    });

    let sbom_raw = sbom_res?;

    let ev_dir = inspector.safe_join_within_root(&format!(".aegis/evidence/{head_commit}"))?;
    fs::create_dir_all(&ev_dir).map_err(|source| VerifyError::Io {
        path: ev_dir.clone(),
        source,
    })?;
    let archive_path =
        inspector.safe_join_within_root(&format!(".aegis/evidence/{head_commit}/sbom.cdx.json"))?;
    fs::write(&archive_path, &sbom_raw).map_err(|source| VerifyError::Io {
        path: archive_path,
        source,
    })?;

    let digest = aegis_core::compute_sha256_bytes(sbom_raw.as_bytes());
    let (comp_count, mut invalid_spdx) = validate_cyclonedx_sbom(&sbom_raw)?;
    let document: Value = serde_json::from_str(&sbom_raw)?;
    if document["metadata"]["component"]["name"].as_str().is_none()
        || document["version"].as_u64().is_none()
    {
        invalid_spdx.push("Missing root component or BOM version".into());
    }
    if let Some(components) = document["components"].as_array() {
        for c in components {
            if !c["type"].is_string() || !c["version"].is_string() || !c["bom-ref"].is_string() {
                invalid_spdx.push("Incomplete Cargo component identity".into());
            }
        }
        let refs: std::collections::BTreeSet<_> = components
            .iter()
            .filter_map(|c| c["bom-ref"].as_str())
            .collect();
        if refs.len() != components.len()
            || document["dependencies"].as_array().is_none_or(|deps| {
                deps.iter().any(|d| {
                    d["dependsOn"].as_array().is_some_and(|ids| {
                        ids.iter()
                            .any(|id| id.as_str().is_none_or(|r| !refs.contains(r)))
                    })
                })
            })
        {
            invalid_spdx.push("Inconsistent component references in dependency graph".into());
        }
    }
    if invalid_spdx.is_empty() {
        Ok(GateResult {
            gate: "sbom".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "SBOM_VERIFIED".to_string(),
            file: Some(format!(".aegis/evidence/{head_commit}/sbom.cdx.json")),
            message: format!(
                "Generated CycloneDX 1.5 SBOM ({comp_count} components, all SPDX licenses valid) sha256={digest}"
            ),
            suggestion: None,
            findings: Vec::new(),
            evidence: out.to_evidence(),
        })
    } else {
        let findings = invalid_spdx
            .iter()
            .map(|msg| GateFinding {
                rule_id: "SBOM_INVALID_SPDX".to_string(),
                file: Some(manifest_rel.to_string()),
                line: None,
                message: msg.clone(),
                suggestion: Some("Clarify dependency license expression".to_string()),
            })
            .collect();
        Ok(GateResult {
            gate: "sbom".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "SBOM_INVALID_SPDX".to_string(),
            file: Some(manifest_rel.to_string()),
            message: "CycloneDX SBOM contains invalid structure or license data".to_string(),
            suggestion: None,
            findings,
            evidence: out.to_evidence(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_version_is_invalid() {
        assert!(!validate_cyclonedx_sbom(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.4","components":[]}"#
        )
        .unwrap()
        .1
        .is_empty());
    }
}
