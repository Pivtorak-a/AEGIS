//! Structured Evidence Store writers: JSON report, SARIF v2.1.0, and JUnit XML.

use crate::GovernanceError;
use aegis_core::{GateResult, GateStatus, ValidationReport};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

/// Paths written for a single commit validation run under `.aegis/evidence/<head_commit>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceBundlePaths {
    /// Directory containing all evidence files for this commit.
    pub dir: PathBuf,
    /// Sealed `validation-report.json`.
    pub json_path: PathBuf,
    /// SARIF v2.1.0 `results.sarif.json`.
    pub sarif_path: PathBuf,
    /// JUnit XML `junit.xml`.
    pub junit_path: PathBuf,
}

/// Writes `validation-report.json`, `results.sarif.json`, and `junit.xml` atomically under
/// `.aegis/evidence/<commit>/` and archives immutable copies under `.aegis/evidence/<commit>/runs/<run_id>/`.
pub fn write_evidence_bundle(
    workspace_root: &Path,
    report: &ValidationReport,
) -> Result<EvidenceBundlePaths, GovernanceError> {
    let inspector = aegis_core::GitInspector::new(workspace_root);
    let dir =
        inspector.safe_join_within_root(&format!(".aegis/evidence/{}", report.head_commit))?;
    fs::create_dir_all(&dir).map_err(|source| GovernanceError::Io {
        path: dir.clone(),
        source,
    })?;

    let json_path = dir.join("validation-report.json");
    let sarif_path = dir.join("results.sarif.json");
    let junit_path = dir.join("junit.xml");

    let json_str = format!("{}\n", serde_json::to_string_pretty(report)?);
    let sarif = build_sarif_v2_1_0(report);
    let sarif_str = format!("{}\n", serde_json::to_string_pretty(&sarif)?);
    let junit_str = build_junit_xml(report);

    atomic_write_text(&json_path, &json_str)?;
    atomic_write_text(&sarif_path, &sarif_str)?;
    atomic_write_text(&junit_path, &junit_str)?;

    if !report.run_id.trim().is_empty() {
        let run_dir = inspector.safe_join_within_root(&format!(
            ".aegis/evidence/{}/runs/{}",
            report.head_commit, report.run_id
        ))?;
        fs::create_dir_all(&run_dir).map_err(|source| GovernanceError::Io {
            path: run_dir.clone(),
            source,
        })?;
        atomic_write_text(&run_dir.join("validation-report.json"), &json_str)?;
        atomic_write_text(&run_dir.join("results.sarif.json"), &sarif_str)?;
        atomic_write_text(&run_dir.join("junit.xml"), &junit_str)?;
    }

    Ok(EvidenceBundlePaths {
        dir,
        json_path,
        sarif_path,
        junit_path,
    })
}

fn atomic_write_text(dest: &Path, body: &str) -> Result<(), GovernanceError> {
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("evidence");
    let tmp = dest.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    File::create_new(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, body.as_bytes()))
        .map_err(|source| GovernanceError::Io {
            path: tmp.clone(),
            source,
        })?;
    fs::rename(&tmp, dest).map_err(|source| GovernanceError::Io {
        path: dest.to_path_buf(),
        source,
    })
}

/// Converts a `ValidationReport` to SARIF 2.1.0 JSON.
#[must_use]
pub fn build_sarif_v2_1_0(report: &ValidationReport) -> Value {
    let mut rule_ids = BTreeSet::new();
    let mut results = Vec::new();

    for gate in &report.gates {
        if matches!(gate.status, GateStatus::Pass | GateStatus::NotApplicable) {
            continue;
        }
        let level = match gate.status {
            GateStatus::Fail | GateStatus::Error | GateStatus::Skipped => "error",
            GateStatus::Warning => "warning",
            GateStatus::Pass | GateStatus::NotApplicable => "note",
        };

        if gate.findings.is_empty() {
            rule_ids.insert(gate.rule_id.clone());
            results.push(sarif_result(
                &gate.rule_id,
                level,
                &gate.message,
                gate.file.as_deref(),
                None,
            ));
        } else {
            for f in &gate.findings {
                rule_ids.insert(f.rule_id.clone());
                results.push(sarif_result(
                    &f.rule_id,
                    level,
                    &f.message,
                    f.file.as_deref().or(gate.file.as_deref()),
                    f.line,
                ));
            }
        }
    }

    let rules: Vec<Value> = rule_ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "shortDescription": { "text": id }
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AEGIS",
                        "version": report.validator_version,
                        "rules": rules
                    }
                },
                "properties": {
                    "head_commit": report.head_commit,
                    "policy_sha256": report.policy_sha256,
                    "report_integrity_sha256": report.report_integrity_sha256
                },
                "results": results
            }
        ]
    })
}

fn sarif_result(
    rule_id: &str,
    level: &str,
    message: &str,
    file: Option<&str>,
    line: Option<u32>,
) -> Value {
    let mut obj = json!({
        "ruleId": rule_id,
        "level": level,
        "message": { "text": message }
    });
    if let Some(uri) = file {
        let mut phys = json!({
            "artifactLocation": { "uri": uri }
        });
        if let Some(ln) = line {
            phys["region"] = json!({ "startLine": ln });
        }
        obj["locations"] = json!([{ "physicalLocation": phys }]);
    }
    obj
}

/// Converts a `ValidationReport` into standard JUnit XML.
#[must_use]
pub fn build_junit_xml(report: &ValidationReport) -> String {
    let total = report.gates.len();
    let failures = report
        .gates
        .iter()
        .filter(|g| matches!(g.status, GateStatus::Fail))
        .count();
    let errors = report
        .gates
        .iter()
        .filter(|g| matches!(g.status, GateStatus::Error))
        .count();
    let skipped = report
        .gates
        .iter()
        .filter(|g| matches!(g.status, GateStatus::Skipped | GateStatus::NotApplicable))
        .count();

    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<testsuites tests=\"{total}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\">\n"
    ));
    xml.push_str(&format!(
        "  <testsuite name=\"aegis\" tests=\"{total}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\">\n"
    ));

    for gate in &report.gates {
        xml.push_str(&format_testcase(gate));
    }

    xml.push_str("  </testsuite>\n</testsuites>\n");
    xml
}

fn format_testcase(gate: &GateResult) -> String {
    let secs = (gate.evidence.duration_ms as f64) / 1000.0;
    let name = xml_escape(&gate.gate);
    let classname = xml_escape(&gate.rule_id);
    let msg = xml_escape(&gate.message);
    match gate.status {
        GateStatus::Pass | GateStatus::Warning => format!(
            "    <testcase classname=\"aegis.{classname}\" name=\"{name}\" time=\"{secs:.3}\" />\n"
        ),
        GateStatus::Skipped | GateStatus::NotApplicable => format!(
            "    <testcase classname=\"aegis.{classname}\" name=\"{name}\" time=\"{secs:.3}\">\n      <skipped message=\"{msg}\" />\n    </testcase>\n"
        ),
        GateStatus::Fail => format!(
            "    <testcase classname=\"aegis.{classname}\" name=\"{name}\" time=\"{secs:.3}\">\n      <failure message=\"{msg}\" type=\"{classname}\" />\n    </testcase>\n"
        ),
        GateStatus::Error => format!(
            "    <testcase classname=\"aegis.{classname}\" name=\"{name}\" time=\"{secs:.3}\">\n      <error message=\"{msg}\" type=\"{classname}\" />\n    </testcase>\n"
        ),
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
