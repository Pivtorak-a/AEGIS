//! OPA/Rego external policy engine integration (`opa eval --format json`).

use crate::{OpaSection, PolicyError};
use aegis_core::{GateEvidence, GateFinding, GateResult, GateStatus, ToolRunner};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Outcome returned from evaluating configured `.rego` files via `opa eval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaDecision {
    /// Whether the Rego policy allowed the evaluated input.
    pub allow: bool,
    /// Optional human-readable violation strings emitted by Rego rules.
    #[serde(default)]
    pub violations: Vec<String>,
}

/// Evaluates all `.rego` policies configured under `[opa]` against `input_json`.
pub fn evaluate_opa_policies(
    workspace_root: &Path,
    runner: &ToolRunner,
    opa: &OpaSection,
    input_json: &serde_json::Value,
) -> Result<GateResult, PolicyError> {
    if opa.policy_paths.is_empty() {
        return Ok(GateResult {
            gate: "opa_policy".to_string(),
            status: GateStatus::NotApplicable,
            required: false,
            rule_id: "OPA_NO_POLICIES".to_string(),
            file: None,
            message: "No Rego policy paths configured".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: GateEvidence::internal("opa_policy_check", 0),
        });
    }

    let tmp_dir =
        aegis_core::GitInspector::new(workspace_root).safe_join_within_root(".aegis/tmp")?;
    fs::create_dir_all(&tmp_dir).map_err(|source| PolicyError::Io {
        path: tmp_dir.clone(),
        source,
    })?;
    let input_path = tmp_dir
        .canonicalize()
        .map_err(|source| PolicyError::Io {
            path: tmp_dir.clone(),
            source,
        })?
        .join(format!("opa-{}.json", aegis_core::generate_run_id()));
    let serialized = serde_json::to_vec_pretty(input_json)?;
    fs::File::create_new(&input_path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, &serialized))
        .map_err(|source| PolicyError::Io {
            path: input_path.clone(),
            source,
        })?;

    let input_str = input_path.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec!["eval", "--format", "json", "-i", &input_str];
    for p in &opa.policy_paths {
        args.push("-d");
        args.push(p.as_str());
    }
    args.push(&opa.query);

    let out = runner.run(workspace_root, "opa", &args);
    let _ = fs::remove_file(&input_path);

    if out.not_found {
        return Ok(GateResult {
            gate: "opa_policy".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_MISSING".to_string(),
            file: None,
            message: "OPA binary (`opa`) not found in PATH while [opa] policies are configured"
                .to_string(),
            suggestion: Some("Install OPA CLI into PATH".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        });
    }
    if out.crashed || !out.is_success() {
        return Ok(GateResult {
            gate: "opa_policy".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "OPA_EXECUTION_ERROR".to_string(),
            file: None,
            message: "OPA evaluation failed or returned non-zero status".to_string(),
            suggestion: Some("Check Rego syntax and query path in aegis.toml".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        });
    }

    let parsed: serde_json::Value = serde_json::from_str(&out.stdout)?;
    let value = parsed
        .get("result")
        .and_then(|r| r.get(0))
        .and_then(|e| e.get("expressions"))
        .and_then(|ex| ex.get(0))
        .and_then(|v| v.get("value"))
        .ok_or_else(|| {
            PolicyError::InvalidRule("OPA eval JSON missing result[0].expressions[0].value".into())
        })?;

    let decision = if let Some(b) = value.as_bool() {
        OpaDecision {
            allow: b,
            violations: Vec::new(),
        }
    } else {
        serde_json::from_value::<OpaDecision>(value.clone())?
    };

    if decision.allow {
        Ok(GateResult {
            gate: "opa_policy".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "OPA_POLICY_PASS".to_string(),
            file: None,
            message: format!(
                "Evaluated {} Rego policy file(s) successfully",
                opa.policy_paths.len()
            ),
            suggestion: None,
            findings: Vec::new(),
            evidence: out.to_evidence(),
        })
    } else {
        let findings = decision
            .violations
            .iter()
            .map(|msg| GateFinding {
                rule_id: "OPA_POLICY_VIOLATION".to_string(),
                file: opa.policy_paths.first().cloned(),
                line: None,
                message: msg.clone(),
                suggestion: None,
            })
            .collect();
        Ok(GateResult {
            gate: "opa_policy".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "OPA_POLICY_VIOLATION".to_string(),
            file: opa.policy_paths.first().cloned(),
            message: format!(
                "OPA policy denied validation ({} violation(s))",
                decision.violations.len().max(1)
            ),
            suggestion: Some("Resolve reported OPA Rego policy violations".to_string()),
            findings,
            evidence: out.to_evidence(),
        })
    }
}
