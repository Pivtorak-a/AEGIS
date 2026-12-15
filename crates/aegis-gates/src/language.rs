//! Language Policy Gate: rejects files belonging to unapproved languages.

use crate::GateError;
use aegis_core::{GateEvidence, GateFinding, GateResult, GateStatus, GitInspector};
use aegis_policy::AegisConfig;
use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

/// Evaluates all non-ignored workspace files against `[language_policy.allowed]`.
pub fn run_language_policy_gate(
    inspector: &GitInspector,
    config: &AegisConfig,
) -> Result<GateResult, GateError> {
    let start = Instant::now();
    let files = inspector.list_workspace_files()?;

    let mut allowed_exts: HashSet<String> = HashSet::new();
    let mut allowed_names: HashSet<String> = HashSet::new();

    for entry in &config.language_policy.allowed {
        for ext in &entry.extensions {
            allowed_exts.insert(ext.trim_start_matches('.').to_ascii_lowercase());
        }
        for name in &entry.filenames {
            allowed_names.insert(name.clone());
        }
    }

    let mut findings = Vec::new();
    for rel in &files {
        if is_internal_aegis_artifact(rel) {
            continue;
        }
        let path = Path::new(rel);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if allowed_names.contains(file_name) {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase());
        let allowed = ext.as_deref().is_some_and(|e| allowed_exts.contains(e));
        if !allowed {
            let ext_desc = ext.unwrap_or_else(|| "<no extension>".to_string());
            findings.push(GateFinding {
                rule_id: "LANG_FORBIDDEN".to_string(),
                file: Some(rel.clone()),
                line: None,
                message: format!(
                    "File `{rel}` (extension/type `{ext_desc}`) is not in [language_policy.allowed]"
                ),
                suggestion: Some(
                    "Remove the file or add an explicit language entry with justification in aegis.toml"
                        .to_string(),
                ),
            });
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!("internal:language_policy ({} files scanned)", files.len()),
        duration_ms,
    );

    if findings.is_empty() {
        Ok(GateResult {
            gate: "language_policy".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "LANG_ALLOWED".to_string(),
            file: None,
            message: format!(
                "All {} workspace files comply with language policy",
                files.len()
            ),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let rep_file = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "language_policy".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "LANG_FORBIDDEN".to_string(),
            file: rep_file,
            message: format!("Found {count} file(s) violating language policy"),
            suggestion: Some(
                "Remove disallowed files or declare them with justification in aegis.toml"
                    .to_string(),
            ),
            findings,
            evidence,
        })
    }
}

fn is_internal_aegis_artifact(rel: &str) -> bool {
    rel == ".aegis/bootstrap/aegis-bootstrap"
        || rel == ".aegis/bootstrap/aegis-bootstrap.sha256"
        || rel == "Cargo.lock"
}
