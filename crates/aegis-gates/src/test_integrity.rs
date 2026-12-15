//! Test Integrity Gate: AST-level verification against deleted, ignored, or mutated baseline tests.

use crate::GateError;
use aegis_core::{GateEvidence, GateFinding, GateResult, GateStatus, GitInspector, ToolRunner};
use aegis_policy::AegisConfig;
use quote::ToTokens;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;
use syn::visit::{self, Visit};
use syn::{Attribute, File, ItemFn, ItemMod, Macro};

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestSignature {
    ignored: bool,
    should_panic: Option<String>,
    assertions: Vec<String>,
    cfg_attrs: Vec<String>,
}

/// Compares Rust test ASTs between `base_rev` and current workspace to detect tampering.
pub fn run_test_integrity_gate(
    inspector: &GitInspector,
    config: &AegisConfig,
    base_rev: &str,
) -> Result<GateResult, GateError> {
    let runner = ToolRunner::new(true);
    run_test_integrity_gate_with_runner(inspector, config, base_rev, &runner, false)
}

/// Compares Rust test ASTs (including `#[cfg]` & renames) and optionally verifies active runnable
/// test count via `cargo-nextest nextest list`.
pub fn run_test_integrity_gate_with_runner(
    inspector: &GitInspector,
    _config: &AegisConfig,
    base_rev: &str,
    runner: &ToolRunner,
    check_runnable: bool,
) -> Result<GateResult, GateError> {
    let start = Instant::now();

    let base_config = inspector
        .file_at_rev(base_rev, "aegis.toml")?
        .and_then(|raw| toml::from_str::<AegisConfig>(&raw).ok());
    let changed = inspector.changed_files_since(Some(base_rev))?;
    let mut findings = Vec::new();

    for entry in &changed {
        let base_rel = entry.old_path.as_deref().unwrap_or(&entry.path);
        if !base_rel.ends_with(".rs") && !entry.path.ends_with(".rs") {
            continue;
        }
        let Some(base_src) = inspector.file_at_rev(base_rev, base_rel)? else {
            continue;
        };
        let Ok(base_ast) = syn::parse_file(&base_src) else {
            continue;
        };
        let base_tests = collect_tests(&base_ast);
        if base_tests.is_empty() {
            continue;
        }

        // Check if file was deleted completely or renamed away from `.rs`
        let cur_full = inspector.safe_join_within_root(&entry.path)?;
        if !entry.path.ends_with(".rs") || !cur_full.is_file() {
            for name in base_tests.keys() {
                findings.push(GateFinding {
                    rule_id: "TEST_DELETED".to_string(),
                    file: Some(base_rel.to_string()),
                    line: None,
                    message: format!(
                        "Test file `{base_rel}` containing `{name}` was deleted or renamed to `{}`",
                        entry.path
                    ),
                    suggestion: Some("Restore baseline test file".to_string()),
                });
            }
            continue;
        }

        let cur_src = fs::read_to_string(&cur_full)?;
        let Ok(cur_ast) = syn::parse_file(&cur_src) else {
            // Syntax errors are handled deterministically by CompileGate; avoid masking them here.
            continue;
        };
        let cur_tests = collect_tests(&cur_ast);

        // Allow assertion edits only if the test file has explicit SHA-256 human approval
        let file_sha = aegis_core::compute_sha256_bytes(cur_src.as_bytes());
        let explicitly_approved = base_config
            .as_ref()
            .into_iter()
            .flat_map(|cfg| cfg.protected_files.approvals.iter())
            .any(|a| a.path == entry.path && a.approved_sha256.eq_ignore_ascii_case(&file_sha));

        for (test_name, base_sig) in &base_tests {
            match cur_tests.get(test_name) {
                None => findings.push(GateFinding {
                    rule_id: "TEST_DELETED".to_string(),
                    file: Some(entry.path.clone()),
                    line: None,
                    message: format!(
                        "Baseline test `{test_name}` in `{}` was removed relative to `{base_rev}`",
                        entry.path
                    ),
                    suggestion: Some("Restore the deleted test function".to_string()),
                }),
                Some(cur_sig) => {
                    if !base_sig.ignored && cur_sig.ignored {
                        findings.push(GateFinding {
                            rule_id: "TEST_IGNORED".to_string(),
                            file: Some(entry.path.clone()),
                            line: None,
                            message: format!(
                                "Test `{test_name}` in `{}` gained `#[ignore]` relative to `{base_rev}`",
                                entry.path
                            ),
                            suggestion: Some("Remove `#[ignore]` and fix the underlying behavior".to_string()),
                        });
                    }
                    if !explicitly_approved && base_sig.cfg_attrs != cur_sig.cfg_attrs {
                        findings.push(GateFinding {
                            rule_id: "TEST_CFG_DISABLED".to_string(),
                            file: Some(entry.path.clone()),
                            line: None,
                            message: format!(
                                "Conditional compilation attributes `#[cfg(...)]` on `{test_name}` (`{}`) changed from {:?} to {:?}",
                                entry.path, base_sig.cfg_attrs, cur_sig.cfg_attrs
                            ),
                            suggestion: Some("Restore baseline `#[cfg(...)]` attributes or approve test modification".to_string()),
                        });
                    }
                    if !explicitly_approved
                        && (base_sig.assertions != cur_sig.assertions
                            || base_sig.should_panic != cur_sig.should_panic)
                    {
                        findings.push(GateFinding {
                            rule_id: "TEST_ASSERTION_MUTATED".to_string(),
                            file: Some(entry.path.clone()),
                            line: None,
                            message: format!(
                                "Expected assertions or panic condition in baseline test `{test_name}` (`{}`) were modified",
                                entry.path
                            ),
                            suggestion: Some(
                                "Restore baseline assertions or record explicit human approval for the updated test"
                                    .to_string(),
                            ),
                        });
                    }
                }
            }
        }
    }

    let mut active_test_summary = String::new();
    if check_runnable {
        match count_active_nextest_tests(inspector.root(), runner) {
            Ok(0) => {
                findings.push(GateFinding {
                    rule_id: "NO_EXECUTABLE_TESTS".to_string(),
                    file: None,
                    line: None,
                    message:
                        "Workspace reports 0 active non-ignored test cases in `cargo-nextest list`"
                            .to_string(),
                    suggestion: Some(
                        "Add at least one active non-ignored unit or integration test".to_string(),
                    ),
                });
            }
            Ok(n) => {
                active_test_summary = format!(", active_tests={n}");
            }
            Err(err_gate) => return Ok(*err_gate),
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!("internal:test_integrity (base={base_rev}{active_test_summary})"),
        duration_ms,
    );

    if findings.is_empty() {
        Ok(GateResult {
            gate: "test_integrity".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "TEST_INTEGRITY_OK".to_string(),
            file: None,
            message: "No baseline tests deleted, ignored, or assertion-mutated".to_string(),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let primary_rule = findings.first().map_or_else(
            || "TEST_INTEGRITY_FAILED".to_string(),
            |f| f.rule_id.clone(),
        );
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "test_integrity".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: primary_rule,
            file: rep,
            message: format!("Detected {count} test integrity violation(s)"),
            suggestion: Some(
                "Restore baseline tests without #[ignore] or altered expectations".to_string(),
            ),
            findings,
            evidence,
        })
    }
}

fn collect_tests(file: &File) -> BTreeMap<String, TestSignature> {
    let mut visitor = TestCollector {
        mod_stack: Vec::new(),
        cfg_stack: Vec::new(),
        tests: BTreeMap::new(),
    };
    visitor.visit_file(file);
    visitor.tests
}

struct TestCollector {
    mod_stack: Vec<String>,
    cfg_stack: Vec<Vec<String>>,
    tests: BTreeMap<String, TestSignature>,
}

impl<'ast> Visit<'ast> for TestCollector {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.mod_stack.push(node.ident.to_string());
        self.cfg_stack.push(extract_cfg_attrs(&node.attrs));
        visit::visit_item_mod(self, node);
        self.cfg_stack.pop();
        self.mod_stack.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if has_test_attr(&node.attrs) {
            let mut full_name = self.mod_stack.clone();
            full_name.push(node.sig.ident.to_string());
            let key = full_name.join("::");

            let mut cfg_attrs: Vec<String> = self
                .cfg_stack
                .iter()
                .flat_map(|v| v.iter().cloned())
                .collect();
            cfg_attrs.extend(extract_cfg_attrs(&node.attrs));

            let mut assert_visitor = AssertionCollector {
                assertions: Vec::new(),
            };
            assert_visitor.visit_block(&node.block);

            self.tests.insert(
                key,
                TestSignature {
                    ignored: has_ignore_attr(&node.attrs),
                    should_panic: extract_should_panic(&node.attrs),
                    assertions: assert_visitor.assertions,
                    cfg_attrs,
                },
            );
        }
        visit::visit_item_fn(self, node);
    }
}

#[derive(Deserialize)]
struct NextestListReport {
    #[serde(default, rename = "rust-suites")]
    rust_suites: BTreeMap<String, NextestSuite>,
}

#[derive(Deserialize)]
struct NextestSuite {
    #[serde(default)]
    testcases: BTreeMap<String, NextestTestcase>,
}

#[derive(Deserialize)]
struct NextestTestcase {
    #[serde(default)]
    ignored: bool,
    #[serde(rename = "filter-match")]
    filter_match: Option<NextestFilterMatch>,
}

#[derive(Deserialize)]
struct NextestFilterMatch {
    status: String,
}

fn count_active_nextest_tests(
    workspace_root: &std::path::Path,
    runner: &ToolRunner,
) -> Result<usize, Box<GateResult>> {
    let locked = workspace_root.join("Cargo.lock").is_file();
    let mut args = vec![
        "nextest",
        "list",
        "--workspace",
        "--offline",
        "--message-format",
        "json",
    ];
    if locked {
        args.push("--locked");
    }
    let out = runner.run(workspace_root, "cargo-nextest", &args);
    if out.not_found
        || out.stderr.contains("no such command")
        || out.stderr.contains("is not installed")
    {
        return Err(Box::new(GateResult {
            gate: "test_integrity".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_MISSING".to_string(),
            file: None,
            message: "Required tool `cargo-nextest` missing during active test verification"
                .to_string(),
            suggestion: Some("Install cargo-nextest".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        }));
    }
    if out.crashed || !out.is_success() {
        return Err(Box::new(GateResult {
            gate: "test_integrity".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_EXECUTION_ERROR".to_string(),
            file: None,
            message: format!(
                "cargo-nextest list failed (exit {:?}): {}",
                out.exit_code, out.stderr
            ),
            suggestion: Some("Inspect cargo-nextest list diagnostics".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        }));
    }
    let parsed: NextestListReport = serde_json::from_str(&out.stdout).map_err(|e| {
        Box::new(GateResult {
            gate: "test_integrity".to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_EXECUTION_ERROR".to_string(),
            file: None,
            message: format!("Failed parsing `cargo-nextest list --message-format json`: {e}"),
            suggestion: Some("Verify cargo-nextest version compatibility".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        })
    })?;

    let mut active = 0usize;
    for suite in parsed.rust_suites.values() {
        for tc in suite.testcases.values() {
            let matches_filter = tc
                .filter_match
                .as_ref()
                .is_none_or(|m| m.status == "matches");
            if !tc.ignored && matches_filter {
                active += 1;
            }
        }
    }
    Ok(active)
}

struct AssertionCollector {
    assertions: Vec<String>,
}

impl<'ast> Visit<'ast> for AssertionCollector {
    fn visit_macro(&mut self, node: &'ast Macro) {
        if let Some(ident) = node.path.segments.last().map(|s| s.ident.to_string()) {
            if matches!(
                ident.as_str(),
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
                    | "matches"
            ) {
                let norm = format!("{ident}!({})", node.tokens.to_token_stream());
                self.assertions.push(norm);
            }
        }
        visit::visit_macro(self, node);
    }
}

fn has_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let segs: Vec<String> = attr
            .path()
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        matches!(segs.last().map(String::as_str), Some("test" | "rstest"))
    })
}

fn has_ignore_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| attr.path().is_ident("ignore"))
}

fn extract_should_panic(attrs: &[Attribute]) -> Option<String> {
    attrs
        .iter()
        .find(|attr| attr.path().is_ident("should_panic"))
        .map(|attr| attr.to_token_stream().to_string())
}

fn extract_cfg_attrs(attrs: &[Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr"))
        .map(|attr| attr.to_token_stream().to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_nested_module_tests_and_assertions() {
        let src = r#"
            #[cfg(test)]
            mod tests {
                #[test]
                fn adds() {
                    assert_eq!(1 + 1, 2);
                }
            }
        "#;
        let parsed = syn::parse_file(src).unwrap();
        let collected = collect_tests(&parsed);
        assert!(collected.contains_key("tests::adds"));
        assert_eq!(collected["tests::adds"].assertions.len(), 1);
    }
}
