//! Toolchain Gates: Format (`rustfmt`), Compile (`cargo check`), Lint (`clippy`), and Test (`cargo-nextest`).

use aegis_core::{GateEvidence, GateFinding, GateResult, GateStatus, ToolOutput, ToolRunner};
use serde::Deserialize;
use std::path::Path;

/// Runs `cargo fmt --all -- --check`.
#[must_use]
pub fn run_format_gate(workspace_root: &Path, runner: &ToolRunner) -> GateResult {
    let out = runner.run(workspace_root, "cargo", &["fmt", "--all", "--", "--check"]);
    if let Some(err_res) = check_tool_infra("format", "cargo fmt", &out) {
        return err_res;
    }
    if out.is_success() {
        GateResult {
            gate: "format".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "FORMAT_OK".to_string(),
            file: None,
            message: "Workspace formatting matches rustfmt rules".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: out.to_evidence(),
        }
    } else {
        GateResult {
            gate: "format".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "FORMAT_MISMATCH".to_string(),
            file: None,
            message: "One or more Rust files deviate from rustfmt formatting".to_string(),
            suggestion: Some("Run `cargo fmt --all`".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        }
    }
}

/// Runs `cargo check --workspace --all-targets --offline --message-format=json`.
#[must_use]
pub fn run_compile_gate(workspace_root: &Path, runner: &ToolRunner) -> GateResult {
    let locked = workspace_root.join("Cargo.lock").is_file();
    let mut args = vec![
        "check",
        "--workspace",
        "--all-targets",
        "--offline",
        "--message-format=json",
    ];
    if locked {
        args.push("--locked");
    }
    let out = runner.run(workspace_root, "cargo", &args);
    if let Some(err_res) = check_tool_infra("compile", "cargo check", &out) {
        return err_res;
    }
    let findings = parse_cargo_json_findings(&out.stdout);
    if out.is_success() {
        GateResult {
            gate: "compile".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "COMPILE_OK".to_string(),
            file: None,
            message: "Workspace compiled cleanly across all targets".to_string(),
            suggestion: None,
            findings,
            evidence: out.to_evidence(),
        }
    } else {
        let primary_rule = classify_primary_rule(&findings, "COMPILE_FAILED");
        let rep_file = findings.first().and_then(|f| f.file.clone());
        GateResult {
            gate: "compile".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: primary_rule,
            file: rep_file,
            message: format!(
                "Compilation failed with {} diagnostic(s)",
                findings.len().max(1)
            ),
            suggestion: Some("Fix compiler diagnostics and forbid/deny violations".to_string()),
            findings,
            evidence: out.to_evidence(),
        }
    }
}

/// Runs strict production lint profile (`--lib --bins`) and separate test lint profile (`--tests`).
#[must_use]
pub fn run_lint_gate(workspace_root: &Path, runner: &ToolRunner) -> GateResult {
    let locked = workspace_root.join("Cargo.lock").is_file();
    let mut prod_args = vec![
        "clippy",
        "--workspace",
        "--lib",
        "--bins",
        "--offline",
        "--message-format=json",
    ];
    if locked {
        prod_args.push("--locked");
    }
    prod_args.extend([
        "--",
        "-D",
        "warnings",
        "-D",
        "unsafe_code",
        "-D",
        "missing_docs",
        "-D",
        "clippy::unwrap_used",
        "-D",
        "clippy::expect_used",
        "-D",
        "clippy::panic",
    ]);
    let prod_out = runner.run(workspace_root, "cargo", &prod_args);
    if let Some(err_res) = check_tool_infra("lint", "cargo clippy (production)", &prod_out) {
        return err_res;
    }

    let mut test_args = vec![
        "clippy",
        "--workspace",
        "--tests",
        "--offline",
        "--message-format=json",
    ];
    if locked {
        test_args.push("--locked");
    }
    test_args.extend([
        "--",
        "-D",
        "warnings",
        "-A",
        "missing_docs",
        "-A",
        "clippy::unwrap_used",
        "-A",
        "clippy::expect_used",
        "-A",
        "clippy::panic",
    ]);
    let test_out = runner.run(workspace_root, "cargo", &test_args);
    if let Some(err_res) = check_tool_infra("lint", "cargo clippy (tests)", &test_out) {
        return err_res;
    }

    let mut findings = parse_cargo_json_findings(&prod_out.stdout);
    findings.extend(parse_cargo_json_findings(&test_out.stdout));

    if prod_out.is_success() && test_out.is_success() {
        GateResult {
            gate: "lint".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "LINT_OK".to_string(),
            file: None,
            message: "Clippy strict production and test profiles passed".to_string(),
            suggestion: None,
            findings,
            evidence: GateEvidence::combine(prod_out.to_evidence(), vec![test_out.to_evidence()]),
        }
    } else {
        let primary_rule = classify_primary_rule(&findings, "LINT_FAILED");
        let rep_file = findings.first().and_then(|f| f.file.clone());
        let (primary, extra) = if !prod_out.is_success() {
            (prod_out.to_evidence(), vec![test_out.to_evidence()])
        } else {
            (test_out.to_evidence(), vec![prod_out.to_evidence()])
        };
        GateResult {
            gate: "lint".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: primary_rule,
            file: rep_file,
            message: format!(
                "Clippy lint check failed ({} finding(s))",
                findings.len().max(1)
            ),
            suggestion: Some("Resolve denied clippy/rustc lints".to_string()),
            findings,
            evidence: GateEvidence::combine(primary, extra),
        }
    }
}

/// Runs `cargo-nextest nextest run --workspace --offline --no-tests=fail`.
#[must_use]
pub fn run_test_gate(workspace_root: &Path, runner: &ToolRunner) -> GateResult {
    run_test_gate_with_cases(workspace_root, runner, &mut Vec::new())
}

pub(crate) fn run_test_gate_with_cases(
    workspace_root: &Path,
    runner: &ToolRunner,
    passed: &mut Vec<String>,
) -> GateResult {
    let locked = workspace_root.join("Cargo.lock").is_file();
    let mut args = vec![
        "nextest",
        "run",
        "--workspace",
        "--offline",
        "--no-tests=fail",
        "--status-level",
        "pass",
        "--color",
        "never",
    ];
    if locked {
        args.push("--locked");
    }
    let out = runner.run(workspace_root, "cargo-nextest", &args);
    if let Some(err_res) = check_tool_infra("test", "cargo-nextest", &out) {
        return err_res;
    }
    if out.is_success() {
        for line in out.stderr.lines().chain(out.stdout.lines()) {
            if let Some(case) = line
                .trim()
                .strip_prefix("PASS [")
                .and_then(|s| s.split_once(") "))
                .and_then(|(_, s)| s.split_whitespace().last())
            {
                passed.push(case.to_string());
            }
        }
        GateResult {
            gate: "test".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "TESTS_PASSED".to_string(),
            file: None,
            message: "All nextest test cases passed".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: out.to_evidence(),
        }
    } else {
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        let lower = combined.to_ascii_lowercase();
        let zero_tests = lower.contains("no tests to run");
        let mut findings = Vec::new();
        for line in combined.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("FAIL [") {
                findings.push(GateFinding {
                    rule_id: "TEST_CASE_FAILED".to_string(),
                    file: None,
                    line: None,
                    message: trimmed.to_string(),
                    suggestion: Some("Inspect failing test output and fix regressions".to_string()),
                });
            }
        }
        let rule_id = if zero_tests {
            "NO_TESTS_EXECUTED".to_string()
        } else {
            "TEST_FAILURE".to_string()
        };
        let message = if zero_tests {
            "Zero tests were executed (`--no-tests=fail` enforced fail-closed policy)".to_string()
        } else {
            format!(
                "Test execution failed in cargo-nextest ({} failing case(s))",
                findings.len().max(1)
            )
        };
        GateResult {
            gate: "test".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id,
            file: None,
            message,
            suggestion: Some(if zero_tests {
                "Ensure at least one active test compiles and executes".to_string()
            } else {
                "Inspect failing test output and fix regressions".to_string()
            }),
            findings,
            evidence: out.to_evidence(),
        }
    }
}

fn check_tool_infra(gate_name: &str, tool_label: &str, out: &ToolOutput) -> Option<GateResult> {
    if out.not_found
        || out.stderr.contains("no such command")
        || out.stderr.contains("is not installed")
    {
        return Some(GateResult {
            gate: gate_name.to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_MISSING".to_string(),
            file: None,
            message: format!("Required tool `{tool_label}` is missing from PATH"),
            suggestion: Some(format!("Install `{tool_label}` and ensure it is on PATH")),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        });
    }
    if out.crashed {
        return Some(GateResult {
            gate: gate_name.to_string(),
            status: GateStatus::Error,
            required: true,
            rule_id: "TOOL_EXECUTION_ERROR".to_string(),
            file: None,
            message: format!(
                "Tool `{tool_label}` terminated abnormally (exit {:?})",
                out.exit_code
            ),
            suggestion: Some("Inspect stderr_excerpt for crash or ICE diagnostics".to_string()),
            findings: Vec::new(),
            evidence: out.to_evidence(),
        });
    }
    None
}

#[derive(Deserialize)]
struct CargoMessageWrapper {
    reason: String,
    message: Option<CompilerMessage>,
}

#[derive(Deserialize)]
struct CompilerMessage {
    level: String,
    message: String,
    code: Option<CompilerCode>,
    #[serde(default)]
    spans: Vec<CompilerSpan>,
}

#[derive(Deserialize)]
struct CompilerCode {
    code: String,
}

#[derive(Deserialize)]
struct CompilerSpan {
    file_name: String,
    line_start: u32,
    is_primary: bool,
}

fn parse_cargo_json_findings(stdout: &str) -> Vec<GateFinding> {
    let mut findings = Vec::new();
    for line in stdout.lines() {
        let Ok(wrapper) = serde_json::from_str::<CargoMessageWrapper>(line) else {
            continue;
        };
        if wrapper.reason != "compiler-message" {
            continue;
        }
        let Some(msg) = wrapper.message else {
            continue;
        };
        if msg.level != "error" && msg.level != "warning" {
            continue;
        }
        if msg.message.starts_with("aborting due to") || msg.message.ends_with("warnings emitted") {
            continue;
        }
        let code_str = msg.code.as_ref().map(|c| c.code.as_str()).unwrap_or("");
        let rule_id = map_compiler_rule(code_str, &msg.message);
        let primary_span = msg
            .spans
            .iter()
            .find(|s| s.is_primary)
            .or_else(|| msg.spans.first());

        findings.push(GateFinding {
            rule_id,
            file: primary_span.map(|s| s.file_name.clone()),
            line: primary_span.map(|s| s.line_start),
            message: msg.message,
            suggestion: None,
        });
    }
    findings
}

fn map_compiler_rule(code: &str, message: &str) -> String {
    let lower_code = code.to_ascii_lowercase();
    let lower_msg = message.to_ascii_lowercase();
    if lower_code.contains("unsafe_code") || lower_msg.contains("unsafe_code") {
        "UNSAFE_FORBIDDEN".to_string()
    } else if lower_code.contains("missing_docs") || lower_msg.contains("missing documentation") {
        "MISSING_DOCS".to_string()
    } else if lower_code.contains("unwrap_used")
        || lower_code.contains("expect_used")
        || lower_code.contains("clippy::panic")
        || lower_code.contains("clippy::todo")
        || lower_code.contains("clippy::unimplemented")
        || lower_code.contains("clippy::dbg_macro")
    {
        "LINT_CLIPPY_DENIED".to_string()
    } else if !code.is_empty() {
        code.to_string()
    } else {
        "COMPILER_ERROR".to_string()
    }
}

fn classify_primary_rule(findings: &[GateFinding], default_rule: &str) -> String {
    for candidate in ["UNSAFE_FORBIDDEN", "MISSING_DOCS", "LINT_CLIPPY_DENIED"] {
        if findings.iter().any(|f| f.rule_id == candidate) {
            return candidate.to_string();
        }
    }
    findings
        .first()
        .map_or_else(|| default_rule.to_string(), |f| f.rule_id.clone())
}
