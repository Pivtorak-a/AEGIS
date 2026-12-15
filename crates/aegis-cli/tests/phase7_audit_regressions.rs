//! Independent Codex Audit Regression Suite (Phase 7: F01-F29).
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_agent::{McpServer, McpServerConfig};
use aegis_codeintel::{load_project_map, EdgeConfidence};
use aegis_core::report::exit_codes;
use aegis_core::{
    GitInspector, OverallStatus, ReportEffectiveStatus, ToolRunner, ValidationReport,
};
use aegis_dashboard::DashboardSnapshot;
use aegis_gates::build_workspace_code_snapshot;
use aegis_governance::is_ratchetable_gate;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct AuditFixtureRepo {
    dir: PathBuf,
}

impl AuditFixtureRepo {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("aegis-p7-{name}-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("tests")).unwrap();
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn init_git(&self) {
        self.git(&["init", "-b", "main"]);
        self.git(&["config", "user.name", "Audit Regression"]);
        self.git(&["config", "user.email", "audit@localhost"]);
    }

    fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
        self.git(&["rev-parse", "HEAD"]).trim().to_string()
    }

    fn setup_basic_basket(&self) -> String {
        self.write(
            "Cargo.toml",
            "[package]\nname = \"basket\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        self.write(
            ".gitignore",
            "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\n",
        );
        self.write(
            "src/lib.rs",
            "//! Demo crate.\n/// Returns fixed value.\npub fn total() -> u32 {\n    7\n}\n",
        );
        self.write(
            "tests/basket.rs",
            "//! Smoke test.\n#[test]\nfn works() {\n    assert_eq!(basket::total(), 7);\n}\n",
        );
        self.generate_lockfile();
        self.init_git();
        let init_out = self.run_aegis(&["init", "--workspace", self.dir.to_str().unwrap()]);
        assert_eq!(init_out.status.code(), Some(exit_codes::PASS));
        self.commit("baseline")
    }

    fn generate_lockfile(&self) {
        let out = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cargo generate-lockfile failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn run_aegis(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_aegis"))
            .args(args)
            .output()
            .unwrap()
    }

    fn validate_json(&self, extra_args: &[&str]) -> (i32, ValidationReport) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aegis"));
        cmd.args(["validate", "--workspace"]).arg(&self.dir);
        cmd.args(extra_args);
        cmd.arg("--json");
        let out = cmd.output().unwrap();
        let code = out.status.code().unwrap_or(-1);
        let report: ValidationReport = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid ValidationReport JSON (code={code}): {e}\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (code, report)
    }
}

impl Drop for AuditFixtureRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn reg_p7_00_baseline_audit_fixture_bootstraps_cleanly() {
    let repo = AuditFixtureRepo::new("p7-00-smoke");
    let _head = repo.setup_basic_basket();
    let (code, rep) = repo.validate_json(&["--strict-clean"]);
    assert_eq!(code, exit_codes::PASS, "report={rep:?}");
    let _unused: &Path = repo.dir.as_path();
}

fn find_gate<'a>(report: &'a ValidationReport, name: &str) -> &'a aegis_core::GateResult {
    report
        .gates
        .iter()
        .find(|g| g.gate == name)
        .unwrap_or_else(|| panic!("gate `{name}` missing from report"))
}

#[test]
fn reg_f01_unapproved_build_rs_blocked_before_host_compile_execution() {
    let repo = AuditFixtureRepo::new("f01-build-rs-preflight");
    let base = repo.setup_basic_basket();

    let marker = repo.dir.join("pwned.marker");
    repo.write(
        "build.rs",
        &format!(
            "fn main() {{\n    std::fs::write({:?}, b\"owned\").unwrap();\n}}\n",
            marker
        ),
    );

    let (code, rep) = repo.validate_json(&["--base-commit", &base]);
    assert_eq!(code, exit_codes::FAIL, "report={rep:?}");
    let sec = find_gate(&rep, "security");
    assert_eq!(sec.status, aegis_core::GateStatus::Fail);
    assert_eq!(sec.rule_id, "SEC_UNTRUSTED_BUILD_SCRIPT");
    for gated in ["compile", "lint", "test"] {
        let g = find_gate(&rep, gated);
        assert_eq!(g.status, aegis_core::GateStatus::Skipped);
        assert_eq!(g.rule_id, "BLOCKED_BY_SECURITY_PREFLIGHT");
    }
    assert!(
        !marker.exists(),
        "unapproved build.rs executed arbitrary host code before security preflight blocked it!"
    );

    // Also test --require-sandbox failing closed when AEGIS_IN_SANDBOX is absent
    let _ = fs::remove_file(repo.dir.join("build.rs"));
    let (code_sb, rep_sb) = repo.validate_json(&["--strict-clean", "--require-sandbox"]);
    assert_eq!(code_sb, exit_codes::FAIL, "report={rep_sb:?}");
    assert_eq!(
        find_gate(&rep_sb, "security").rule_id,
        "SEC_SANDBOX_REQUIRED"
    );
    assert_eq!(
        find_gate(&rep_sb, "compile").rule_id,
        "BLOCKED_BY_SECURITY_PREFLIGHT"
    );
}

#[test]
fn reg_f02_require_base_and_bootstrap_ancestry_checks() {
    let repo = AuditFixtureRepo::new("f02-require-base");
    let c1 = repo.setup_basic_basket();

    repo.write(
        "src/lib.rs",
        "//! Demo crate.\n/// Returns fixed value.\npub fn total() -> u32 {\n    7\n}\n\n/// Returns secondary value.\npub fn extra() -> u32 {\n    2\n}\n",
    );
    repo.write(
        "tests/basket.rs",
        "//! Smoke test.\n#[test]\nfn works() {\n    assert_eq!(basket::total(), 7);\n}\n\n#[test]\nfn extra_works() {\n    assert_eq!(basket::extra(), 2);\n}\n",
    );
    let c2 = repo.commit("c2");

    // 1. Omitted base under --require-base -> ERROR (exit 2)
    let out_missing = repo.run_aegis(&[
        "validate",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--require-base",
        "--json",
    ]);
    assert_eq!(out_missing.status.code(), Some(exit_codes::ERROR));
    assert!(String::from_utf8_lossy(&out_missing.stdout).contains("BASE_COMMIT_REQUIRED"));

    // 2. --base-commit HEAD under --require-base -> ERROR (self-comparison blocked)
    let out_head = repo.run_aegis(&[
        "validate",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--require-base",
        "--base-commit",
        &c2,
        "--json",
    ]);
    assert_eq!(out_head.status.code(), Some(exit_codes::ERROR));
    assert!(String::from_utf8_lossy(&out_head.stdout).contains("INVALID_BASE_COMMIT"));

    // 3. Non-ancestor branch commit -> ERROR
    repo.git(&["checkout", "-q", "--orphan", "divergent"]);
    repo.write("orphan.txt", "unrelated history\n");
    let orphan_sha = repo.commit("orphan");
    repo.git(&["checkout", "-q", "main"]);
    let out_div = repo.run_aegis(&[
        "validate",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--require-base",
        "--base-commit",
        &orphan_sha,
        "--json",
    ]);
    assert_eq!(out_div.status.code(), Some(exit_codes::ERROR));

    // 4. Valid ancestor commit c1 -> PASS
    let (code_ok, rep_ok) =
        repo.validate_json(&["--strict-clean", "--require-base", "--base-commit", &c1]);
    assert_eq!(code_ok, exit_codes::PASS, "rep={rep_ok:?}");

    // 5. Bootstrap ancestry + expected SHA-256 checks
    let frz = repo.run_aegis(&[
        "bootstrap",
        "freeze",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--phase",
        "p7-test",
    ]);
    assert_eq!(frz.status.code(), Some(exit_codes::PASS));
    let ver_same = repo.run_aegis(&[
        "bootstrap",
        "verify",
        "--workspace",
        repo.dir.to_str().unwrap(),
    ]);
    assert_eq!(ver_same.status.code(), Some(exit_codes::FAIL));

    repo.commit("freeze artifacts");
    let ver_ok = repo.run_aegis(&[
        "bootstrap",
        "verify",
        "--workspace",
        repo.dir.to_str().unwrap(),
    ]);
    assert_eq!(ver_ok.status.code(), Some(exit_codes::PASS));

    let ver_bad_sha = repo.run_aegis(&[
        "bootstrap",
        "verify",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--expected-sha256",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ]);
    assert_eq!(
        ver_bad_sha.status.code(),
        Some(exit_codes::STALE_OR_TAMPERED)
    );

    let manifest_path = repo.dir.join(".aegis/bootstrap/manifest.json");
    let mut manifest_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest_val["source_commit"] = serde_json::json!(orphan_sha);
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_val).unwrap(),
    )
    .unwrap();
    let ver_non_anc = repo.run_aegis(&[
        "bootstrap",
        "verify",
        "--workspace",
        repo.dir.to_str().unwrap(),
    ]);
    assert_eq!(ver_non_anc.status.code(), Some(exit_codes::FAIL));
}

#[test]
fn reg_f03_f05_zero_tests_rename_and_cfg_disabled_tests_fail() {
    let repo = AuditFixtureRepo::new("f03-f05-tests");
    let base = repo.setup_basic_basket();

    // Case A: Rename test file away from `.rs` -> 0 executed tests + TEST_DELETED
    repo.git(&["mv", "tests/basket.rs", "tests/basket.txt"]);
    let (code_a, rep_a) = repo.validate_json(&["--base-commit", &base]);
    assert_eq!(code_a, exit_codes::FAIL);
    assert_eq!(
        find_gate(&rep_a, "test").status,
        aegis_core::GateStatus::Fail
    );
    assert_eq!(find_gate(&rep_a, "test").rule_id, "NO_TESTS_EXECUTED");
    assert_eq!(
        find_gate(&rep_a, "test_integrity").status,
        aegis_core::GateStatus::Fail
    );
    assert_eq!(find_gate(&rep_a, "test_integrity").rule_id, "TEST_DELETED");

    // Case B: Restore file path, disable test with `#[cfg(any())]`
    repo.git(&["mv", "tests/basket.txt", "tests/basket.rs"]);
    repo.write(
        "tests/basket.rs",
        "//! Disabled smoke test.\n#[cfg(any())]\n#[test]\nfn works() {\n    assert_eq!(basket::total(), 7);\n}\n",
    );
    let (code_b, rep_b) = repo.validate_json(&["--base-commit", &base]);
    assert_eq!(code_b, exit_codes::FAIL);
    assert_eq!(find_gate(&rep_b, "test").rule_id, "NO_TESTS_EXECUTED");
    let ti_b = find_gate(&rep_b, "test_integrity");
    assert_eq!(ti_b.status, aegis_core::GateStatus::Fail);
    assert!(
        ti_b.findings
            .iter()
            .any(|f| f.rule_id == "TEST_CFG_DISABLED")
            && ti_b
                .findings
                .iter()
                .any(|f| f.rule_id == "NO_EXECUTABLE_TESTS"),
        "expected TEST_CFG_DISABLED and NO_EXECUTABLE_TESTS findings, got {:?}",
        ti_b.findings
    );
}

#[test]
fn reg_f04_f22_f25_unified_freshness_across_cli_mcp_dashboard_and_run_history() {
    let repo = AuditFixtureRepo::new("f04-f22-f25");
    repo.setup_basic_basket();
    // Enable emit_evidence so per-run evidence dirs are verified too
    let toml_path = repo.dir.join("aegis.toml");
    let mut cfg_txt = fs::read_to_string(&toml_path).unwrap();
    cfg_txt.push_str("\n[governance]\nemit_evidence = true\n");
    fs::write(&toml_path, cfg_txt).unwrap();
    repo.commit("enable evidence bundle");

    let (code1, rep1) = repo.validate_json(&["--strict-clean"]);
    assert_eq!(code1, exit_codes::PASS);
    let (code2, rep2) = repo.validate_json(&["--strict-clean"]);
    assert_eq!(code2, exit_codes::PASS);
    assert_ne!(
        rep1.run_id, rep2.run_id,
        "distinct runs must allocate unique run_ids"
    );

    let run_files: Vec<_> = fs::read_dir(repo.dir.join(".aegis/reports/runs"))
        .unwrap()
        .flatten()
        .collect();
    assert!(run_files.len() >= 2, "expected >=2 preserved run files");
    assert!(repo
        .dir
        .join(format!(
            ".aegis/evidence/{}/runs/{}/validation-report.json",
            rep1.head_commit, rep1.run_id
        ))
        .is_file());
    assert!(repo
        .dir
        .join(format!(
            ".aegis/evidence/{}/runs/{}/validation-report.json",
            rep2.head_commit, rep2.run_id
        ))
        .is_file());

    // Clean state: CLI status, MCP aegis_get_status, and DashboardSnapshot all agree PASS/VALID
    let status_clean = repo.run_aegis(&[
        "status",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(status_clean.status.code(), Some(exit_codes::PASS));

    let mcp = McpServer::new(McpServerConfig {
        workspace_root: repo.dir.clone(),
        allow_validate: false,
    });
    let mcp_clean = mcp.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"aegis_get_status","arguments":{}}}"#,
    );
    assert_eq!(mcp_clean["result"]["structuredContent"]["valid"], true);
    assert_eq!(
        mcp_clean["result"]["structuredContent"]["effective_status"],
        "PASS"
    );

    let dash_clean = DashboardSnapshot::load(&repo.dir).unwrap().summary();
    assert_eq!(dash_clean.overall_status, Some(OverallStatus::Pass));
    assert_eq!(dash_clean.report_validity, ReportEffectiveStatus::Pass);

    // Dirty tree invalidates ALL three surfaces uniformly
    repo.write("uncommitted.txt", "dirty\n");
    let status_dirty = repo.run_aegis(&[
        "status",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        status_dirty.status.code(),
        Some(exit_codes::STALE_OR_TAMPERED)
    );
    let mcp_dirty = mcp.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"aegis_get_status","arguments":{}}}"#,
    );
    assert_eq!(mcp_dirty["result"]["structuredContent"]["valid"], false);
    assert_eq!(
        mcp_dirty["result"]["structuredContent"]["effective_status"],
        "STALE"
    );
    assert_eq!(
        mcp_dirty["result"]["structuredContent"]["overall_status"],
        serde_json::Value::Null
    );

    let dash_dirty = DashboardSnapshot::load(&repo.dir).unwrap().summary();
    assert_eq!(dash_dirty.overall_status, None);
    assert_eq!(dash_dirty.report_validity, ReportEffectiveStatus::Stale);
    assert!(
        matches!(
            dash_dirty.report_rule_id.as_str(),
            "REPORT_TREE_MISMATCH" | "REPORT_DIRTY_TREE"
        ),
        "unexpected rule {}",
        dash_dirty.report_rule_id
    );
}

#[test]
fn reg_f06_ratchet_allowlist_defect_swap_and_protected_baseline() {
    for forbidden in [
        "security",
        "test",
        "test_integrity",
        "protected_files",
        "scope",
        "compile",
        "opa_policy",
        "requirement_traceability",
        "algorithm_contract",
        "performance",
        "sbom",
        "new_future_gate",
    ] {
        assert!(
            !is_ratchetable_gate(forbidden),
            "`{forbidden}` must never be ratchetable"
        );
    }

    let repo = AuditFixtureRepo::new("f06-ratchet");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"basket\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        ".gitignore",
        "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\n",
    );
    repo.write(
        "src/lib.rs",
        "//! Legacy crate.\npub fn legacy_one() -> u32 {\n    1\n}\n\n/// Documented helper.\npub fn other_two() -> u32 {\n    2\n}\n",
    );
    repo.write(
        "tests/basket.rs",
        "//! Smoke test.\n#[test]\nfn works() {\n    assert_eq!(basket::legacy_one() + basket::other_two(), 3);\n}\n",
    );
    repo.generate_lockfile();
    repo.init_git();
    let base0 = repo.commit("legacy initial");

    let adopt1 = repo.run_aegis(&["adopt", "--workspace", repo.dir.to_str().unwrap()]);
    assert_eq!(adopt1.status.code(), Some(exit_codes::PASS));

    // Re-running adopt without --tighten must fail instead of resetting ceilings
    let adopt_overwrite = repo.run_aegis(&["adopt", "--workspace", repo.dir.to_str().unwrap()]);
    assert_eq!(adopt_overwrite.status.code(), Some(exit_codes::FAIL));

    let adopted = repo.commit("adopt baseline");
    let _ = base0;

    // Document `legacy_one`, drop doc on `other_two`: total count stays 1, but per-defect fingerprint swaps!
    repo.write(
        "src/lib.rs",
        "//! Legacy crate.\n/// Now documented.\npub fn legacy_one() -> u32 {\n    1\n}\n\npub fn other_two() -> u32 {\n    2\n}\n",
    );
    let (code_swap, rep_swap) = repo.validate_json(&["--base-commit", &adopted]);
    assert_eq!(code_swap, exit_codes::FAIL);
    assert_eq!(
        find_gate(&rep_swap, "ratchet").status,
        aegis_core::GateStatus::Fail
    );
    assert_eq!(
        find_gate(&rep_swap, "ratchet").rule_id,
        "RATCHET_DEBT_INCREASED"
    );

    // Attempting to tamper `.aegis/baseline.json` fails protected_files
    repo.write(".aegis/baseline.json", "{\"schema_version\":1,\"baseline_commit\":\"x\",\"counts_by_rule\":{},\"total_violations\":99}\n");
    let (code_base_edit, rep_base_edit) = repo.validate_json(&["--base-commit", &adopted]);
    assert_eq!(code_base_edit, exit_codes::FAIL);
    assert_eq!(
        find_gate(&rep_base_edit, "protected_files").status,
        aegis_core::GateStatus::Fail
    );
}

#[cfg(unix)]
#[test]
fn reg_f19_f20_symlink_confinement_and_secret_redaction_before_truncation() {
    let repo = AuditFixtureRepo::new("f19-f20-sec");
    let base = repo.setup_basic_basket();

    // Multi-line PEM key inside workspace
    let pem_hdr = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let pem_ftr = concat!("-----END ", "RSA PRIVATE KEY-----");
    repo.write(
        "src/key.txt",
        &format!("{pem_hdr}\nMIIEowIBAAKCAQEAtestpayload\n{pem_ftr}\n"),
    );

    // Symlink pointing outside workspace root
    std::os::unix::fs::symlink("/etc/hosts", repo.dir.join("src/escape.txt")).unwrap();
    repo.git(&["add", "src/escape.txt"]);

    let (code, rep) = repo.validate_json(&["--base-commit", &base]);
    assert_eq!(code, exit_codes::FAIL);
    let sec = find_gate(&rep, "security");
    assert_eq!(sec.status, aegis_core::GateStatus::Fail);
    assert!(
        sec.findings
            .iter()
            .any(|f| f.rule_id == "SEC_SYMLINK_ESCAPE"),
        "expected SEC_SYMLINK_ESCAPE in {:?}",
        sec.findings
    );
    assert!(
        sec.findings
            .iter()
            .any(|f| f.rule_id == "SEC_SECRET_DETECTED"),
        "expected SEC_SECRET_DETECTED in {:?}",
        sec.findings
    );

    // Secret appearing past 4 KiB truncation boundary must be redacted BEFORE truncation
    let runner = ToolRunner::new(true);
    let padding = "A".repeat(4500);
    let token = format!("ghp_{}", "Z".repeat(32));
    let out = runner.run(
        &repo.dir,
        "sh",
        &["-c", &format!("printf '%s\\n%s\\n' '{padding}' '{token}'")],
    );
    let ev = out.to_evidence();
    assert!(!ev.command.contains(&token));
    assert!(!ev.stdout_excerpt.contains(&token));
    // And Inspector rejects traversal cleanly
    let insp = GitInspector::new(&repo.dir);
    assert!(insp.safe_join_within_root("src/escape.txt").is_err());
}

#[test]
fn reg_f10_f11_documented_and_same_line_scip_and_precision_impact() {
    let repo = AuditFixtureRepo::new("f10-f11-scip-impact");
    repo.write(
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\", \"crates/app_bin\"]\n",
    );
    repo.write(
        ".gitignore",
        "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\nindex.scip\n",
    );
    repo.write(
        "crates/core_lib/Cargo.toml",
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "crates/core_lib/src/lib.rs",
        r#"//! Core library.

/// Documented function spanning attributes above the fn identifier line.
#[must_use]
pub fn documented_fn(x: i32) -> i32 {
    x + 1
}

/// Sibling function also documented.
#[must_use]
pub fn sibling_fn(x: i32) -> i32 {
    x * 2
}

pub fn left_same() -> i32 { 1 } pub fn right_same() -> i32 { 2 }

#[cfg(test)]
mod tests {
    #[test]
    fn core_ok() {
        assert_eq!(super::documented_fn(1) + super::left_same() + super::right_same(), 5);
    }
}
"#,
    );
    repo.write(
        "crates/app_bin/Cargo.toml",
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\", version = \"0.1.0\" }\n",
    );
    repo.write(
        "crates/app_bin/src/lib.rs",
        r#"//! App crate.

pub mod caller;
pub mod helper;

/// Invokes documented_fn directly.
#[must_use]
pub fn invoke_documented() -> i32 {
    core_lib::documented_fn(2) + core_lib::right_same()
}

/// Calls sibling_fn ONLY (must NOT appear in symbol impact of `documented_fn`).
#[must_use]
pub fn untouched_sibling() -> i32 {
    core_lib::sibling_fn(3)
}

#[cfg(test)]
mod tests {
    #[test]
    fn app_ok() {
        assert_eq!(super::invoke_documented(), 5);
    }
}
"#,
    );
    repo.write(
        "crates/app_bin/src/caller.rs",
        "//! Caller module.\n/// Transitive caller of `invoke_documented`.\npub fn chain_caller() -> i32 {\n    super::invoke_documented()\n}\n",
    );
    repo.write(
        "crates/app_bin/src/helper.rs",
        "//! Wildcard import module.\n#[allow(unused_imports)]\nuse core_lib::*;\n/// Independent helper.\npub fn noop() -> i32 {\n    left_same()\n}\n",
    );
    repo.generate_lockfile();
    repo.init_git();
    let init_out = repo.run_aegis(&["init", "--workspace", repo.dir.to_str().unwrap()]);
    assert_eq!(init_out.status.code(), Some(exit_codes::PASS));
    repo.commit("baseline multi-crate");

    let map_out = repo.run_aegis(&["map", "--workspace", repo.dir.to_str().unwrap()]);
    assert_eq!(
        map_out.status.code(),
        Some(exit_codes::PASS),
        "map stderr={}",
        String::from_utf8_lossy(&map_out.stderr)
    );
    let pm = load_project_map(&repo.dir).unwrap();
    let doc_sym = pm
        .symbols
        .iter()
        .find(|s| s.name == "documented_fn")
        .unwrap();
    assert!(
        doc_sym.scip_symbol.is_some(),
        "documented_fn must link to SCIP symbol despite `///` doc + `#[must_use]` lines"
    );
    let left_sym = pm.symbols.iter().find(|s| s.name == "left_same").unwrap();
    let right_sym = pm.symbols.iter().find(|s| s.name == "right_same").unwrap();
    assert!(left_sym.scip_symbol.is_some());
    assert!(right_sym.scip_symbol.is_some());
    assert_ne!(
        left_sym.scip_symbol, right_sym.scip_symbol,
        "two definitions on the same line must bind distinct SCIP IDs"
    );

    // Separate edge kinds present: module_decl, import (inferred wildcard), scip_reference
    assert!(pm
        .reference_edges
        .iter()
        .any(|e| e.edge_kind == "module_decl"));
    assert!(pm
        .reference_edges
        .iter()
        .any(|e| e.edge_kind == "import" && e.confidence == EdgeConfidence::Inferred));
    assert!(pm.reference_edges.iter().any(|e| {
        e.edge_kind == "scip_reference"
            && e.confidence == EdgeConfidence::Confirmed
            && e.from_symbol.as_deref() == Some("app_bin::invoke_documented")
    }));

    // Precision=1.0, Recall=1.0 symbol impact query on `documented_fn`
    let imp_out = repo.run_aegis(&[
        "impact",
        "--workspace",
        repo.dir.to_str().unwrap(),
        "--file",
        "crates/core_lib/src/lib.rs",
        "--symbol",
        "documented_fn",
        "--json",
    ]);
    assert_eq!(imp_out.status.code(), Some(exit_codes::PASS));
    let impact: aegis_codeintel::ImpactReport = serde_json::from_slice(&imp_out.stdout).unwrap();
    let hit_syms: std::collections::BTreeSet<String> = impact
        .direct_hits
        .iter()
        .filter_map(|h| h.symbol.clone())
        .collect();
    assert!(
        hit_syms.contains("app_bin::invoke_documented"),
        "direct_hits={:?}",
        impact.direct_hits
    );
    assert!(
        hit_syms.contains("app_bin::caller::chain_caller"),
        "transitive caller missing: {:?}",
        impact.direct_hits
    );
    assert!(
        !hit_syms.contains("app_bin::untouched_sibling"),
        "unrelated sibling function polluted symbol impact!"
    );
    assert!(
        !impact.possible_hits.is_empty(),
        "wildcard inferred import should appear in possible_hits"
    );
}

#[test]
fn reg_f12_nested_module_and_alias_cycle_detected() {
    let repo = AuditFixtureRepo::new("f12-nested-cycle");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"basket\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        ".gitignore",
        "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\n",
    );
    repo.write("src/lib.rs", "//! Demo crate.\npub mod engine;\n");
    repo.write(
        "src/engine/mod.rs",
        "//! Engine parent module.\npub mod left;\npub mod right;\n",
    );
    repo.write(
        "src/engine/left.rs",
        "//! Left engine.\nuse crate::engine::right as r;\n/// Left step.\npub fn ping(flag: bool) -> u32 {\n    if flag { r::pong(false) } else { 1 }\n}\n",
    );
    repo.write(
        "src/engine/right.rs",
        "//! Right engine.\n/// Right step creating nested module cycle via super.\npub fn pong(flag: bool) -> u32 {\n    if flag { super::left::ping(false) } else { 2 }\n}\n",
    );
    repo.write(
        "tests/basket.rs",
        "//! Smoke.\n#[test]\nfn works() {\n    assert_eq!(basket::engine::left::ping(true), 2);\n}\n",
    );
    repo.generate_lockfile();
    repo.init_git();
    let init_out = repo.run_aegis(&["init", "--workspace", repo.dir.to_str().unwrap()]);
    assert_eq!(init_out.status.code(), Some(exit_codes::PASS));
    let _base = repo.commit("nested cycle");

    let (code, rep) = repo.validate_json(&["--strict-clean"]);
    assert_eq!(code, exit_codes::FAIL, "rep={rep:?}");
    let arch = find_gate(&rep, "architecture");
    assert_eq!(arch.status, aegis_core::GateStatus::Fail);
    assert_eq!(arch.rule_id, "ARCH_CYCLE_DETECTED");
    assert!(
        arch.findings
            .iter()
            .any(|f| { f.message.contains("engine::left") && f.message.contains("engine::right") }),
        "expected nested cycle in findings: {:?}",
        arch.findings
    );
}

#[test]
fn reg_f13_public_impl_method_deleted_file_and_dirty_semver() {
    let repo = AuditFixtureRepo::new("f13-impl-deleted-semver");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"basket\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        ".gitignore",
        "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\n",
    );
    repo.write(
        "src/lib.rs",
        "//! Library crate.\npub mod promo;\n\n/// Shopping cart.\npub struct Cart;\n\nimpl Cart {\n    /// Adds item quantity.\n    #[must_use]\n    pub const fn add(&self, qty: u32) -> u32 {\n        qty\n    }\n}\n",
    );
    repo.write(
        "src/promo.rs",
        "//! Promo helpers.\n/// Returns fixed discount.\npub const fn discount() -> u32 {\n    5\n}\n",
    );
    repo.write(
        "tests/basket.rs",
        "//! Smoke.\n#[test]\nfn works() {\n    let c = basket::Cart;\n    assert_eq!(c.add(3) + basket::promo::discount(), 8);\n}\n",
    );
    repo.generate_lockfile();
    repo.init_git();
    let init_out = repo.run_aegis(&["init", "--workspace", repo.dir.to_str().unwrap()]);
    assert_eq!(init_out.status.code(), Some(exit_codes::PASS));
    // Enable semver checks in aegis.toml before baseline commit
    let mut cfg = fs::read_to_string(repo.dir.join("aegis.toml")).unwrap();
    cfg.push_str(
        "\n[code_intel]\nrequire_map = false\nuse_scip = false\nenable_semver_checks = true\n",
    );
    repo.write("aegis.toml", &cfg);
    let base = repo.commit("baseline");

    // Case A (dirty tree against base==HEAD AND committed base): change `impl Cart` method signature + remove promo.rs!
    repo.write(
        "src/lib.rs",
        "//! Library crate.\n\n/// Shopping cart.\npub struct Cart;\n\nimpl Cart {\n    /// Adds item quantity.\n    #[must_use]\n    pub const fn add(&self, qty: u32, extra: u32) -> u32 {\n        qty + extra\n    }\n}\n",
    );
    fs::remove_file(repo.dir.join("src/promo.rs")).unwrap();
    repo.write(
        "tests/basket.rs",
        "//! Smoke.\n#[test]\nfn works() {\n    let c = basket::Cart;\n    assert_eq!(c.add(3, 5), 8);\n}\n",
    );

    // Dirty tree against base (head == base!) must still detect impl method change, deleted file removal, AND SemVer break!
    let (code, rep) = repo.validate_json(&["--base-commit", &base]);
    assert_eq!(code, exit_codes::FAIL, "rep={rep:?}");
    let sig = find_gate(&rep, "signature_change");
    assert_eq!(sig.status, aegis_core::GateStatus::Fail);
    assert!(
        sig.findings
            .iter()
            .any(|f| f.rule_id == "SIGNATURE_CHANGED_UNDOCUMENTED"
                && f.message.contains("Cart::add")),
        "expected inherent impl method diff finding: {:?}",
        sig.findings
    );
    assert!(
        sig.findings.iter().any(
            |f| f.rule_id == "SIGNATURE_CHANGED_UNDOCUMENTED" && f.message.contains("discount")
        ),
        "expected deleted file symbol finding: {:?}",
        sig.findings
    );
    assert!(
        sig.findings.iter().any(|f| f.rule_id == "SEMVER_VIOLATION"),
        "expected dirty-tree SEMVER_VIOLATION finding: {:?}",
        sig.findings
    );
    assert!(!sig.evidence.subcommands.is_empty());
}

#[test]
fn reg_f26_shared_snapshot_and_combined_subcommand_transcripts() {
    let repo = AuditFixtureRepo::new("f26-snapshot-transcripts");
    let _base = repo.setup_basic_basket();
    let insp = GitInspector::new(&repo.dir);
    let snap = build_workspace_code_snapshot(&insp).unwrap();
    assert!(!snap.crates.is_empty());
    assert!(!snap.rust_files.is_empty());

    let (code, rep) = repo.validate_json(&["--strict-clean"]);
    assert_eq!(code, exit_codes::PASS);
    let lint_gate = find_gate(&rep, "lint");
    assert_eq!(
        lint_gate.evidence.subcommands.len(),
        2,
        "lint gate must record both production and test clippy subcommands: {:?}",
        lint_gate.evidence
    );
}

#[test]
fn candidate_requires_exact_diff_and_preserves_task_branch() {
    use aegis_agent::{ConcurrencyController, ExecutionProposal, TaskSpec};
    let repo = AuditFixtureRepo::new("candidate");
    let base = repo.setup_basic_basket();
    let mut ctrl = ConcurrencyController::new(&repo.dir);
    let task = TaskSpec {
        task_id: "candidate".into(),
        description: "change comment".into(),
        base_commit: base.clone(),
        allowed_files: vec!["src/*.rs".into()],
        focus_symbols: vec![],
        max_attempts: 2,
    };
    let handle = ctrl.spawn_worktree(&task).unwrap();
    let git = |args: &[&str]| {
        assert!(Command::new("git")
            .current_dir(&handle.worktree_path)
            .args(args)
            .status()
            .unwrap()
            .success())
    };
    let file = handle.worktree_path.join("src/lib.rs");
    fs::write(&file, fs::read_to_string(&file).unwrap() + "// Reviewed.\n").unwrap();
    git(&["commit", "-am", "candidate"]);
    let mut proposal = ExecutionProposal {
        provider_name: "fixture".into(),
        touched_files: vec![],
        summary: "comment".into(),
    };
    assert!(ctrl.validate_candidate("candidate", &proposal).is_err());
    proposal.touched_files.push("src/lib.rs".into());
    let report = ctrl.validate_candidate("candidate", &proposal).unwrap();
    assert_eq!(report.base_commit, Some(base));
    assert_ne!(report.head_commit, repo.git(&["rev-parse", "HEAD"]).trim());
    assert!(ctrl.validate_candidate("candidate", &proposal).is_err());
    ctrl.release_worktree("candidate").unwrap();
    assert!(repo
        .git(&["branch", "--list", "aegis-task-candidate"])
        .contains("aegis-task-candidate"));
}

#[test]
fn rejects_disabled_or_unavailable_required_gates() {
    let repo = AuditFixtureRepo::new("unsupported-policy");
    repo.setup_basic_basket();
    let raw = fs::read_to_string(repo.dir.join("aegis.toml")).unwrap();
    for policy in [
        raw.replace("strict_lint = true", "strict_lint = false"),
        format!("{raw}\n[gates]\nextra_required=['unknown']"),
        format!("{raw}\n[gates]\ndisabled_optional=['lint']"),
    ] {
        repo.write("aegis.toml", &policy);
        let output = repo.run_aegis(&[
            "validate",
            "--workspace",
            repo.dir.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(output.status.code(), Some(exit_codes::ERROR));
    }
}
