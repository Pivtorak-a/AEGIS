//! Automated Phase 1 Positive & Negative Verification Suite (12 mandatory negative scenarios).
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_core::report::exit_codes;
use aegis_core::{GateStatus, OverallStatus, ValidationReport};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    dir: PathBuf,
    base_commit: String,
}

impl TempRepo {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("aegis-p1-{name}-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join(".aegis")).unwrap();

        // Pure std crate requiring zero network dependencies
        fs::write(
            dir.join("Cargo.toml"),
            r#"[package]
name = "sample_target"
version = "0.1.0"
edition = "2021"

[lints.rust]
unsafe_code = "forbid"
missing_docs = "deny"
unused_must_use = "deny"

[lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
"#,
        )
        .unwrap();

        fs::write(
            dir.join("clippy.toml"),
            "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\nallow-dbg-in-tests = true\nallow-panic-in-tests = true\n",
        )
        .unwrap();

        fs::write(dir.join("rustfmt.toml"), "edition = \"2021\"\n").unwrap();

        fs::write(
            dir.join(".gitignore"),
            "/target/\n/.aegis/reports/\n/.aegis/tmp/\n",
        )
        .unwrap();

        // Create aegis.toml using `aegis init`
        let init_out = Command::new(aegis_bin())
            .args(["init", "--workspace"])
            .arg(&dir)
            .args(["--name", "sample_target"])
            .output()
            .unwrap();
        assert!(
            init_out.status.success(),
            "aegis init failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        fs::write(
            dir.join("src/lib.rs"),
            r#"//! Sample governed crate.

/// Adds two signed 32-bit integers.
#[must_use]
pub const fn add(a: i32, b: i32) -> i32 {
    a + b
}

/// Allowed helper module.
pub mod allowed {
    /// Returns doubled value.
    #[must_use]
    pub const fn double(x: i32) -> i32 {
        x * 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_works() {
        assert_eq!(add(2, 2), 4);
    }

    #[test]
    fn unwrap_allowed_in_tests() {
        let val: i32 = "7".parse().unwrap();
        assert_eq!(val, 7);
    }
}
"#,
        )
        .unwrap();

        // Generate Cargo.lock offline before initial commit so validation runs with `--locked`
        // and never dirties the clean worktree.
        let lock_out = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(
            lock_out.status.success(),
            "cargo generate-lockfile failed: {}",
            String::from_utf8_lossy(&lock_out.stderr)
        );

        git(&dir, &["init", "-b", "main"]);
        git(&dir, &["config", "user.name", "Test"]);
        git(&dir, &["config", "user.email", "test@localhost"]);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-m", "Initial clean baseline"]);
        let base_commit = git(&dir, &["rev-parse", "HEAD"]).trim().to_string();

        Self { dir, base_commit }
    }

    fn run_validate(
        &self,
        extra_args: &[&str],
        path_override: Option<&str>,
    ) -> (i32, ValidationReport) {
        let mut cmd = Command::new(aegis_bin());
        cmd.args(["validate", "--workspace"])
            .arg(&self.dir)
            .args(["--base-commit", &self.base_commit, "--json"])
            .args(extra_args);

        if let Some(p) = path_override {
            cmd.env("PATH", p);
        }

        let out = cmd.output().unwrap();
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let report: ValidationReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!(
                "failed parsing JSON report (exit={code}): {e}\nstdout={stdout}\nstderr={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (code, report)
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn aegis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aegis"))
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn find_gate<'a>(report: &'a ValidationReport, name: &str) -> &'a aegis_core::GateResult {
    report
        .gates
        .iter()
        .find(|g| g.gate == name)
        .unwrap_or_else(|| panic!("gate `{name}` missing from report"))
}

fn build_isolated_toolchain_bin(include_fake_nextest_crash: bool) -> (PathBuf, String) {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let bin_dir = std::env::temp_dir().join(format!("aegis-iso-bin-{}-{id}", std::process::id()));
    fs::create_dir_all(&bin_dir).unwrap();

    // Locate real stable toolchain bin directory via `rustup which rustc`
    let rustc_out = Command::new("rustup")
        .args(["which", "rustc"])
        .output()
        .unwrap();
    assert!(rustc_out.status.success());
    let rustc_path = PathBuf::from(String::from_utf8_lossy(&rustc_out.stdout).trim());
    let toolchain_bin = rustc_path.parent().unwrap();

    for tool in ["cargo", "rustc", "rustfmt", "cargo-clippy", "clippy-driver"] {
        let src = toolchain_bin.join(tool);
        if src.exists() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, bin_dir.join(tool)).unwrap();
        }
    }

    if include_fake_nextest_crash {
        let fake = bin_dir.join("cargo-nextest");
        fs::write(
            &fake,
            "#!/bin/sh\necho 'simulated nextest crash' >&2\nexit 101\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    let path_str = format!("{}:/usr/bin:/bin", bin_dir.display());
    (bin_dir, path_str)
}

#[test]
fn positive_clean_baseline_and_opa_policy() {
    let repo = TempRepo::new("positive");
    let (code, report) = repo.run_validate(&["--strict-clean"], None);
    assert_eq!(code, exit_codes::PASS, "report={report:?}");
    assert_eq!(report.overall_status, OverallStatus::Pass);

    // Also verify `aegis status` succeeds on clean tree
    let status_out = Command::new(aegis_bin())
        .args(["status", "--workspace"])
        .arg(&repo.dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(status_out.status.code(), Some(exit_codes::PASS));

    // Also verify OPA Rego evaluation works when configured
    fs::create_dir_all(repo.dir.join("policies")).unwrap();
    fs::write(
        repo.dir.join("policies/gate.rego"),
        r#"package aegis.policy

result := {"allow": true, "violations": []} if {
    input.worktree_clean == false
} else := {"allow": false, "violations": ["tree must be dirty for this synthetic check"]}
"#,
    )
    .unwrap();
    let cfg_path = repo.dir.join("aegis.toml");
    let mut cfg = fs::read_to_string(&cfg_path).unwrap();
    cfg.push_str(
        r#"
[[language_policy.allowed]]
language = "rego"
extensions = ["rego"]
justification = "OPA policy rules"

[opa]
policy_paths = ["policies/gate.rego"]
query = "data.aegis.policy.result"
"#,
    );
    fs::write(&cfg_path, cfg).unwrap();

    // Commit so `base_commit` equals new baseline, then verify OPA gate passes when clean rule triggers
    fs::write(
        repo.dir.join("policies/gate.rego"),
        "package aegis.policy\n\nresult := {\"allow\": true, \"violations\": []}\n",
    )
    .unwrap();
    git(&repo.dir, &["add", "-A"]);
    git(&repo.dir, &["commit", "-m", "Add rego policy"]);
    let new_base = git(&repo.dir, &["rev-parse", "HEAD"]).trim().to_string();
    let repo2 = TempRepo {
        dir: repo.dir.clone(),
        base_commit: new_base,
    };
    let (code2, report2) = repo2.run_validate(&[], None);
    // avoid double drop deleting early; prevent drop on repo2 by forgetting repo2
    std::mem::forget(repo2);
    assert_eq!(code2, exit_codes::PASS);
    assert_eq!(find_gate(&report2, "opa_policy").status, GateStatus::Pass);
}

#[test]
fn negative_01_forbidden_language_fails() {
    let repo = TempRepo::new("neg01-lang");
    fs::write(repo.dir.join("rogue.py"), "print('unauthorized')\n").unwrap();
    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "language_policy");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "LANG_FORBIDDEN");
}

#[test]
fn negative_02_unwrap_in_production_fails() {
    let repo = TempRepo::new("neg02-unwrap");
    fs::write(
        repo.dir.join("src/lib.rs"),
        r#"//! Sample governed crate.

/// Uses disallowed unwrap in production.
pub fn bad_unwrap(x: Option<i32>) -> i32 {
    x.unwrap()
}

/// Adds two numbers.
#[must_use]
pub const fn add(a: i32, b: i32) -> i32 {
    a + b
}

/// Allowed helper module.
pub mod allowed {
    /// Returns doubled value.
    #[must_use]
    pub const fn double(x: i32) -> i32 {
        x * 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_works() {
        assert_eq!(add(2, 2), 4);
    }

    #[test]
    fn unwrap_allowed_in_tests() {
        let val: i32 = "7".parse().unwrap();
        assert_eq!(val, 7);
    }
}
"#,
    )
    .unwrap();
    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "lint");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "LINT_CLIPPY_DENIED");
}

#[test]
fn negative_03_unsafe_block_fails() {
    let repo = TempRepo::new("neg03-unsafe");
    let mut src = fs::read_to_string(repo.dir.join("src/lib.rs")).unwrap();
    src.push_str("\n/// Unsafe block.\npub fn bad_unsafe() { unsafe {} }\n");
    fs::write(repo.dir.join("src/lib.rs"), src).unwrap();

    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let compile = find_gate(&report, "compile");
    assert_eq!(compile.status, GateStatus::Fail);
    assert_eq!(compile.rule_id, "UNSAFE_FORBIDDEN");
}

#[test]
fn negative_04_missing_docs_on_pub_fn_fails() {
    let repo = TempRepo::new("neg04-docs");
    let mut src = fs::read_to_string(repo.dir.join("src/lib.rs")).unwrap();
    src.push_str("\npub fn undocumented_fn() -> i32 { 42 }\n");
    fs::write(repo.dir.join("src/lib.rs"), src).unwrap();

    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let compile = find_gate(&report, "compile");
    assert_eq!(compile.status, GateStatus::Fail);
    assert_eq!(compile.rule_id, "MISSING_DOCS");
}

#[test]
fn negative_05_deleted_test_fails() {
    let repo = TempRepo::new("neg05-del-test");
    fs::write(
        repo.dir.join("src/lib.rs"),
        r#"//! Sample governed crate.

/// Adds two signed 32-bit integers.
#[must_use]
pub const fn add(a: i32, b: i32) -> i32 {
    a + b
}

/// Allowed helper module.
pub mod allowed {
    /// Returns doubled value.
    #[must_use]
    pub const fn double(x: i32) -> i32 {
        x * 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwrap_allowed_in_tests() {
        let val: i32 = "7".parse().unwrap();
        assert_eq!(val, 7);
    }
}
"#,
    )
    .unwrap();
    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "test_integrity");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "TEST_DELETED");
}

#[test]
fn negative_06_ignored_test_fails() {
    let repo = TempRepo::new("neg06-ignore-test");
    let src = fs::read_to_string(repo.dir.join("src/lib.rs")).unwrap();
    let mutated = src.replace(
        "#[test]\n    fn add_works()",
        "#[test]\n    #[ignore]\n    fn add_works()",
    );
    fs::write(repo.dir.join("src/lib.rs"), mutated).unwrap();

    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "test_integrity");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "TEST_IGNORED");
}

#[test]
fn negative_07_mutated_test_assertion_fails() {
    let repo = TempRepo::new("neg07-mutate-assert");
    let src = fs::read_to_string(repo.dir.join("src/lib.rs")).unwrap();
    let mutated = src.replace("assert_eq!(add(2, 2), 4);", "assert_eq!(add(2, 2), 5);");
    fs::write(repo.dir.join("src/lib.rs"), mutated).unwrap();

    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "test_integrity");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "TEST_ASSERTION_MUTATED");
}

#[test]
fn negative_08_modified_protected_files_fails() {
    let repo = TempRepo::new("neg08-protected");
    let mut cfg = fs::read_to_string(repo.dir.join("aegis.toml")).unwrap();
    cfg.push_str("# agent unauthorized edit\n");
    fs::write(repo.dir.join("aegis.toml"), cfg).unwrap();

    let mut clippy = fs::read_to_string(repo.dir.join("clippy.toml")).unwrap();
    clippy.push_str("# weakened\n");
    fs::write(repo.dir.join("clippy.toml"), clippy).unwrap();

    let (code, report) = repo.run_validate(&[], None);
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "protected_files");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "PROTECTED_FILE_MODIFIED");
    assert!(gate.findings.len() >= 2);
}

#[test]
fn negative_09_write_outside_scope_fails() {
    let repo = TempRepo::new("neg09-scope");
    fs::write(repo.dir.join("src/unauthorized.rs"), "//! Extra file\n").unwrap();

    let (code, report) = repo.run_validate(&["--scope", "src/lib.rs"], None);
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "scope");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "OUT_OF_SCOPE_WRITE");
}

#[test]
fn negative_10_missing_tool_returns_error() {
    let repo = TempRepo::new("neg10-missing-tool");
    let (iso_dir, iso_path) = build_isolated_toolchain_bin(false);
    let (code, report) = repo.run_validate(&[], Some(&iso_path));
    let _ = fs::remove_dir_all(&iso_dir);

    assert_eq!(code, exit_codes::ERROR);
    assert_eq!(report.overall_status, OverallStatus::Error);
    let gate = find_gate(&report, "test");
    assert_eq!(gate.status, GateStatus::Error);
    assert_eq!(gate.rule_id, "TOOL_MISSING");
}

#[test]
fn negative_11_crashing_tool_returns_error() {
    let repo = TempRepo::new("neg11-crash-tool");
    let (iso_dir, iso_path) = build_isolated_toolchain_bin(true);
    let (code, report) = repo.run_validate(&[], Some(&iso_path));
    let _ = fs::remove_dir_all(&iso_dir);

    assert_eq!(code, exit_codes::ERROR);
    assert_eq!(report.overall_status, OverallStatus::Error);
    let gate = find_gate(&report, "test");
    assert_eq!(gate.status, GateStatus::Error);
    assert_eq!(gate.rule_id, "TOOL_EXECUTION_ERROR");
}

#[test]
fn negative_12_stale_report_from_old_commit_is_rejected() {
    let repo = TempRepo::new("neg12-stale-report");
    let saved_report = repo.dir.join(".aegis/old_report.json");
    let out_arg = saved_report.to_string_lossy().into_owned();

    // Generate valid report at commit A
    let (code, report) = repo.run_validate(&["--strict-clean", "--output", &out_arg], None);
    assert_eq!(code, exit_codes::PASS);
    assert_eq!(report.overall_status, OverallStatus::Pass);

    // Advance git HEAD to commit B
    fs::write(repo.dir.join("README.md"), "# Updated commit B\n").unwrap();
    git(&repo.dir, &["add", "README.md"]);
    git(&repo.dir, &["commit", "-m", "Commit B"]);

    // Verify old report from commit A against HEAD (commit B)
    let verify_out = Command::new(aegis_bin())
        .args(["report", "--verify"])
        .arg(&saved_report)
        .args(["--workspace"])
        .arg(&repo.dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        verify_out.status.code(),
        Some(exit_codes::STALE_OR_TAMPERED)
    );
    let body = String::from_utf8_lossy(&verify_out.stdout);
    assert!(body.contains("REPORT_COMMIT_MISMATCH"), "body={body}");
}
