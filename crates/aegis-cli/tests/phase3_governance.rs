//! Automated Phase 3 Engineering Governance Tests: Adopt + Ratchet, Traceability, Security, and Evidence Store.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_core::report::exit_codes;
use aegis_core::{compute_sha256_file, GateStatus, OverallStatus, ValidationReport};
use aegis_governance::RatchetBaseline;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Phase3Repo {
    dir: PathBuf,
    base_commit: String,
}

impl Phase3Repo {
    fn create_dir(name: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("aegis-p3-{name}-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(dir.join("src")).unwrap();
        dir
    }

    fn new_governed(name: &str) -> Self {
        let dir = Self::create_dir(name);
        fs::create_dir_all(dir.join("specs")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            r#"[package]
name = "gov_sample"
version = "0.1.0"
edition = "2021"
license = "MIT"

[lints.rust]
unsafe_code = "forbid"
missing_docs = "deny"
unused_must_use = "deny"
"#,
        )
        .unwrap();
        fs::write(dir.join("rustfmt.toml"), "edition = \"2021\"\n").unwrap();
        fs::write(
            dir.join("clippy.toml"),
            "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n",
        )
        .unwrap();
        fs::write(
            dir.join(".gitignore"),
            "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            r#"//! Sample governed crate.

/// Doubles an integer deterministically.
#[must_use]
pub const fn double_val(x: i32) -> i32 {
    x * 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_val_works() {
        assert_eq!(double_val(3), 6);
    }
}
"#,
        )
        .unwrap();

        fs::write(
            dir.join("specs/requirements.toml"),
            r#"[[requirements]]
id = "REQ-T1"
title = "Double calculation"
status = "active"
priority = "must"
acceptance_criteria = ["double_val returns 2*x"]
linked_symbols = ["gov_sample::double_val"]
linked_tests = ["double_val_works"]
"#,
        )
        .unwrap();

        fs::write(
            dir.join("specs/algorithms.toml"),
            r#"[[algorithms]]
id = "ALG-T1"
name = "Linear Doubler"
summary = "Multiplies 32-bit integer by 2."
invariants = ["Output is even for valid non-overflowing i32."]
limitations = ["Checked for overflow only in debug builds."]
linked_symbols = ["gov_sample::double_val"]
linked_tests = ["double_val_works"]

[[algorithms.examples]]
input = "3"
expected_output = "6"
"#,
        )
        .unwrap();

        fs::write(
            dir.join("aegis.toml"),
            r#"[project]
name = "gov_sample"

[policy]
version = "1.0.0"

[[language_policy.allowed]]
language = "rust"
extensions = ["rs"]
justification = "Rust source"

[[language_policy.allowed]]
language = "toml"
extensions = ["toml"]
filenames = ["Cargo.lock"]
justification = "Manifests and specs"

[[language_policy.allowed]]
language = "json"
extensions = ["json"]
justification = "Map and evidence JSON"

[[language_policy.allowed]]
language = "gitignore"
filenames = [".gitignore"]
justification = "Git ignore"

[code_intel]
require_map = true
use_scip = false
enable_semver_checks = false

[governance]
requirements_path = "specs/requirements.toml"
algorithms_path = "specs/algorithms.toml"
emit_evidence = true

[security]
enable_cargo_audit = false
scan_secrets = true
approved_build_scripts = []
approved_proc_macros = []
"#,
        )
        .unwrap();

        let lock_out = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(lock_out.status.success());

        git(&dir, &["init", "-b", "main"]);
        git(&dir, &["config", "user.name", "Test"]);
        git(&dir, &["config", "user.email", "test@localhost"]);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-m", "Initial governed repo"]);

        let map_out = Command::new(aegis_bin())
            .args(["map", "--workspace"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            map_out.status.success(),
            "map failed: {}",
            String::from_utf8_lossy(&map_out.stderr)
        );
        git(&dir, &["add", "PROJECT_MAP.json"]);
        git(&dir, &["commit", "-m", "Commit PROJECT_MAP.json"]);
        let base_commit = git(&dir, &["rev-parse", "HEAD"]).trim().to_string();

        Self { dir, base_commit }
    }

    fn run_validate(&self) -> (i32, ValidationReport) {
        let out = Command::new(aegis_bin())
            .args(["validate", "--workspace"])
            .arg(&self.dir)
            .args(["--base-commit", &self.base_commit, "--json"])
            .output()
            .unwrap();
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let report: ValidationReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!(
                "invalid json (exit={code}): {e}\nstdout={stdout}\nstderr={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (code, report)
    }
}

impl Drop for Phase3Repo {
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
        .unwrap_or_else(|| panic!("gate `{name}` missing"))
}

#[test]
fn test_adopt_legacy_repo_ratchet_and_tighten() {
    let dir = Phase3Repo::create_dir("adopt-legacy");
    fs::write(
        dir.join("Cargo.toml"),
        r#"[package]
name = "legacy_app"
version = "0.1.0"
edition = "2021"
license = "MIT"
"#,
    )
    .unwrap();
    fs::write(
        dir.join(".gitignore"),
        "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\n",
    )
    .unwrap();

    // Legacy code intentionally has: bad formatting + missing doc on pub fn
    let lib_path = dir.join("src/lib.rs");
    fs::write(
        &lib_path,
        "pub fn   legacy_add(a:i32,b:i32)->i32{a+b}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn works() {\n        assert_eq!(super::legacy_add(1, 2), 3);\n    }\n}\n",
    )
    .unwrap();
    let sha_before = compute_sha256_file(&lib_path).unwrap();

    let lock_out = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(lock_out.status.success());

    git(&dir, &["init", "-b", "main"]);
    git(&dir, &["config", "user.name", "Legacy Dev"]);
    git(&dir, &["config", "user.email", "dev@localhost"]);
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-m", "Legacy baseline"]);
    let base_commit = git(&dir, &["rev-parse", "HEAD"]).trim().to_string();

    // 1. Run `aegis adopt` (non-destructive)
    let adopt_out = Command::new(aegis_bin())
        .args(["adopt", "--workspace"])
        .arg(&dir)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        adopt_out.status.code(),
        Some(exit_codes::PASS),
        "adopt stderr={}",
        String::from_utf8_lossy(&adopt_out.stderr)
    );
    let sha_after = compute_sha256_file(&lib_path).unwrap();
    assert_eq!(
        sha_before, sha_after,
        "aegis adopt must NEVER rewrite existing source files"
    );

    let baseline_path = dir.join(".aegis/baseline.json");
    assert!(baseline_path.is_file());
    let initial_baseline: RatchetBaseline =
        serde_json::from_str(&fs::read_to_string(&baseline_path).unwrap()).unwrap();
    assert!(initial_baseline.total_violations >= 2);

    // Commit onboarding config + baseline so clean validation runs cleanly
    git(&dir, &["add", "aegis.toml", ".aegis/baseline.json"]);
    git(
        &dir,
        &["commit", "-m", "Adopt repository under AEGIS ratchet"],
    );
    let adopted_commit = git(&dir, &["rev-parse", "HEAD"]).trim().to_string();

    // 2. Validate adopted repo -> PASS with WARNING on baselined debt + ratchet PASS
    let val1 = Command::new(aegis_bin())
        .args(["validate", "--workspace"])
        .arg(&dir)
        .args(["--base-commit", &adopted_commit, "--json"])
        .output()
        .unwrap();
    assert_eq!(val1.status.code(), Some(exit_codes::PASS));
    let rep1: ValidationReport = serde_json::from_slice(&val1.stdout).unwrap();
    assert_eq!(rep1.overall_status, OverallStatus::Pass);
    assert_eq!(find_gate(&rep1, "ratchet").status, GateStatus::Pass);
    assert_eq!(find_gate(&rep1, "format").status, GateStatus::Warning);

    // 3. Introduce ONE new undocumented public function -> debt grows -> RATCHET_DEBT_INCREASED FAIL!
    fs::write(
        &lib_path,
        "pub fn   legacy_add(a:i32,b:i32)->i32{a+b}\npub fn new_debt() -> i32 { 42 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn works() {\n        assert_eq!(super::legacy_add(1, 2), 3);\n    }\n}\n",
    )
    .unwrap();
    let val2 = Command::new(aegis_bin())
        .args(["validate", "--workspace"])
        .arg(&dir)
        .args(["--base-commit", &adopted_commit, "--json"])
        .output()
        .unwrap();
    assert_eq!(val2.status.code(), Some(exit_codes::FAIL));
    let rep2: ValidationReport = serde_json::from_slice(&val2.stdout).unwrap();
    assert_eq!(find_gate(&rep2, "ratchet").status, GateStatus::Fail);
    assert_eq!(
        find_gate(&rep2, "ratchet").rule_id,
        "RATCHET_DEBT_INCREASED"
    );

    // 4. Remove new debt AND fix formatting, then run `aegis adopt --tighten`
    fs::write(
        &lib_path,
        "pub fn legacy_add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn works() {\n        assert_eq!(super::legacy_add(1, 2), 3);\n    }\n}\n",
    )
    .unwrap();
    let tighten_out = Command::new(aegis_bin())
        .args(["adopt", "--workspace"])
        .arg(&dir)
        .args(["--tighten", "--json"])
        .output()
        .unwrap();
    assert_eq!(tighten_out.status.code(), Some(exit_codes::PASS));
    let tightened: RatchetBaseline =
        serde_json::from_str(&fs::read_to_string(&baseline_path).unwrap()).unwrap();
    assert!(
        tightened.total_violations < initial_baseline.total_violations,
        "tightened={} initial={}",
        tightened.total_violations,
        initial_baseline.total_violations
    );
    assert!(!tightened
        .counts_by_rule
        .contains_key("format:FORMAT_MISMATCH"));
    let _ = base_commit;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn neg_p3_01_untraced_requirement_fails() {
    let repo = Phase3Repo::new_governed("neg01-req");
    fs::write(
        repo.dir.join("specs/requirements.toml"),
        r#"[[requirements]]
id = "REQ-BROKEN"
title = "Broken Link"
status = "active"
priority = "must"
acceptance_criteria = ["Must link cleanly"]
linked_symbols = ["gov_sample::nonexistent_symbol"]
linked_tests = ["nonexistent_test_fn"]
"#,
    )
    .unwrap();

    let (code, report) = repo.run_validate();
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "requirement_traceability");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "REQ_UNVERIFIED");
}

#[test]
fn neg_p3_02_secret_and_untrusted_build_rs_fail() {
    let repo = Phase3Repo::new_governed("neg02-sec");

    // Case A: Dynamically construct a fake AWS key pattern (never hardcode contiguous literal in test source)
    let fake_key = format!("AKIA{}", "TEST1234567890AB");
    fs::write(
        repo.dir.join("src/lib.rs"),
        format!(
            r#"//! Sample governed crate.

/// Doubles an integer deterministically.
#[must_use]
pub const fn double_val(x: i32) -> i32 {{
    let _leaked = "{fake_key}";
    x * 2
}}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn double_val_works() {{
        assert_eq!(double_val(3), 6);
    }}
}}
"#
        ),
    )
    .unwrap();

    let (code_a, rep_a) = repo.run_validate();
    assert_eq!(code_a, exit_codes::FAIL);
    let sec_a = find_gate(&rep_a, "security");
    assert_eq!(sec_a.status, GateStatus::Fail);
    assert_eq!(sec_a.rule_id, "SEC_SECRET_DETECTED");

    // Case B: Remove secret, introduce an unapproved build.rs
    fs::write(
        repo.dir.join("src/lib.rs"),
        r#"//! Sample governed crate.

/// Doubles an integer deterministically.
#[must_use]
pub const fn double_val(x: i32) -> i32 {
    x * 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_val_works() {
        assert_eq!(double_val(3), 6);
    }
}
"#,
    )
    .unwrap();
    fs::write(repo.dir.join("build.rs"), "fn main() {}\n").unwrap();

    let (code_b, rep_b) = repo.run_validate();
    assert_eq!(code_b, exit_codes::FAIL);
    let sec_b = find_gate(&rep_b, "security");
    assert_eq!(sec_b.status, GateStatus::Fail);
    assert_eq!(sec_b.rule_id, "SEC_UNTRUSTED_BUILD_SCRIPT");
}

#[test]
fn positive_p3_evidence_store_sarif_and_junit() {
    let repo = Phase3Repo::new_governed("pos-evidence");
    let out = Command::new(aegis_bin())
        .args(["validate", "--workspace"])
        .arg(&repo.dir)
        .args(["--strict-clean", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(exit_codes::PASS),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: ValidationReport = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report.overall_status, OverallStatus::Pass);
    assert_eq!(
        find_gate(&report, "requirement_traceability").status,
        GateStatus::Pass
    );
    assert_eq!(
        find_gate(&report, "algorithm_contract").status,
        GateStatus::Pass
    );
    assert_eq!(find_gate(&report, "security").status, GateStatus::Pass);

    let ev_dir = repo.dir.join(".aegis/evidence").join(&report.head_commit);
    let json_ev = ev_dir.join("validation-report.json");
    let sarif_ev = ev_dir.join("results.sarif.json");
    let junit_ev = ev_dir.join("junit.xml");
    assert!(json_ev.is_file());
    assert!(sarif_ev.is_file());
    assert!(junit_ev.is_file());

    let sarif: Value = serde_json::from_str(&fs::read_to_string(&sarif_ev).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"].is_array());

    let junit = fs::read_to_string(&junit_ev).unwrap();
    assert!(junit.contains("<testsuites"));
    assert!(junit.contains("<testsuite name=\"aegis\""));
}
