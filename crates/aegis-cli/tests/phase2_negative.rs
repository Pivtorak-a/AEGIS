//! Automated Phase 2 Code Intelligence Positive & Negative Verification Suite.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_codeintel::{EdgeConfidence, ImpactReport, ModuleMap, ProjectMap};
use aegis_core::report::exit_codes;
use aegis_core::{GateStatus, OverallStatus, ValidationReport};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Phase2Repo {
    dir: PathBuf,
    base_commit: String,
}

impl Phase2Repo {
    fn new(name: &str, use_scip: bool) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("aegis-p2-{name}-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(dir.join("crates/core_lib/src")).unwrap();
        fs::create_dir_all(dir.join("crates/app_bin/src")).unwrap();
        fs::create_dir_all(dir.join(".aegis")).unwrap();

        fs::write(
            dir.join("Cargo.toml"),
            r#"[workspace]
resolver = "2"
members = ["crates/core_lib", "crates/app_bin"]

[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "deny"
unused_must_use = "deny"

[workspace.lints.clippy]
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
            "/target/\n/.aegis/reports/\n/.aegis/tmp/\nindex.scip\n",
        )
        .unwrap();

        fs::write(
            dir.join("crates/core_lib/Cargo.toml"),
            r#"[package]
name = "core_lib"
version = "0.1.0"
edition = "2021"
license = "MIT"

[lints]
workspace = true
"#,
        )
        .unwrap();

        fs::write(
            dir.join("crates/core_lib/src/lib.rs"),
            r#"//! Core calculation library.

/// Computes twice the input value.
#[must_use]
pub const fn compute_value(x: i32) -> i32 {
    x * 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes() {
        assert_eq!(compute_value(4), 8);
    }
}
"#,
        )
        .unwrap();

        fs::write(
            dir.join("crates/app_bin/Cargo.toml"),
            r#"[package]
name = "app_bin"
version = "0.1.0"
edition = "2021"
license = "MIT"

[lints]
workspace = true

[dependencies]
core_lib = { path = "../core_lib", version = "0.1.0" }
"#,
        )
        .unwrap();

        fs::write(
            dir.join("crates/app_bin/src/lib.rs"),
            r#"//! Application wrapper crate.

/// Executes core calculation.
#[must_use]
pub const fn run_calc(n: i32) -> i32 {
    core_lib::compute_value(n) + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs() {
        assert_eq!(run_calc(3), 7);
    }
}
"#,
        )
        .unwrap();

        let scip_flag = if use_scip { "true" } else { "false" };
        fs::write(
            dir.join("aegis.toml"),
            format!(
                r#"[project]
name = "phase2_sample"
description = "Phase 2 test workspace"

[policy]
version = "1.0.0"
strict_lint = true

[[language_policy.allowed]]
language = "rust"
extensions = ["rs"]
justification = "Rust workspace"

[[language_policy.allowed]]
language = "toml"
extensions = ["toml"]
filenames = ["Cargo.lock"]
justification = "Cargo manifests and config"

[[language_policy.allowed]]
language = "json"
extensions = ["json"]
justification = "PROJECT_MAP.json"

[[language_policy.allowed]]
language = "gitignore"
filenames = [".gitignore"]
justification = "Git ignore"

[code_intel]
require_map = true
use_scip = {scip_flag}
enable_semver_checks = false

[architecture]
check_dev_cycles = true
check_module_cycles = true

[[architecture.layers]]
name = "app"
crates = ["app_bin"]

[[architecture.layers]]
name = "core"
crates = ["core_lib"]

[[architecture.forbidden_module_imports]]
from_glob = "crates/core_lib/**"
to_glob = "*app_bin*"
reason = "Core layer cannot import app layer"

[dependencies]
require_cargo_deny = false
allowlist = []
denylist = ["banned_crate"]
"#
            ),
        )
        .unwrap();

        let lock_out = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(lock_out.status.success());

        // Generate PROJECT_MAP.json before initial commit
        git(&dir, &["init", "-b", "main"]);
        git(&dir, &["config", "user.name", "Test"]);
        git(&dir, &["config", "user.email", "test@localhost"]);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-m", "Init phase2 fixture before map"]);

        let map_out = Command::new(aegis_bin())
            .args(["map", "--workspace"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            map_out.status.success(),
            "aegis map failed: {}",
            String::from_utf8_lossy(&map_out.stderr)
        );

        git(&dir, &["add", "PROJECT_MAP.json"]);
        git(&dir, &["commit", "-m", "Commit PROJECT_MAP.json"]);
        let base_commit = git(&dir, &["rev-parse", "HEAD"]).trim().to_string();

        Self { dir, base_commit }
    }

    fn regenerate_map(&self) {
        let out = Command::new(aegis_bin())
            .args(["map", "--workspace"])
            .arg(&self.dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "map regen failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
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

impl Drop for Phase2Repo {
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
fn positive_p2_map_scip_query_impact_and_validate() {
    let repo = Phase2Repo::new("pos-scip", true);

    // 1. Verify `aegis map --check` passes
    let chk = Command::new(aegis_bin())
        .args(["map", "--workspace"])
        .arg(&repo.dir)
        .arg("--check")
        .output()
        .unwrap();
    assert_eq!(chk.status.code(), Some(exit_codes::PASS));

    // Verify SCIP actually indexed symbols
    let pm: ProjectMap =
        serde_json::from_str(&fs::read_to_string(repo.dir.join("PROJECT_MAP.json")).unwrap())
            .unwrap();
    assert!(pm.scip_indexed);
    assert!(pm.scip_symbol_count > 0);
    assert!(pm
        .reference_edges
        .iter()
        .any(|e| e.edge_kind == "scip_reference" && e.confidence == EdgeConfidence::Confirmed));

    // 2. Verify on-demand MODULE_MAP.json generation
    let mod_out_path = repo.dir.join(".aegis/tmp/core_lib.map.json");
    fs::create_dir_all(repo.dir.join(".aegis/tmp")).unwrap();
    let mod_cmd = Command::new(aegis_bin())
        .args(["map", "--workspace"])
        .arg(&repo.dir)
        .args(["--module", "core_lib", "--output"])
        .arg(&mod_out_path)
        .output()
        .unwrap();
    assert_eq!(mod_cmd.status.code(), Some(exit_codes::PASS));
    let mod_map: ModuleMap =
        serde_json::from_str(&fs::read_to_string(&mod_out_path).unwrap()).unwrap();
    assert_eq!(mod_map.crate_name, "core_lib");

    // 3. Verify `aegis query` finds `compute_value`
    let q_out = Command::new(aegis_bin())
        .args(["query", "--workspace"])
        .arg(&repo.dir)
        .args(["--symbol", "compute_value", "--json"])
        .output()
        .unwrap();
    assert_eq!(q_out.status.code(), Some(exit_codes::PASS));
    assert!(String::from_utf8_lossy(&q_out.stdout).contains("compute_value"));

    // 4. Verify `aegis impact` identifies `app_bin` via confirmed reference
    let imp_out = Command::new(aegis_bin())
        .args(["impact", "--workspace"])
        .arg(&repo.dir)
        .args(["--file", "crates/core_lib/src/lib.rs", "--json"])
        .output()
        .unwrap();
    assert_eq!(imp_out.status.code(), Some(exit_codes::PASS));
    let impact: ImpactReport = serde_json::from_slice(&imp_out.stdout).unwrap();
    assert!(impact
        .affected
        .iter()
        .any(|h| h.crate_name == "app_bin" && h.confidence == EdgeConfidence::Confirmed));

    // 5. Full validation passes
    let (code, report) = repo.run_validate();
    assert_eq!(code, exit_codes::PASS, "report={report:?}");
    assert_eq!(report.overall_status, OverallStatus::Pass);
}

#[test]
fn neg_p2_01_deleted_or_tampered_map_fails() {
    let repo = Phase2Repo::new("neg01-map", false);

    // Case A: Tamper with PROJECT_MAP.json
    let map_path = repo.dir.join("PROJECT_MAP.json");
    let mut pm: ProjectMap = serde_json::from_str(&fs::read_to_string(&map_path).unwrap()).unwrap();
    pm.source_tree_sha256 = "0000tampered0000".to_string();
    fs::write(&map_path, serde_json::to_string_pretty(&pm).unwrap()).unwrap();
    let (code_a, rep_a) = repo.run_validate();
    assert_eq!(code_a, exit_codes::FAIL);
    let gate_a = find_gate(&rep_a, "map_freshness");
    assert_eq!(gate_a.status, GateStatus::Fail);
    assert_eq!(gate_a.rule_id, "MAP_MISSING_OR_STALE");

    // Case B: Delete PROJECT_MAP.json
    fs::remove_file(&map_path).unwrap();
    let (code_b, rep_b) = repo.run_validate();
    assert_eq!(code_b, exit_codes::FAIL);
    let gate_b = find_gate(&rep_b, "map_freshness");
    assert_eq!(gate_b.status, GateStatus::Fail);
    assert_eq!(gate_b.rule_id, "MAP_MISSING_OR_STALE");
}

#[test]
fn neg_p2_02_signature_change_without_docs_fails() {
    let repo = Phase2Repo::new("neg02-sig", false);
    // Change public signature of compute_value without altering its `///` doc comment
    fs::write(
        repo.dir.join("crates/core_lib/src/lib.rs"),
        r#"//! Core calculation library.

/// Computes twice the input value.
#[must_use]
pub const fn compute_value(x: i32, offset: i32) -> i32 {
    x * 2 + offset
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes() {
        assert_eq!(compute_value(4, 0), 8);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.dir.join("crates/app_bin/src/lib.rs"),
        r#"//! Application wrapper crate.

/// Executes core calculation.
#[must_use]
pub const fn run_calc(n: i32) -> i32 {
    core_lib::compute_value(n, 0) + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs() {
        assert_eq!(run_calc(3), 7);
    }
}
"#,
    )
    .unwrap();
    repo.regenerate_map();

    let (code, report) = repo.run_validate();
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "signature_change");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "SIGNATURE_CHANGED_UNDOCUMENTED");
}

#[test]
fn neg_p2_03_forbidden_import_fails() {
    let repo = Phase2Repo::new("neg03-arch-import", false);
    // Inject forbidden module import matching `forbidden_module_imports` in aegis.toml
    fs::write(
        repo.dir.join("crates/core_lib/src/lib.rs"),
        r#"//! Core calculation library.

#[allow(unused_imports)]
use app_bin::run_calc;

/// Computes twice the input value.
#[must_use]
pub const fn compute_value(x: i32) -> i32 {
    x * 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes() {
        assert_eq!(compute_value(4), 8);
    }
}
"#,
    )
    .unwrap();

    let (code, report) = repo.run_validate();
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "architecture");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "ARCH_FORBIDDEN_DEPENDENCY");
}

#[test]
fn neg_p2_04_cyclic_dependency_fails() {
    let repo = Phase2Repo::new("neg04-cycle", false);
    // Introduce an intra-crate module dependency cycle (`alpha` <-> `beta`)
    fs::write(
        repo.dir.join("crates/core_lib/src/lib.rs"),
        r#"//! Core calculation library.

/// Alpha module.
pub mod alpha {
    /// Returns helper constant from beta.
    #[must_use]
    pub const fn val_a() -> i32 {
        1
    }
    /// Calls beta helper.
    #[must_use]
    pub const fn from_beta() -> i32 {
        super::beta::val_b()
    }
}

/// Beta module.
pub mod beta {
    /// Returns helper constant.
    #[must_use]
    pub const fn val_b() -> i32 {
        2
    }
    /// Calls alpha helper (forming a module cycle!).
    #[must_use]
    pub const fn from_alpha() -> i32 {
        super::alpha::val_a()
    }
}

/// Computes twice the input value.
#[must_use]
pub const fn compute_value(x: i32) -> i32 {
    x * 2 + alpha::from_beta() * 0 + beta::from_alpha() * 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes() {
        assert_eq!(compute_value(4), 8);
    }
}
"#,
    )
    .unwrap();
    repo.regenerate_map();

    let (code, report) = repo.run_validate();
    assert_eq!(code, exit_codes::FAIL);
    let gate = find_gate(&report, "architecture");
    assert_eq!(gate.status, GateStatus::Fail);
    assert_eq!(gate.rule_id, "ARCH_CYCLE_DETECTED");
}

#[test]
fn neg_p2_05_unapproved_library_fails() {
    let repo = Phase2Repo::new("neg05-dep", false);
    // Add an unapproved external crate (already present in offline Cargo cache) not in `[dependencies.allowlist]`
    fs::write(
        repo.dir.join("crates/app_bin/Cargo.toml"),
        r#"[package]
name = "app_bin"
version = "0.1.0"
edition = "2021"
license = "MIT"

[lints]
workspace = true

[dependencies]
core_lib = { path = "../core_lib", version = "0.1.0" }
serde = "1.0"
"#,
    )
    .unwrap();
    let lock_out = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&repo.dir)
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );

    let (code, report) = repo.run_validate();
    assert_eq!(code, exit_codes::FAIL, "report={report:?}");
    let gate = find_gate(&report, "dependency");
    assert_eq!(
        gate.status,
        GateStatus::Fail,
        "dep gate={gate:?}; full report={report:?}"
    );
    assert_eq!(gate.rule_id, "DEP_UNAPPROVED");
}
