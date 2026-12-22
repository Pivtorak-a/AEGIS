//! Test Integrity Gate: AST-level verification against deleted, ignored, or mutated baseline tests.

use crate::codeintel_gates::SemverBaselineWorktree;
use crate::test_surface::{
    compare, foreign_impls, gated_modules, included_data, included_sources, is_test_gated,
    new_markers, parse, string_literals,
};
use crate::GateError;
use aegis_core::{
    ChangedFile, GateEvidence, GateFinding, GateResult, GateStatus, GitInspector, ToolRunner,
};
use aegis_policy::AegisConfig;
use quote::ToTokens;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Instant;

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
    let tree = TestTree::at_rev(inspector, base_rev)?;
    let candidate_tree = TestTree::candidate(inspector)?;
    for path in inspector.files_hidden_from_status()? {
        findings.push(finding(
            "TEST_HIDDEN_FROM_GIT",
            &path,
            format!("`{path}` is marked so that Git hides its edits from review"),
        ));
    }

    for entry in &changed {
        let base_rel = entry.old_path.as_deref().unwrap_or(&entry.path);
        let approved = is_approved(inspector, base_config.as_ref(), &entry.path)?;
        check_harness(
            inspector,
            base_rev,
            base_rel,
            &entry.path,
            approved,
            &mut findings,
        )?;
        if !base_rel.ends_with(".rs") && !entry.path.ends_with(".rs") {
            let in_test_data = ["tests", "benches", "snapshots", "fixtures", "testdata"]
                .iter()
                .any(|dir| has_component(base_rel, dir));
            if in_test_data && !approved && inspector.file_at_rev(base_rev, base_rel)?.is_some() {
                findings.push(finding(
                    "TEST_FIXTURE_CHANGED",
                    base_rel,
                    format!("Baseline test data `{base_rel}` was modified, renamed or deleted"),
                ));
            }
            continue;
        }
        check_rust_file(
            inspector,
            base_rev,
            base_rel,
            &entry.path,
            approved,
            &changed,
            &tree,
            &candidate_tree,
            &mut findings,
        )?;
    }
    check_ignored_harness_files(inspector, base_rev, base_config.as_ref(), &mut findings)?;
    check_referenced_data(
        inspector,
        base_rev,
        base_config.as_ref(),
        &changed,
        &tree,
        &mut findings,
    )?;

    let mut active_test_summary = String::new();
    if check_runnable {
        let current = match list_active_nextest_tests(inspector.root(), runner, None) {
            Ok(tests) => tests,
            Err(err_gate) => return Ok(*err_gate),
        };
        if current.is_empty() {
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
        active_test_summary = format!(", active_tests={}", current.len());
        if !changed.is_empty() {
            let baseline = SemverBaselineWorktree::create(inspector.root(), base_rev)?;
            let target = baseline.path().join("target");
            let before = match list_active_nextest_tests(baseline.path(), runner, Some(&target)) {
                Ok(tests) => tests,
                Err(err_gate) => return Ok(*err_gate),
            };
            for name in before.difference(&current) {
                findings.push(GateFinding {
                    rule_id: "TEST_NOT_RUNNABLE".to_string(),
                    file: None,
                    line: None,
                    message: format!("Baseline test `{name}` no longer runs in the candidate"),
                    suggestion: Some(
                        "Restore the test target, module declaration or feature".to_string(),
                    ),
                });
            }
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
            message: "No baseline tests deleted, ignored, or weakened".to_string(),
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
                "Restore baseline tests, support code and harness settings".to_string(),
            ),
            findings,
            evidence,
        })
    }
}

fn finding(rule: &str, path: &str, message: String) -> GateFinding {
    GateFinding {
        rule_id: rule.to_string(),
        file: Some(path.to_string()),
        line: None,
        message,
        suggestion: Some("Restore the baseline or record explicit human approval".to_string()),
    }
}

fn has_component(path: &str, name: &str) -> bool {
    let mut parts: Vec<&str> = path.split('/').collect();
    parts.pop();
    parts.contains(&name)
}

/// Approval binds the current content and is read from the baseline policy only.
fn is_approved(
    inspector: &GitInspector,
    base_config: Option<&AegisConfig>,
    path: &str,
) -> Result<bool, GateError> {
    // Escaping or unreadable paths are never approved; the security gate reports them.
    let Ok(full) = inspector.safe_join_within_root(path) else {
        return Ok(false);
    };
    let Some(config) = base_config else {
        return Ok(false);
    };
    if !full.is_file() {
        return Ok(false);
    }
    let sha = aegis_core::compute_sha256_bytes(&fs::read(full)?);
    Ok(config
        .protected_files
        .approvals
        .iter()
        .any(|a| a.path == path && a.approved_sha256.eq_ignore_ascii_case(&sha)))
}

/// Baseline files compiled only for tests: test directories, custom test targets, dev-only path
/// crates and everything their module declarations reach.
struct TestTree(BTreeSet<String>);

impl TestTree {
    fn at_rev(inspector: &GitInspector, base_rev: &str) -> Result<Self, GateError> {
        Self::load(inspector.files_at_rev(base_rev)?, |path| {
            Ok(inspector.file_at_rev(base_rev, path)?)
        })
    }

    fn candidate(inspector: &GitInspector) -> Result<Self, GateError> {
        Self::load(inspector.list_workspace_files()?, |path| {
            Ok(inspector
                .safe_join_within_root(path)
                .ok()
                .and_then(|full| fs::read_to_string(full).ok()))
        })
    }

    fn load(
        files: Vec<String>,
        read: impl Fn(&str) -> Result<Option<String>, GateError>,
    ) -> Result<Self, GateError> {
        let mut roots = BTreeSet::new();
        let (mut dev_only, mut normal) = (BTreeSet::new(), BTreeSet::new());
        for manifest in files
            .iter()
            .filter(|f| *f == "Cargo.toml" || f.ends_with("/Cargo.toml"))
        {
            let Some(table) =
                read(manifest)?.and_then(|raw| toml::from_str::<toml::Table>(&raw).ok())
            else {
                continue;
            };
            let dir = manifest.rsplit_once('/').map_or("", |(d, _)| d);
            for kind in ["test", "bench"] {
                let targets = table.get(kind).and_then(|v| v.as_array());
                for target in targets.into_iter().flatten() {
                    if let Some(path) = target.get("path").and_then(|v| v.as_str()) {
                        roots.extend(normalize(dir, path));
                    }
                }
            }
            for (section, out) in [
                ("dev-dependencies", &mut dev_only),
                ("dependencies", &mut normal),
            ] {
                let deps = table.get(section).and_then(|v| v.as_table());
                for dependency in deps.into_iter().flat_map(toml::Table::values) {
                    if let Some(path) = dependency.get("path").and_then(|v| v.as_str()) {
                        out.extend(normalize(dir, path));
                    }
                }
            }
        }
        let helpers: Vec<&String> = dev_only
            .difference(&normal)
            .filter(|d| !d.is_empty())
            .collect();
        let mut test: BTreeSet<String> = files
            .iter()
            .filter(|f| {
                has_component(f, "tests")
                    || has_component(f, "benches")
                    || helpers.iter().any(|d| f.starts_with(&format!("{d}/")))
            })
            .cloned()
            .collect();
        test.extend(roots.iter().cloned());

        let tracked: BTreeSet<&String> = files.iter().collect();
        let mut edges = Vec::new();
        for file in files.iter().filter(|f| f.ends_with(".rs")) {
            if let Some(ast) = read(file)?.and_then(|s| parse(&s)) {
                let (dir, name) = file.rsplit_once('/').unwrap_or(("", file.as_str()));
                // Crate roots and `mod.rs` own their directory; other files own a subdirectory.
                let owns_dir =
                    matches!(name, "lib.rs" | "main.rs" | "mod.rs") || roots.contains(file);
                let own = if owns_dir {
                    dir.to_string()
                } else {
                    normalize(dir, name.trim_end_matches(".rs")).unwrap_or_default()
                };
                for source in included_sources(&ast) {
                    if let Some(child) = normalize(dir, &source).filter(|c| tracked.contains(c)) {
                        edges.push((file.clone(), child, false));
                    }
                }
                declarations(&ast.items, dir, &own, false, &mut |candidate, gated| {
                    if tracked.contains(&candidate) {
                        edges.push((file.clone(), candidate, gated));
                    }
                });
            }
        }
        loop {
            let before = test.len();
            for (parent, child, gated) in &edges {
                if *gated || test.contains(parent) {
                    test.insert(child.clone());
                }
            }
            if test.len() == before {
                return Ok(Self(test));
            }
        }
    }

    fn contains(&self, path: &str) -> bool {
        self.0.contains(path)
    }
}

/// Visits every candidate file of each out-of-line `mod` declaration.
fn declarations(
    items: &[syn::Item],
    file_dir: &str,
    module_dir: &str,
    gated: bool,
    visit: &mut dyn FnMut(String, bool),
) {
    for item in items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        let gated = gated || is_test_gated(&module.attrs);
        let name = module.ident.to_string();
        if let Some((_, children)) = &module.content {
            let inner = normalize(module_dir, &name).unwrap_or_default();
            declarations(children, &inner, &inner, gated, visit);
            continue;
        }
        let explicit = module.attrs.iter().find_map(|a| match &a.meta {
            syn::Meta::NameValue(pair) if pair.path.is_ident("path") => match &pair.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(value),
                    ..
                }) => Some(value.value()),
                _ => None,
            },
            _ => None,
        });
        let candidates = match explicit {
            Some(path) => vec![normalize(file_dir, &path)],
            None => vec![
                normalize(module_dir, &format!("{name}.rs")),
                normalize(module_dir, &format!("{name}/mod.rs")),
            ],
        };
        for candidate in candidates.into_iter().flatten() {
            visit(candidate, gated);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_rust_file(
    inspector: &GitInspector,
    base_rev: &str,
    base_rel: &str,
    path: &str,
    approved: bool,
    changed: &[ChangedFile],
    tree: &TestTree,
    candidate_tree: &TestTree,
    findings: &mut Vec<GateFinding>,
) -> Result<(), GateError> {
    let base = inspector
        .file_at_rev(base_rev, base_rel)?
        .and_then(|s| parse(&s));
    let full = inspector.safe_join_within_root(path).ok();
    let current = match full.filter(|f| path.ends_with(".rs") && f.is_file()) {
        // Syntax errors are reported by the compile gate.
        Some(f) => match parse(&fs::read_to_string(f)?) {
            Some(ast) => Some(ast),
            None => return Ok(()),
        },
        None => None,
    };
    let test_file = tree.contains(base_rel);
    if let Some(ast) = &current {
        let new_test_file = base.is_none()
            && changed.iter().any(|c| c.path == path)
            && (has_component(path, "tests") || has_component(path, "benches"));
        if !approved && !test_file && !new_test_file {
            findings.extend(new_markers(path, base.as_ref(), ast));
        }
    }
    if let Some(ast) = &current {
        // Integration tests and benches are separate crates and cannot affect the library.
        let separate_crate = has_component(path, "tests") || has_component(path, "benches");
        if !approved && !separate_crate && !test_file {
            if base.is_none() && candidate_tree.contains(path) {
                findings.extend(foreign_impls(path, &ast.items));
            } else {
                let known: Vec<String> = base
                    .as_ref()
                    .map(|b| gated_modules(&b.items))
                    .unwrap_or_default()
                    .iter()
                    .map(|m| m.ident.to_string())
                    .collect();
                for module in gated_modules(&ast.items) {
                    if let Some((_, items)) = &module.content {
                        if !known.contains(&module.ident.to_string()) {
                            findings.extend(foreign_impls(path, items));
                        }
                    }
                }
            }
        }
    }
    let Some(base) = base else {
        return Ok(());
    };
    let empty = syn::File {
        shebang: None,
        attrs: Vec::new(),
        items: Vec::new(),
    };
    findings.extend(compare(
        path,
        &base,
        current.as_ref().unwrap_or(&empty),
        test_file,
        approved && current.is_some(),
    ));
    Ok(())
}

const HARNESS_FILES: [&str; 5] = [
    ".cargo/config",
    ".cargo/config.toml",
    ".config/nextest.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
];

fn is_harness_file(path: &str) -> bool {
    path.starts_with(".cargo/") || path.contains("/.cargo/") || HARNESS_FILES.contains(&path)
}

fn check_harness(
    inspector: &GitInspector,
    base_rev: &str,
    base_rel: &str,
    path: &str,
    approved: bool,
    findings: &mut Vec<GateFinding>,
) -> Result<(), GateError> {
    if approved {
        return Ok(());
    }
    if is_harness_file(base_rel) || is_harness_file(path) {
        findings.push(finding(
            "TEST_HARNESS_CHANGED",
            path,
            format!("Test execution settings `{path}` were changed"),
        ));
        return Ok(());
    }
    if path != "Cargo.toml" && !path.ends_with("/Cargo.toml") {
        return Ok(());
    }
    let Some(raw) = inspector.file_at_rev(base_rev, base_rel)? else {
        return Ok(());
    };
    let Ok(full) = inspector.safe_join_within_root(path) else {
        return Ok(());
    };
    if !full.is_file() {
        return Ok(());
    }
    let (Ok(before), Ok(after)) = (
        toml::from_str::<toml::Table>(&raw),
        toml::from_str::<toml::Table>(&fs::read_to_string(full)?),
    ) else {
        return Ok(());
    };
    for key in manifest_weakening(&before, &after) {
        findings.push(finding(
            "TEST_HARNESS_CHANGED",
            path,
            format!("Manifest setting `{key}` changes what or how tests run"),
        ));
    }
    Ok(())
}

/// Manifest keys changed in a way that can drop tests or alter their build.
fn manifest_weakening(before: &toml::Table, after: &toml::Table) -> Vec<String> {
    let get = |table: &toml::Table, outer: &str, inner: &str| {
        table.get(outer).and_then(|v| v.get(inner)).cloned()
    };
    let mut out = Vec::new();
    for key in ["test", "doctest", "harness", "path", "required-features"] {
        if get(before, "lib", key) != get(after, "lib", key) {
            out.push(format!("lib.{key}"));
        }
    }
    for key in ["autotests", "autobins", "autolib"] {
        if get(before, "package", key) != get(after, "package", key) {
            out.push(format!("package.{key}"));
        }
    }
    for key in ["profile", "patch", "replace"] {
        if before.get(key) != after.get(key) {
            out.push(key.to_string());
        }
    }
    for target in ["test", "bin", "bench", "example"] {
        let list = |t: &toml::Table| {
            t.get(target)
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
        };
        let (old, new) = (list(before), list(after));
        let disabled = |v: &toml::Value| {
            v.get("test").and_then(toml::Value::as_bool) == Some(false)
                || v.get("harness").and_then(toml::Value::as_bool) == Some(false)
        };
        // A new test or bench entry with a custom path can hijack an auto-discovered target name.
        let suspicious = |v: &toml::Value| {
            disabled(v) || (matches!(target, "test" | "bench") && v.get("path").is_some())
        };
        if old.iter().any(|v| !new.contains(v))
            || new.iter().any(|v| !old.contains(v) && suspicious(v))
        {
            out.push(format!("[[{target}]]"));
        }
    }
    for section in ["features", "dev-dependencies"] {
        let old = before.get(section).and_then(|v| v.as_table());
        for (name, value) in old.into_iter().flatten() {
            if get(after, section, name).as_ref() != Some(value) {
                out.push(format!("{section}.{name}"));
            }
        }
    }
    let dev = |t: &toml::Table| {
        t.get("dev-dependencies")
            .and_then(|v| v.as_table())
            .cloned()
    };
    for (name, value) in dev(after).into_iter().flatten() {
        let old = get(before, "dev-dependencies", &name);
        if old.is_none() && (value.get("path").is_some() || value.get("package").is_some()) {
            out.push(format!("dev-dependencies.{name}"));
        }
    }
    let shared = |t: &toml::Table| get(t, "workspace", "dependencies");
    if let Some(old) = shared(before).as_ref().and_then(toml::Value::as_table) {
        for (name, value) in old {
            let new = shared(after).and_then(|t| t.get(name).cloned());
            let redirected = ["path", "git", "package", "registry"]
                .iter()
                .any(|k| value.get(k) != new.as_ref().and_then(|n| n.get(k)));
            if redirected {
                out.push(format!("workspace.dependencies.{name}"));
            }
        }
    }
    if get(before, "features", "default").is_none() && get(after, "features", "default").is_some() {
        out.push("features.default".to_string());
    }
    out
}

/// Harness files hidden by ignore rules never show up in the Git diff.
fn check_ignored_harness_files(
    inspector: &GitInspector,
    base_rev: &str,
    base_config: Option<&AegisConfig>,
    findings: &mut Vec<GateFinding>,
) -> Result<(), GateError> {
    for path in HARNESS_FILES {
        let full = inspector.root().join(path);
        if full.symlink_metadata().is_err()
            || findings.iter().any(|f| f.file.as_deref() == Some(path))
        {
            continue;
        }
        let same = inspector.file_at_rev(base_rev, path)? == fs::read_to_string(full).ok();
        if !same && !is_approved(inspector, base_config, path)? {
            findings.push(finding(
                "TEST_HARNESS_CHANGED",
                path,
                format!("Test execution settings `{path}` differ from the baseline"),
            ));
        }
    }
    Ok(())
}

fn normalize(dir: &str, relative: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "." | "" => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// Changed data files named by baseline test code, relative to the source, package or workspace.
fn check_referenced_data(
    inspector: &GitInspector,
    base_rev: &str,
    base_config: Option<&AegisConfig>,
    changed: &[ChangedFile],
    tree: &TestTree,
    findings: &mut Vec<GateFinding>,
) -> Result<(), GateError> {
    let targets: BTreeSet<&str> = changed
        .iter()
        .map(|c| c.old_path.as_deref().unwrap_or(&c.path))
        .filter(|p| !p.ends_with(".rs") && !p.ends_with("Cargo.toml") && !p.ends_with("Cargo.lock"))
        .collect();
    if targets.is_empty() {
        return Ok(());
    }
    let files = inspector.files_at_rev(base_rev)?;
    for source in files.iter().filter(|f| f.ends_with(".rs")) {
        let Some(ast) = inspector
            .file_at_rev(base_rev, source)?
            .and_then(|s| parse(&s))
        else {
            continue;
        };
        let inline_tests = ast
            .items
            .iter()
            .any(|i| i.to_token_stream().to_string().contains("# [test]"));
        if !tree.contains(source) && !inline_tests {
            continue;
        }
        let dir = source.rsplit_once('/').map_or("", |(d, _)| d);
        let package = std::iter::successors(Some(dir), |d| {
            (!d.is_empty()).then(|| d.rsplit_once('/').map_or("", |(parent, _)| parent))
        })
        .find(|d| files.contains(&normalize(d, "Cargo.toml").unwrap_or_default()))
        .unwrap_or("");
        let included = included_data(&ast);
        for literal in string_literals(&ast) {
            // A bare name such as "README.md" is usually a fixture the test writes itself.
            if !literal.contains('/') && !included.contains(&literal) {
                continue;
            }
            for root in [dir, package, ""] {
                let Some(path) = normalize(root, &literal) else {
                    continue;
                };
                if targets.contains(path.as_str())
                    && !findings
                        .iter()
                        .any(|f| f.file.as_deref() == Some(path.as_str()))
                    && !is_approved(inspector, base_config, &path)?
                {
                    findings.push(finding(
                        "TEST_FIXTURE_CHANGED",
                        &path,
                        format!("`{path}` is referenced by baseline tests in `{source}`"),
                    ));
                }
            }
        }
    }
    Ok(())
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

fn list_active_nextest_tests(
    workspace_root: &std::path::Path,
    runner: &ToolRunner,
    target_dir: Option<&std::path::Path>,
) -> Result<BTreeSet<String>, Box<GateResult>> {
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
    let target = target_dir.map(|p| p.to_string_lossy().into_owned());
    let env: Vec<(&str, &str)> = target
        .as_deref()
        .map(|t| ("CARGO_TARGET_DIR", t))
        .into_iter()
        .collect();
    let out = runner.run_with_env(workspace_root, "cargo-nextest", &args, &env);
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

    let mut active = BTreeSet::new();
    for (binary, suite) in &parsed.rust_suites {
        for (name, tc) in &suite.testcases {
            let matches_filter = tc
                .filter_match
                .as_ref()
                .is_none_or(|m| m.status == "matches");
            if !tc.ignored && matches_filter {
                active.insert(format!("{binary} {name}"));
            }
        }
    }
    Ok(active)
}
