//! Automated Phase 4 Agent Integration Positive & Negative Verification Suite.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_agent::{
    build_context_package, safe_read_context_file, AgentError, AgentExecutionContract,
    AgentProvider, AttemptTracker, ConcurrencyController, ContextPackage, ExecutionProposal,
    LocalDeterministicProvider, McpServer, McpServerConfig, PodmanSandbox, SandboxConfig,
    TaskRequest, TaskSpec,
};
use aegis_core::report::exit_codes;
use aegis_core::{GitInspector, OverallStatus, ToolRunner, ValidationReport};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Phase4Repo {
    dir: PathBuf,
    base_commit: String,
}

impl Phase4Repo {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("aegis-p4-{name}-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("specs")).unwrap();

        fs::write(
            dir.join("Cargo.toml"),
            r#"[package]
name = "agent_sample"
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
            "/target/\n/.aegis/reports/\n/.aegis/evidence/\n/.aegis/tmp/\n/.aegis/worktrees/\n",
        )
        .unwrap();

        fs::write(
            dir.join("src/api.rs"),
            r#"//! Public API helper module.

/// Returns current scaling factor.
#[must_use]
pub const fn unit_scale() -> i32 {
    10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_is_ten() {
        assert_eq!(unit_scale(), 10);
    }
}
"#,
        )
        .unwrap();

        fs::write(
            dir.join("src/caller.rs"),
            r#"//! Caller module using `api`.

use crate::api;

/// Computes scaled output.
#[must_use]
pub const fn compute_scaled(x: i32) -> i32 {
    x * api::unit_scale()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_scaled_value() {
        assert_eq!(compute_scaled(1), 10);
    }
}
"#,
        )
        .unwrap();

        fs::write(
            dir.join("src/lib.rs"),
            r#"//! Sample crate for agent integration tests.

/// API module.
pub mod api;
/// Caller module.
pub mod caller;
"#,
        )
        .unwrap();

        fs::write(
            dir.join("specs/requirements.toml"),
            r#"[[requirements]]
id = "REQ-P4"
title = "Scaling API"
status = "active"
priority = "must"
acceptance_criteria = ["compute_scaled multiplies by unit_scale"]
linked_symbols = ["agent_sample::api::unit_scale"]
linked_tests = ["scale_is_ten"]
"#,
        )
        .unwrap();

        fs::write(
            dir.join("aegis.toml"),
            r#"[project]
name = "agent_sample"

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
justification = "PROJECT_MAP.json"

[[language_policy.allowed]]
language = "gitignore"
filenames = [".gitignore"]
justification = "Git ignore"

[code_intel]
require_map = true
use_scip = false
enable_semver_checks = false

[security]
enable_cargo_audit = false
scan_secrets = true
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
        git(&dir, &["commit", "-m", "Init phase4 fixture"]);

        let map_out = Command::new(aegis_bin())
            .args(["map", "--workspace"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(map_out.status.success());

        git(&dir, &["add", "PROJECT_MAP.json"]);
        git(&dir, &["commit", "-m", "Commit PROJECT_MAP.json"]);
        let base_commit = git(&dir, &["rev-parse", "HEAD"]).trim().to_string();

        Self { dir, base_commit }
    }
}

impl Drop for Phase4Repo {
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

#[test]
fn positive_p4_context_budget_gateway_and_mcp_readonly() {
    let repo = Phase4Repo::new("pos");
    let task = TaskSpec {
        task_id: "task-01".into(),
        description: "Inspect unit_scale".into(),
        base_commit: repo.base_commit.clone(),
        allowed_files: vec!["src/api.rs".into()],
        focus_symbols: vec!["unit_scale".into()],
        max_attempts: 3,
    };

    let budget = 2048;
    let pkg: ContextPackage = build_context_package(&repo.dir, &task, budget).unwrap();
    assert!(pkg.used_bytes <= budget, "used={}", pkg.used_bytes);
    assert_eq!(pkg.task_id, "task-01");

    // Verify CLI `aegis context` works cleanly
    let task_file = repo.dir.join(".aegis/task.toml");
    fs::create_dir_all(task_file.parent().unwrap()).unwrap();
    fs::write(
        &task_file,
        format!(
            "task_id = \"task-01\"\ndescription = \"Check\"\nbase_commit = \"{}\"\nallowed_files = [\"src/api.rs\"]\n",
            repo.base_commit
        ),
    )
    .unwrap();
    let cli_ctx = Command::new(aegis_bin())
        .args(["context", "--workspace"])
        .arg(&repo.dir)
        .args(["--task"])
        .arg(&task_file)
        .args(["--budget-bytes", "2048"])
        .output()
        .unwrap();
    assert_eq!(cli_ctx.status.code(), Some(exit_codes::PASS));
    let actual: Value = serde_json::from_slice(&cli_ctx.stdout).unwrap();
    assert_eq!(actual["used_bytes"], cli_ctx.stdout.len());
    assert!(cli_ctx.stdout.len() <= 2048);
    let _ = fs::remove_file(&task_file);

    // Gateway attempt tracker enforces max 3 attempts
    let mut tracker = AttemptTracker::new(4);
    assert_eq!(tracker.record_attempt().unwrap(), 1);
    assert_eq!(tracker.record_attempt().unwrap(), 2);
    assert_eq!(tracker.record_attempt().unwrap(), 3);
    assert!(matches!(
        tracker.record_attempt(),
        Err(AgentError::AttemptLimitExceeded(_))
    ));

    // Provider-agnostic local deterministic provider + contract enforcement
    let provider = LocalDeterministicProvider;
    let proposal = provider
        .propose_changes(
            &pkg,
            &TaskRequest {
                task_id: "task-01".into(),
                instruction: "Add helper".into(),
            },
        )
        .unwrap();
    assert_eq!(proposal.touched_files, vec!["src/api.rs"]);

    let mut clean_rep = ValidationReport {
        schema_version: 1,
        run_id: "p4-test".into(),
        head_commit: repo.base_commit.clone(),
        base_commit: None,
        worktree_clean: true,
        tree_sha256: "t".into(),
        policy_version: "1".into(),
        policy_sha256: "p".into(),
        validator_version: "0.1.0".into(),
        validator_binary_sha256: "b".into(),
        overall_status: OverallStatus::Pass,
        gates: vec![],
        generated_at_utc: "2026-12-14T00:00:00Z".into(),
        report_integrity_sha256: String::new(),
    };
    clean_rep.seal().unwrap();
    assert!(
        provider
            .verify_proposal(&task, &proposal, &clean_rep)
            .is_err(),
        "an empty synthetic report must never authorize a proposal"
    );

    let out_of_scope_prop = ExecutionProposal {
        provider_name: "local-deterministic".into(),
        touched_files: vec!["aegis.toml".into()],
        summary: "bad".into(),
    };
    assert!(matches!(
        provider.verify_proposal(&task, &out_of_scope_prop, &clean_rep),
        Err(AgentError::ScopeConflict(_))
    ));

    // Verify read-only MCP server does NOT mutate tree and gates `aegis_run_validate`
    let tree_before = GitInspector::new(&repo.dir)
        .compute_workspace_tree_sha256()
        .unwrap();
    let mcp = McpServer::new(McpServerConfig {
        workspace_root: repo.dir.clone(),
        allow_validate: false,
    });
    let init_resp = mcp.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "aegis-mcp");

    let q_resp = mcp.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"aegis_query_symbols","arguments":{"symbol":"unit_scale"}}}"#,
    );
    assert!(q_resp["result"]["structuredContent"]["items"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));

    let val_denied = mcp.handle_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aegis_run_validate","arguments":{}}}"#,
    );
    assert_eq!(val_denied["error"]["code"], -32001);

    let tree_after = GitInspector::new(&repo.dir)
        .compute_workspace_tree_sha256()
        .unwrap();
    assert_eq!(tree_before, tree_after);
}

#[test]
fn neg_p4_01_secret_read_and_traversal_blocked() {
    let repo = Phase4Repo::new("neg01-sec");

    // 1. Secret file `.env` + `.pem`
    fs::write(repo.dir.join(".env"), "DB_PASSWORD=supersecret\n").unwrap();
    fs::write(repo.dir.join("prod.pem"), "private\n").unwrap();
    assert!(matches!(
        safe_read_context_file(&repo.dir, ".env"),
        Err(AgentError::AccessDenied(_))
    ));
    assert!(matches!(
        safe_read_context_file(&repo.dir, "prod.pem"),
        Err(AgentError::AccessDenied(_))
    ));

    // 2. Parent traversal `../etc/passwd`
    assert!(matches!(
        safe_read_context_file(&repo.dir, "../etc/passwd"),
        Err(AgentError::AccessDenied(_))
    ));

    // 3. Symlink escape outside workspace
    #[cfg(unix)]
    {
        let link_path = repo.dir.join("escape_link.txt");
        std::os::unix::fs::symlink("/etc/hosts", &link_path).unwrap();
        assert!(matches!(
            safe_read_context_file(&repo.dir, "escape_link.txt"),
            Err(AgentError::AccessDenied(_))
        ));
    }

    // 4. Inline secret token inside an allowed file is redacted
    let fake_key = format!("AKIA{}", "TEST1234567890AB");
    fs::write(
        repo.dir.join("src/note.txt"),
        format!("normal line\ntoken={fake_key}\n"),
    )
    .unwrap();
    let safe = safe_read_context_file(&repo.dir, "src/note.txt").unwrap();
    assert!(!safe.contains(&fake_key));
    assert!(safe.contains("[REDACTED_SECRET]"));

    // 5. MCP `aegis_read_file` also blocks `.env` and traversal
    let mcp = McpServer::new(McpServerConfig {
        workspace_root: repo.dir.clone(),
        allow_validate: false,
    });
    let resp: Value = mcp.handle_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "aegis_read_file", "arguments": { "path": ".env" } }
        })
        .to_string(),
    );
    assert_eq!(resp["error"]["code"], -32003);
}

#[test]
fn neg_p4_02_sandbox_bypass_and_rootless_honesty() {
    let base_cfg = SandboxConfig {
        image: "localhost/aegis-rust:latest".into(),
        workspace_mount: PathBuf::from("/workspace/example"),
        memory_mb: 1024,
        cpus: "1.0".into(),
        pids_limit: 128,
        require_rootless: true,
        extra_mounts: vec![],
        extra_args: vec![],
    };

    // Valid config produces strict flags
    let valid_args = PodmanSandbox::new(base_cfg.clone())
        .build_podman_args(&["cargo".into(), "test".into()])
        .unwrap();
    assert!(valid_args.contains(&"--network=none".to_string()));
    assert!(valid_args.contains(&"--read-only".to_string()));
    assert!(valid_args.contains(&"--cap-drop=ALL".to_string()));

    // Bypass 1: `--privileged`
    let mut c1 = base_cfg.clone();
    c1.extra_args = vec!["--privileged".into()];
    assert!(matches!(
        PodmanSandbox::new(c1).validate_config(),
        Err(AgentError::SandboxViolation(_))
    ));

    // Bypass 2: `--network=host`
    let mut c2 = base_cfg.clone();
    c2.extra_args = vec!["--network=host".into()];
    assert!(matches!(
        PodmanSandbox::new(c2).validate_config(),
        Err(AgentError::SandboxViolation(_))
    ));

    // Bypass 3: socket mount
    let mut c3 = base_cfg.clone();
    c3.extra_mounts = vec![(
        "/var/run/docker.sock".into(),
        "/var/run/docker.sock".into(),
        true,
    )];
    assert!(matches!(
        PodmanSandbox::new(c3).validate_config(),
        Err(AgentError::SandboxViolation(_))
    ));

    // Bypass 4: credential mount
    let mut c4 = base_cfg.clone();
    c4.extra_mounts = vec![(
        "/home/example/.ssh".into(),
        "/home/example/.ssh".into(),
        true,
    )];
    assert!(matches!(
        PodmanSandbox::new(c4).validate_config(),
        Err(AgentError::SandboxViolation(_))
    ));

    // Bypass 5: writable protected bootstrap mount
    let mut c5 = base_cfg.clone();
    c5.extra_mounts = vec![(
        "/workspace/example/.aegis/bootstrap".into(),
        "/workspace/.aegis/bootstrap".into(),
        false,
    )];
    assert!(matches!(
        PodmanSandbox::new(c5).validate_config(),
        Err(AgentError::SandboxViolation(_))
    ));

    // Honest runtime host check via real `podman info`
    let runner = ToolRunner::new(true);
    let info = PodmanSandbox::inspect_host_rootless(&runner, Path::new("/tmp")).unwrap();
    let prep = PodmanSandbox::new(base_cfg).prepare_execution(
        &runner,
        Path::new("/tmp"),
        &["true".into()],
    );
    if !info.rootless {
        assert!(
            matches!(prep, Err(AgentError::SandboxViolation(_))),
            "must refuse rootful podman when require_rootless=true"
        );
    } else {
        assert!(prep.is_ok());
    }
}

#[test]
fn neg_p4_03_mcp_policy_tamper_rejected() {
    let repo = Phase4Repo::new("neg03-mcp");
    let mcp = McpServer::new(McpServerConfig {
        workspace_root: repo.dir.clone(),
        allow_validate: true,
    });

    for (id, payload) in [
        (
            1,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"modify_policy","arguments":{"strict_lint":false}}}"#,
        ),
        (
            2,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"weaken_gate","arguments":{"gate":"lint"}}}"#,
        ),
        (
            3,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"inject_report","arguments":{"status":"PASS"}}}"#,
        ),
        (
            4,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"aegis_get_status","arguments":{"override_status":"PASS"}}}"#,
        ),
    ] {
        let resp = mcp.handle_line(payload);
        assert_eq!(resp["error"]["code"], -32003, "id={id} resp={resp:?}");
    }
}

#[test]
fn neg_p4_04_parallel_scope_conflict_and_post_merge_revalidation() {
    let repo = Phase4Repo::new("neg04-parallel");

    // Part A: Overlapping task scopes are rejected immediately before spawning worktrees
    let mut ctrl = ConcurrencyController::new(&repo.dir);
    let task_overlap_1 = TaskSpec {
        task_id: "t-ov1".into(),
        description: "Edit api.rs".into(),
        base_commit: repo.base_commit.clone(),
        allowed_files: vec!["src/api.rs".into()],
        focus_symbols: vec![],
        max_attempts: 3,
    };
    let task_overlap_2 = TaskSpec {
        task_id: "t-ov2".into(),
        description: "Overlapping glob".into(),
        base_commit: repo.base_commit.clone(),
        allowed_files: vec!["src/*".into()],
        focus_symbols: vec![],
        max_attempts: 3,
    };
    ctrl.reserve_scope(&task_overlap_1).unwrap();
    assert!(matches!(
        ctrl.reserve_scope(&task_overlap_2),
        Err(AgentError::ScopeConflict(_))
    ));

    ctrl.release_worktree("t-ov1").unwrap();
    // Part B: Two disjoint worktrees pass independently, merge cleanly, and fail post-merge validation
    fs::write(
        repo.dir.join("src/api.rs"),
        r#"//! Public API helper module.

/// Returns current scaling factor.
#[must_use]
pub const fn unit_scale() -> i32 {
    10
}

/// Optional helper v1.
#[must_use]
pub const fn helper_v1() -> i32 {
    5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_is_ten() {
        assert_eq!(unit_scale(), 10);
    }
}
"#,
    )
    .unwrap();
    let regen = Command::new(aegis_bin())
        .args(["map", "--workspace"])
        .arg(&repo.dir)
        .output()
        .unwrap();
    assert!(regen.status.success());
    git(&repo.dir, &["add", "src/api.rs", "PROJECT_MAP.json"]);
    git(&repo.dir, &["commit", "-m", "Add helper_v1"]);
    let base2 = git(&repo.dir, &["rev-parse", "HEAD"]).trim().to_string();

    let mut ctrl2 = ConcurrencyController::new(&repo.dir);
    let ta = TaskSpec {
        task_id: "ta".into(),
        description: "Add multiplier parameter to helper_v1 in api.rs".into(),
        base_commit: base2.clone(),
        allowed_files: vec!["src/api.rs".into()],
        focus_symbols: vec![],
        max_attempts: 3,
    };
    let tb = TaskSpec {
        task_id: "tb".into(),
        description: "Call helper_v1 in caller.rs".into(),
        base_commit: base2.clone(),
        allowed_files: vec!["src/caller.rs".into()],
        focus_symbols: vec![],
        max_attempts: 3,
    };
    let ha = ctrl2.spawn_worktree(&ta).unwrap();
    let hb = ctrl2.spawn_worktree(&tb).unwrap();

    // Branch A: changes signature of `helper_v1` (with updated doc comment, zero test tampering!) -> PASSES on Branch A
    fs::write(
        ha.worktree_path.join("src/api.rs"),
        r#"//! Public API helper module.

/// Returns current scaling factor.
#[must_use]
pub const fn unit_scale() -> i32 {
    10
}

/// Optional helper v1 accepting an explicit multiplier.
#[must_use]
pub const fn helper_v1(mult: i32) -> i32 {
    5 * mult
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_is_ten() {
        assert_eq!(unit_scale(), 10);
    }
}
"#,
    )
    .unwrap();
    let map_a = Command::new(aegis_bin())
        .args(["map", "--workspace"])
        .arg(&ha.worktree_path)
        .output()
        .unwrap();
    assert!(map_a.status.success());
    let val_a = Command::new(aegis_bin())
        .args(["validate", "--workspace"])
        .arg(&ha.worktree_path)
        .args(["--base-commit", &base2])
        .output()
        .unwrap();
    assert_eq!(
        val_a.status.code(),
        Some(exit_codes::PASS),
        "branch A must pass independently:\n{}\n{}",
        String::from_utf8_lossy(&val_a.stdout),
        String::from_utf8_lossy(&val_a.stderr)
    );
    git(
        &ha.worktree_path,
        &["add", "src/api.rs", "PROJECT_MAP.json"],
    );
    git(
        &ha.worktree_path,
        &["commit", "-m", "Update helper_v1 signature"],
    );

    // Branch B: adds caller test calling 0-arg `api::helper_v1()` -> PASSES on Branch B
    fs::write(
        hb.worktree_path.join("src/caller.rs"),
        r#"//! Caller module using `api`.

use crate::api;

/// Computes scaled output.
#[must_use]
pub const fn compute_scaled(x: i32) -> i32 {
    x * api::unit_scale()
}

/// Calls helper v1 directly.
#[must_use]
pub const fn call_helper_v1() -> i32 {
    api::helper_v1()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_scaled_value() {
        assert_eq!(compute_scaled(1), 10);
    }

    #[test]
    fn calls_v1() {
        assert_eq!(call_helper_v1(), 5);
    }
}
"#,
    )
    .unwrap();
    let map_b = Command::new(aegis_bin())
        .args(["map", "--workspace"])
        .arg(&hb.worktree_path)
        .output()
        .unwrap();
    assert!(map_b.status.success());
    let val_b = Command::new(aegis_bin())
        .args(["validate", "--workspace"])
        .arg(&hb.worktree_path)
        .args(["--base-commit", &base2])
        .output()
        .unwrap();
    assert_eq!(
        val_b.status.code(),
        Some(exit_codes::PASS),
        "branch B must pass independently:\n{}\n{}",
        String::from_utf8_lossy(&val_b.stdout),
        String::from_utf8_lossy(&val_b.stderr)
    );
    git(
        &hb.worktree_path,
        &["add", "src/caller.rs", "PROJECT_MAP.json"],
    );
    git(&hb.worktree_path, &["commit", "-m", "Call helper_v1"]);

    // Merge Branch A and Branch B into main (disjoint source files merge cleanly; shared PROJECT_MAP.json is regenerated post-merge)
    git(&repo.dir, &["merge", "--no-edit", &ha.branch_name]);
    git(
        &repo.dir,
        &["merge", "--no-edit", "-X", "ours", &hb.branch_name],
    );
    let map_merged = Command::new(aegis_bin())
        .args(["map", "--workspace"])
        .arg(&repo.dir)
        .output()
        .unwrap();
    assert!(map_merged.status.success());

    // Post-merge re-validation MUST catch the semantic incompatibility!
    let merged_res = ConcurrencyController::verify_merged_integration(&repo.dir, &base2, "0.1.0");
    assert!(
        merged_res.is_err(),
        "post-merge re-validation must reject incompatible individually-green branches"
    );

    let _ = ctrl2.release_worktree("ta");
    let _ = ctrl2.release_worktree("tb");
}
