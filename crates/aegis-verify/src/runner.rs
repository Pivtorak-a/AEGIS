//! Deep verification orchestrator (`aegis verify`): executes Miri, Loom, cargo-mutants,
//! and optional bounded fuzz/Kani checks without masking tool failures.

use crate::VerifyError;
use aegis_core::{GateStatus, GitInspector, ToolRunner};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Evidence record for an individual deep verification tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCheckRecord {
    /// Tool / check name (`miri`, `loom`, `cargo-mutants`, `cargo-fuzz`, `kani`).
    pub check: String,
    /// Exact executed command.
    pub command: String,
    /// Honest execution outcome (`PASS`, `FAIL`, `ERROR`, `SKIPPED`).
    pub status: GateStatus,
    /// Process exit code, if exited normally.
    pub exit_code: Option<i32>,
    /// Execution duration in ms.
    pub duration_ms: u64,
    /// Explicit bounded scope / limitations disclaimer.
    pub scope_limitation: String,
    /// Short captured summary from stdout/stderr.
    pub summary: String,
}

/// Aggregate deep verification evidence written to `.aegis/evidence/<head>/deep-verification.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepVerifyReport {
    /// Commit SHA under verification.
    pub head_commit: String,
    /// Individual deep tool outcomes.
    pub checks: Vec<ToolCheckRecord>,
}

/// Runs Miri, Loom, `cargo-mutants`, and optionally `cargo-fuzz` / `kani` with honest reporting.
pub fn run_deep_verification(
    workspace_root: &Path,
    run_fuzz: bool,
    run_kani: bool,
) -> Result<DeepVerifyReport, VerifyError> {
    let inspector = GitInspector::new(workspace_root);
    let head = inspector.head_commit()?;
    let runner = ToolRunner::new(true);
    let mut checks = Vec::new();

    let miri = runner.run(
        workspace_root,
        "cargo",
        &[
            "+nightly",
            "miri",
            "test",
            "-p",
            "aegis-core",
            "--lib",
            "--locked",
            "--offline",
            "--",
            "kernel::tests",
            "report::tests",
            "git::tests",
        ],
    );
    checks.push(classify_tool(
        "miri",
        miri,
        "Pure core kernel, report and Git helper tests. Excludes process execution.",
    ));

    let miri_verify = runner.run(
        workspace_root,
        "cargo",
        &[
            "+nightly",
            "miri",
            "test",
            "-p",
            "aegis-verify",
            "--lib",
            "--locked",
            "--offline",
        ],
    );
    checks.push(classify_tool(
        "miri-verify",
        miri_verify,
        "Performance input validation and BOM structure tests.",
    ));
    // 2. Loom (`RUSTFLAGS="--cfg loom" cargo test -p aegis-verify --test loom_concurrency`)
    let loom_out = runner.run_with_env(
        workspace_root,
        "cargo",
        &[
            "test",
            "-p",
            "aegis-verify",
            "--test",
            "loom_concurrency",
            "--offline",
            "--locked",
        ],
        &[("RUSTFLAGS", "--cfg loom")],
    );
    checks.push(classify_tool(
        "loom",
        loom_out,
        "Explores all interleavings of 2 bounded threads on ScopeLockTable kernel.",
    ));

    if let Some(loom) = checks.last_mut() {
        loom.command.insert_str(0, "RUSTFLAGS='--cfg loom' ");
    }
    // 3. cargo-mutants on critical decision kernel
    let mutants_dir = inspector.safe_join_within_root(&format!(
        ".aegis/tmp/mutants-{}",
        aegis_core::generate_run_id()
    ))?;
    fs::create_dir_all(&mutants_dir).map_err(|source| VerifyError::Io {
        path: mutants_dir.clone(),
        source,
    })?;
    let mutants_dir_str = mutants_dir.to_string_lossy().into_owned();
    let mut_out = runner.run(
        workspace_root,
        "cargo-mutants",
        &[
            "mutants",
            "--timeout",
            "5",
            "-p",
            "aegis-core",
            "-f",
            "crates/aegis-core/src/kernel.rs",
            "-o",
            &mutants_dir_str,
            "--",
            "--lib",
            "--offline",
            "--locked",
            "--",
            "kernel::tests",
        ],
    );
    let mut mut_record = classify_tool(
        "cargo-mutants",
        mut_out,
        "Mutates critical pure decision kernel (`crates/aegis-core/src/kernel.rs`) only.",
    );
    let outcomes = fs::read_to_string(mutants_dir.join("mutants.out/outcomes.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    if let Some(totals) = outcomes {
        let counts = ["total_mutants", "caught", "missed", "timeout", "unviable"]
            .map(|k| totals[k].as_u64());
        if let [Some(total), Some(caught), Some(missed), Some(timeout), Some(unviable)] = counts {
            mut_record.summary.push_str(&format!(" total={total} caught={caught} missed={missed} timeout={timeout} unviable={unviable}"));
            if !matches!(mut_record.exit_code, Some(0 | 2))
                || timeout > 0
                || total == 0
                || caught == 0
                || caught
                    .checked_add(missed)
                    .and_then(|n| n.checked_add(unviable))
                    != Some(total)
            {
                mut_record.status = GateStatus::Error;
            } else if missed > 0 {
                mut_record.status = GateStatus::Fail;
            }
        } else {
            mut_record.status = GateStatus::Error;
        }
    } else {
        mut_record.status = GateStatus::Error;
    }
    checks.push(mut_record);

    // 4. Optional bounded cargo-fuzz smoke run
    if run_fuzz {
        let fuzz_dir = workspace_root.join("fuzz");
        for target in ["fuzz_aegis_toml", "fuzz_mcp_jsonrpc"] {
            let fuzz_out = runner.run(
                &fuzz_dir,
                "cargo",
                &[
                    "+nightly",
                    "fuzz",
                    "run",
                    target,
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "--",
                    "-runs=300",
                    "-max_total_time=10",
                ],
            );
            checks.push(classify_tool(
            target,
            fuzz_out,
            "Bounded libFuzzer smoke run (300 runs, 10s cap); absence of crash is not proof of completeness.",
        ));
        }
    }
    // 5. Optional Kani bounded model checker (never fake PASS if missing/uninstalled!)
    if run_kani {
        let kani_out = runner.run(
            workspace_root,
            "cargo",
            &["kani", "-p", "aegis-verify", "--lib"],
        );
        checks.push(classify_tool(
            "kani",
            kani_out,
            "Bounded CBMC model check (array len <= 4, unwind=6) with explicit domain assumptions.",
        ));
    }

    let report = DeepVerifyReport {
        head_commit: head.clone(),
        checks,
    };
    let ev_dir = inspector.safe_join_within_root(&format!(".aegis/evidence/{head}"))?;
    fs::create_dir_all(&ev_dir).map_err(|source| VerifyError::Io {
        path: ev_dir.clone(),
        source,
    })?;
    let out_path = inspector
        .safe_join_within_root(&format!(".aegis/evidence/{head}/deep-verification.json"))?;
    let json = serde_json::to_string_pretty(&report)?;
    fs::write(&out_path, format!("{json}\n")).map_err(|source| VerifyError::Io {
        path: out_path,
        source,
    })?;

    Ok(report)
}

fn classify_tool(name: &str, out: aegis_core::ToolOutput, limitation: &str) -> ToolCheckRecord {
    let status = if out.not_found
        || out.crashed
        || out.stderr.contains("no such command")
        || out.stderr.contains("is not installed")
        || (out.is_success()
            && matches!(name, "loom" | "miri" | "miri-verify")
            && !out
                .stdout
                .lines()
                .any(|l| l.starts_with("test result: ok.") && !l.contains("ok. 0 passed")))
    {
        GateStatus::Error
    } else if out.is_success() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    let combined = if out.stderr.trim().is_empty() {
        out.stdout.clone()
    } else {
        format!("{}\n{}", out.stdout, out.stderr)
    };
    let safe = aegis_core::redact_secrets(&combined);
    let summary: String = safe
        .chars()
        .rev()
        .take(4000)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    ToolCheckRecord {
        check: name.to_string(),
        command: aegis_core::redact_secrets(&out.command),
        status,
        exit_code: out.exit_code,
        duration_ms: out.duration_ms,
        scope_limitation: limitation.to_string(),
        summary,
    }
}
