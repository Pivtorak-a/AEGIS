//! AEGIS CLI entrypoint (`init`, `validate`, `status`, `report`, `bootstrap`).

#[cfg(target_os = "linux")]
mod broker;
mod integration;
#[cfg(target_os = "linux")]
mod isolation;
mod native;
use aegis_agent::{
    build_context_package, load_task_spec, McpServer, McpServerConfig, PodmanSandbox,
};
use aegis_codeintel::{
    build_module_map, build_project_map, compute_change_impact, load_project_map, query_symbols,
};
use aegis_core::report::exit_codes;
use aegis_core::{
    compute_sha256_file, persist_validation_report, verify_report_against_workspace, GateStatus,
    GitInspector, ReportEffectiveStatus, ToolRunner, ValidationReport,
};
use aegis_dashboard::serve_dashboard;
use aegis_gates::{validate_workspace, validate_workspace_raw, ValidateOptions};
use aegis_governance::ratchet::tighten_baseline_counts;
use aegis_governance::{
    compute_ratchet_counts, compute_ratchet_fingerprints, load_baseline, save_baseline,
    RatchetBaseline,
};
use aegis_policy::AegisConfig;
use aegis_verify::run_deep_verification;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "aegis",
    version,
    about = "AEGIS deterministic agentic-development verification orchestrator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Access an independent Linux authority.
    #[cfg(target_os = "linux")]
    Broker {
        socket: PathBuf,
        #[command(subcommand)]
        action: broker::Action,
    },
    /// Run a bounded Linux job with only a read-only disposable checkout.
    #[cfg(target_os = "linux")]
    Isolate {
        #[arg(long)]
        socket: Option<PathBuf>,
        workspace: PathBuf,
        #[arg(long)]
        uid: u32,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// List providers or install/remove Antigravity lifecycle hooks.
    Integration {
        action: String,
        /// Register the strict MCP transport through a vendor CLI.
        #[cfg(target_os = "linux")]
        #[arg(long, requires = "socket")]
        provider: Option<String>,
        /// Absolute path of the dedicated service socket.
        #[cfg(target_os = "linux")]
        #[arg(long, requires = "provider")]
        socket: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Install Antigravity hooks.
    Setup {
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove managed Antigravity hooks, retain history.
    Uninstall {
        #[arg(long)]
        dry_run: bool,
    },
    /// Activate control for future tasks here.
    Enable,
    /// Disable control for future tasks here.
    Disable,
    /// Inspect project configuration.
    Config,
    /// Manage registration (add, remove, list, status, mode, enable, disable, approve, cancel).
    Project {
        action: String,
        #[arg(default_value = ".")]
        path: PathBuf,
        mode: Option<String>,
    },
    /// Show native task summaries.
    History,
    /// Inspect, validate or verify a native task.
    Task {
        #[command(subcommand)]
        command: native::Task,
    },
    /// Process an Antigravity lifecycle event on stdin.
    Hook,

    /// Check local tools without building the workspace or installing packages.
    Doctor {
        /// Check tools for the configured optional gates in this directory.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Initialize `aegis.toml` in a repository.
    Init {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Project name override.
        #[arg(long)]
        name: Option<String>,
        /// Overwrite existing `aegis.toml`.
        #[arg(long)]
        force: bool,
    },
    /// Run deterministic validation gates and write commit-bound report.
    Validate {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Base git commit or ref for diff-based integrity/scope/protected checks.
        #[arg(long)]
        base_commit: Option<String>,
        /// Allowed write-scope glob(s) relative to workspace root.
        #[arg(long = "scope")]
        scope_globs: Vec<String>,
        /// Fail if git working tree is dirty.
        #[arg(long)]
        strict_clean: bool,
        /// Require an explicit ancestor `--base-commit` (or `[policy].default_base_rev`) distinct from `HEAD`.
        #[arg(long)]
        require_base: bool,
        /// Require sandboxed execution (`AEGIS_IN_SANDBOX`) before running host Cargo compilation or tests.
        #[arg(long)]
        require_sandbox: bool,
        /// Emit full ValidationReport JSON to stdout.
        #[arg(long)]
        json: bool,
        /// Optional extra output path for JSON report.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Display repository status and verify latest commit-bound validation report.
    Status {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Require report `validator_binary_sha256` to match this expected SHA-256 hex digest.
        #[arg(long)]
        trusted_validator_sha256: Option<String>,
        /// Emit machine-readable JSON status.
        #[arg(long)]
        json: bool,
    },
    /// Verify or inspect a previously generated ValidationReport JSON file.
    Report {
        /// Path to the report JSON file.
        #[arg(long)]
        verify: PathBuf,
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Require report `validator_binary_sha256` to match this expected SHA-256 hex digest.
        #[arg(long)]
        trusted_validator_sha256: Option<String>,
        /// Emit machine-readable verification result.
        #[arg(long)]
        json: bool,
    },
    /// Manage `.aegis/bootstrap` frozen ancestor validator artifacts.
    Bootstrap {
        #[command(subcommand)]
        action: BootstrapAction,
    },
    /// Generate, verify, or project Code Intelligence maps (`PROJECT_MAP.json` / `MODULE_MAP.json`).
    Map {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Rebuild from scratch and verify `PROJECT_MAP.json` matches without writing.
        #[arg(long)]
        check: bool,
        /// Disable `rust-analyzer scip` indexing (AST + cargo metadata only).
        #[arg(long)]
        no_scip: bool,
        /// Emit on-demand `MODULE_MAP.json` for a single workspace crate instead of writing PROJECT_MAP.json.
        #[arg(long)]
        module: Option<String>,
        /// Custom output file path for `MODULE_MAP.json` (when `--module` is set).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Query indexed symbols from `PROJECT_MAP.json`.
    Query {
        /// Case-insensitive substring matching symbol name, qualified name, or SCIP ID.
        #[arg(long)]
        symbol: String,
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Compute Change Impact over confirmed (and labeled inferred) reverse dependencies.
    Impact {
        /// Changed workspace-relative file path.
        #[arg(long)]
        file: String,
        /// Optional target symbol substring filter.
        #[arg(long)]
        symbol: Option<String>,
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Onboard an existing repository non-destructively with baseline debt ratcheting.
    Adopt {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Tighten existing `.aegis/baseline.json` ceilings monotonically to current counts.
        #[arg(long)]
        tighten: bool,
        /// Emit machine-readable JSON baseline summary.
        #[arg(long)]
        json: bool,
    },
    /// Assemble a budget-enforced ContextPackage for an agent task.
    Context {
        /// Path to task TOML specification.
        #[arg(long)]
        task: PathBuf,
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Maximum serialized JSON byte budget.
        #[arg(long, default_value = "32768")]
        budget_bytes: usize,
    },
    /// Run JSON-RPC 2.0 MCP server over stdin/stdout.
    McpServer {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Grant execution permission for `aegis_run_validate`.
        #[arg(long)]
        allow_validate: bool,
        /// Enable an isolated MCP Apps test widget.
        #[arg(long)]
        ui_probe: bool,
        /// Enable native evidence and requests for this workspace.
        #[arg(long)]
        native: bool,
    },
    /// Inspect host Podman rootless sandbox capability honestly.
    SandboxCheck {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Run deep verification tools (Miri, Loom, cargo-mutants, optional fuzz and Kani).
    Verify {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Include bounded cargo-fuzz smoke run (`-runs=300 -max_total_time=10`).
        #[arg(long)]
        fuzz: bool,
        /// Include Kani bounded model-checking run (`cargo kani -p aegis-verify`).
        #[arg(long)]
        kani: bool,
        /// Emit full JSON report to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Serve the read-only pure-Rust Axum web dashboard (default loopback 127.0.0.1:8080).
    Dashboard {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// TCP listen address.
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
    },
}

#[derive(Subcommand)]
enum BootstrapAction {
    /// Freeze the current executable into `.aegis/bootstrap/aegis-bootstrap` with SHA-256 and commit manifest.
    Freeze {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Phase identifier label recorded in manifest.
        #[arg(long, default_value = "phase-1")]
        phase: String,
    },
    /// Verify frozen bootstrap binary integrity and ensure `source_commit` is an ancestor of `HEAD`.
    Verify {
        /// Workspace root path.
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Allow `source_commit == HEAD` (only valid immediately at freeze commit before docs commit).
        #[arg(long)]
        allow_same_commit: bool,
        /// Optional out-of-band SHA-256 digest that `.aegis/bootstrap/aegis-bootstrap` must match.
        #[arg(long)]
        expected_sha256: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct BootstrapManifest {
    source_commit: String,
    binary_sha256: String,
    validator_version: String,
    phase: String,
    frozen_at_utc: String,
}

#[derive(Debug, Serialize)]
struct ReportVerifyOutput {
    valid: bool,
    effective_status: ReportEffectiveStatus,
    rule_id: String,
    reason: String,
    report_head_commit: Option<String>,
    current_head_commit: String,
    run_id: Option<String>,
    validator_binary_sha256: Option<String>,
}

fn main() -> ExitCode {
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsStr::new("hook")])
    {
        return ExitCode::from(u8::try_from(native::hook()).unwrap_or(2));
    }
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("AEGIS ERROR: {err}");
            exit_codes::ERROR
        }
    };
    ExitCode::from(u8::try_from(code).unwrap_or(2))
}

fn run(cli: Cli) -> Result<i32, String> {
    match cli.command {
        #[cfg(target_os = "linux")]
        Commands::Broker { socket, action } => {
            broker::run(&socket, action).map_err(|e| e.to_string())
        }
        #[cfg(target_os = "linux")]
        Commands::Isolate {
            socket,
            workspace,
            uid,
            command,
        } => {
            let path = workspace.canonicalize().map_err(|e| e.to_string())?;
            if uid == 0 || uid == u32::MAX || !path.is_dir() || path.parent().is_none() {
                return Err("select a dedicated uid and sanitized workspace".into());
            }
            let mut profile = isolation::isolated();
            if let Some(socket) = socket {
                let client = std::env::current_exe().map_err(|e| e.to_string())?;
                profile
                    .arg("--ro-bind")
                    .arg(socket.canonicalize().map_err(|e| e.to_string())?)
                    .args(["/broker.sock", "--ro-bind"])
                    .arg(client)
                    .arg("/aegis");
            }
            let result = isolation::drop_to(
                profile
                    .arg("--ro-bind")
                    .arg(path)
                    .args(["/work", "--chdir", "/work"]),
                uid,
            )
            .args(command)
            .status()
            .map_err(|e| e.to_string())?;
            Ok(result.code().unwrap_or(2))
        }
        Commands::Integration {
            action,
            dry_run,
            #[cfg(target_os = "linux")]
            provider,
            #[cfg(target_os = "linux")]
            socket,
        } => {
            #[cfg(target_os = "linux")]
            if let (Some(provider), Some(socket)) = (provider, socket) {
                return integration::connect(&action, &provider, &socket, dry_run)
                    .map_err(|e| e.to_string());
            }
            integration::run(&action, dry_run)
        }
        Commands::Setup { dry_run } => integration::run("install", dry_run),
        Commands::Uninstall { dry_run } => integration::run("remove", dry_run),
        Commands::Enable => {
            native::print_result(aegis_agent::native::project("enable", ".".as_ref(), None))
        }
        Commands::Disable => {
            native::print_result(aegis_agent::native::project("disable", ".".as_ref(), None))
        }
        Commands::Config => {
            native::print_result(aegis_agent::native::project("status", ".".as_ref(), None))
        }
        Commands::Project { action, path, mode } => native::print_result(
            aegis_agent::native::project(&action, &path, mode.as_deref()),
        ),
        Commands::History => native::print_result(aegis_agent::native::history(None)),
        Commands::Task { command } => native::run(command),
        Commands::Hook => Ok(native::hook()),
        Commands::Doctor { workspace, json } => cmd_doctor(&workspace, json),
        Commands::Init {
            workspace,
            name,
            force,
        } => cmd_init(&workspace, name.as_deref(), force),
        Commands::Validate {
            workspace,
            base_commit,
            scope_globs,
            strict_clean,
            require_base,
            require_sandbox,
            json,
            output,
        } => cmd_validate(
            &workspace,
            base_commit,
            scope_globs,
            strict_clean,
            require_base,
            require_sandbox,
            json,
            output.as_deref(),
        ),
        Commands::Status {
            workspace,
            trusted_validator_sha256,
            json,
        } => cmd_status(&workspace, trusted_validator_sha256.as_deref(), json),
        Commands::Report {
            verify,
            workspace,
            trusted_validator_sha256,
            json,
        } => cmd_report_verify(
            &workspace,
            &verify,
            trusted_validator_sha256.as_deref(),
            json,
        ),
        Commands::Bootstrap { action } => match action {
            BootstrapAction::Freeze { workspace, phase } => {
                cmd_bootstrap_freeze(&workspace, &phase)
            }
            BootstrapAction::Verify {
                workspace,
                allow_same_commit,
                expected_sha256,
            } => cmd_bootstrap_verify(&workspace, allow_same_commit, expected_sha256.as_deref()),
        },
        Commands::Map {
            workspace,
            check,
            no_scip,
            module,
            output,
        } => cmd_map(
            &workspace,
            check,
            no_scip,
            module.as_deref(),
            output.as_deref(),
        ),
        Commands::Query {
            symbol,
            workspace,
            json,
        } => cmd_query(&workspace, &symbol, json),
        Commands::Impact {
            file,
            symbol,
            workspace,
            json,
        } => cmd_impact(&workspace, &file, symbol.as_deref(), json),
        Commands::Adopt {
            workspace,
            tighten,
            json,
        } => cmd_adopt(&workspace, tighten, json),
        Commands::Context {
            task,
            workspace,
            budget_bytes,
        } => cmd_context(&workspace, &task, budget_bytes),
        Commands::McpServer {
            workspace,
            allow_validate,
            ui_probe,
            native,
        } => cmd_mcp_server(&workspace, allow_validate, ui_probe, native),
        Commands::SandboxCheck { workspace } => cmd_sandbox_check(&workspace),
        Commands::Verify {
            workspace,
            fuzz,
            kani,
            json,
        } => cmd_verify(&workspace, fuzz, kani, json),
        Commands::Dashboard { workspace, bind } => cmd_dashboard(&workspace, &bind),
    }
}

fn cmd_init(workspace: &Path, name: Option<&str>, force: bool) -> Result<i32, String> {
    let cfg_path = GitInspector::new(workspace)
        .safe_join_within_root("aegis.toml")
        .map_err(|e| e.to_string())?;
    if cfg_path.exists() && !force {
        return Err(format!(
            "{} already exists (use --force to overwrite)",
            cfg_path.display()
        ));
    }
    let proj_name = name
        .map(ToString::to_string)
        .or_else(|| {
            workspace.canonicalize().ok().and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(ToString::to_string)
            })
        })
        .unwrap_or_else(|| "aegis-project".to_string());
    let rendered = AegisConfig::default_toml(&proj_name);
    fs::write(&cfg_path, rendered).map_err(|e| format!("write failed: {e}"))?;
    println!("Initialized {}", cfg_path.display());
    Ok(exit_codes::PASS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_validate(
    workspace: &Path,
    base_commit: Option<String>,
    scope_globs: Vec<String>,
    strict_clean: bool,
    require_base: bool,
    require_sandbox: bool,
    json_out: bool,
    output: Option<&Path>,
) -> Result<i32, String> {
    let exe_path = std::env::current_exe().ok();
    let opts = ValidateOptions {
        workspace_root: workspace.to_path_buf(),
        base_commit,
        scope_globs,
        strict_clean,
        require_base,
        require_sandbox,
        validator_binary_path: exe_path,
        validator_version: env!("CARGO_PKG_VERSION").to_string(),
        offline: true,
    };

    let report = match validate_workspace(&opts) {
        Ok(r) => r,
        Err(err) => {
            if json_out {
                let err_json = serde_json::json!({
                    "overall_status": "ERROR",
                    "rule_id": "VALIDATION_SETUP_ERROR",
                    "message": err.to_string(),
                });
                println!("{err_json}");
            } else {
                eprintln!("VALIDATION ERROR: {err}");
            }
            return Ok(exit_codes::ERROR);
        }
    };

    let commit_report_path = persist_validation_report(workspace, &report)
        .map_err(|e| format!("failed persisting validation report: {e}"))?;

    let serialized = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed serializing report: {e}"))?;

    if let Some(custom_path) = output {
        if let Some(parent) = custom_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("failed creating parent dir: {e}"))?;
        }
        fs::write(custom_path, &serialized)
            .map_err(|e| format!("failed writing output report: {e}"))?;
    }

    if json_out {
        println!("{serialized}");
    } else {
        println!(
            "AEGIS Validation: {:?} (commit={}, clean={}, gates={}, run_id={})",
            report.overall_status,
            &report.head_commit[..report.head_commit.len().min(12)],
            report.worktree_clean,
            report.gates.len(),
            report.run_id
        );
        for g in &report.gates {
            println!(
                "  [{:?}] {} ({}) - {}",
                g.status, g.gate, g.rule_id, g.message
            );
        }
        println!("Report written to {}", commit_report_path.display());
    }

    Ok(report.exit_code())
}

fn cmd_status(
    workspace: &Path,
    trusted_validator_sha256: Option<&str>,
    json_out: bool,
) -> Result<i32, String> {
    let latest = GitInspector::new(workspace)
        .safe_join_within_root(".aegis/reports/latest.json")
        .map_err(|e| e.to_string())?;
    if !latest.is_file() {
        let inspector = GitInspector::new(workspace);
        let head = inspector
            .head_commit()
            .unwrap_or_else(|_| "unknown".to_string());
        if json_out {
            let out = ReportVerifyOutput {
                valid: false,
                effective_status: ReportEffectiveStatus::Missing,
                rule_id: "REPORT_MISSING".to_string(),
                reason: "No latest validation report found at .aegis/reports/latest.json"
                    .to_string(),
                report_head_commit: None,
                current_head_commit: head,
                run_id: None,
                validator_binary_sha256: None,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "No validation report found at {} (HEAD={head})",
                latest.display()
            );
        }
        return Ok(exit_codes::STALE_OR_TAMPERED);
    }
    cmd_report_verify(workspace, &latest, trusted_validator_sha256, json_out)
}

fn cmd_report_verify(
    workspace: &Path,
    report_path: &Path,
    trusted_validator_sha256: Option<&str>,
    json_out: bool,
) -> Result<i32, String> {
    let inspector = GitInspector::new(workspace);
    let (_, current_policy_sha) = AegisConfig::load(workspace).map_err(|e| e.to_string())?;

    let raw = fs::read_to_string(report_path)
        .map_err(|e| format!("failed reading {}: {e}", report_path.display()))?;
    let report: ValidationReport =
        serde_json::from_str(&raw).map_err(|e| format!("invalid report JSON: {e}"))?;

    let ver = verify_report_against_workspace(
        &inspector,
        &report,
        &current_policy_sha,
        trusted_validator_sha256,
    )
    .map_err(|e| e.to_string())?;

    let out = ReportVerifyOutput {
        valid: ver.valid,
        effective_status: ver.effective_status,
        rule_id: ver.rule_id.clone(),
        reason: ver.reason.clone(),
        report_head_commit: ver.report_head_commit,
        current_head_commit: ver.current_head_commit,
        run_id: ver.run_id,
        validator_binary_sha256: ver.validator_binary_sha256,
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!("[{}] {}", out.rule_id, out.reason);
    }

    if ver.valid {
        Ok(report.exit_code())
    } else {
        Ok(exit_codes::STALE_OR_TAMPERED)
    }
}

fn cmd_bootstrap_freeze(workspace: &Path, phase: &str) -> Result<i32, String> {
    let inspector = GitInspector::new(workspace);
    let head_commit = inspector.head_commit().map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let bootstrap_dir = GitInspector::new(workspace)
        .safe_join_within_root(".aegis/bootstrap")
        .map_err(|e| e.to_string())?;
    fs::create_dir_all(&bootstrap_dir)
        .map_err(|e| format!("failed creating bootstrap dir: {e}"))?;

    for name in ["aegis-bootstrap", "aegis-bootstrap.sha256", "manifest.json"] {
        if bootstrap_dir.join(name).is_symlink() {
            return Err("Refusing to overwrite bootstrap symlink".into());
        }
    }
    let target_bin = bootstrap_dir.join("aegis-bootstrap");
    fs::copy(&exe, &target_bin).map_err(|e| format!("failed copying binary: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&target_bin, perms)
            .map_err(|e| format!("failed setting permissions: {e}"))?;
    }

    let binary_sha256 = compute_sha256_file(&target_bin).map_err(|e| e.to_string())?;
    let sha_file = bootstrap_dir.join("aegis-bootstrap.sha256");
    fs::write(
        &sha_file,
        format!("{binary_sha256}  .aegis/bootstrap/aegis-bootstrap\n"),
    )
    .map_err(|e| format!("failed writing sha256 file: {e}"))?;

    let manifest = BootstrapManifest {
        source_commit: head_commit,
        binary_sha256,
        validator_version: env!("CARGO_PKG_VERSION").to_string(),
        phase: phase.to_string(),
        frozen_at_utc: jiff::Timestamp::now().to_string(),
    };
    let manifest_path = bootstrap_dir.join("manifest.json");
    let manifest_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    fs::write(&manifest_path, manifest_json)
        .map_err(|e| format!("failed writing manifest: {e}"))?;

    println!(
        "Frozen bootstrap binary at {} (sha256={})",
        target_bin.display(),
        manifest.binary_sha256
    );
    Ok(exit_codes::PASS)
}

fn cmd_bootstrap_verify(
    workspace: &Path,
    allow_same_commit: bool,
    expected_sha256: Option<&str>,
) -> Result<i32, String> {
    let inspector = GitInspector::new(workspace);
    let head = inspector.head_commit().map_err(|e| e.to_string())?;
    let bootstrap_dir = GitInspector::new(workspace)
        .safe_join_within_root(".aegis/bootstrap")
        .map_err(|e| e.to_string())?;
    let bin_path = bootstrap_dir.join("aegis-bootstrap");
    let manifest_path = bootstrap_dir.join("manifest.json");
    let sha_path = bootstrap_dir.join("aegis-bootstrap.sha256");

    if !bin_path.is_file() || !manifest_path.is_file() || !sha_path.is_file() {
        eprintln!(
            "Bootstrap artifacts missing under {}",
            bootstrap_dir.display()
        );
        return Ok(exit_codes::FAIL);
    }

    let actual_sha = compute_sha256_file(&bin_path).map_err(|e| e.to_string())?;
    let manifest_raw = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let manifest: BootstrapManifest =
        serde_json::from_str(&manifest_raw).map_err(|e| e.to_string())?;
    let sha_raw = fs::read_to_string(&sha_path).map_err(|e| e.to_string())?;
    let sha_first = sha_raw.split_whitespace().next().unwrap_or_default();

    if actual_sha != manifest.binary_sha256 || actual_sha != sha_first {
        eprintln!(
            "Bootstrap SHA-256 mismatch: actual={actual_sha}, manifest={}",
            manifest.binary_sha256
        );
        return Ok(exit_codes::STALE_OR_TAMPERED);
    }

    if let Some(expected) = expected_sha256 {
        if !actual_sha.eq_ignore_ascii_case(expected) {
            eprintln!(
                "Bootstrap expected SHA-256 mismatch: actual={actual_sha}, expected={expected}"
            );
            return Ok(exit_codes::STALE_OR_TAMPERED);
        }
    }

    if !allow_same_commit && manifest.source_commit == head {
        eprintln!(
            "Bootstrap source_commit ({}) matches HEAD ({head}); cannot self-certify validator commit",
            manifest.source_commit
        );
        return Ok(exit_codes::FAIL);
    }

    let is_anc = inspector
        .is_ancestor(&manifest.source_commit, &head)
        .map_err(|e| e.to_string())?;
    if !is_anc {
        eprintln!(
            "Bootstrap source_commit ({}) is NOT an ancestor of HEAD ({head})",
            manifest.source_commit
        );
        return Ok(exit_codes::FAIL);
    }

    println!(
        "Bootstrap verified: phase={}, source_commit={}, sha256={}",
        manifest.phase, manifest.source_commit, actual_sha
    );
    Ok(exit_codes::PASS)
}

fn cmd_map(
    workspace: &Path,
    check: bool,
    no_scip: bool,
    module_crate: Option<&str>,
    output: Option<&Path>,
) -> Result<i32, String> {
    let (config, _) = AegisConfig::load(workspace).map_err(|e| e.to_string())?;
    let use_scip = if no_scip {
        false
    } else {
        config.code_intel.as_ref().is_none_or(|c| c.use_scip)
    };
    let runner = ToolRunner::new(true);

    if let Some(crate_name) = module_crate {
        let map = build_project_map(workspace, &config.project.name, &runner, use_scip)
            .map_err(|e| e.to_string())?;
        let Some(mod_map) = build_module_map(&map, crate_name) else {
            return Err(format!("workspace crate `{crate_name}` not found"));
        };
        let rendered = serde_json::to_string_pretty(&mod_map).map_err(|e| e.to_string())?;
        if let Some(out_path) = output {
            fs::write(out_path, &rendered).map_err(|e| e.to_string())?;
            println!(
                "Wrote MODULE_MAP for `{crate_name}` to {}",
                out_path.display()
            );
        } else {
            println!("{rendered}");
        }
        return Ok(exit_codes::PASS);
    }

    let fresh = build_project_map(workspace, &config.project.name, &runner, use_scip)
        .map_err(|e| e.to_string())?;
    let map_path = GitInspector::new(workspace)
        .safe_join_within_root("PROJECT_MAP.json")
        .map_err(|e| e.to_string())?;

    if check {
        if !map_path.is_file() {
            eprintln!("PROJECT_MAP.json missing at {}", map_path.display());
            return Ok(exit_codes::FAIL);
        }
        let existing = load_project_map(workspace).map_err(|e| e.to_string())?;
        if existing == fresh {
            println!(
                "PROJECT_MAP.json is up-to-date ({} crates, {} symbols, {} edges, scip={})",
                fresh.crates.len(),
                fresh.symbols.len(),
                fresh.reference_edges.len(),
                fresh.scip_indexed
            );
            return Ok(exit_codes::PASS);
        }
        eprintln!("PROJECT_MAP.json is stale or differs from workspace index");
        return Ok(exit_codes::FAIL);
    }

    let rendered = serde_json::to_string_pretty(&fresh).map_err(|e| e.to_string())?;
    fs::write(&map_path, format!("{rendered}\n")).map_err(|e| e.to_string())?;
    println!(
        "Generated {} ({} crates, {} symbols, {} edges, scip={})",
        map_path.display(),
        fresh.crates.len(),
        fresh.symbols.len(),
        fresh.reference_edges.len(),
        fresh.scip_indexed
    );
    Ok(exit_codes::PASS)
}

fn cmd_query(workspace: &Path, symbol: &str, json_out: bool) -> Result<i32, String> {
    let map = load_project_map(workspace).map_err(|e| e.to_string())?;
    let matches = query_symbols(&map, symbol);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&matches).map_err(|e| e.to_string())?
        );
    } else {
        println!("Found {} matching symbol(s) for `{symbol}`:", matches.len());
        for s in matches {
            println!(
                "  {}:{} [{:?}] {} -> {}",
                s.file, s.line_start, s.visibility, s.qualified_name, s.signature
            );
        }
    }
    Ok(exit_codes::PASS)
}

fn cmd_impact(
    workspace: &Path,
    file: &str,
    symbol: Option<&str>,
    json_out: bool,
) -> Result<i32, String> {
    let map = load_project_map(workspace).map_err(|e| e.to_string())?;
    let report = compute_change_impact(&map, file, symbol);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Impact for `{}` (symbol={:?}): {} dependent(s)",
            report.target_file,
            report.target_symbol,
            report.affected.len()
        );
        for hit in &report.affected {
            println!(
                "  [hop={}, {:?}] {} ({}) via {}",
                hit.hop_distance, hit.confidence, hit.file, hit.crate_name, hit.via
            );
        }
    }
    Ok(exit_codes::PASS)
}

fn cmd_adopt(workspace: &Path, tighten: bool, json_out: bool) -> Result<i32, String> {
    let cfg_path = GitInspector::new(workspace)
        .safe_join_within_root("aegis.toml")
        .map_err(|e| e.to_string())?;
    if !cfg_path.is_file() {
        let proj_name = workspace
            .canonicalize()
            .ok()
            .and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| "adopted-project".to_string());
        let mut rendered = AegisConfig::default_toml(&proj_name);
        rendered
            .push_str("\n[ratchet]\nenabled = true\nbaseline_path = \".aegis/baseline.json\"\n");
        fs::write(&cfg_path, rendered).map_err(|e| format!("write aegis.toml failed: {e}"))?;
    } else {
        let (parsed, _) = AegisConfig::load(workspace).map_err(|e| e.to_string())?;
        if parsed.ratchet.is_none() {
            let mut updated = fs::read_to_string(&cfg_path).map_err(|e| e.to_string())?;
            updated.push_str(
                "\n[ratchet]\nenabled = true\nbaseline_path = \".aegis/baseline.json\"\n",
            );
            fs::write(&cfg_path, updated).map_err(|e| format!("update aegis.toml failed: {e}"))?;
        }
    }

    let (config, _) = AegisConfig::load(workspace).map_err(|e| e.to_string())?;
    let baseline_rel = config
        .ratchet
        .as_ref()
        .map_or(".aegis/baseline.json", |r| r.baseline_path.as_str());
    let inspector = GitInspector::new(workspace);
    let baseline_path = inspector
        .safe_join_within_root(baseline_rel)
        .map_err(|e| e.to_string())?;

    if baseline_path.is_file() && !tighten {
        if json_out {
            println!(
                "{}",
                serde_json::json!({
                    "error": "BASELINE_ALREADY_EXISTS",
                    "message": "Refusing to overwrite existing ratchet baseline without --tighten",
                    "path": baseline_path.display().to_string()
                })
            );
        } else {
            eprintln!(
                "BASELINE_ALREADY_EXISTS: {} already exists; pass --tighten to shrink ceilings monotonically",
                baseline_path.display()
            );
        }
        return Ok(exit_codes::FAIL);
    }

    let exe_path = std::env::current_exe().ok();
    let opts = ValidateOptions {
        workspace_root: workspace.to_path_buf(),
        base_commit: None,
        scope_globs: Vec::new(),
        strict_clean: false,
        require_base: false,
        require_sandbox: false,
        validator_binary_path: exe_path,
        validator_version: env!("CARGO_PKG_VERSION").to_string(),
        offline: true,
    };

    let raw_report = validate_workspace_raw(&opts).map_err(|e| e.to_string())?;
    if raw_report
        .gates
        .iter()
        .any(|g| matches!(g.status, GateStatus::Error))
    {
        return Err("cannot adopt repository while a required tool reports ERROR".to_string());
    }

    let raw_counts = compute_ratchet_counts(&raw_report.gates);
    let raw_fps = compute_ratchet_fingerprints(&raw_report.gates);
    let (next_counts, next_fps) = if tighten && baseline_path.is_file() {
        let old = load_baseline(&baseline_path).map_err(|e| e.to_string())?;
        let next_counts = tighten_baseline_counts(&old.counts_by_rule, &raw_counts);
        let next_fps = if old.defect_fingerprints.is_empty() {
            raw_fps
        } else {
            tighten_baseline_counts(&old.defect_fingerprints, &raw_fps)
        };
        (next_counts, next_fps)
    } else {
        (raw_counts, raw_fps)
    };
    let total_violations: usize = next_counts.values().sum();
    let baseline = RatchetBaseline {
        schema_version: 1,
        baseline_commit: raw_report.head_commit,
        counts_by_rule: next_counts,
        defect_fingerprints: next_fps,
        total_violations,
    };
    save_baseline(&baseline_path, &baseline).map_err(|e| e.to_string())?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&baseline).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Adopted workspace `{}` into {} (total baselined violations={})",
            workspace.display(),
            baseline_path.display(),
            baseline.total_violations
        );
    }
    Ok(exit_codes::PASS)
}

fn cmd_context(workspace: &Path, task_path: &Path, budget_bytes: usize) -> Result<i32, String> {
    let spec = load_task_spec(task_path).map_err(|e| e.to_string())?;
    let pkg = build_context_package(workspace, &spec, budget_bytes).map_err(|e| e.to_string())?;
    let rendered = serde_json::to_string(&pkg).map_err(|e| e.to_string())?;
    print!("{rendered}");
    Ok(exit_codes::PASS)
}

fn cmd_mcp_server(
    workspace: &Path,
    allow_validate: bool,
    ui_probe: bool,
    native: bool,
) -> Result<i32, String> {
    let server = McpServer::new(McpServerConfig {
        workspace_root: workspace.to_path_buf(),
        allow_validate,
    });
    let server = if native { server.with_native() } else { server };
    let server = if ui_probe {
        server.with_ui_probe()
    } else {
        server
    };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    server
        .serve(stdin.lock(), stdout.lock())
        .map_err(|e| e.to_string())?;
    Ok(exit_codes::PASS)
}

fn cmd_sandbox_check(workspace: &Path) -> Result<i32, String> {
    let runner = ToolRunner::new(true);
    match PodmanSandbox::inspect_host_rootless(&runner, workspace) {
        Ok(info) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?
            );
            Ok(exit_codes::PASS)
        }
        Err(err) => {
            eprintln!("SANDBOX CHECK ERROR: {err}");
            Ok(exit_codes::ERROR)
        }
    }
}

fn cmd_verify(workspace: &Path, fuzz: bool, kani: bool, json_out: bool) -> Result<i32, String> {
    let report = run_deep_verification(workspace, fuzz, kani).map_err(|e| e.to_string())?;
    let has_error = report
        .checks
        .iter()
        .any(|c| matches!(c.status, GateStatus::Error));
    let has_fail = report
        .checks
        .iter()
        .any(|c| matches!(c.status, GateStatus::Fail));

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!("AEGIS Deep Verification (commit={}):", report.head_commit);
        for c in &report.checks {
            println!(
                "  [{:?}] {} (exit={:?}, {}ms) - {}",
                c.status, c.check, c.exit_code, c.duration_ms, c.scope_limitation
            );
        }
    }

    if has_error {
        Ok(exit_codes::ERROR)
    } else if has_fail {
        Ok(exit_codes::FAIL)
    } else {
        Ok(exit_codes::PASS)
    }
}

fn cmd_dashboard(workspace: &Path, bind: &str) -> Result<i32, String> {
    serve_dashboard(workspace, bind).map_err(|e| e.to_string())?;
    Ok(exit_codes::PASS)
}

fn cmd_doctor(root: &Path, json: bool) -> Result<i32, String> {
    let config = if root.join("aegis.toml").exists() {
        Some(AegisConfig::load(root).map_err(|e| e.to_string())?.0)
    } else {
        None
    };
    let mut probes = vec![
        ("git", vec!["--version"]),
        ("rustc", vec!["--version"]),
        ("cargo", vec!["--version"]),
        ("cargo", vec!["fmt", "--version"]),
        ("cargo", vec!["clippy", "--version"]),
        ("cargo-nextest", vec!["nextest", "--version"]),
    ];
    if let Some(c) = config {
        if c.code_intel.as_ref().is_none_or(|x| x.use_scip) {
            probes.push(("rust-analyzer", vec!["--version"]));
        }
        if c.code_intel.is_some_and(|x| x.enable_semver_checks) {
            probes.push(("cargo-semver-checks", vec!["--version"]));
        }
        if c.dependencies.is_some_and(|x| x.require_cargo_deny) {
            probes.push(("cargo-deny", vec!["--version"]));
        }
        if c.security.is_some_and(|x| x.enable_cargo_audit) {
            probes.push(("cargo-audit", vec!["--version"]));
        }
        if c.sbom.is_some_and(|x| x.enabled) {
            probes.push(("cargo-cyclonedx", vec!["cyclonedx", "--version"]));
        }
        if c.opa.is_some() {
            probes.push(("opa", vec!["version"]));
        }
    }
    let runner = ToolRunner::with_timeout(true, 15);
    let mut checks = vec![];
    let mut ok = true;
    for (program, args) in probes {
        let out = runner.run(root, program, &args);
        let ev = out.to_evidence();
        ok &= out.is_success();
        if !json {
            println!(
                "{} {}  {}",
                if out.is_success() { "OK" } else { "ERROR" },
                ev.command,
                ev.stdout_excerpt
                    .lines()
                    .next()
                    .unwrap_or(&ev.stderr_excerpt)
            );
        }
        checks.push(ev);
    }
    if json {
        println!("{}", serde_json::json!({"ok":ok,"checks":checks}));
    }
    Ok(if ok {
        exit_codes::PASS
    } else {
        exit_codes::ERROR
    })
}
