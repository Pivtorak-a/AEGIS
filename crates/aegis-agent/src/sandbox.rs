//! Rootless Podman sandbox argument validator and host runtime capability inspector.

use crate::AgentError;
use aegis_core::ToolRunner;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Configuration for running untrusted agent builds/tests inside Podman.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Local OCI image tag (offline execution assumes local image).
    pub image: String,
    /// Host workspace path mounted read-only (or scratch isolated).
    pub workspace_mount: PathBuf,
    /// Memory cap in MiB.
    pub memory_mb: u64,
    /// CPU quota (e.g. `"2.0"`).
    pub cpus: String,
    /// Maximum PIDs inside container.
    pub pids_limit: u32,
    /// When `true`, refuses execution unless `podman info` reports `Host.Security.Rootless == true`.
    pub require_rootless: bool,
    /// Optional additional bind mounts `(host_path, container_path, read_only)`.
    #[serde(default)]
    pub extra_mounts: Vec<(String, String, bool)>,
    /// Optional extra Podman CLI args (validated against bypass denylist).
    #[serde(default)]
    pub extra_args: Vec<String>,
}

/// Host Podman runtime status reported honestly via `podman info --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHostInfo {
    /// Podman version string.
    pub version: String,
    /// `true` only when `Host.Security.Rootless == true` for the invoking user.
    pub rootless: bool,
}

/// Hardened Podman sandbox controller.
#[derive(Debug, Clone)]
pub struct PodmanSandbox {
    cfg: SandboxConfig,
}

impl PodmanSandbox {
    /// Creates a new `PodmanSandbox` wrapper for `cfg`.
    #[must_use]
    pub const fn new(cfg: SandboxConfig) -> Self {
        Self { cfg }
    }

    /// Validates that `SandboxConfig` contains no privilege escalation, network, socket, or secret bypasses.
    pub fn validate_config(&self) -> Result<(), AgentError> {
        let cfg = &self.cfg;
        if !cfg.require_rootless
            || !cfg.extra_args.is_empty()
            || !cfg.extra_mounts.is_empty()
            || !cfg.workspace_mount.is_absolute()
            || cfg.workspace_mount.to_string_lossy().contains(':')
            || cfg.image.is_empty()
            || cfg.image.starts_with('-')
            || cfg.image.contains(char::is_whitespace)
            || cfg.memory_mb == 0
            || cfg.pids_limit == 0
            || !cfg
                .cpus
                .parse::<f64>()
                .is_ok_and(|n| n.is_finite() && n > 0.0)
        {
            return Err(AgentError::SandboxViolation("Require rootless Podman, absolute mount, finite positive limits, a local image, no extra mounts or arguments".into()));
        }
        Ok(())
    }

    /// Validates config and builds hardened `podman run` arguments.
    pub fn build_podman_args(&self, command: &[String]) -> Result<Vec<String>, AgentError> {
        self.validate_config()?;
        let mut args = vec![
            "run".to_string(),
            "--rm".to_string(),
            "--pull=never".into(),
            "--env=AEGIS_IN_SANDBOX=1".into(),
            "--env=CARGO_NET_OFFLINE=true".into(),
            "--env=CARGO_TARGET_DIR=/build/target".into(),
            "--tmpfs=/build:rw,exec,nosuid,nodev,size=2g".into(),
            "--network=none".to_string(),
            "--read-only".to_string(),
            "--tmpfs".to_string(),
            "/tmp:rw,noexec,nosuid,size=256m".to_string(),
            "--cap-drop=ALL".to_string(),
            "--security-opt=no-new-privileges".to_string(),
            "--memory".to_string(),
            format!("{}m", self.cfg.memory_mb),
            "--cpus".to_string(),
            self.cfg.cpus.clone(),
            "--pids-limit".to_string(),
            self.cfg.pids_limit.to_string(),
            "-v".to_string(),
            format!("{}:/workspace:ro", self.cfg.workspace_mount.display()),
            "-w".to_string(),
            "/workspace".to_string(),
        ];
        args.push(self.cfg.image.clone());
        args.extend(command.iter().cloned());
        Ok(args)
    }

    /// Queries host Podman runtime honestly via `podman info --format json`.
    pub fn inspect_host_rootless(
        runner: &ToolRunner,
        cwd: &Path,
    ) -> Result<SandboxHostInfo, AgentError> {
        let out = runner.run(cwd, "podman", &["info", "--format", "json"]);
        if out.not_found {
            return Err(AgentError::SandboxViolation(
                "TOOL_MISSING: `podman` executable not found in PATH".to_string(),
            ));
        }
        if out.crashed || !out.is_success() {
            return Err(AgentError::SandboxViolation(format!(
                "podman info failed (exit={:?}): {}",
                out.exit_code, out.stderr
            )));
        }
        let val: serde_json::Value = serde_json::from_str(&out.stdout)?;
        let rootless = val
            .get("host")
            .and_then(|h| h.get("security"))
            .and_then(|s| s.get("rootless"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        let version = val
            .get("version")
            .and_then(|v| v.get("Version"))
            .and_then(|s| s.as_str())
            .unwrap_or("unknown")
            .to_string();
        Ok(SandboxHostInfo { version, rootless })
    }

    /// Verifies config AND runtime host rootless status before launching any container.
    pub fn prepare_execution(
        &self,
        runner: &ToolRunner,
        cwd: &Path,
        command: &[String],
    ) -> Result<(SandboxHostInfo, Vec<String>), AgentError> {
        let args = self.build_podman_args(command)?;
        let info = Self::inspect_host_rootless(runner, cwd)?;
        if self.cfg.require_rootless && !info.rootless {
            return Err(AgentError::SandboxViolation(
                "SANDBOX_NOT_ROOTLESS: host podman reports rootless=false (e.g., running directly as uid=0 without non-root subuid user); execution refused"
                    .to_string(),
            ));
        }
        Ok((info, args))
    }

    /// Run an explicit command on a read-only workspace using an already provisioned local image.
    /// The caller checks the returned exit status and owns the image trust policy.
    pub fn execute(
        &self,
        runner: &ToolRunner,
        command: &[String],
    ) -> Result<aegis_core::ToolOutput, AgentError> {
        let cwd = &self.cfg.workspace_mount;
        let (_, args) = self.prepare_execution(runner, cwd, command)?;
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        Ok(runner.run(cwd, "podman", &refs))
    }
}
