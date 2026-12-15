//! Deterministic external subprocess runner preserving `ERROR` vs `FAIL` semantics,
//! bounded timeout enforcement, and secret redaction on evidence logs.

use crate::{redact_secrets, GateEvidence};
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_EXCERPT_BYTES: usize = 4096;
const DEFAULT_TIMEOUT_SECS: u64 = 600;

/// Captured result of running an external verification tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    /// Exact command line rendered for evidence logs.
    pub command: String,
    /// Exit code if exited normally (`None` if missing, timed out, or terminated by signal).
    pub exit_code: Option<i32>,
    /// Elapsed wall-clock time in milliseconds.
    pub duration_ms: u64,
    /// Bounded captured stdout.
    pub stdout: String,
    /// Bounded captured stderr.
    pub stderr: String,
    /// `true` when the executable was not found in `PATH`.
    pub not_found: bool,
    /// `true` when the subprocess crashed (signal, timeout, ICE, OS spawn failure, abnormal crash code).
    pub crashed: bool,
    /// `true` when the subprocess exceeded its configured wall-clock timeout and was terminated.
    pub timed_out: bool,
}

impl ToolOutput {
    /// Returns `true` when execution succeeded with exit code `0` and no crash/timeout/missing flags.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        !self.not_found && !self.crashed && !self.timed_out && matches!(self.exit_code, Some(0))
    }

    /// Converts captured output into bounded, secret-redacted `GateEvidence`.
    #[must_use]
    pub fn to_evidence(&self) -> GateEvidence {
        let safe_cmd = redact_secrets(&self.command);
        let safe_stdout = redact_secrets(&self.stdout);
        let safe_stderr = redact_secrets(&self.stderr);
        GateEvidence {
            command: safe_cmd,
            exit_code: self.exit_code,
            duration_ms: self.duration_ms,
            stdout_excerpt: truncate_utf8(&safe_stdout, MAX_EXCERPT_BYTES),
            stderr_excerpt: truncate_utf8(&safe_stderr, MAX_EXCERPT_BYTES),
            subcommands: Vec::new(),
        }
    }
}

/// Runs external commands with deterministic offline settings and bounded timeouts while honoring caller `PATH`.
#[derive(Debug, Clone)]
pub struct ToolRunner {
    /// Whether to inject `CARGO_NET_OFFLINE=true`.
    pub offline: bool,
    /// Optional wall-clock timeout per invocation (defaults to `DEFAULT_TIMEOUT_SECS`).
    pub timeout_secs: u64,
}

impl Default for ToolRunner {
    fn default() -> Self {
        Self::new(true)
    }
}

impl ToolRunner {
    /// Creates a new runner with explicit offline mode and default timeout (`600s`).
    #[must_use]
    pub const fn new(offline: bool) -> Self {
        Self {
            offline,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    /// Creates a new runner with an explicit wall-clock timeout in seconds.
    #[must_use]
    pub const fn with_timeout(offline: bool, timeout_secs: u64) -> Self {
        Self {
            offline,
            timeout_secs,
        }
    }

    /// Executes `program` with `args` inside `cwd`.
    #[must_use]
    pub fn run(&self, cwd: &Path, program: &str, args: &[&str]) -> ToolOutput {
        self.run_with_env(cwd, program, args, &[])
    }

    /// Executes `program` with `args` and explicit extra environment variables inside `cwd`.
    #[must_use]
    pub fn run_with_env(
        &self,
        cwd: &Path,
        program: &str,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> ToolOutput {
        let start = Instant::now();
        let command_str = format_command(program, args);
        let timeout = Duration::from_secs(self.timeout_secs.max(1));

        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.offline {
            cmd.env("CARGO_NET_OFFLINE", "true");
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let not_found = err.kind() == ErrorKind::NotFound;
                return ToolOutput {
                    command: command_str,
                    exit_code: None,
                    duration_ms,
                    stdout: String::new(),
                    stderr: err.to_string(),
                    not_found,
                    crashed: !not_found,
                    timed_out: false,
                };
            }
        };

        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let out_handle = thread::spawn(move || read_pipe_lossy(out_pipe));
        let err_handle = thread::spawn(move || read_pipe_lossy(err_pipe));

        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) if out_handle.is_finished() && err_handle.is_finished() => {
                    break Ok(st)
                }
                Ok(Some(st)) => {
                    // A descendant can inherit the pipes after its parent exits.
                    if start.elapsed() >= timeout {
                        timed_out = true;
                        #[cfg(unix)]
                        let _ = Command::new("/bin/kill")
                            .args(["-KILL", "--", &format!("-{}", child.id())])
                            .status();
                        break Ok(st);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        timed_out = true;
                        #[cfg(unix)]
                        let _ = Command::new("/bin/kill")
                            .args(["-KILL", "--", &format!("-{}", child.id())])
                            .status();
                        let _ = child.kill();
                        break child.wait();
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => break Err(e),
            }
        };

        let read = |handle: thread::JoinHandle<String>| {
            if timed_out && !handle.is_finished() {
                String::new()
            } else {
                handle.join().unwrap_or_default()
            }
        };
        let stdout = read(out_handle);
        let mut stderr = read(err_handle);
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        if timed_out {
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str(&format!(
                "TOOL_TIMEOUT: command `{program}` exceeded {}s limit",
                timeout.as_secs()
            ));
            return ToolOutput {
                command: command_str,
                exit_code: None,
                duration_ms,
                stdout,
                stderr,
                not_found: false,
                crashed: true,
                timed_out: true,
            };
        }

        match status {
            Ok(st) => {
                let exit_code = st.code();
                let crashed = stdout.ends_with("[output limit exceeded]")
                    || stderr.ends_with("[output limit exceeded]")
                    || detect_tool_crash(program, args, exit_code, &stderr);
                ToolOutput {
                    command: command_str,
                    exit_code,
                    duration_ms,
                    stdout,
                    stderr,
                    not_found: false,
                    crashed,
                    timed_out: false,
                }
            }
            Err(err) => ToolOutput {
                command: command_str,
                exit_code: None,
                duration_ms,
                stdout,
                stderr: err.to_string(),
                not_found: false,
                crashed: true,
                timed_out: false,
            },
        }
    }
}

fn read_pipe_lossy<R: Read>(pipe: Option<R>) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    const CAP: u64 = 32 * 1024 * 1024;
    let _ = reader.by_ref().take(CAP).read_to_end(&mut buf);
    if buf.len() as u64 == CAP {
        let _ = std::io::copy(&mut reader, &mut std::io::sink());
        buf.extend_from_slice(b"\n[output limit exceeded]");
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn format_command(program: &str, args: &[&str]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn detect_tool_crash(program: &str, args: &[&str], exit_code: Option<i32>, stderr: &str) -> bool {
    let Some(code) = exit_code else {
        return true;
    };
    if code == 0 {
        return false;
    }
    if code >= 126 {
        return true;
    }
    if stderr.contains("internal compiler error") {
        return true;
    }

    let subcommand = args.first().copied().unwrap_or_default();
    if (program == "cargo" && subcommand == "nextest") || program == "cargo-nextest" {
        return !matches!(code, 100 | 4);
    }
    if stderr.contains("panicked at") && !(program == "cargo" && subcommand == "test") {
        return true;
    }
    if program == "cargo"
        && subcommand != "check"
        && subcommand != "clippy"
        && code == 101
        && (stderr.contains("no such command") || stderr.contains("crashed"))
    {
        return true;
    }
    program != "cargo" && code >= 101
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &input[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn missing_binary_sets_not_found() {
        let runner = ToolRunner::new(true);
        let out = runner.run(
            &PathBuf::from("."),
            "aegis-definitely-missing-binary-xyz",
            &["--version"],
        );
        assert!(out.not_found);
        assert!(!out.is_success());
    }

    #[test]
    fn timeout_terminates_process_and_redacts_evidence() {
        let runner = ToolRunner::with_timeout(true, 1);
        let key = format!("AKIA{}", "TEST1234567890AB");
        let out = runner.run(
            &PathBuf::from("."),
            "sh",
            &["-c", &format!("echo {key}; exec sleep 5")],
        );
        assert!(out.timed_out);
        assert!(out.crashed);
        let ev = out.to_evidence();
        assert!(!ev.command.contains(&key));
        assert!(!ev.stdout_excerpt.contains(&key));
        assert!(ev.stderr_excerpt.contains("TOOL_TIMEOUT"));
    }
}
