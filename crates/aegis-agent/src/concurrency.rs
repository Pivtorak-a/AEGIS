//! Parallel worktree ConcurrencyController: rejects overlapping task scopes and requires
//! fresh post-merge re-validation (never trusting individual branch reports across merges).

#[cfg(test)]
#[path = "../../fixture.rs"]
mod fixture;
use crate::context::TaskSpec;
use crate::AgentError;
use crate::{AttemptTracker, ExecutionProposal};
use aegis_core::GitInspector;
use aegis_core::{OverallStatus, ValidationReport};
use aegis_gates::{validate_workspace, ValidateOptions};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Handle representing an active isolated parallel task worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTaskHandle {
    /// Task identifier.
    pub task_id: String,
    /// Base commit SHA.
    pub base_commit: String,
    /// Worktree filesystem directory.
    pub worktree_path: PathBuf,
    /// Git branch name created for this task.
    pub branch_name: String,
    /// Allowed files owned exclusively by this task.
    pub allowed_files: Vec<String>,
}

/// Coordinates disjoint parallel worktree scopes and enforces mandatory post-merge validation.
#[derive(Debug)]
pub struct ConcurrencyController {
    workspace_root: PathBuf,
    active_tasks: BTreeMap<String, ActiveTaskHandle>,
    attempts: BTreeMap<String, AttemptTracker>,
}

impl ConcurrencyController {
    /// Creates a new `ConcurrencyController` anchored at `workspace_root`.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            active_tasks: BTreeMap::new(),
            attempts: BTreeMap::new(),
        }
    }

    /// Registers a task without touching git worktrees if scopes are pairwise disjoint.
    pub fn reserve_scope(&mut self, spec: &TaskSpec) -> Result<(), AgentError> {
        let id = &spec.task_id;
        if id.is_empty()
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || spec.allowed_files.is_empty()
            || !(1..=3).contains(&spec.max_attempts)
        {
            return Err(AgentError::ScopeConflict(
                "Require a safe task ID, nonempty scope and 1..=3 attempts".into(),
            ));
        }
        let inspector = GitInspector::new(&self.workspace_root);
        for pattern in &spec.allowed_files {
            inspector.safe_join(pattern)?;
            if pattern.is_empty()
                || pattern.contains(['\\', '{', '}', '[', ']', '?'])
                || pattern.split('/').any(|p| p == "." || p.is_empty())
                || globset::Glob::new(pattern).is_err()
            {
                return Err(AgentError::ScopeConflict(format!(
                    "Unsupported scope pattern {pattern}"
                )));
            }
        }
        let (dir, _lock) = self.registry()?;
        let io = |source| AgentError::Io {
            path: dir.clone(),
            source,
        };
        for entry in fs::read_dir(&dir).map_err(io)? {
            let path = entry.map_err(io)?.path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            if path.is_symlink() {
                return Err(AgentError::AccessDenied(
                    "Unexpected registry symlink".into(),
                ));
            }
            let other: ActiveTaskHandle = serde_json::from_slice(&fs::read(path).map_err(io)?)?;
            if other.task_id == *id
                || spec
                    .allowed_files
                    .iter()
                    .any(|a| other.allowed_files.iter().any(|b| scopes_overlap(a, b)))
            {
                return Err(AgentError::ScopeConflict(format!(
                    "Task {id} overlaps active task {}",
                    other.task_id
                )));
            }
        }
        let handle = ActiveTaskHandle {
            task_id: id.clone(),
            base_commit: spec.base_commit.clone(),
            worktree_path: inspector.safe_join_within_root(&format!(".aegis/worktrees/{id}"))?,
            branch_name: format!("aegis-task-{id}"),
            allowed_files: spec.allowed_files.clone(),
        };
        let file = File::create_new(dir.join(format!("{id}.json"))).map_err(io)?;
        serde_json::to_writer(&file, &handle)?;
        file.sync_all().map_err(io)?;
        self.active_tasks.insert(id.clone(), handle);
        self.attempts
            .insert(id.clone(), AttemptTracker::new(spec.max_attempts));
        Ok(())
    }

    fn registry(&self) -> Result<(PathBuf, File), AgentError> {
        let inspector = GitInspector::new(&self.workspace_root);
        let path = inspector.safe_join_within_root(".aegis/locks/registry.lock")?;
        let dir = path.parent().unwrap_or(&self.workspace_root).to_path_buf();
        let io = |source| AgentError::Io {
            path: path.clone(),
            source,
        };
        fs::create_dir_all(&dir).map_err(io)?;
        let file = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(io)?;
        file.lock().map_err(io)?;
        Ok((dir, file))
    }

    /// Checks scope disjointness and creates an isolated git worktree for `spec`.
    pub fn spawn_worktree(&mut self, spec: &TaskSpec) -> Result<ActiveTaskHandle, AgentError> {
        let base = GitInspector::new(&self.workspace_root)
            .resolve_rev(&spec.base_commit)?
            .ok_or_else(|| AgentError::CommandFailed("Unknown base commit".into()))?;
        let mut pinned = spec.clone();
        pinned.base_commit = base;
        self.reserve_scope(&pinned)?;
        let handle = self.active_tasks[&spec.task_id].clone();
        if let Err(e) = run_git(
            &self.workspace_root,
            &[
                "worktree",
                "add",
                "-b",
                &handle.branch_name,
                &handle.worktree_path.to_string_lossy(),
                &handle.base_commit,
            ],
        ) {
            self.forget(&spec.task_id)?;
            return Err(e);
        }
        Ok(handle)
    }

    fn forget(&mut self, task_id: &str) -> Result<(), AgentError> {
        let (dir, _lock) = self.registry()?;
        let path = dir.join(format!("{task_id}.json"));
        fs::remove_file(&path).map_err(|source| AgentError::Io { path, source })?;
        self.active_tasks.remove(task_id);
        self.attempts.remove(task_id);
        Ok(())
    }

    /// Release a reservation or remove a clean task worktree. Preserve the branch for review.
    pub fn release_worktree(&mut self, task_id: &str) -> Result<(), AgentError> {
        let handle = self
            .active_tasks
            .get(task_id)
            .ok_or_else(|| AgentError::ScopeConflict("Unknown task".into()))?;
        if handle.worktree_path.exists() {
            let branch = run_git(&handle.worktree_path, &["branch", "--show-current"])?;
            if branch.trim() != handle.branch_name {
                return Err(AgentError::ScopeConflict("Task branch changed".into()));
            }
            run_git(
                &self.workspace_root,
                &[
                    "worktree",
                    "remove",
                    &handle.worktree_path.to_string_lossy(),
                ],
            )?;
        }
        self.forget(task_id)
    }

    /// Run candidate checks in a caller-provisioned rootless image. The image must provide
    /// the named executable, its dependency cache and any writable build scratch space.
    pub fn run_isolated_check(
        &self,
        task_id: &str,
        mut config: crate::SandboxConfig,
        command: &[String],
    ) -> Result<aegis_core::ToolOutput, AgentError> {
        let task = self
            .active_tasks
            .get(task_id)
            .ok_or_else(|| AgentError::ScopeConflict("No active task".into()))?;
        config.workspace_mount =
            task.worktree_path
                .canonicalize()
                .map_err(|source| AgentError::Io {
                    path: task.worktree_path.clone(),
                    source,
                })?;
        crate::PodmanSandbox::new(config).execute(&aegis_core::ToolRunner::new(true), command)
    }

    /// Check the provider's proposed file list against a committed task branch and run scoped
    /// validation. Each attempt consumes one of the task's slots, even if the proposal is rejected.
    pub fn validate_candidate(
        &mut self,
        task_id: &str,
        proposal: &ExecutionProposal,
    ) -> Result<ValidationReport, AgentError> {
        self.attempts
            .get_mut(task_id)
            .ok_or_else(|| AgentError::ScopeConflict("No active task".into()))?
            .record_attempt()?;
        let h = &self.active_tasks[task_id];
        let inspector = GitInspector::new(&h.worktree_path);
        if run_git(&h.worktree_path, &["branch", "--show-current"])?.trim() != h.branch_name
            || !inspector.is_worktree_clean()?
        {
            return Err(AgentError::ScopeConflict(
                "Expected a clean committed task branch".into(),
            ));
        }
        let changes = inspector.changed_files_since(Some(&h.base_commit))?;
        let actual: std::collections::BTreeSet<_> = changes
            .iter()
            .flat_map(|c| std::iter::once(&c.path).chain(c.old_path.iter()))
            .collect();
        if actual.is_empty()
            || actual != proposal.touched_files.iter().collect()
            || actual.iter().any(|path| {
                !h.allowed_files.iter().any(|pat| {
                    globset::Glob::new(pat).is_ok_and(|g| g.compile_matcher().is_match(path))
                })
            })
        {
            return Err(AgentError::ScopeConflict(
                "Proposal does not match scoped Git diff".into(),
            ));
        }
        let head = inspector.head_commit()?;
        let report = validate_workspace(&ValidateOptions {
            workspace_root: h.worktree_path.clone(),
            base_commit: Some(h.base_commit.clone()),
            scope_globs: h.allowed_files.clone(),
            strict_clean: true,
            require_base: true,
            require_sandbox: false,
            validator_binary_path: std::env::current_exe().ok(),
            validator_version: env!("CARGO_PKG_VERSION").into(),
            offline: true,
        })?;
        aegis_core::persist_validation_report(&h.worktree_path, &report)?;
        let (_, sha) = aegis_policy::AegisConfig::load(&h.worktree_path)?;
        if report.head_commit != head
            || !aegis_core::verify_report_against_workspace(&inspector, &report, &sha, None)?.valid
            || report.exit_code() != 0
        {
            return Err(AgentError::CommandFailed(
                "Candidate validation did not pass or became stale".into(),
            ));
        }
        Ok(report)
    }

    /// Rejects assuming two individually green branch reports remain compatible after merging,
    /// running fresh `validate_workspace` on the post-merge state at `merged_workspace`.
    pub fn verify_merged_integration(
        merged_workspace: &Path,
        base_commit: &str,
        validator_version: &str,
    ) -> Result<ValidationReport, AgentError> {
        let opts = ValidateOptions {
            workspace_root: merged_workspace.to_path_buf(),
            base_commit: Some(base_commit.to_string()),
            scope_globs: Vec::new(),
            strict_clean: true,
            require_base: true,
            require_sandbox: false,
            validator_binary_path: std::env::current_exe().ok(),
            validator_version: validator_version.to_string(),
            offline: true,
        };
        let report = validate_workspace(&opts)?;
        if report.overall_status != OverallStatus::Pass {
            return Err(AgentError::CommandFailed(format!(
                "post-merge re-validation failed ({:?}) — incompatible parallel changes detected",
                report.overall_status
            )));
        }
        Ok(report)
    }
}

// Literal matches use the same matcher as the scope gate. Intersecting prefixes of two
// wildcard patterns are conservatively considered conflicting.
fn scopes_overlap(a: &str, b: &str) -> bool {
    if !a.contains('*') {
        return globset::Glob::new(b).map_or(true, |g| g.compile_matcher().is_match(a));
    }
    if !b.contains('*') {
        return scopes_overlap(b, a);
    }
    let x = a.split('*').next().unwrap_or_default();
    let y = b.split('*').next().unwrap_or_default();
    x.starts_with(y) || y.starts_with(x)
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, AgentError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|source| AgentError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    if !out.status.success() {
        return Err(AgentError::CommandFailed(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_overlapping_parallel_task_scopes() {
        let scratch = super::fixture::Fixture::new().unwrap();
        let dir = scratch.0.clone();

        let mut ctrl = ConcurrencyController::new(&dir);
        let t1 = TaskSpec {
            task_id: "t1".into(),
            description: "a".into(),
            base_commit: "HEAD".into(),
            allowed_files: vec!["crates/aegis-core/src/report.rs".into()],
            focus_symbols: vec![],
            max_attempts: 3,
        };
        let t2 = TaskSpec {
            task_id: "t2".into(),
            description: "b".into(),
            base_commit: "HEAD".into(),
            allowed_files: vec!["crates/aegis-core/src/*.rs".into()],
            focus_symbols: vec![],
            max_attempts: 3,
        };
        ctrl.reserve_scope(&t1).unwrap();
        assert!(matches!(
            ConcurrencyController::new(&dir).reserve_scope(&t2),
            Err(AgentError::ScopeConflict(_))
        ));
        ctrl.release_worktree("t1").unwrap();
    }
}
