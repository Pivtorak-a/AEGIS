//! Deterministic Git repository inspection and canonical root-confined path resolution.

use crate::{compute_sha256_bytes, CoreError};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Kind of modification observed in git diff or working tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// File added or untracked.
    Added,
    /// File modified.
    Modified,
    /// File deleted.
    Deleted,
    /// File renamed or copied (`old_path` preserved on `ChangedFile`).
    Renamed,
}

/// Changed file entry relative to workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedFile {
    /// Normalized forward-slash relative destination/current path.
    pub path: String,
    /// Original relative path prior to rename/copy, if applicable.
    pub old_path: Option<String>,
    /// Kind of change.
    pub kind: ChangeKind,
}

/// Inspects a git repository at `root` without mutating repository state.
#[derive(Debug, Clone)]
pub struct GitInspector {
    root: PathBuf,
}

impl GitInspector {
    /// Creates a new `GitInspector` anchored at `workspace_root`.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            root: workspace_root.into(),
        }
    }

    /// Returns the workspace root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the full 40-character SHA of `HEAD`.
    pub fn head_commit(&self) -> Result<String, CoreError> {
        let out = self.run_git(&["rev-parse", "HEAD"])?;
        Ok(out.trim().to_string())
    }

    /// Resolves an arbitrary git revision (e.g., `HEAD~1`, tag, commit SHA) to a commit SHA.
    pub fn resolve_rev(&self, rev: &str) -> Result<Option<String>, CoreError> {
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args([
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &format!("{rev}^{{commit}}"),
            ])
            .output()
            .map_err(|source| CoreError::Io {
                path: self.root.clone(),
                source,
            })?;
        if output.status.success() {
            Ok(Some(
                String::from_utf8_lossy(&output.stdout).trim().to_string(),
            ))
        } else {
            Ok(None)
        }
    }

    /// Returns `true` iff `ancestor` is an ancestor commit of `descendant` (`git merge-base --is-ancestor`).
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool, CoreError> {
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(["merge-base", "--is-ancestor", ancestor, descendant])
            .output()
            .map_err(|source| CoreError::Io {
                path: self.root.clone(),
                source,
            })?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(CoreError::Git {
                command: format!("git merge-base --is-ancestor {ancestor} {descendant}"),
                message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            }),
        }
    }

    /// Returns `true` if `git status --porcelain --untracked-files=all` has no non-ignored changes.
    pub fn is_worktree_clean(&self) -> Result<bool, CoreError> {
        let status = self.run_git(&["status", "--porcelain", "--untracked-files=all"])?;
        for line in status.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Some((new_path, old_path)) = parse_porcelain_paths(line) {
                let new_eph = is_runtime_ephemeral_path(&new_path);
                let old_eph = old_path.as_deref().is_none_or(is_runtime_ephemeral_path);
                if !new_eph || !old_eph {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Lists all tracked and untracked non-ignored files in sorted forward-slash relative form.
    pub fn list_workspace_files(&self) -> Result<Vec<String>, CoreError> {
        let out = self.run_git(&[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])?;
        let mut files = BTreeSet::new();
        for raw in out.split('\0') {
            if raw.is_empty() {
                continue;
            }
            let norm = normalize_rel_path(raw);
            let full = self.root.join(&norm);
            let is_regular_or_symlink = full.is_file()
                || fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink());
            if !is_runtime_ephemeral_path(&norm) && is_regular_or_symlink {
                files.insert(norm);
            }
        }
        Ok(files.into_iter().collect())
    }

    /// Lists files changed relative to `base_rev` (committed since `base_rev` plus working tree changes),
    /// preserving `old_path` on renames and copies (`R*`/`C*`).
    pub fn changed_files_since(
        &self,
        base_rev: Option<&str>,
    ) -> Result<Vec<ChangedFile>, CoreError> {
        let mut by_path: BTreeMap<String, (Option<String>, ChangeKind)> = BTreeMap::new();

        if let Some(base) = base_rev {
            let diff_out = self.run_git(&[
                "diff",
                "--find-renames",
                "--name-status",
                "-z",
                base,
                "HEAD",
            ])?;
            parse_name_status_z(&diff_out, &mut by_path);
        }

        // Include staged & unstaged tracked changes and untracked files in working tree.
        let wt_diff = self.run_git(&["diff", "--find-renames", "--name-status", "-z", "HEAD"])?;
        parse_name_status_z(&wt_diff, &mut by_path);

        let status = self.run_git(&["status", "--porcelain", "--untracked-files=all"])?;
        for line in status.lines() {
            if let Some((norm, old_opt)) = parse_porcelain_paths(line) {
                if line.starts_with("??") {
                    by_path.insert(norm, (None, ChangeKind::Added));
                } else if line.starts_with(" D") || line.starts_with("D ") {
                    by_path.insert(norm, (None, ChangeKind::Deleted));
                } else if let Some(old_p) = old_opt {
                    by_path.insert(norm, (Some(old_p), ChangeKind::Renamed));
                } else {
                    by_path.entry(norm).or_insert((None, ChangeKind::Modified));
                }
            }
        }

        Ok(by_path
            .into_iter()
            .filter(|(p, (old_p, _))| {
                !is_runtime_ephemeral_path(p)
                    || old_p
                        .as_deref()
                        .is_some_and(|op| !is_runtime_ephemeral_path(op))
            })
            .map(|(path, (old_path, kind))| ChangedFile {
                path,
                old_path,
                kind,
            })
            .collect())
    }

    /// Lists every file path tracked at git revision `rev`.
    pub fn files_at_rev(&self, rev: &str) -> Result<Vec<String>, CoreError> {
        let out = self.run_git(&["ls-tree", "-r", "--name-only", "-z", rev])?;
        Ok(out
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Lists tracked files whose edits Git is told to hide (`assume-unchanged`, `skip-worktree`).
    pub fn files_hidden_from_status(&self) -> Result<Vec<String>, CoreError> {
        let out = self.run_git(&["ls-files", "-v", "-z"])?;
        Ok(out
            .split('\0')
            .filter_map(|line| line.split_once(' '))
            .filter(|(tag, _)| *tag == "S" || tag.chars().all(|c| c.is_ascii_lowercase()))
            .map(|(_, path)| path.to_string())
            .collect())
    }

    /// Reads the UTF-8 contents of `rel_path` at git revision `rev`, returning `None` if absent.
    pub fn file_at_rev(&self, rev: &str, rel_path: &str) -> Result<Option<String>, CoreError> {
        let spec = format!("{rev}:{rel_path}");
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(["show", &spec])
            .output()
            .map_err(|source| CoreError::Io {
                path: self.root.clone(),
                source,
            })?;
        if output.status.success() {
            Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
        } else {
            Ok(None)
        }
    }

    /// Computes a deterministic SHA-256 digest over every non-ignored workspace file's path and content
    /// (hashing symlink target strings via `read_link` without following symlinks outside the root).
    pub fn compute_workspace_tree_sha256(&self) -> Result<String, CoreError> {
        let files = self.list_workspace_files()?;
        let mut hasher = Sha256::new();
        for rel in files {
            let lex = self.safe_join(&rel)?;
            let meta = fs::symlink_metadata(&lex).map_err(|source| CoreError::Io {
                path: lex.clone(),
                source,
            })?;
            let bytes = if meta.file_type().is_symlink() {
                let target =
                    fs::read_link(&lex).map_err(|source| CoreError::Io { path: lex, source })?;
                let mut marker = b"SYMLINK:".to_vec();
                marker.extend_from_slice(target.to_string_lossy().as_bytes());
                marker
            } else {
                let full = self.safe_join_within_root(&rel)?;
                fs::read(&full).map_err(|source| CoreError::Io { path: full, source })?
            };
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            hasher.update(b"\n");
        }
        Ok(hex::encode(hasher.finalize()))
    }

    /// Safely resolves a relative path lexically inside workspace root, rejecting `..` and root escapes.
    pub fn safe_join(&self, rel: &str) -> Result<PathBuf, CoreError> {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() {
            return Err(CoreError::PathTraversal(rel_path.to_path_buf()));
        }
        for comp in rel_path.components() {
            if matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ) {
                return Err(CoreError::PathTraversal(rel_path.to_path_buf()));
            }
        }
        Ok(self.root.join(rel_path))
    }

    /// Resolves `rel` lexically AND verifies no symlink prefix/target escapes canonicalized `root`.
    pub fn safe_join_within_root(&self, rel: &str) -> Result<PathBuf, CoreError> {
        let candidate = self.safe_join(rel)?;
        let canon_root = fs::canonicalize(&self.root).map_err(|source| CoreError::Io {
            path: self.root.clone(),
            source,
        })?;

        let mut prefix = self.root.clone();
        for comp in Path::new(rel).components() {
            prefix.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&prefix) {
                if meta.file_type().is_symlink() {
                    let Ok(resolved) = fs::canonicalize(&prefix) else {
                        return Err(CoreError::PathTraversal(candidate));
                    };
                    if !resolved.starts_with(&canon_root) {
                        return Err(CoreError::PathTraversal(candidate));
                    }
                }
            }
        }

        if candidate.exists() {
            let canon_target = fs::canonicalize(&candidate).map_err(|source| CoreError::Io {
                path: candidate.clone(),
                source,
            })?;
            if !canon_target.starts_with(&canon_root) {
                return Err(CoreError::PathTraversal(candidate));
            }
        }
        Ok(candidate)
    }

    /// Computes SHA-256 of multiple files sorted by relative path.
    pub fn hash_files(&self, rel_paths: &[String]) -> Result<String, CoreError> {
        let mut sorted: Vec<String> = rel_paths.to_vec();
        sorted.sort();
        sorted.dedup();
        let mut buf = Vec::new();
        for rel in sorted {
            let full = self.safe_join_within_root(&rel)?;
            let data = fs::read(&full).map_err(|source| CoreError::Io { path: full, source })?;
            buf.extend_from_slice(rel.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&data);
            buf.push(b'\n');
        }
        Ok(compute_sha256_bytes(&buf))
    }

    fn run_git(&self, args: &[&str]) -> Result<String, CoreError> {
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .output()
            .map_err(|source| CoreError::Io {
                path: self.root.clone(),
                source,
            })?;
        if !output.status.success() {
            return Err(CoreError::Git {
                command: format!("git {}", args.join(" ")),
                message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn is_runtime_ephemeral_path(rel: &str) -> bool {
    rel.starts_with(".aegis/reports/")
        || rel.starts_with(".aegis/evidence/")
        || rel.starts_with(".aegis/tmp/")
        || rel.starts_with(".aegis/cache/")
        || rel.starts_with(".aegis/locks/")
        || rel == "index.scip"
}

fn normalize_rel_path(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches("./").to_string()
}

fn parse_porcelain_paths(line: &str) -> Option<(String, Option<String>)> {
    if line.len() < 4 {
        return None;
    }
    let rest = line.get(3..)?.trim();
    if let Some((lhs, rhs)) = rest.split_once(" -> ") {
        let new_p = normalize_rel_path(rhs.trim_matches('"'));
        let old_p = normalize_rel_path(lhs.trim_matches('"'));
        Some((new_p, Some(old_p)))
    } else {
        Some((normalize_rel_path(rest.trim_matches('"')), None))
    }
}

fn parse_name_status_z(raw: &str, out: &mut BTreeMap<String, (Option<String>, ChangeKind)>) {
    let mut parts = raw.split('\0').filter(|s| !s.is_empty());
    while let Some(status) = parts.next() {
        let code = status.chars().next().unwrap_or('M');
        if matches!(code, 'R' | 'C') {
            let old_opt = parts.next().map(normalize_rel_path);
            if let Some(new_path) = parts.next() {
                out.insert(normalize_rel_path(new_path), (old_opt, ChangeKind::Renamed));
            }
        } else if let Some(path) = parts.next() {
            let kind = match code {
                'A' => ChangeKind::Added,
                'D' => ChangeKind::Deleted,
                _ => ChangeKind::Modified,
            };
            out.insert(normalize_rel_path(path), (None, kind));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_parent_traversal() {
        let inspector = GitInspector::new("/tmp/repo");
        assert!(inspector.safe_join("../etc/passwd").is_err());
        assert!(inspector.safe_join("/etc/passwd").is_err());
        assert!(inspector.safe_join("src/lib.rs").is_ok());
    }

    #[test]
    fn parse_name_status_preserves_old_path_on_rename() {
        let mut map = BTreeMap::new();
        parse_name_status_z("R100\0clippy.toml\0renamed.toml\0M\0src/lib.rs\0", &mut map);
        assert_eq!(
            map.get("renamed.toml"),
            Some(&(Some("clippy.toml".to_string()), ChangeKind::Renamed))
        );
        assert_eq!(map.get("src/lib.rs"), Some(&(None, ChangeKind::Modified)));
    }
}
