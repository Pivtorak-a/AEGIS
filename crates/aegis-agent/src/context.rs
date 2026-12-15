//! Budget-enforced Context Engine with secret redaction and path/symlink escape blocking.

use crate::AgentError;
use aegis_codeintel::{
    compute_change_impact, load_project_map, query_symbols, ImpactHit, SymbolRecord,
};
use aegis_core::GitInspector;
use aegis_governance::load_requirements_file;
use aegis_policy::AegisConfig;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const BLOCKED_SECRET_GLOBS: &[&str] = &[
    ".git",
    ".git/**",
    "**/.git/**",
    ".aegis/**",
    "**/.aegis/**",
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "*.pem",
    "**/*.pem",
    "*.key",
    "**/*.key",
    "*.p12",
    "**/*.p12",
    "*secret*",
    "**/*secret*",
    "*credentials*",
    "**/*credentials*",
    ".ssh/**",
    "**/.ssh/**",
    ".aws/**",
    "**/.aws/**",
];

/// Task specification bounding an agent's allowed files and retry budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSpec {
    /// Unique task identifier.
    pub task_id: String,
    /// Task objective summary.
    pub description: String,
    /// Base commit SHA anchoring the task.
    pub base_commit: String,
    /// Allowed workspace-relative file globs/paths this task may modify.
    #[serde(default)]
    pub allowed_files: Vec<String>,
    /// Optional focus symbol names/substrings to include in context.
    #[serde(default)]
    pub focus_symbols: Vec<String>,
    /// Maximum automated fix attempts permitted (default 3 per AEGIS spec).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
}

const fn default_max_attempts() -> u32 {
    3
}

/// Redacted, bounded excerpt of a permitted workspace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextFileExcerpt {
    /// Workspace-relative file path.
    pub file: String,
    /// Total byte length on disk.
    pub original_bytes: usize,
    /// Truncated & redacted excerpt text.
    pub content: String,
    /// Whether the excerpt was truncated to satisfy `budget_bytes`.
    pub truncated: bool,
}

/// Compact context artifact produced for an agent within a strict byte budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPackage {
    /// Task ID.
    pub task_id: String,
    /// Base commit SHA.
    pub base_commit: String,
    /// Task allowed files.
    pub allowed_files: Vec<String>,
    /// Configured maximum serialized JSON byte budget.
    pub budget_bytes: usize,
    /// Actual serialized JSON size in bytes (`<= budget_bytes`).
    pub used_bytes: usize,
    /// Rough token estimate (`used_bytes / 4`).
    pub estimated_tokens: usize,
    /// Active policy summary.
    pub active_rules_summary: String,
    /// Relevant symbols from `PROJECT_MAP.json`.
    pub relevant_symbols: Vec<SymbolRecord>,
    /// Confirmed/inferred 1-hop impact neighbors for allowed files.
    pub impact_neighbors: Vec<ImpactHit>,
    /// Linked requirement IDs and titles.
    pub linked_requirements: Vec<String>,
    /// Bounded file excerpts.
    pub file_excerpts: Vec<ContextFileExcerpt>,
}

/// Loads a TOML `TaskSpec` file.
pub fn load_task_spec(path: &Path) -> Result<TaskSpec, AgentError> {
    let raw = fs::read_to_string(path).map_err(|source| AgentError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(toml::from_str(&raw)?)
}

/// Safely reads a workspace-relative file, blocking path traversal, symlink escapes, and secret files,
/// and redacting any inline secret signatures.
pub fn safe_read_context_file(workspace_root: &Path, rel_path: &str) -> Result<String, AgentError> {
    let inspector = GitInspector::new(workspace_root);
    let candidate = inspector
        .safe_join_within_root(rel_path)
        .map_err(|e| AgentError::AccessDenied(e.to_string()))?;

    let norm_rel = rel_path.replace('\\', "/");
    let secret_matcher = build_secret_globset()?;
    if secret_matcher.is_match(&norm_rel) {
        return Err(AgentError::AccessDenied(format!(
            "reading secret-pattern file `{norm_rel}` is forbidden"
        )));
    }

    let canon_root = fs::canonicalize(workspace_root).map_err(|source| AgentError::Io {
        path: workspace_root.to_path_buf(),
        source,
    })?;
    let canon_target = fs::canonicalize(&candidate).map_err(|source| AgentError::Io {
        path: candidate,
        source,
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(AgentError::AccessDenied(format!(
            "symlink target `{}` escapes workspace root",
            canon_target.display()
        )));
    }
    let rel_canon = canon_target
        .strip_prefix(&canon_root)
        .unwrap_or(&canon_target)
        .to_string_lossy()
        .replace('\\', "/");
    if secret_matcher.is_match(&rel_canon) {
        return Err(AgentError::AccessDenied(format!(
            "symlink resolves to forbidden secret file `{rel_canon}`"
        )));
    }

    let raw = fs::read_to_string(&canon_target).map_err(|source| AgentError::Io {
        path: canon_target,
        source,
    })?;
    Ok(aegis_core::redact_secrets(&raw))
}

/// Builds a budget-enforced `ContextPackage` strictly bounded to `budget_bytes`.
pub fn build_context_package(
    workspace_root: &Path,
    task: &TaskSpec,
    budget_bytes: usize,
) -> Result<ContextPackage, AgentError> {
    let (config, policy_sha) = AegisConfig::load(workspace_root)?;
    let allowed_langs: Vec<String> = config
        .language_policy
        .allowed
        .iter()
        .map(|l| l.language.clone())
        .collect();
    let rules_summary = format!(
        "project={} policy_v={} policy_sha={} strict_lint={} allowed_langs=[{}]",
        config.project.name,
        config.policy.version,
        &policy_sha[..policy_sha.len().min(12)],
        config.policy.strict_lint,
        allowed_langs.join(",")
    );

    let mut relevant_symbols = Vec::new();
    let mut impact_neighbors = Vec::new();
    if let Ok(pm) = load_project_map(workspace_root) {
        let mut seen_q = BTreeSet::new();
        for pat in &task.focus_symbols {
            for s in query_symbols(&pm, pat) {
                if seen_q.insert(s.qualified_name.clone()) {
                    relevant_symbols.push(s.clone());
                }
            }
        }
        for af in &task.allowed_files {
            for s in pm.symbols.iter().filter(|s| &s.file == af) {
                if seen_q.insert(s.qualified_name.clone()) {
                    relevant_symbols.push(s.clone());
                }
            }
            let imp = compute_change_impact(&pm, af, None);
            for hit in imp.affected {
                if hit.hop_distance <= 1 {
                    impact_neighbors.push(hit);
                }
            }
        }
    }

    let mut linked_requirements = Vec::new();
    let req_path = GitInspector::new(workspace_root).safe_join_within_root(
        config
            .governance
            .as_ref()
            .and_then(|g| g.requirements_path.as_deref())
            .unwrap_or("specs/requirements.toml"),
    )?;
    if req_path.is_file() {
        if let Ok(reqs) = load_requirements_file(&req_path) {
            for r in reqs.requirements {
                linked_requirements.push(format!("{}: {}", r.id, r.title));
            }
        }
    }

    let mut file_excerpts = Vec::new();
    for rel in &task.allowed_files {
        if workspace_root.join(rel).is_file() {
            let safe_text = safe_read_context_file(workspace_root, rel)?;
            file_excerpts.push(ContextFileExcerpt {
                file: rel.clone(),
                original_bytes: safe_text.len(),
                content: safe_text,
                truncated: false,
            });
        }
    }

    let mut pkg = ContextPackage {
        task_id: task.task_id.clone(),
        base_commit: task.base_commit.clone(),
        allowed_files: task.allowed_files.clone(),
        budget_bytes,
        used_bytes: 0,
        estimated_tokens: 0,
        active_rules_summary: rules_summary,
        relevant_symbols,
        impact_neighbors,
        linked_requirements,
        file_excerpts,
    };

    fit_within_budget(&mut pkg, budget_bytes)?;
    Ok(pkg)
}

fn fit_within_budget(pkg: &mut ContextPackage, budget_bytes: usize) -> Result<(), AgentError> {
    // Iteratively shrink excerpts, impact neighbors, symbols, and requirements until JSON fits
    loop {
        let mut len = serialized_len(pkg)?;
        while pkg.used_bytes != len || pkg.estimated_tokens != len.div_ceil(4) {
            pkg.used_bytes = len;
            pkg.estimated_tokens = len.div_ceil(4);
            len = serialized_len(pkg)?;
        }
        if len <= budget_bytes {
            return Ok(());
        }

        // 1. Trim longest non-empty file excerpt by half
        if let Some(longest) = pkg
            .file_excerpts
            .iter_mut()
            .filter(|e| !e.content.is_empty())
            .max_by_key(|e| e.content.len())
        {
            let next_len = longest.content.len() / 2;
            let mut cut = next_len;
            while cut > 0 && !longest.content.is_char_boundary(cut) {
                cut -= 1;
            }
            longest.content.truncate(cut);
            longest.truncated = true;
            continue;
        }
        if !pkg.file_excerpts.is_empty() {
            pkg.file_excerpts.pop();
            continue;
        }
        if !pkg.impact_neighbors.is_empty() {
            pkg.impact_neighbors.pop();
            continue;
        }
        if !pkg.relevant_symbols.is_empty() {
            pkg.relevant_symbols.pop();
            continue;
        }
        if !pkg.linked_requirements.is_empty() {
            pkg.linked_requirements.pop();
            continue;
        }

        return Err(AgentError::BudgetExceeded(format!(
            "budget_bytes={budget_bytes} is smaller than minimum metadata size ({len} bytes)"
        )));
    }
}

fn serialized_len(pkg: &ContextPackage) -> Result<usize, AgentError> {
    Ok(serde_json::to_vec(pkg)?.len())
}

fn build_secret_globset() -> Result<GlobSet, AgentError> {
    let mut builder = GlobSetBuilder::new();
    for pat in BLOCKED_SECRET_GLOBS {
        if let Ok(g) = Glob::new(pat) {
            builder.add(g);
        }
    }
    builder
        .build()
        .map_err(|e| AgentError::AccessDenied(format!("secret glob build failed: {e}")))
}
