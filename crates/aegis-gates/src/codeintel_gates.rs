//! Phase 2 Code Intelligence Gates: Map freshness, Architecture (layers & Tarjan SCC),
//! Structural Documentation, Signature Change / SemVer, and Dependency Policy.

use crate::GateError;
use aegis_codeintel::ast_scan::{scan_rust_source, ParsedRustFile};
use aegis_codeintel::{
    build_project_map, extract_crate_graph, find_dependency_cycles, load_project_map,
    CodeIntelError, CrateDependencyEdge, CrateNode, VisibilityKind,
};
use aegis_core::{
    has_back_edge_cycle, CoreError, GateEvidence, GateFinding, GateResult, GateStatus,
    GitInspector, ToolRunner,
};
use aegis_policy::AegisConfig;
use globset::Glob;
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use syn::{Expr, File, ImplItem, Item, TraitItem, UseTree};

static SEMVER_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Parsed Rust source file cached in `WorkspaceCodeSnapshot`.
pub struct SnapshotRustFile {
    /// Workspace-relative normalized `.rs` path.
    pub rel_path: String,
    /// Owning workspace crate name.
    pub owner_crate: String,
    /// Derived logical module path (`crate_ident::...`).
    pub mod_path: String,
    /// Full source text.
    pub source: String,
    /// Parsed `syn` syntax tree.
    pub ast: File,
    /// Extracted AST symbols and imports.
    pub parsed: ParsedRustFile,
}

/// Shared workspace code intelligence snapshot constructed once per validation run (`F26`).
pub struct WorkspaceCodeSnapshot {
    /// Workspace crate inventory from `cargo metadata`.
    pub crates: Vec<CrateNode>,
    /// Directed crate dependency edges from `cargo metadata`.
    pub crate_edges: Vec<CrateDependencyEdge>,
    /// Non-test workspace `.rs` files parsed once and reused across gates.
    pub rust_files: Vec<SnapshotRustFile>,
}

/// Builds a reusable `WorkspaceCodeSnapshot` via a single `cargo metadata` call and single-pass AST parse.
pub fn build_workspace_code_snapshot(
    inspector: &GitInspector,
) -> Result<WorkspaceCodeSnapshot, GateError> {
    let workspace_root = inspector.root();
    let (crates, crate_edges) = extract_crate_graph(workspace_root)?;
    let all_files = inspector.list_workspace_files()?;
    let mut rust_files = Vec::new();

    for rel in all_files {
        if !rel.ends_with(".rs") || rel.contains("/tests/") || rel.starts_with("tests/") {
            continue;
        }
        let Some(owner) = resolve_crate(&rel, &crates) else {
            continue;
        };
        let full = match inspector.safe_join_within_root(&rel) {
            Ok(p) => p,
            Err(CoreError::PathTraversal(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        let src = fs::read_to_string(&full)?;
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        let mod_path = derive_mod_path(&owner.name, &owner.root_dir, &rel);
        let Some(parsed) = scan_rust_source(&owner.name, &rel, &src, &mod_path) else {
            continue;
        };
        rust_files.push(SnapshotRustFile {
            rel_path: rel,
            owner_crate: owner.name.clone(),
            mod_path,
            source: src,
            ast,
            parsed,
        });
    }

    Ok(WorkspaceCodeSnapshot {
        crates,
        crate_edges,
        rust_files,
    })
}

/// Gate 1 (Phase 2): Verifies `PROJECT_MAP.json` exists and matches a fresh from-scratch rebuild.
pub fn run_map_freshness_gate(
    workspace_root: &Path,
    config: &AegisConfig,
    runner: &ToolRunner,
) -> Result<GateResult, GateError> {
    let start = Instant::now();
    let map_path = workspace_root.join("PROJECT_MAP.json");
    let require_map = config.code_intel.as_ref().is_some_and(|ci| ci.require_map);

    if !require_map && !map_path.is_file() {
        return Ok(GateResult {
            gate: "map_freshness".to_string(),
            status: GateStatus::NotApplicable,
            required: false,
            rule_id: "MAP_NOT_CONFIGURED".to_string(),
            file: None,
            message: "PROJECT_MAP.json not present and [code_intel.require_map] is false"
                .to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:map_freshness", 0),
        });
    }

    if !map_path.is_file() {
        return Ok(GateResult {
            gate: "map_freshness".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "MAP_MISSING_OR_STALE".to_string(),
            file: Some("PROJECT_MAP.json".to_string()),
            message: "PROJECT_MAP.json is missing while code_intel.require_map = true".to_string(),
            suggestion: Some("Run `aegis map` to generate PROJECT_MAP.json".to_string()),
            findings: vec![GateFinding {
                rule_id: "MAP_MISSING_OR_STALE".to_string(),
                file: Some("PROJECT_MAP.json".to_string()),
                line: None,
                message: "Missing PROJECT_MAP.json".to_string(),
                suggestion: Some("Run `aegis map`".to_string()),
            }],
            evidence: GateEvidence::internal("internal:map_freshness", 0),
        });
    }

    let use_scip = config.code_intel.as_ref().is_none_or(|ci| ci.use_scip);

    let loaded = match load_project_map(workspace_root) {
        Ok(m) => m,
        Err(err) => {
            return Ok(GateResult {
                gate: "map_freshness".to_string(),
                status: GateStatus::Fail,
                required: true,
                rule_id: "MAP_MISSING_OR_STALE".to_string(),
                file: Some("PROJECT_MAP.json".to_string()),
                message: format!("PROJECT_MAP.json failed to parse: {err}"),
                suggestion: Some("Regenerate with `aegis map`".to_string()),
                findings: Vec::new(),
                evidence: GateEvidence::internal("internal:map_freshness", 0),
            });
        }
    };

    let rebuilt = match build_project_map(workspace_root, &config.project.name, runner, use_scip) {
        Ok(m) => m,
        Err(CodeIntelError::ToolMissing(tool)) => {
            return Ok(GateResult {
                gate: "map_freshness".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_MISSING".to_string(),
                file: None,
                message: format!("Required indexer `{tool}` not found in PATH"),
                suggestion: Some("Install `rust-analyzer` component via rustup".to_string()),
                findings: Vec::new(),
                evidence: GateEvidence::internal("rust-analyzer scip", 0),
            });
        }
        Err(CodeIntelError::ToolExecution { tool, message }) => {
            return Ok(GateResult {
                gate: "map_freshness".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_EXECUTION_ERROR".to_string(),
                file: None,
                message: format!("Code intelligence indexer `{tool}` failed: {message}"),
                suggestion: None,
                findings: Vec::new(),
                evidence: GateEvidence::internal("rust-analyzer scip", 0),
            });
        }
        Err(other) => return Err(other.into()),
    };

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!("internal:map_freshness (scip={use_scip})"),
        duration_ms,
    );

    if loaded == rebuilt {
        Ok(GateResult {
            gate: "map_freshness".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "MAP_FRESH".to_string(),
            file: Some("PROJECT_MAP.json".to_string()),
            message: format!(
                "PROJECT_MAP.json matches rebuilt index ({} symbols, {} edges)",
                rebuilt.symbols.len(),
                rebuilt.reference_edges.len()
            ),
            suggestion: None,
            findings: Vec::new(),
            evidence,
        })
    } else {
        let mut diffs = Vec::new();
        if loaded.source_tree_sha256 != rebuilt.source_tree_sha256 {
            diffs.push("source_tree_sha256 mismatch".to_string());
        }
        if loaded.symbols != rebuilt.symbols {
            diffs.push("symbol table mismatch".to_string());
        }
        if loaded.crate_edges != rebuilt.crate_edges {
            diffs.push("crate dependency edges mismatch".to_string());
        }
        if loaded.reference_edges != rebuilt.reference_edges {
            diffs.push("reference edges mismatch".to_string());
        }
        let detail = if diffs.is_empty() {
            "map content differs from rebuilt workspace index".to_string()
        } else {
            diffs.join("; ")
        };
        Ok(GateResult {
            gate: "map_freshness".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "MAP_MISSING_OR_STALE".to_string(),
            file: Some("PROJECT_MAP.json".to_string()),
            message: format!("PROJECT_MAP.json is stale or tampered: {detail}"),
            suggestion: Some("Run `aegis map` to regenerate PROJECT_MAP.json".to_string()),
            findings: vec![GateFinding {
                rule_id: "MAP_MISSING_OR_STALE".to_string(),
                file: Some("PROJECT_MAP.json".to_string()),
                line: None,
                message: detail,
                suggestion: Some("Run `aegis map`".to_string()),
            }],
            evidence,
        })
    }
}

/// Gate 2 (Phase 2): Enforces declared architecture boundaries and forbids dependency cycles.
pub fn run_architecture_gate(
    inspector: &GitInspector,
    config: &AegisConfig,
) -> Result<GateResult, GateError> {
    let snapshot = build_workspace_code_snapshot(inspector)?;
    run_architecture_gate_with_snapshot(&snapshot, config)
}

/// Runs the architecture gate using a pre-built shared `WorkspaceCodeSnapshot`.
pub fn run_architecture_gate_with_snapshot(
    snapshot: &WorkspaceCodeSnapshot,
    config: &AegisConfig,
) -> Result<GateResult, GateError> {
    let start = Instant::now();
    let crates = &snapshot.crates;
    let crate_edges = &snapshot.crate_edges;
    let arch = config.architecture.as_ref();

    let check_dev_cycles = arch.is_none_or(|a| a.check_dev_cycles);
    let check_module_cycles = arch.is_none_or(|a| a.check_module_cycles);

    let mut findings = Vec::new();

    // 1. Crate-level cycle detection (Tarjan SCC)
    let crate_nodes: Vec<String> = crates.iter().map(|c| c.name.clone()).collect();
    let mut crate_cycle_edges = Vec::new();
    for e in crate_edges {
        if !e.is_workspace_member {
            continue;
        }
        if e.dep_kind == "dev" && !check_dev_cycles {
            continue;
        }
        crate_cycle_edges.push((e.from_crate.clone(), e.to_crate.clone()));
    }
    for cycle in find_dependency_cycles(&crate_nodes, &crate_cycle_edges) {
        findings.push(GateFinding {
            rule_id: "ARCH_CYCLE_DETECTED".to_string(),
            file: Some("Cargo.toml".to_string()),
            line: None,
            message: format!("Cyclic crate dependency detected: {}", cycle.join(" -> ")),
            suggestion: Some(
                "Break the dependency cycle by extracting shared abstractions".to_string(),
            ),
        });
    }

    // 2. Intra-crate full nested module + alias cycle detection + AST import checks
    let mut known_modules_by_crate: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in &snapshot.rust_files {
        let entry = known_modules_by_crate
            .entry(file.owner_crate.clone())
            .or_default();
        collect_declared_modules(&file.ast.items, &file.mod_path, entry);
    }

    type ModGraph = (BTreeSet<String>, BTreeSet<(String, String)>);
    let mut module_edges_all: BTreeMap<String, ModGraph> = BTreeMap::new();
    let mut file_imports: Vec<(String, String, Vec<String>)> = Vec::new();

    for file in &snapshot.rust_files {
        let empty_mods = BTreeSet::new();
        let known_mods = known_modules_by_crate
            .get(&file.owner_crate)
            .unwrap_or(&empty_mods);
        let entry = module_edges_all
            .entry(file.owner_crate.clone())
            .or_default();
        collect_intra_module_edges(
            &file.ast.items,
            &file.mod_path,
            &file.owner_crate,
            known_mods,
            false,
            &mut entry.0,
            &mut entry.1,
        );
        file_imports.push((
            file.rel_path.clone(),
            file.mod_path.clone(),
            file.parsed.imports.clone(),
        ));
    }

    if check_module_cycles {
        for (crate_name, (mod_nodes, mod_edges)) in &module_edges_all {
            let nodes_vec: Vec<String> = mod_nodes.iter().cloned().collect();
            let edges_vec: Vec<(String, String)> =
                mod_edges.iter().filter(|(a, b)| a != b).cloned().collect();
            let cycles = find_dependency_cycles(&nodes_vec, &edges_vec);

            if cycles.is_empty() && nodes_vec.len() <= 32 {
                let adj_masks = build_adj_bitmasks(&nodes_vec, &edges_vec);
                if has_back_edge_cycle(&adj_masks) {
                    findings.push(GateFinding {
                        rule_id: "ARCH_CYCLE_DETECTED".to_string(),
                        file: None,
                        line: None,
                        message: format!(
                            "Cyclic intra-crate module dependency detected by bounded kernel in `{crate_name}`"
                        ),
                        suggestion: Some(
                            "Eliminate mutually importing modules within the crate".to_string(),
                        ),
                    });
                }
            }

            for cycle in cycles {
                findings.push(GateFinding {
                    rule_id: "ARCH_CYCLE_DETECTED".to_string(),
                    file: None,
                    line: None,
                    message: format!(
                        "Cyclic intra-crate module dependency in `{crate_name}`: {}",
                        cycle.join(" -> ")
                    ),
                    suggestion: Some(
                        "Eliminate mutually importing modules within the crate".to_string(),
                    ),
                });
            }
        }
    }

    // 3. Layer ordering, allowed/forbidden crate edges, and forbidden module imports
    if let Some(arch_cfg) = arch {
        let mut layer_index: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, layer) in arch_cfg.layers.iter().enumerate() {
            for crate_name in &layer.crates {
                layer_index.insert(crate_name.clone(), idx);
            }
        }

        for e in crate_edges {
            if !e.is_workspace_member || e.dep_kind == "dev" {
                continue;
            }
            if let (Some(&from_idx), Some(&to_idx)) =
                (layer_index.get(&e.from_crate), layer_index.get(&e.to_crate))
            {
                if from_idx > to_idx {
                    findings.push(GateFinding {
                        rule_id: "ARCH_FORBIDDEN_DEPENDENCY".to_string(),
                        file: Some("Cargo.toml".to_string()),
                        line: None,
                        message: format!(
                            "Layer violation: `{}` (layer #{from_idx}) cannot depend on higher layer `{}` (layer #{to_idx})",
                            e.from_crate, e.to_crate
                        ),
                        suggestion: Some("Invert dependency or move shared contract to a lower layer".to_string()),
                    });
                }
            }
            if !arch_cfg.allowed_crate_edges.is_empty()
                && !arch_cfg
                    .allowed_crate_edges
                    .iter()
                    .any(|[f, t]| f == &e.from_crate && t == &e.to_crate)
            {
                findings.push(GateFinding {
                    rule_id: "ARCH_FORBIDDEN_DEPENDENCY".to_string(),
                    file: Some("Cargo.toml".to_string()),
                    line: None,
                    message: format!(
                        "Undeclared workspace dependency `{}` -> `{}` not in [architecture.allowed_crate_edges]",
                        e.from_crate, e.to_crate
                    ),
                    suggestion: Some("Remove undeclared dependency or update protected architecture rules".to_string()),
                });
            }
            if arch_cfg
                .forbidden_crate_edges
                .iter()
                .any(|[f, t]| f == &e.from_crate && t == &e.to_crate)
            {
                findings.push(GateFinding {
                    rule_id: "ARCH_FORBIDDEN_DEPENDENCY".to_string(),
                    file: Some("Cargo.toml".to_string()),
                    line: None,
                    message: format!(
                        "Explicitly forbidden workspace dependency `{}` -> `{}`",
                        e.from_crate, e.to_crate
                    ),
                    suggestion: Some("Remove forbidden dependency".to_string()),
                });
            }
        }

        for rule in &arch_cfg.forbidden_module_imports {
            let from_m = Glob::new(&rule.from_glob)
                .map_err(|source| GateError::Glob {
                    pattern: rule.from_glob.clone(),
                    source,
                })?
                .compile_matcher();
            let to_m = Glob::new(&rule.to_glob)
                .map_err(|source| GateError::Glob {
                    pattern: rule.to_glob.clone(),
                    source,
                })?
                .compile_matcher();

            for (rel, mod_path, imps) in &file_imports {
                if !from_m.is_match(rel) && !from_m.is_match(mod_path) {
                    continue;
                }
                for imp in imps {
                    if to_m.is_match(imp) {
                        findings.push(GateFinding {
                            rule_id: "ARCH_FORBIDDEN_DEPENDENCY".to_string(),
                            file: Some(rel.clone()),
                            line: None,
                            message: format!(
                                "Forbidden module import `{imp}` in `{rel}` ({})",
                                if rule.reason.is_empty() {
                                    "architecture rule"
                                } else {
                                    &rule.reason
                                }
                            ),
                            suggestion: Some("Remove the forbidden import".to_string()),
                        });
                    }
                }
            }
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!(
            "internal:architecture ({} crates, {} crate edges)",
            crates.len(),
            crate_edges.len()
        ),
        duration_ms,
    );

    if findings.is_empty() {
        Ok(GateResult {
            gate: "architecture".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "ARCH_OK".to_string(),
            file: None,
            message: "No dependency cycles or layer violations detected".to_string(),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let primary = findings.first().map_or_else(
            || "ARCH_FORBIDDEN_DEPENDENCY".to_string(),
            |f| f.rule_id.clone(),
        );
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "architecture".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: primary,
            file: rep,
            message: format!("Architecture gate detected {count} violation(s)"),
            suggestion: Some(
                "Fix dependency cycles or forbidden architectural imports".to_string(),
            ),
            findings,
            evidence,
        })
    }
}

/// Gate 3 (Phase 2): Structural documentation check (no missing/placeholder docs or stubs).
pub fn run_documentation_gate(inspector: &GitInspector) -> Result<GateResult, GateError> {
    let snapshot = build_workspace_code_snapshot(inspector)?;
    run_documentation_gate_with_snapshot(inspector.root(), &snapshot)
}

/// Runs the documentation check using a shared `WorkspaceCodeSnapshot`.
pub fn run_documentation_gate_with_snapshot(
    workspace_root: &Path,
    snapshot: &WorkspaceCodeSnapshot,
) -> Result<GateResult, GateError> {
    let start = Instant::now();
    let mut findings = Vec::new();

    let project_map = load_project_map(workspace_root).ok();
    let map_symbols: BTreeSet<(String, String)> = project_map
        .as_ref()
        .map(|pm| {
            pm.symbols
                .iter()
                .map(|s| (s.file.clone(), s.qualified_name.clone()))
                .collect()
        })
        .unwrap_or_default();

    for file in &snapshot.rust_files {
        for sym in &file.parsed.symbols {
            if sym.is_test {
                continue;
            }
            if sym.is_stub_body {
                findings.push(GateFinding {
                    rule_id: "DOC_STRUCTURAL_VIOLATION".to_string(),
                    file: Some(sym.file.clone()),
                    line: Some(sym.line_start),
                    message: format!(
                        "Symbol `{}` contains an unimplemented stub body (`todo!`/`unimplemented!`)",
                        sym.qualified_name
                    ),
                    suggestion: Some("Implement the symbol or remove incomplete stub".to_string()),
                });
            }
            if sym.visibility == VisibilityKind::Public {
                if !sym.has_doc || sym.doc_is_placeholder {
                    findings.push(GateFinding {
                        rule_id: "DOC_STRUCTURAL_VIOLATION".to_string(),
                        file: Some(sym.file.clone()),
                        line: Some(sym.line_start),
                        message: format!(
                            "Public symbol `{}` is missing substantive documentation (or uses placeholder TODO/TBD)",
                            sym.qualified_name
                        ),
                        suggestion: Some("Add substantive `///` doc comment".to_string()),
                    });
                }
                if project_map.is_some()
                    && !map_symbols.contains(&(sym.file.clone(), sym.qualified_name.clone()))
                {
                    findings.push(GateFinding {
                        rule_id: "DOC_STRUCTURAL_VIOLATION".to_string(),
                        file: Some(sym.file.clone()),
                        line: Some(sym.line_start),
                        message: format!(
                            "Public symbol `{}` is missing from PROJECT_MAP.json",
                            sym.qualified_name
                        ),
                        suggestion: Some(
                            "Regenerate PROJECT_MAP.json with `aegis map`".to_string(),
                        ),
                    });
                }
            }
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal("internal:documentation_structural", duration_ms);

    if findings.is_empty() {
        Ok(GateResult {
            gate: "documentation".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "DOCS_STRUCTURAL_OK".to_string(),
            file: None,
            message:
                "All public symbols have substantive docs, no stubs, and match PROJECT_MAP.json"
                    .to_string(),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "documentation".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "DOC_STRUCTURAL_VIOLATION".to_string(),
            file: rep,
            message: format!("Detected {count} structural documentation/stub violation(s)"),
            suggestion: Some("Add substantive docs and regenerate PROJECT_MAP.json".to_string()),
            findings,
            evidence,
        })
    }
}

/// Gate 4 (Phase 2): Detects public signature mutations lacking doc/changelog updates & runs `cargo-semver-checks`.
pub fn run_signature_change_gate(
    inspector: &GitInspector,
    config: &AegisConfig,
    runner: &ToolRunner,
    base_rev: &str,
) -> Result<GateResult, GateError> {
    let snapshot = build_workspace_code_snapshot(inspector)?;
    run_signature_change_gate_with_snapshot(inspector, &snapshot, config, runner, base_rev)
}

/// Runs signature-change and SemVer checks using a shared `WorkspaceCodeSnapshot` (`F13`, `F26`).
pub fn run_signature_change_gate_with_snapshot(
    inspector: &GitInspector,
    snapshot: &WorkspaceCodeSnapshot,
    config: &AegisConfig,
    runner: &ToolRunner,
    base_rev: &str,
) -> Result<GateResult, GateError> {
    let start = Instant::now();
    let workspace_root = inspector.root();
    let changed = inspector.changed_files_since(Some(base_rev))?;
    let changelog_updated = changed
        .iter()
        .any(|c| c.path.eq_ignore_ascii_case("CHANGELOG.md"));

    let mut findings = Vec::new();
    let crates = &snapshot.crates;

    for entry in &changed {
        let base_rel = entry.old_path.as_deref().unwrap_or(&entry.path);
        let base_is_lib_rs = base_rel.ends_with(".rs")
            && !base_rel.contains("/tests/")
            && !base_rel.starts_with("tests/");
        let cur_is_lib_rs = entry.path.ends_with(".rs")
            && !entry.path.contains("/tests/")
            && !entry.path.starts_with("tests/");
        if !base_is_lib_rs && !cur_is_lib_rs {
            continue;
        }
        let Some(base_src) = inspector.file_at_rev(base_rev, base_rel)? else {
            continue;
        };
        let Some(base_owner) = resolve_crate(base_rel, crates) else {
            continue;
        };
        let base_mod = derive_mod_path(&base_owner.name, &base_owner.root_dir, base_rel);
        let Some(base_ast) = extract_pub_signatures(&base_src, &base_mod) else {
            continue;
        };

        let cur_ast = if cur_is_lib_rs {
            let cur_full = inspector.safe_join_within_root(&entry.path)?;
            if cur_full.is_file() {
                if let Ok(cur_src) = fs::read_to_string(&cur_full) {
                    if let Some(cur_owner) = resolve_crate(&entry.path, crates) {
                        let cur_mod =
                            derive_mod_path(&cur_owner.name, &cur_owner.root_dir, &entry.path);
                        extract_pub_signatures(&cur_src, &cur_mod).unwrap_or_default()
                    } else {
                        BTreeMap::new()
                    }
                } else {
                    BTreeMap::new()
                }
            } else {
                BTreeMap::new()
            }
        } else {
            BTreeMap::new()
        };

        for (qname, (base_sig, base_doc)) in &base_ast {
            match cur_ast.get(qname) {
                None => {
                    if !changelog_updated {
                        findings.push(GateFinding {
                            rule_id: "SIGNATURE_CHANGED_UNDOCUMENTED".to_string(),
                            file: Some(entry.path.clone()),
                            line: None,
                            message: format!(
                                "Public symbol `{qname}` was removed relative to `{base_rev}` without CHANGELOG.md update"
                            ),
                            suggestion: Some("Document breaking API removal in CHANGELOG.md".to_string()),
                        });
                    }
                }
                Some((cur_sig, cur_doc)) => {
                    if base_sig != cur_sig && base_doc == cur_doc && !changelog_updated {
                        findings.push(GateFinding {
                            rule_id: "SIGNATURE_CHANGED_UNDOCUMENTED".to_string(),
                            file: Some(entry.path.clone()),
                            line: None,
                            message: format!(
                                "Public signature `{qname}` changed (`{base_sig}` -> `{cur_sig}`) without updating doc comments or CHANGELOG.md"
                            ),
                            suggestion: Some("Update the symbol's `///` doc comment or CHANGELOG.md".to_string()),
                        });
                    }
                }
            }
        }
    }

    let enable_semver = config
        .code_intel
        .as_ref()
        .is_some_and(|c| c.enable_semver_checks);
    let mut semver_evidences = Vec::new();

    if enable_semver {
        let ver_out = runner.run(
            workspace_root,
            "cargo-semver-checks",
            &["semver-checks", "--version"],
        );
        if ver_out.not_found {
            return Ok(GateResult {
                gate: "signature_change".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_MISSING".to_string(),
                file: None,
                message: "Required tool `cargo-semver-checks` not found in PATH".to_string(),
                suggestion: Some("Install cargo-semver-checks".to_string()),
                findings,
                evidence: ver_out.to_evidence(),
            });
        }
        if ver_out.crashed {
            return Ok(GateResult {
                gate: "signature_change".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_EXECUTION_ERROR".to_string(),
                file: None,
                message: "cargo-semver-checks crashed during version check".to_string(),
                suggestion: None,
                findings,
                evidence: ver_out.to_evidence(),
            });
        }

        let mut changed_paths: Vec<&str> = Vec::new();
        for c in &changed {
            changed_paths.push(c.path.as_str());
            if let Some(old) = c.old_path.as_deref() {
                changed_paths.push(old);
            }
        }

        let mut target_lib_crates = Vec::new();
        for c in crates.iter().filter(|c| c.is_lib) {
            let crate_changed = changed_paths.iter().any(|p| {
                (c.root_dir == "." || p.starts_with(&format!("{}/", c.root_dir)))
                    && (p.ends_with(".rs") || p.ends_with("Cargo.toml"))
            });
            if crate_changed && inspector.file_at_rev(base_rev, &c.manifest_path)?.is_some() {
                target_lib_crates.push(c);
            }
        }

        if !target_lib_crates.is_empty() {
            let baseline_wt = SemverBaselineWorktree::create(workspace_root, base_rev)?;
            let baseline_root_str = baseline_wt.dir.to_string_lossy().into_owned();

            for c in target_lib_crates {
                let out = runner.run(
                    workspace_root,
                    "cargo-semver-checks",
                    &[
                        "semver-checks",
                        "--manifest-path",
                        &c.manifest_path,
                        "--baseline-root",
                        &baseline_root_str,
                    ],
                );
                semver_evidences.push(out.to_evidence());
                if out.crashed {
                    return Ok(GateResult {
                        gate: "signature_change".to_string(),
                        status: GateStatus::Error,
                        required: true,
                        rule_id: "TOOL_EXECUTION_ERROR".to_string(),
                        file: Some(c.manifest_path.clone()),
                        message: format!("cargo-semver-checks crashed on `{}`", c.name),
                        suggestion: None,
                        findings,
                        evidence: combine_evidences(semver_evidences),
                    });
                }
                if !out.is_success() {
                    findings.push(GateFinding {
                        rule_id: "SEMVER_VIOLATION".to_string(),
                        file: Some(c.manifest_path.clone()),
                        line: None,
                        message: format!(
                            "cargo-semver-checks reported breaking SemVer changes in `{}` vs `{base_rev}`",
                            c.name
                        ),
                        suggestion: Some(
                            "Bump crate version or preserve backwards compatibility".to_string(),
                        ),
                    });
                }
            }
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = if semver_evidences.is_empty() {
        GateEvidence::internal(
            format!("internal:signature_change (base={base_rev})"),
            duration_ms,
        )
    } else {
        combine_evidences(semver_evidences)
    };

    if findings.is_empty() {
        Ok(GateResult {
            gate: "signature_change".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "SIGNATURES_OK".to_string(),
            file: None,
            message: "No undocumented public signature or SemVer violations detected".to_string(),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let primary = findings.first().map_or_else(
            || "SIGNATURE_CHANGED_UNDOCUMENTED".to_string(),
            |f| f.rule_id.clone(),
        );
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "signature_change".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: primary,
            file: rep,
            message: format!("Detected {count} public signature/SemVer issue(s)"),
            suggestion: Some(
                "Update doc comments/CHANGELOG.md and check SemVer impact".to_string(),
            ),
            findings,
            evidence,
        })
    }
}

/// Gate 5 (Phase 2): Enforces `cargo-deny` plus protected allowlist/denylist in `aegis.toml`.
pub fn run_dependency_gate(
    workspace_root: &Path,
    config: &AegisConfig,
    runner: &ToolRunner,
) -> Result<GateResult, GateError> {
    let start = Instant::now();
    let has_deny_toml = workspace_root.join("deny.toml").is_file();
    let deps_cfg = config.dependencies.as_ref();

    if !has_deny_toml && deps_cfg.is_none() {
        return Ok(GateResult {
            gate: "dependency".to_string(),
            status: GateStatus::NotApplicable,
            required: false,
            rule_id: "DEP_POLICY_NOT_CONFIGURED".to_string(),
            file: None,
            message: "Neither deny.toml nor [dependencies] policy is configured".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:dependency_gate", 0),
        });
    }

    let mut findings = Vec::new();
    let (_, crate_edges) = extract_crate_graph(workspace_root)?;

    if let Some(cfg) = deps_cfg {
        for e in &crate_edges {
            if e.is_workspace_member {
                continue;
            }
            if cfg.denylist.iter().any(|b| b == &e.to_crate) {
                findings.push(GateFinding {
                    rule_id: "DEP_UNAPPROVED".to_string(),
                    file: Some("Cargo.toml".to_string()),
                    line: None,
                    message: format!(
                        "Crate `{}` depends on explicitly banned external dependency `{}`",
                        e.from_crate, e.to_crate
                    ),
                    suggestion: Some("Remove the banned dependency".to_string()),
                });
            }
            if let Some(allow) = &cfg.allowlist {
                if !allow.iter().any(|a| a == &e.to_crate) {
                    findings.push(GateFinding {
                        rule_id: "DEP_UNAPPROVED".to_string(),
                        file: Some("Cargo.toml".to_string()),
                        line: None,
                        message: format!(
                            "Crate `{}` uses unapproved external dependency `{}` not in [dependencies.allowlist]",
                            e.from_crate, e.to_crate
                        ),
                        suggestion: Some("Remove dependency or obtain human approval in aegis.toml".to_string()),
                    });
                }
            }
        }
    }

    let run_deny = has_deny_toml || deps_cfg.is_some_and(|d| d.require_cargo_deny);
    let mut deny_evidence = None;
    if run_deny {
        let locked = workspace_root.join("Cargo.lock").is_file();
        let mut args = vec!["--offline", "--format", "json"];
        if locked {
            args.push("--locked");
        }
        args.extend(["check", "advisories", "bans", "licenses", "sources"]);
        let out = runner.run(workspace_root, "cargo-deny", &args);
        if out.not_found {
            return Ok(GateResult {
                gate: "dependency".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_MISSING".to_string(),
                file: None,
                message: "Required tool `cargo-deny` not found in PATH".to_string(),
                suggestion: Some("Install cargo-deny".to_string()),
                findings,
                evidence: out.to_evidence(),
            });
        }
        if out.crashed {
            return Ok(GateResult {
                gate: "dependency".to_string(),
                status: GateStatus::Error,
                required: true,
                rule_id: "TOOL_EXECUTION_ERROR".to_string(),
                file: None,
                message: format!(
                    "cargo-deny terminated abnormally (exit {:?})",
                    out.exit_code
                ),
                suggestion: None,
                findings,
                evidence: out.to_evidence(),
            });
        }
        if !out.is_success() {
            findings.push(GateFinding {
                rule_id: "DEP_DENY_FAILED".to_string(),
                file: Some("deny.toml".to_string()),
                line: None,
                message: "cargo-deny check advisories/bans/licenses/sources failed".to_string(),
                suggestion: Some("Inspect cargo-deny JSON diagnostics".to_string()),
            });
        }
        deny_evidence = Some(out.to_evidence());
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = deny_evidence
        .unwrap_or_else(|| GateEvidence::internal("internal:dependency_allowlist", duration_ms));

    if findings.is_empty() {
        Ok(GateResult {
            gate: "dependency".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "DEPS_APPROVED".to_string(),
            file: None,
            message: "All dependencies comply with allowlist/denylist and cargo-deny".to_string(),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let primary = findings
            .first()
            .map_or_else(|| "DEP_UNAPPROVED".to_string(), |f| f.rule_id.clone());
        let rep = findings.first().and_then(|f| f.file.clone());
        let count = findings.len();
        Ok(GateResult {
            gate: "dependency".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: primary,
            file: rep,
            message: format!("Dependency gate found {count} violation(s)"),
            suggestion: Some(
                "Remove unapproved/banned dependencies or resolve cargo-deny errors".to_string(),
            ),
            findings,
            evidence,
        })
    }
}

pub(crate) struct SemverBaselineWorktree<'a> {
    workspace_root: &'a Path,
    dir: PathBuf,
}

impl<'a> SemverBaselineWorktree<'a> {
    pub(crate) fn path(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn create(workspace_root: &'a Path, base_rev: &str) -> Result<Self, GateError> {
        let tmp_parent = GitInspector::new(workspace_root).safe_join_within_root(".aegis/tmp")?;
        fs::create_dir_all(&tmp_parent)?;
        let seq = SEMVER_TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = tmp_parent.canonicalize()?.join(format!(
            "semver-base-{}-{seq}",
            aegis_core::generate_run_id()
        ));
        let dir_str = dir.to_string_lossy().into_owned();
        let out = Command::new("git")
            .arg("-C")
            .arg(workspace_root)
            .args(["worktree", "add", "--detach", "--quiet", &dir_str, base_rev])
            .output()?;
        if !out.status.success() {
            return Err(aegis_core::CoreError::Git {
                command: format!("git worktree add --detach {dir_str} {base_rev}"),
                message: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            }
            .into());
        }
        Ok(Self {
            workspace_root,
            dir,
        })
    }
}

impl Drop for SemverBaselineWorktree<'_> {
    fn drop(&mut self) {
        let dir_str = self.dir.to_string_lossy().into_owned();
        let _ = Command::new("git")
            .arg("-C")
            .arg(self.workspace_root)
            .args(["worktree", "remove", "--force", &dir_str])
            .output();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn combine_evidences(mut list: Vec<GateEvidence>) -> GateEvidence {
    if list.is_empty() {
        return GateEvidence::internal("internal:empty", 0);
    }
    let primary = list.remove(0);
    GateEvidence::combine(primary, list)
}

fn build_adj_bitmasks(nodes: &[String], edges: &[(String, String)]) -> Vec<u32> {
    let idx_map: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    let mut adj = vec![0u32; nodes.len()];
    for (u, v) in edges {
        if let (Some(&ui), Some(&vi)) = (idx_map.get(u.as_str()), idx_map.get(v.as_str())) {
            if vi < 32 {
                adj[ui] |= 1u32 << vi;
            }
        }
    }
    adj
}

fn collect_declared_modules(items: &[Item], cur_mod: &str, out: &mut BTreeSet<String>) {
    out.insert(cur_mod.to_string());
    for item in items {
        if let Item::Mod(m) = item {
            let is_cfg_test = m.attrs.iter().any(|a| {
                a.path().is_ident("cfg") && a.to_token_stream().to_string().contains("test")
            });
            if is_cfg_test {
                continue;
            }
            let child_mod = format!("{cur_mod}::{}", m.ident);
            out.insert(child_mod.clone());
            if let Some((_, sub)) = &m.content {
                collect_declared_modules(sub, &child_mod, out);
            }
        }
    }
}

fn collect_intra_module_edges(
    items: &[Item],
    cur_mod: &str,
    crate_name: &str,
    known_mods: &BTreeSet<String>,
    in_test: bool,
    nodes: &mut BTreeSet<String>,
    edges: &mut BTreeSet<(String, String)>,
) {
    if in_test {
        return;
    }
    nodes.insert(cur_mod.to_string());
    let crate_ident = crate_name.replace('-', "_");
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    for item in items {
        if let Item::Use(u) = item {
            collect_use_aliases(&u.tree, "", cur_mod, &crate_ident, &mut aliases);
        }
    }

    struct PathCollector<'a> {
        cur_mod: &'a str,
        crate_ident: &'a str,
        known_mods: &'a BTreeSet<String>,
        aliases: &'a BTreeMap<String, String>,
        nodes: &'a mut BTreeSet<String>,
        edges: &'a mut BTreeSet<(String, String)>,
    }
    impl<'ast> syn::visit::Visit<'ast> for PathCollector<'_> {
        fn visit_path(&mut self, p: &'ast syn::Path) {
            let joined = p
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if let Some(target_mod) = resolve_module_target(
                self.cur_mod,
                self.crate_ident,
                &joined,
                self.known_mods,
                self.aliases,
            ) {
                if target_mod != self.cur_mod {
                    self.nodes.insert(target_mod.clone());
                    self.edges.insert((self.cur_mod.to_string(), target_mod));
                }
            }
            syn::visit::visit_path(self, p);
        }
    }

    for item in items {
        match item {
            Item::Use(u) => {
                let mut paths = BTreeSet::new();
                flatten_use_tree(&u.tree, "", &mut paths);
                for raw in paths {
                    if let Some(target_mod) =
                        resolve_module_target(cur_mod, &crate_ident, &raw, known_mods, &aliases)
                    {
                        if target_mod != cur_mod {
                            nodes.insert(target_mod.clone());
                            edges.insert((cur_mod.to_string(), target_mod));
                        }
                    }
                }
            }
            Item::Mod(m) => {
                let is_cfg_test = m.attrs.iter().any(|a| {
                    a.path().is_ident("cfg") && a.to_token_stream().to_string().contains("test")
                });
                if !is_cfg_test {
                    let child_mod = format!("{cur_mod}::{}", m.ident);
                    nodes.insert(child_mod.clone());
                    if let Some((_, sub_items)) = &m.content {
                        collect_intra_module_edges(
                            sub_items, &child_mod, crate_name, known_mods, false, nodes, edges,
                        );
                    }
                }
            }
            other => {
                let mut collector = PathCollector {
                    cur_mod,
                    crate_ident: &crate_ident,
                    known_mods,
                    aliases: &aliases,
                    nodes,
                    edges,
                };
                syn::visit::visit_item(&mut collector, other);
            }
        }
    }
}

fn expand_raw_path(cur_mod: &str, crate_ident: &str, raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("crate::") {
        return format!("{crate_ident}::{rest}");
    }
    if raw == "crate" {
        return crate_ident.to_string();
    }
    if let Some(rest) = raw.strip_prefix("self::") {
        return format!("{cur_mod}::{rest}");
    }
    if raw == "self" {
        return cur_mod.to_string();
    }
    if raw.starts_with("super::") || raw == "super" {
        let mut parts: Vec<&str> = cur_mod.split("::").collect();
        let mut rem = raw;
        while let Some(next) = rem.strip_prefix("super::") {
            if parts.len() > 1 {
                parts.pop();
            }
            rem = next;
        }
        if rem == "super" {
            if parts.len() > 1 {
                parts.pop();
            }
            return parts.join("::");
        }
        return format!("{}::{rem}", parts.join("::"));
    }
    raw.to_string()
}

fn collect_use_aliases(
    tree: &UseTree,
    prefix: &str,
    cur_mod: &str,
    crate_ident: &str,
    aliases: &mut BTreeMap<String, String>,
) {
    match tree {
        UseTree::Path(p) => {
            let next = if prefix.is_empty() {
                p.ident.to_string()
            } else {
                format!("{prefix}::{}", p.ident)
            };
            collect_use_aliases(&p.tree, &next, cur_mod, crate_ident, aliases);
        }
        UseTree::Name(n) => {
            let full = if prefix.is_empty() {
                n.ident.to_string()
            } else if n.ident == "self" {
                prefix.to_string()
            } else {
                format!("{prefix}::{}", n.ident)
            };
            let local_name = if n.ident == "self" {
                prefix.rsplit("::").next().unwrap_or(prefix).to_string()
            } else {
                n.ident.to_string()
            };
            aliases.insert(local_name, expand_raw_path(cur_mod, crate_ident, &full));
        }
        UseTree::Rename(r) => {
            let full = if prefix.is_empty() {
                r.ident.to_string()
            } else {
                format!("{prefix}::{}", r.ident)
            };
            aliases.insert(
                r.rename.to_string(),
                expand_raw_path(cur_mod, crate_ident, &full),
            );
        }
        UseTree::Glob(_) => {}
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_aliases(item, prefix, cur_mod, crate_ident, aliases);
            }
        }
    }
}

fn resolve_module_target(
    cur_mod: &str,
    crate_ident: &str,
    raw_use: &str,
    known_mods: &BTreeSet<String>,
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    let expanded = if raw_use.starts_with("crate::")
        || raw_use.starts_with("self::")
        || raw_use.starts_with("super::")
        || raw_use.starts_with(&format!("{crate_ident}::"))
    {
        expand_raw_path(cur_mod, crate_ident, raw_use)
    } else if let Some((head, tail)) = raw_use.split_once("::") {
        if let Some(aliased) = aliases.get(head) {
            format!("{aliased}::{tail}")
        } else {
            format!("{cur_mod}::{raw_use}")
        }
    } else if let Some(aliased) = aliases.get(raw_use) {
        aliased.clone()
    } else {
        format!("{cur_mod}::{raw_use}")
    };

    // Match the longest prefix in `known_mods` that represents an actual submodule (depth >= 2),
    // preventing root `pub use` re-exports in `lib.rs` from forming spurious cycles with every file.
    let mut candidate = expanded.as_str();
    loop {
        if candidate.contains("::") && known_mods.contains(candidate) {
            return Some(candidate.to_string());
        }
        let Some((parent, _)) = candidate.rsplit_once("::") else {
            break;
        };
        candidate = parent;
    }
    None
}

fn flatten_use_tree(tree: &UseTree, prefix: &str, out: &mut BTreeSet<String>) {
    match tree {
        UseTree::Path(p) => {
            let next = if prefix.is_empty() {
                p.ident.to_string()
            } else {
                format!("{prefix}::{}", p.ident)
            };
            flatten_use_tree(&p.tree, &next, out);
        }
        UseTree::Name(n) => {
            let full = if prefix.is_empty() {
                n.ident.to_string()
            } else {
                format!("{prefix}::{}", n.ident)
            };
            out.insert(full);
        }
        UseTree::Rename(r) => {
            let full = if prefix.is_empty() {
                r.ident.to_string()
            } else {
                format!("{prefix}::{}", r.ident)
            };
            out.insert(full);
        }
        UseTree::Glob(_) => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string());
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix, out);
            }
        }
    }
}

fn extract_pub_signatures(src: &str, base_mod: &str) -> Option<BTreeMap<String, (String, String)>> {
    let ast = syn::parse_file(src).ok()?;
    let mut map = BTreeMap::new();
    let mut stack = vec![base_mod.to_string()];
    collect_pub_sigs(&ast.items, &mut stack, &mut map);
    Some(map)
}

fn collect_pub_sigs(
    items: &[Item],
    stack: &mut Vec<String>,
    out: &mut BTreeMap<String, (String, String)>,
) {
    let prefix = stack.join("::");
    for item in items {
        match item {
            Item::Fn(f) if matches!(f.vis, syn::Visibility::Public(_)) => {
                let q = format!("{prefix}::{}", f.sig.ident);
                let sig = f.sig.to_token_stream().to_string();
                let doc = join_docs(&f.attrs);
                out.insert(q, (sig, doc));
            }
            Item::Struct(s) if matches!(s.vis, syn::Visibility::Public(_)) => {
                let q = format!("{prefix}::{}", s.ident);
                let sig = format!(
                    "pub struct {}{} {}",
                    s.ident,
                    s.generics.to_token_stream(),
                    s.fields.to_token_stream()
                );
                let doc = join_docs(&s.attrs);
                out.insert(q, (sig, doc));
            }
            Item::Enum(e) if matches!(e.vis, syn::Visibility::Public(_)) => {
                let q = format!("{prefix}::{}", e.ident);
                let vars: Vec<String> = e
                    .variants
                    .iter()
                    .map(|v| v.to_token_stream().to_string())
                    .collect();
                let sig = format!("pub enum {} {{ {} }}", e.ident, vars.join(", "));
                let doc = join_docs(&e.attrs);
                out.insert(q, (sig, doc));
            }
            Item::Trait(t) if matches!(t.vis, syn::Visibility::Public(_)) => {
                let q = format!("{prefix}::{}", t.ident);
                let items_sig: Vec<String> = t
                    .items
                    .iter()
                    .map(|it| match it {
                        TraitItem::Fn(m) => m.sig.to_token_stream().to_string(),
                        other => other.to_token_stream().to_string(),
                    })
                    .collect();
                let sig = format!(
                    "pub trait {}{} {{ {} }}",
                    t.ident,
                    t.generics.to_token_stream(),
                    items_sig.join("; ")
                );
                let doc = join_docs(&t.attrs);
                out.insert(q, (sig, doc));
            }
            Item::Type(ty) if matches!(ty.vis, syn::Visibility::Public(_)) => {
                let q = format!("{prefix}::{}", ty.ident);
                let sig = ty.to_token_stream().to_string();
                let doc = join_docs(&ty.attrs);
                out.insert(q, (sig, doc));
            }
            Item::Const(c) if matches!(c.vis, syn::Visibility::Public(_)) => {
                let q = format!("{prefix}::{}", c.ident);
                let sig = format!("pub const {}: {}", c.ident, c.ty.to_token_stream());
                let doc = join_docs(&c.attrs);
                out.insert(q, (sig, doc));
            }
            Item::Static(st) if matches!(st.vis, syn::Visibility::Public(_)) => {
                let q = format!("{prefix}::{}", st.ident);
                let sig = format!("pub static {}: {}", st.ident, st.ty.to_token_stream());
                let doc = join_docs(&st.attrs);
                out.insert(q, (sig, doc));
            }
            Item::Use(u) if matches!(u.vis, syn::Visibility::Public(_)) => {
                let mut reexports = BTreeSet::new();
                flatten_use_tree(&u.tree, "", &mut reexports);
                let doc = join_docs(&u.attrs);
                for re in reexports {
                    let q = format!("{prefix}::pub_use::{re}");
                    out.insert(q, (format!("pub use {re}"), doc.clone()));
                }
            }
            Item::Impl(imp) if imp.trait_.is_none() => {
                let self_ty = imp.self_ty.to_token_stream().to_string();
                let imp_generics = imp.generics.to_token_stream().to_string();
                for sub in &imp.items {
                    match sub {
                        ImplItem::Fn(m) if matches!(m.vis, syn::Visibility::Public(_)) => {
                            let q = format!("{prefix}::{self_ty}::{}", m.sig.ident);
                            let sig = format!(
                                "impl{imp_generics} {self_ty} {{ pub {} }}",
                                m.sig.to_token_stream()
                            );
                            let doc = join_docs(&m.attrs);
                            out.insert(q, (sig, doc));
                        }
                        ImplItem::Const(c) if matches!(c.vis, syn::Visibility::Public(_)) => {
                            let q = format!("{prefix}::{self_ty}::{}", c.ident);
                            let sig = format!(
                                "impl {self_ty} {{ pub const {}: {} }}",
                                c.ident,
                                c.ty.to_token_stream()
                            );
                            let doc = join_docs(&c.attrs);
                            out.insert(q, (sig, doc));
                        }
                        ImplItem::Type(ty) if matches!(ty.vis, syn::Visibility::Public(_)) => {
                            let q = format!("{prefix}::{self_ty}::{}", ty.ident);
                            let sig = format!("impl {self_ty} {{ {} }}", ty.to_token_stream());
                            let doc = join_docs(&ty.attrs);
                            out.insert(q, (sig, doc));
                        }
                        _ => {}
                    }
                }
            }
            Item::Mod(m) => {
                let is_cfg_test = m.attrs.iter().any(|a| {
                    a.path().is_ident("cfg") && a.to_token_stream().to_string().contains("test")
                });
                if !is_cfg_test {
                    if let Some((_, sub)) = &m.content {
                        stack.push(m.ident.to_string());
                        collect_pub_sigs(sub, stack, out);
                        stack.pop();
                    }
                }
            }
            _ => {}
        }
    }
}

fn join_docs(attrs: &[syn::Attribute]) -> String {
    let mut parts = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("doc") {
            if let syn::Meta::NameValue(nv) = &attr.meta {
                if let Expr::Lit(lit) = &nv.value {
                    if let syn::Lit::Str(s) = &lit.lit {
                        parts.push(s.value().trim().to_string());
                    }
                }
            }
        }
    }
    parts.join("\n")
}

fn resolve_crate<'a>(rel: &str, crates: &'a [CrateNode]) -> Option<&'a CrateNode> {
    crates
        .iter()
        .filter(|c| c.root_dir == "." || rel.starts_with(&format!("{}/", c.root_dir)))
        .max_by_key(|c| c.root_dir.len())
        .or_else(|| crates.first())
}

fn derive_mod_path(crate_name: &str, root_dir: &str, rel_file: &str) -> String {
    let base = crate_name.replace('-', "_");
    let rel_inside = if root_dir == "." {
        rel_file
    } else {
        rel_file
            .strip_prefix(&format!("{root_dir}/"))
            .unwrap_or(rel_file)
    };
    let trimmed = rel_inside
        .strip_prefix("src/")
        .unwrap_or(rel_inside)
        .strip_suffix(".rs")
        .unwrap_or(rel_inside);
    if trimmed == "lib" || trimmed == "main" {
        return base;
    }
    let clean = trimmed.strip_suffix("/mod").unwrap_or(trimmed);
    let mut parts = vec![base];
    for seg in clean.split('/') {
        if !seg.is_empty() {
            parts.push(seg.replace('-', "_"));
        }
    }
    parts.join("::")
}
