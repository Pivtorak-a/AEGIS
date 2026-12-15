//! Project map builder, verifier, module map projector, and symbol query utilities.

use crate::ast_scan::{resolve_import_edges, scan_rust_source};
use crate::graph::extract_crate_graph;
use crate::scip_index::{extract_scip_index, ScipDefSpan};
use crate::{
    CodeIntelError, CrateNode, EdgeConfidence, ModuleMap, NonRustFileEntry, ProjectMap,
    ReferenceEdge, SymbolKind, SymbolRecord, MAP_SCHEMA_VERSION,
};
use aegis_core::{compute_sha256_bytes, GitInspector, ToolRunner};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Builds a deterministic `ProjectMap` from `cargo metadata`, `syn` AST, and optional SCIP index.
pub fn build_project_map(
    workspace_root: &Path,
    workspace_name: &str,
    runner: &ToolRunner,
    use_scip: bool,
) -> Result<ProjectMap, CodeIntelError> {
    let inspector = GitInspector::new(workspace_root);
    let (crates, crate_edges) = extract_crate_graph(workspace_root)?;
    let all_files = inspector.list_workspace_files()?;

    let mut rust_files = Vec::new();
    let mut non_rust_files = Vec::new();
    let mut hash_targets = Vec::new();

    for rel in all_files {
        if rel == "PROJECT_MAP.json" {
            continue;
        }
        if rel.ends_with(".rs") {
            rust_files.push(rel.clone());
            hash_targets.push(rel);
        } else if rel == "Cargo.toml" || rel == "Cargo.lock" || rel.ends_with("/Cargo.toml") {
            hash_targets.push(rel);
        } else {
            let ext = Path::new(&rel)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("<none>")
                .to_string();
            non_rust_files.push(NonRustFileEntry {
                file: rel,
                file_type: ext,
                confidence: EdgeConfidence::Unsupported,
            });
        }
    }
    hash_targets.sort();
    hash_targets.dedup();
    let source_tree_sha256 = hash_source_tree(workspace_root, &hash_targets)?;

    // Parse all Rust source files with `syn`
    let mut parsed_imports: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut parsed_mod_decls: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut all_symbols: Vec<SymbolRecord> = Vec::new();

    for rel in &rust_files {
        let Some(owner_crate) = resolve_crate_for_file(rel, &crates) else {
            continue;
        };
        let full = inspector.safe_join_within_root(rel)?;
        let src = fs::read_to_string(&full)
            .map_err(|source| CodeIntelError::Io { path: full, source })?;
        let default_mod = derive_module_path(&owner_crate.name, &owner_crate.root_dir, rel);
        if let Some(parsed) = scan_rust_source(&owner_crate.name, rel, &src, &default_mod) {
            all_symbols.extend(parsed.symbols);
            parsed_imports.push((owner_crate.name.clone(), rel.clone(), parsed.imports));
            parsed_mod_decls.push((owner_crate.name.clone(), rel.clone(), parsed.module_decls));
        }
    }

    all_symbols.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line_start.cmp(&b.line_start))
            .then_with(|| a.ident_col_start.cmp(&b.ident_col_start))
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    // Build qualified symbol index for AST import resolution
    let mut symbol_index: BTreeMap<String, (String, String)> = BTreeMap::new();
    for sym in &all_symbols {
        symbol_index
            .entry(sym.qualified_name.clone())
            .or_insert_with(|| (sym.file.clone(), sym.crate_name.clone()));
    }
    let mut crate_roots: BTreeMap<String, String> = BTreeMap::new();
    for c in &crates {
        let candidate = if c.root_dir == "." {
            "src/lib.rs".to_string()
        } else {
            format!("{}/src/lib.rs", c.root_dir)
        };
        let fallback = if c.root_dir == "." {
            "src/main.rs".to_string()
        } else {
            format!("{}/src/main.rs", c.root_dir)
        };
        let entry = if workspace_root.join(&candidate).is_file() {
            candidate
        } else {
            fallback
        };
        crate_roots.insert(c.name.clone(), entry);
    }

    // Map derived module paths -> defining file/crate for structural `module_decl` edge resolution
    let mut mod_to_file: BTreeMap<String, (String, String)> = BTreeMap::new();
    for rel in &rust_files {
        if let Some(owner) = resolve_crate_for_file(rel, &crates) {
            let mod_path = derive_module_path(&owner.name, &owner.root_dir, rel);
            mod_to_file
                .entry(mod_path)
                .or_insert_with(|| (rel.clone(), owner.name.clone()));
        }
    }

    let mut edge_set: BTreeSet<ReferenceEdge> = BTreeSet::new();
    for (crate_name, rel, imps) in &parsed_imports {
        for e in resolve_import_edges(crate_name, rel, imps, &symbol_index, &crate_roots) {
            edge_set.insert(e);
        }
    }
    for (crate_name, rel, decls) in &parsed_mod_decls {
        for decl in decls {
            if let Some((to_file, to_crate)) = mod_to_file.get(decl) {
                if to_file != rel {
                    edge_set.insert(ReferenceEdge {
                        from_file: rel.clone(),
                        from_crate: crate_name.clone(),
                        from_symbol: None,
                        to_symbol: decl.clone(),
                        to_file: Some(to_file.clone()),
                        to_crate: Some(to_crate.clone()),
                        edge_kind: "module_decl".to_string(),
                        confidence: EdgeConfidence::Confirmed,
                    });
                }
            }
        }
    }

    let (scip_indexed, scip_symbol_count) = if use_scip {
        let scip_data = extract_scip_index(workspace_root, &crates, runner)?;
        for sym in &mut all_symbols {
            let lookup_line = if sym.ident_line > 0 {
                sym.ident_line
            } else {
                sym.line_start
            };
            if let Some(spans) = scip_data
                .defs_by_location
                .get(&(sym.file.clone(), lookup_line))
            {
                if let Some(matched) = match_scip_def_span(sym, spans) {
                    sym.scip_symbol = Some(matched.scip_symbol.clone());
                }
            }
        }

        let mut scip_to_qualified: BTreeMap<String, String> = BTreeMap::new();
        let mut symbols_by_file: BTreeMap<String, Vec<&SymbolRecord>> = BTreeMap::new();
        for sym in &all_symbols {
            symbols_by_file
                .entry(sym.file.clone())
                .or_default()
                .push(sym);
            if let Some(ref scip_id) = sym.scip_symbol {
                scip_to_qualified
                    .entry(scip_id.clone())
                    .or_insert_with(|| sym.qualified_name.clone());
            }
        }

        for occ in scip_data.reference_occurrences {
            let from_symbol = symbols_by_file
                .get(&occ.from_file)
                .and_then(|file_syms| find_enclosing_symbol(file_syms, occ.line_1, occ.col_start))
                .map(|s| s.qualified_name.clone());
            let to_symbol = scip_to_qualified
                .get(&occ.target_scip_symbol)
                .cloned()
                .unwrap_or_else(|| occ.target_scip_symbol.clone());

            if from_symbol.as_deref() == Some(to_symbol.as_str()) {
                continue;
            }
            if occ.from_file == occ.to_file && from_symbol.is_none() {
                continue;
            }

            edge_set.insert(ReferenceEdge {
                from_file: occ.from_file,
                from_crate: occ.from_crate,
                from_symbol,
                to_symbol,
                to_file: Some(occ.to_file),
                to_crate: Some(occ.to_crate),
                edge_kind: "scip_reference".to_string(),
                confidence: EdgeConfidence::Confirmed,
            });
        }
        (true, scip_data.symbol_count)
    } else {
        (false, 0)
    };

    non_rust_files.sort();

    Ok(ProjectMap {
        schema_version: MAP_SCHEMA_VERSION,
        workspace_name: workspace_name.to_string(),
        source_tree_sha256,
        scip_indexed,
        scip_symbol_count,
        crates,
        crate_edges,
        symbols: all_symbols,
        reference_edges: edge_set.into_iter().collect(),
        non_rust_files,
    })
}

/// Projects an on-demand crate-scoped `ModuleMap` from an existing `ProjectMap`.
#[must_use]
pub fn build_module_map(map: &ProjectMap, crate_name: &str) -> Option<ModuleMap> {
    if !map.crates.iter().any(|c| c.name == crate_name) {
        return None;
    }
    let symbols = map
        .symbols
        .iter()
        .filter(|s| s.crate_name == crate_name)
        .cloned()
        .collect();
    let dependencies = map
        .crate_edges
        .iter()
        .filter(|e| e.from_crate == crate_name)
        .cloned()
        .collect();
    let reference_edges = map
        .reference_edges
        .iter()
        .filter(|e| e.from_crate == crate_name || e.to_crate.as_deref() == Some(crate_name))
        .cloned()
        .collect();

    Some(ModuleMap {
        schema_version: MAP_SCHEMA_VERSION,
        crate_name: crate_name.to_string(),
        source_tree_sha256: map.source_tree_sha256.clone(),
        symbols,
        dependencies,
        reference_edges,
    })
}

/// Searches symbols matching `pattern` (case-insensitive substring over name, qualified name, or SCIP symbol).
#[must_use]
pub fn query_symbols<'a>(map: &'a ProjectMap, pattern: &str) -> Vec<&'a SymbolRecord> {
    let needle = pattern.to_ascii_lowercase();
    map.symbols
        .iter()
        .filter(|s| {
            s.name.to_ascii_lowercase().contains(&needle)
                || s.qualified_name.to_ascii_lowercase().contains(&needle)
                || s.scip_symbol
                    .as_deref()
                    .is_some_and(|id| id.to_ascii_lowercase().contains(&needle))
        })
        .collect()
}

/// Loads `PROJECT_MAP.json` from `workspace_root`.
pub fn load_project_map(workspace_root: &Path) -> Result<ProjectMap, CodeIntelError> {
    let path =
        aegis_core::GitInspector::new(workspace_root).safe_join_within_root("PROJECT_MAP.json")?;
    let raw = fs::read_to_string(&path).map_err(|source| CodeIntelError::Io { path, source })?;
    let map: ProjectMap = serde_json::from_str(&raw)?;
    Ok(map)
}

fn hash_source_tree(workspace_root: &Path, rel_paths: &[String]) -> Result<String, CodeIntelError> {
    let mut buf = Vec::new();
    for rel in rel_paths {
        let full = GitInspector::new(workspace_root).safe_join_within_root(rel)?;
        let bytes = fs::read(&full).map_err(|source| CodeIntelError::Io { path: full, source })?;
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(&bytes);
        buf.push(b'\n');
    }
    Ok(compute_sha256_bytes(&buf))
}

fn resolve_crate_for_file<'a>(rel_file: &str, crates: &'a [CrateNode]) -> Option<&'a CrateNode> {
    crates
        .iter()
        .filter(|c| c.root_dir == "." || rel_file.starts_with(&format!("{}/", c.root_dir)))
        .max_by_key(|c| c.root_dir.len())
        .or_else(|| crates.first())
}

fn derive_module_path(crate_name: &str, root_dir: &str, rel_file: &str) -> String {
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

fn match_scip_def_span<'a>(
    sym: &SymbolRecord,
    spans: &'a [ScipDefSpan],
) -> Option<&'a ScipDefSpan> {
    if let Some(exact) = spans
        .iter()
        .find(|d| d.col_start == sym.ident_col_start && d.col_end == sym.ident_col_end)
    {
        return Some(exact);
    }
    if let Some(start_match) = spans.iter().find(|d| d.col_start == sym.ident_col_start) {
        return Some(start_match);
    }
    if let Some(overlap) = spans
        .iter()
        .find(|d| d.col_start <= sym.ident_col_end && sym.ident_col_start <= d.col_end)
    {
        return Some(overlap);
    }
    let short_name = sym.name.rsplit("::").next().unwrap_or(&sym.name);
    if let Some(by_name) = spans.iter().find(|d| {
        d.scip_symbol.contains(&format!("/{short_name}()."))
            || d.scip_symbol.contains(&format!("#{short_name}()."))
            || d.scip_symbol.contains(&format!("/{short_name}#"))
            || d.scip_symbol.contains(&format!("/{short_name}."))
            || d.scip_symbol.contains(&format!("#{short_name}."))
            || d.scip_symbol.ends_with(&format!("/{short_name}/"))
    }) {
        return Some(by_name);
    }
    if spans.len() == 1 {
        spans.first()
    } else {
        spans
            .iter()
            .min_by_key(|d| d.col_start.abs_diff(sym.ident_col_start))
    }
}

fn find_enclosing_symbol<'a>(
    file_syms: &[&'a SymbolRecord],
    line_1: u32,
    col_0: u32,
) -> Option<&'a SymbolRecord> {
    file_syms
        .iter()
        .copied()
        .filter(|s| {
            let after_start =
                line_1 > s.line_start || (line_1 == s.line_start && col_0 >= s.col_start);
            let before_end = line_1 < s.line_end
                || (line_1 == s.line_end && (s.col_end == 0 || col_0 <= s.col_end));
            after_start && before_end
        })
        .min_by_key(|s| {
            let mod_rank = u8::from(s.kind == SymbolKind::Module);
            let line_span = s.line_end.saturating_sub(s.line_start);
            let col_span = s.col_end.saturating_sub(s.col_start);
            (mod_rank, line_span, col_span)
        })
}
