//! Graph algorithms (Cargo metadata extraction, Tarjan SCC cycle detection, Change Impact).

use crate::{
    CodeIntelError, CrateDependencyEdge, CrateNode, EdgeConfidence, ImpactHit, ImpactReport,
    ProjectMap,
};
use cargo_metadata::{DependencyKind, MetadataCommand};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// Extracts workspace crates and directed dependency edges via `cargo metadata --offline`.
pub fn extract_crate_graph(
    workspace_root: &Path,
) -> Result<(Vec<CrateNode>, Vec<CrateDependencyEdge>), CodeIntelError> {
    let manifest = workspace_root.join("Cargo.toml");
    let mut cmd = MetadataCommand::new();
    cmd.manifest_path(&manifest);
    let mut args = vec!["--offline".to_string()];
    if workspace_root.join("Cargo.lock").is_file() {
        args.push("--locked".to_string());
    }
    cmd.other_options(args);

    let metadata = cmd
        .exec()
        .map_err(|e| CodeIntelError::CargoMetadata(e.to_string()))?;

    let member_ids: BTreeSet<_> = metadata.workspace_members.iter().cloned().collect();
    let mut member_names: BTreeSet<String> = BTreeSet::new();
    let mut crates = Vec::new();

    let canonical_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());

    for pkg in &metadata.packages {
        if !member_ids.contains(&pkg.id) {
            continue;
        }
        member_names.insert(pkg.name.to_string());
        let manifest_rel = normalize_rel(&canonical_root, pkg.manifest_path.as_std_path());
        let root_rel = Path::new(&manifest_rel)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ".".to_string());

        let is_lib = pkg.targets.iter().any(|t| t.is_lib());
        let is_bin = pkg.targets.iter().any(|t| t.is_bin());
        let is_proc_macro = pkg.targets.iter().any(|t| t.is_proc_macro());
        let has_build_script = pkg.targets.iter().any(|t| t.is_custom_build());

        crates.push(CrateNode {
            name: pkg.name.to_string(),
            version: pkg.version.to_string(),
            manifest_path: manifest_rel,
            root_dir: root_rel,
            is_lib,
            is_bin,
            is_proc_macro,
            has_build_script,
        });
    }
    crates.sort_by(|a, b| a.name.cmp(&b.name));

    let mut edge_set: BTreeSet<CrateDependencyEdge> = BTreeSet::new();
    for pkg in &metadata.packages {
        if !member_ids.contains(&pkg.id) {
            continue;
        }
        for dep in &pkg.dependencies {
            let dep_kind = match dep.kind {
                DependencyKind::Normal => "normal",
                DependencyKind::Development => "dev",
                DependencyKind::Build => "build",
                _ => "normal",
            };
            edge_set.insert(CrateDependencyEdge {
                from_crate: pkg.name.to_string(),
                to_crate: dep.name.clone(),
                dep_kind: dep_kind.to_string(),
                is_workspace_member: member_names.contains(&dep.name),
                confidence: EdgeConfidence::Confirmed,
            });
        }
    }

    Ok((crates, edge_set.into_iter().collect()))
}

/// Metadata summary for a non-workspace resolved crate containing build scripts or proc-macros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalBuildPackage {
    /// Crate package name.
    pub name: String,
    /// Package semantic version.
    pub version: String,
    /// Path to `Cargo.toml` manifest.
    pub manifest_path: String,
    /// Whether crate exports a `proc-macro` target.
    pub is_proc_macro: bool,
    /// Whether crate defines a `custom-build` (`build.rs`) target.
    pub has_build_script: bool,
    /// Whether package comes from a standard `registry+...` source (`false` for `git+`/`path+`).
    pub is_registry_source: bool,
}

/// Extracts resolved non-workspace packages defining `custom-build` scripts or `proc-macro`s.
pub fn extract_external_build_packages(
    workspace_root: &Path,
) -> Result<Vec<ExternalBuildPackage>, CodeIntelError> {
    let manifest = workspace_root.join("Cargo.toml");
    let mut cmd = MetadataCommand::new();
    cmd.manifest_path(&manifest);
    let mut args = vec!["--offline".to_string()];
    if workspace_root.join("Cargo.lock").is_file() {
        args.push("--locked".to_string());
    }
    cmd.other_options(args);

    let metadata = cmd
        .exec()
        .map_err(|e| CodeIntelError::CargoMetadata(e.to_string()))?;

    let member_ids: BTreeSet<_> = metadata.workspace_members.iter().cloned().collect();
    let resolved_ids: BTreeSet<_> = metadata
        .resolve
        .as_ref()
        .map(|res| res.nodes.iter().map(|n| n.id.clone()).collect())
        .unwrap_or_default();

    let mut out = Vec::new();
    for pkg in &metadata.packages {
        if member_ids.contains(&pkg.id) {
            continue;
        }
        if !resolved_ids.is_empty() && !resolved_ids.contains(&pkg.id) {
            continue;
        }
        let is_proc_macro = pkg.targets.iter().any(|t| t.is_proc_macro());
        let has_build_script = pkg.targets.iter().any(|t| t.is_custom_build());
        if !is_proc_macro && !has_build_script {
            continue;
        }
        let is_registry_source = pkg
            .source
            .as_ref()
            .is_some_and(|s| s.repr.starts_with("registry+"));
        out.push(ExternalBuildPackage {
            name: pkg.name.to_string(),
            version: pkg.version.to_string(),
            manifest_path: pkg.manifest_path.as_str().replace('\\', "/"),
            is_proc_macro,
            has_build_script,
            is_registry_source,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
    Ok(out)
}

/// Finds all strongly connected components representing dependency cycles via Tarjan's algorithm.
///
/// Returns every cycle (SCC with >= 2 vertices, or 1 vertex with a direct self-loop) in
/// deterministic sorted order.
///
/// ```
/// let nodes = vec!["api".into(), "store".into()];
/// let edges = vec![("api".into(),"store".into())];
/// assert!(aegis_codeintel::find_dependency_cycles(&nodes,&edges).is_empty());
/// ```
#[must_use]
pub fn find_dependency_cycles(nodes: &[String], edges: &[(String, String)]) -> Vec<Vec<String>> {
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for n in nodes {
        adj.entry(n.as_str()).or_default();
    }
    for (u, v) in edges {
        adj.entry(u.as_str()).or_default().insert(v.as_str());
        adj.entry(v.as_str()).or_default();
    }

    struct TarjanState<'a> {
        index: usize,
        indices: BTreeMap<&'a str, usize>,
        lowlink: BTreeMap<&'a str, usize>,
        stack: Vec<&'a str>,
        on_stack: BTreeSet<&'a str>,
        cycles: Vec<Vec<String>>,
    }

    fn strong_connect<'a>(
        v: &'a str,
        adj: &BTreeMap<&'a str, BTreeSet<&'a str>>,
        state: &mut TarjanState<'a>,
    ) {
        let v_idx = state.index;
        state.indices.insert(v, v_idx);
        state.lowlink.insert(v, v_idx);
        state.index += 1;
        state.stack.push(v);
        state.on_stack.insert(v);

        if let Some(neighbors) = adj.get(v) {
            for &w in neighbors {
                if !state.indices.contains_key(w) {
                    strong_connect(w, adj, state);
                    let low_w = state.lowlink[w];
                    let low_v = state.lowlink[v];
                    if low_w < low_v {
                        state.lowlink.insert(v, low_w);
                    }
                } else if state.on_stack.contains(w) {
                    let idx_w = state.indices[w];
                    let low_v = state.lowlink[v];
                    if idx_w < low_v {
                        state.lowlink.insert(v, idx_w);
                    }
                }
            }
        }

        if state.lowlink[v] == state.indices[v] {
            let mut scc = Vec::new();
            while let Some(w) = state.stack.pop() {
                state.on_stack.remove(w);
                scc.push(w.to_string());
                if w == v {
                    break;
                }
            }
            let has_self_loop = scc.len() == 1
                && adj
                    .get(scc[0].as_str())
                    .is_some_and(|nbrs| nbrs.contains(scc[0].as_str()));
            if scc.len() > 1 || has_self_loop {
                scc.sort();
                state.cycles.push(scc);
            }
        }
    }

    let mut state = TarjanState {
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        cycles: Vec::new(),
    };

    let vertices: Vec<&str> = adj.keys().copied().collect();
    for v in vertices {
        if !state.indices.contains_key(v) {
            strong_connect(v, &adj, &mut state);
        }
    }
    state.cycles.sort();
    state.cycles
}

/// Computes transitive reverse-dependency impact for a changed file and optional symbol name,
/// cleanly separating confirmed call/reference chains (`direct_hits`) from inferred imports and
/// structural module declarations (`possible_hits`).
#[must_use]
pub fn compute_change_impact(
    map: &ProjectMap,
    target_file: &str,
    target_symbol: Option<&str>,
) -> ImpactReport {
    let norm_file = target_file.replace('\\', "/");

    if let Some(sym_filter) = target_symbol {
        return compute_symbol_impact(map, &norm_file, sym_filter);
    }

    // Identify owning crate of target_file
    let target_crate = map
        .symbols
        .iter()
        .find(|s| s.file == norm_file)
        .map(|s| s.crate_name.clone())
        .or_else(|| {
            map.crates
                .iter()
                .filter(|c| norm_file.starts_with(&format!("{}/", c.root_dir)) || c.root_dir == ".")
                .max_by_key(|c| c.root_dir.len())
                .map(|c| c.name.clone())
        });

    #[derive(Clone)]
    struct ReverseEdgeTarget {
        from_file: String,
        from_crate: String,
        from_symbol: Option<String>,
        confidence: EdgeConfidence,
        via: String,
    }
    let mut reverse_file_edges: BTreeMap<String, Vec<ReverseEdgeTarget>> = BTreeMap::new();
    let mut possible_hits: Vec<ImpactHit> = Vec::new();
    let mut seen_possible: BTreeSet<(String, Option<String>, String)> = BTreeSet::new();

    for edge in &map.reference_edges {
        let Some(to_file) = &edge.to_file else {
            continue;
        };
        if to_file == &edge.from_file {
            continue;
        }
        if edge.edge_kind == "module_decl" || edge.confidence != EdgeConfidence::Confirmed {
            if to_file == &norm_file {
                let via = format!("{}:{}", edge.edge_kind, edge.to_symbol);
                if seen_possible.insert((
                    edge.from_file.clone(),
                    edge.from_symbol.clone(),
                    via.clone(),
                )) {
                    possible_hits.push(ImpactHit {
                        file: edge.from_file.clone(),
                        crate_name: edge.from_crate.clone(),
                        symbol: edge.from_symbol.clone(),
                        hop_distance: 1,
                        confidence: edge.confidence,
                        via,
                    });
                }
            }
            continue;
        }

        reverse_file_edges
            .entry(to_file.clone())
            .or_default()
            .push(ReverseEdgeTarget {
                from_file: edge.from_file.clone(),
                from_crate: edge.from_crate.clone(),
                from_symbol: edge.from_symbol.clone(),
                confidence: edge.confidence,
                via: format!("{}:{}", edge.edge_kind, edge.to_symbol),
            });
    }

    // Reverse crate edges (file-level propagation across dependent workspace crates)
    let mut reverse_crate_edges: BTreeMap<String, Vec<(String, String, EdgeConfidence)>> =
        BTreeMap::new();
    for ce in &map.crate_edges {
        if ce.is_workspace_member && ce.dep_kind != "dev" {
            reverse_crate_edges
                .entry(ce.to_crate.clone())
                .or_default()
                .push((ce.from_crate.clone(), ce.dep_kind.clone(), ce.confidence));
        }
    }

    let mut visited_files: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize, EdgeConfidence)> = VecDeque::new();
    visited_files.insert(norm_file.clone());
    queue.push_back((norm_file.clone(), 0, EdgeConfidence::Confirmed));

    let mut direct_hits = Vec::new();
    while let Some((cur_file, depth, chain_conf)) = queue.pop_front() {
        if let Some(deps) = reverse_file_edges.get(&cur_file) {
            for dep in deps {
                let combined_conf = chain_conf.max(dep.confidence);
                if visited_files.insert(dep.from_file.clone()) {
                    direct_hits.push(ImpactHit {
                        file: dep.from_file.clone(),
                        crate_name: dep.from_crate.clone(),
                        symbol: dep.from_symbol.clone(),
                        hop_distance: depth + 1,
                        confidence: combined_conf,
                        via: dep.via.clone(),
                    });
                    queue.push_back((dep.from_file.clone(), depth + 1, combined_conf));
                }
            }
        }
    }

    // Also include confirmed workspace crate-level dependents not yet visited by file edges
    if let Some(root_crate) = target_crate {
        let mut visited_crates: BTreeSet<String> = BTreeSet::new();
        let mut crate_q: VecDeque<(String, usize)> = VecDeque::new();
        visited_crates.insert(root_crate.clone());
        crate_q.push_back((root_crate, 0));

        while let Some((c_name, c_depth)) = crate_q.pop_front() {
            if let Some(dep_crates) = reverse_crate_edges.get(&c_name) {
                for (from_crate, dep_kind, conf) in dep_crates {
                    if visited_crates.insert(from_crate.clone()) {
                        if let Some(c_node) = map.crates.iter().find(|c| &c.name == from_crate) {
                            let entry_file = format!("{}/Cargo.toml", c_node.root_dir);
                            if !direct_hits.iter().any(|h| h.crate_name == *from_crate) {
                                direct_hits.push(ImpactHit {
                                    file: entry_file,
                                    crate_name: from_crate.clone(),
                                    symbol: None,
                                    hop_distance: c_depth + 1,
                                    confidence: *conf,
                                    via: format!("cargo_metadata:{dep_kind}->{c_name}"),
                                });
                            }
                        }
                        crate_q.push_back((from_crate.clone(), c_depth + 1));
                    }
                }
            }
        }
    }

    direct_hits.sort_by(|a, b| {
        a.hop_distance
            .cmp(&b.hop_distance)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    possible_hits.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.via.cmp(&b.via)));

    ImpactReport {
        target_file: norm_file,
        target_symbol: None,
        affected: direct_hits.clone(),
        direct_hits,
        possible_hits,
    }
}

fn compute_symbol_impact(map: &ProjectMap, norm_file: &str, sym_filter: &str) -> ImpactReport {
    let exact_seeds: Vec<_> = map
        .symbols
        .iter()
        .filter(|s| {
            s.file == norm_file
                && (s.qualified_name == sym_filter
                    || s.name == sym_filter
                    || s.qualified_name.ends_with(&format!("::{sym_filter}")))
        })
        .collect();
    let seed_syms = if exact_seeds.is_empty() {
        map.symbols
            .iter()
            .filter(|s| {
                s.file == norm_file
                    && (s.qualified_name.contains(sym_filter)
                        || s.name.contains(sym_filter)
                        || s.scip_symbol
                            .as_deref()
                            .is_some_and(|id| id.contains(sym_filter)))
            })
            .collect()
    } else {
        exact_seeds
    };

    let mut scip_to_qname: BTreeMap<String, String> = BTreeMap::new();
    for s in &map.symbols {
        if let Some(ref scip) = s.scip_symbol {
            scip_to_qname.insert(scip.clone(), s.qualified_name.clone());
        }
    }

    let mut rev_sym_edges: BTreeMap<String, Vec<&crate::ReferenceEdge>> = BTreeMap::new();
    let mut possible_hits = Vec::new();
    let mut seen_possible: BTreeSet<(String, String)> = BTreeSet::new();

    for edge in &map.reference_edges {
        let canonical_target = scip_to_qname
            .get(&edge.to_symbol)
            .cloned()
            .unwrap_or_else(|| edge.to_symbol.clone());

        if edge.edge_kind == "scip_reference" && edge.confidence == EdgeConfidence::Confirmed {
            rev_sym_edges
                .entry(canonical_target)
                .or_default()
                .push(edge);
        } else if edge.to_file.as_deref() == Some(norm_file)
            && (edge.to_symbol == sym_filter
                || seed_syms.iter().any(|s| s.qualified_name == edge.to_symbol)
                || edge.confidence != EdgeConfidence::Confirmed)
        {
            let via = format!("{}:{}", edge.edge_kind, edge.to_symbol);
            if seen_possible.insert((edge.from_file.clone(), via.clone())) {
                possible_hits.push(ImpactHit {
                    file: edge.from_file.clone(),
                    crate_name: edge.from_crate.clone(),
                    symbol: edge.from_symbol.clone(),
                    hop_distance: 1,
                    confidence: edge.confidence,
                    via,
                });
            }
        }
    }

    let mut visited_syms: BTreeSet<String> = BTreeSet::new();
    let mut seen_hits: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    for s in &seed_syms {
        if visited_syms.insert(s.qualified_name.clone()) {
            queue.push_back((s.qualified_name.clone(), 0));
        }
    }
    if seed_syms.is_empty() {
        visited_syms.insert(sym_filter.to_string());
        queue.push_back((sym_filter.to_string(), 0));
    }

    let mut direct_hits = Vec::new();
    while let Some((cur_sym, depth)) = queue.pop_front() {
        if let Some(incoming) = rev_sym_edges.get(&cur_sym) {
            for edge in incoming {
                if seen_hits.insert((edge.from_file.clone(), edge.from_symbol.clone())) {
                    direct_hits.push(ImpactHit {
                        file: edge.from_file.clone(),
                        crate_name: edge.from_crate.clone(),
                        symbol: edge.from_symbol.clone(),
                        hop_distance: depth + 1,
                        confidence: edge.confidence,
                        via: format!("{}:{cur_sym}", edge.edge_kind),
                    });
                }
                if let Some(ref caller_sym) = edge.from_symbol {
                    if visited_syms.insert(caller_sym.clone()) {
                        queue.push_back((caller_sym.clone(), depth + 1));
                    }
                }
            }
        }
    }

    direct_hits.sort_by(|a, b| {
        a.hop_distance
            .cmp(&b.hop_distance)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    possible_hits.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.via.cmp(&b.via)));

    ImpactReport {
        target_file: norm_file.to_string(),
        target_symbol: Some(sym_filter.to_string()),
        affected: direct_hits.clone(),
        direct_hits,
        possible_hits,
    }
}

fn normalize_rel(root: &Path, target: &Path) -> String {
    let canon_target = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    canon_target
        .strip_prefix(root)
        .unwrap_or(&canon_target)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tarjan_detects_multi_node_and_self_loop_cycles() {
        let nodes = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        let edges = vec![
            ("a".into(), "b".into()),
            ("b".into(), "c".into()),
            ("c".into(), "a".into()),
            ("c".into(), "d".into()),
        ];
        let cycles = find_dependency_cycles(&nodes, &edges);
        assert_eq!(cycles, vec![vec!["a", "b", "c"]]);

        let dag_edges = vec![("a".into(), "b".into()), ("b".into(), "c".into())];
        assert!(find_dependency_cycles(&nodes, &dag_edges).is_empty());

        let self_edges = vec![("d".into(), "d".into())];
        assert_eq!(find_dependency_cycles(&nodes, &self_edges), vec![vec!["d"]]);
    }

    #[test]
    fn impact_symbol_chain_achieves_unit_precision_and_recall() {
        use crate::{SymbolKind, SymbolRecord, VisibilityKind, MAP_SCHEMA_VERSION};

        let mk_sym = |crate_name: &str, file: &str, name: &str| SymbolRecord {
            crate_name: crate_name.to_string(),
            module_path: crate_name.to_string(),
            name: name.to_string(),
            qualified_name: format!("{crate_name}::{name}"),
            kind: SymbolKind::Function,
            visibility: VisibilityKind::Public,
            signature: format!("pub fn {name}()"),
            file: file.to_string(),
            line_start: 1,
            line_end: 3,
            col_start: 0,
            col_end: 20,
            ident_line: 1,
            ident_col_start: 7,
            ident_col_end: 7 + u32::try_from(name.len()).unwrap_or(1),
            is_test: false,
            has_doc: true,
            doc_summary: Some("Doc".into()),
            doc_is_placeholder: false,
            is_stub_body: false,
            scip_symbol: Some(format!("scip:{crate_name}::{name}")),
        };

        let map = ProjectMap {
            schema_version: MAP_SCHEMA_VERSION,
            workspace_name: "bench".into(),
            source_tree_sha256: "0".into(),
            scip_indexed: true,
            scip_symbol_count: 5,
            crates: vec![],
            crate_edges: vec![],
            symbols: vec![
                mk_sym("core_lib", "crates/core_lib/src/lib.rs", "target_fn"),
                mk_sym("core_lib", "crates/core_lib/src/lib.rs", "sibling_fn"),
                mk_sym("app_bin", "crates/app_bin/src/caller.rs", "direct_caller"),
                mk_sym(
                    "app_bin",
                    "crates/app_bin/src/caller.rs",
                    "unrelated_sibling",
                ),
                mk_sym("app_bin", "crates/app_bin/src/entry.rs", "transitive_entry"),
            ],
            reference_edges: vec![
                crate::ReferenceEdge {
                    from_file: "crates/app_bin/src/caller.rs".into(),
                    from_crate: "app_bin".into(),
                    from_symbol: Some("app_bin::direct_caller".into()),
                    to_symbol: "core_lib::target_fn".into(),
                    to_file: Some("crates/core_lib/src/lib.rs".into()),
                    to_crate: Some("core_lib".into()),
                    edge_kind: "scip_reference".into(),
                    confidence: EdgeConfidence::Confirmed,
                },
                crate::ReferenceEdge {
                    from_file: "crates/app_bin/src/caller.rs".into(),
                    from_crate: "app_bin".into(),
                    from_symbol: Some("app_bin::unrelated_sibling".into()),
                    to_symbol: "core_lib::sibling_fn".into(),
                    to_file: Some("crates/core_lib/src/lib.rs".into()),
                    to_crate: Some("core_lib".into()),
                    edge_kind: "scip_reference".into(),
                    confidence: EdgeConfidence::Confirmed,
                },
                crate::ReferenceEdge {
                    from_file: "crates/app_bin/src/entry.rs".into(),
                    from_crate: "app_bin".into(),
                    from_symbol: Some("app_bin::transitive_entry".into()),
                    to_symbol: "app_bin::direct_caller".into(),
                    to_file: Some("crates/app_bin/src/caller.rs".into()),
                    to_crate: Some("app_bin".into()),
                    edge_kind: "scip_reference".into(),
                    confidence: EdgeConfidence::Confirmed,
                },
                crate::ReferenceEdge {
                    from_file: "crates/app_bin/src/extra.rs".into(),
                    from_crate: "app_bin".into(),
                    from_symbol: None,
                    to_symbol: "core_lib".into(),
                    to_file: Some("crates/core_lib/src/lib.rs".into()),
                    to_crate: Some("core_lib".into()),
                    edge_kind: "import".into(),
                    confidence: EdgeConfidence::Inferred,
                },
            ],
            non_rust_files: vec![],
        };

        let rep = compute_change_impact(&map, "crates/core_lib/src/lib.rs", Some("target_fn"));
        let predicted: BTreeSet<String> = rep
            .direct_hits
            .iter()
            .filter_map(|h| h.symbol.clone())
            .collect();
        let expected: BTreeSet<String> = [
            "app_bin::direct_caller".to_string(),
            "app_bin::transitive_entry".to_string(),
        ]
        .into_iter()
        .collect();
        assert_eq!(predicted, expected, "precision=1.0, recall=1.0 required");
        assert!(rep
            .possible_hits
            .iter()
            .any(|h| h.file.ends_with("extra.rs")));
    }
}
