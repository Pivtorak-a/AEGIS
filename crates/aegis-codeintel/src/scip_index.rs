//! SCIP semantic index generator & parser via `rust-analyzer scip` and `scip` protobuf bindings.

use crate::{CodeIntelError, CrateNode, EdgeConfidence, ReferenceEdge};
use aegis_core::ToolRunner;
use protobuf::Message;
use scip::types::{Index, SymbolRole};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Single SCIP symbol definition location within a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipDefSpan {
    /// 0-based start column.
    pub col_start: u32,
    /// 0-based end column.
    pub col_end: u32,
    /// Canonical SCIP symbol string.
    pub scip_symbol: String,
}

/// Single SCIP symbol reference occurrence within a file (exact position preserved for caller binding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScipRefOccurrence {
    /// Source file relative path.
    pub from_file: String,
    /// Owning source crate name.
    pub from_crate: String,
    /// 1-based line number of reference occurrence.
    pub line_1: u32,
    /// 0-based start column of reference occurrence.
    pub col_start: u32,
    /// Target SCIP symbol ID.
    pub target_scip_symbol: String,
    /// Resolved defining file of target symbol.
    pub to_file: String,
    /// Resolved defining crate of target symbol.
    pub to_crate: String,
}

/// Extracted semantic definitions and cross-file references from `rust-analyzer scip`.
#[derive(Debug, Clone, Default)]
pub struct ScipExtraction {
    /// Total non-local symbol definitions indexed by SCIP.
    pub symbol_count: usize,
    /// Map `(workspace_relative_file, 1_based_line)` -> all SCIP definitions starting on that line.
    pub defs_by_location: BTreeMap<(String, u32), Vec<ScipDefSpan>>,
    /// Map `scip_symbol` -> `(defining_file, owning_crate)`.
    pub symbol_owners: BTreeMap<String, (String, String)>,
    /// All non-definition reference occurrences with coordinates for innermost caller attribution.
    pub reference_occurrences: Vec<ScipRefOccurrence>,
    /// Confirmed cross-file symbol reference edges (raw SCIP IDs).
    pub reference_edges: Vec<ReferenceEdge>,
}

/// Runs `rust-analyzer scip` into `.aegis/tmp/index.scip`, parses protobuf, and cleans up the temp file.
pub fn extract_scip_index(
    workspace_root: &Path,
    crates: &[CrateNode],
    runner: &ToolRunner,
) -> Result<ScipExtraction, CodeIntelError> {
    let tmp_dir =
        aegis_core::GitInspector::new(workspace_root).safe_join_within_root(".aegis/tmp")?;
    fs::create_dir_all(&tmp_dir).map_err(|source| CodeIntelError::Io {
        path: tmp_dir.clone(),
        source,
    })?;
    let scip_path = tmp_dir
        .canonicalize()
        .map_err(|source| CodeIntelError::Io {
            path: tmp_dir.clone(),
            source,
        })?
        .join(format!("index-{}.scip", aegis_core::generate_run_id()));
    let scip_path_str = scip_path.to_string_lossy().into_owned();

    let out = runner.run(
        workspace_root,
        "rust-analyzer",
        &[
            "scip",
            ".",
            "--output",
            &scip_path_str,
            "--exclude-vendored-libraries",
            "--num-threads",
            "2",
        ],
    );

    if out.not_found {
        let _ = fs::remove_file(&scip_path);
        return Err(CodeIntelError::ToolMissing("rust-analyzer".to_string()));
    }
    if out.crashed || !out.is_success() {
        let _ = fs::remove_file(&scip_path);
        return Err(CodeIntelError::ToolExecution {
            tool: "rust-analyzer scip".to_string(),
            message: format!(
                "exit={:?}: {}",
                out.exit_code,
                if out.stderr.trim().is_empty() {
                    &out.stdout
                } else {
                    &out.stderr
                }
            ),
        });
    }

    let bytes = fs::read(&scip_path).map_err(|source| CodeIntelError::Io {
        path: scip_path.clone(),
        source,
    });
    let _ = fs::remove_file(&scip_path);
    let bytes = bytes?;

    let index =
        Index::parse_from_bytes(&bytes).map_err(|e| CodeIntelError::ScipDecode(e.to_string()))?;

    let mut defs_by_location: BTreeMap<(String, u32), Vec<ScipDefSpan>> = BTreeMap::new();
    let mut symbol_owners: BTreeMap<String, (String, String)> = BTreeMap::new();
    let def_bit = SymbolRole::Definition as i32;

    // Pass 1: collect all definitions (preserving multiple definitions on the same line)
    for doc in &index.documents {
        let rel_file = doc.relative_path.replace('\\', "/");
        let owner_crate = resolve_crate_for_file(&rel_file, crates);

        for occ in &doc.occurrences {
            if occ.symbol.is_empty() || occ.symbol.starts_with("local ") {
                continue;
            }
            if (occ.symbol_roles & def_bit) != 0 {
                if let Some((line_1, col_start, col_end)) = parse_scip_span(&occ.range) {
                    defs_by_location
                        .entry((rel_file.clone(), line_1))
                        .or_default()
                        .push(ScipDefSpan {
                            col_start,
                            col_end,
                            scip_symbol: occ.symbol.clone(),
                        });
                }
                symbol_owners
                    .entry(occ.symbol.clone())
                    .or_insert_with(|| (rel_file.clone(), owner_crate.clone()));
            }
        }
    }
    for spans in defs_by_location.values_mut() {
        spans.sort_by(|a, b| {
            a.col_start
                .cmp(&b.col_start)
                .then_with(|| a.scip_symbol.cmp(&b.scip_symbol))
        });
    }

    // Pass 2: collect deterministic confirmed references (both intra-file and cross-file occurrences)
    let mut edge_set: BTreeSet<ReferenceEdge> = BTreeSet::new();
    let mut reference_occurrences: Vec<ScipRefOccurrence> = Vec::new();
    for doc in &index.documents {
        let from_file = doc.relative_path.replace('\\', "/");
        let from_crate = resolve_crate_for_file(&from_file, crates);

        for occ in &doc.occurrences {
            if occ.symbol.is_empty()
                || occ.symbol.starts_with("local ")
                || (occ.symbol_roles & def_bit) != 0
            {
                continue;
            }
            if let Some((to_file, to_crate)) = symbol_owners.get(&occ.symbol) {
                if let Some((line_1, col_start, _)) = parse_scip_span(&occ.range) {
                    reference_occurrences.push(ScipRefOccurrence {
                        from_file: from_file.clone(),
                        from_crate: from_crate.clone(),
                        line_1,
                        col_start,
                        target_scip_symbol: occ.symbol.clone(),
                        to_file: to_file.clone(),
                        to_crate: to_crate.clone(),
                    });
                }
                if to_file != &from_file {
                    edge_set.insert(ReferenceEdge {
                        from_file: from_file.clone(),
                        from_crate: from_crate.clone(),
                        from_symbol: None,
                        to_symbol: occ.symbol.clone(),
                        to_file: Some(to_file.clone()),
                        to_crate: Some(to_crate.clone()),
                        edge_kind: "scip_reference".to_string(),
                        confidence: EdgeConfidence::Confirmed,
                    });
                }
            }
        }
    }

    Ok(ScipExtraction {
        symbol_count: symbol_owners.len(),
        defs_by_location,
        symbol_owners,
        reference_occurrences,
        reference_edges: edge_set.into_iter().collect(),
    })
}

fn parse_scip_span(range: &[i32]) -> Option<(u32, u32, u32)> {
    let line = u32::try_from(*range.first()?).ok()? + 1;
    let col_start = u32::try_from(*range.get(1)?).ok()?;
    let col_end = if range.len() == 3 {
        u32::try_from(*range.get(2)?).ok().unwrap_or(col_start)
    } else if range.len() >= 4 {
        u32::try_from(*range.get(3)?).ok().unwrap_or(col_start)
    } else {
        col_start
    };
    Some((line, col_start, col_end))
}

fn resolve_crate_for_file(rel_file: &str, crates: &[CrateNode]) -> String {
    crates
        .iter()
        .filter(|c| c.root_dir == "." || rel_file.starts_with(&format!("{}/", c.root_dir)))
        .max_by_key(|c| c.root_dir.len())
        .map_or_else(|| "unknown".to_string(), |c| c.name.clone())
}
