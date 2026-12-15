//! Code intelligence crate: cargo metadata graph, SCIP semantic indexing, AST scanner, and `PROJECT_MAP.json`.

/// Deterministic `syn` AST symbol, doc, stub, and import scanner.
pub mod ast_scan;
/// `PROJECT_MAP.json` / `MODULE_MAP.json` builders and symbol query helpers.
pub mod builder;
/// Code intelligence error definitions.
pub mod error;
/// Cargo metadata crate graph extractor, Tarjan SCC cycle detector, and change impact BFS.
pub mod graph;
/// `rust-analyzer scip` runner and protobuf symbol/reference extractor.
pub mod scip_index;
/// Serializable data types and edge provenance enums (`EdgeConfidence`).
pub mod types;

pub use ast_scan::{resolve_import_edges, scan_rust_source, ParsedRustFile};
pub use builder::{build_module_map, build_project_map, load_project_map, query_symbols};
pub use error::CodeIntelError;
pub use graph::{
    compute_change_impact, extract_crate_graph, extract_external_build_packages,
    find_dependency_cycles, ExternalBuildPackage,
};
pub use scip_index::{extract_scip_index, ScipDefSpan, ScipExtraction, ScipRefOccurrence};
pub use types::{
    CrateDependencyEdge, CrateNode, EdgeConfidence, ImpactHit, ImpactReport, ModuleMap,
    NonRustFileEntry, ProjectMap, ReferenceEdge, SymbolKind, SymbolRecord, VisibilityKind,
    MAP_SCHEMA_VERSION,
};
