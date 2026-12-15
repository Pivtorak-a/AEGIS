//! Data model for AEGIS `PROJECT_MAP.json`, `MODULE_MAP.json`, provenance tags, and impact analysis.

use serde::{Deserialize, Serialize};

/// Current schema version for `PROJECT_MAP.json` and `MODULE_MAP.json`.
pub const MAP_SCHEMA_VERSION: u32 = 1;

/// Mandatory provenance confidence tag for every dependency and reference edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeConfidence {
    /// Directly verified by compiler/Cargo metadata or resolved SCIP symbol definition.
    Confirmed,
    /// Partially resolved (e.g., crate matched but target item ambiguous).
    Partial,
    /// Syntactic AST `use` path heuristic not confirmed via SCIP.
    Inferred,
    /// Unresolved symbol target.
    Unknown,
    /// Non-Rust or macro-generated construct outside supported semantic analyzers.
    Unsupported,
}

/// Workspace crate node extracted from `cargo metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrateNode {
    /// Cargo package name.
    pub name: String,
    /// Semantic version.
    pub version: String,
    /// Normalized workspace-relative path to `Cargo.toml`.
    pub manifest_path: String,
    /// Normalized workspace-relative package root directory.
    pub root_dir: String,
    /// Has a `lib` target.
    pub is_lib: bool,
    /// Has at least one `bin` target.
    pub is_bin: bool,
    /// Has a `proc-macro` target.
    pub is_proc_macro: bool,
    /// Has a `custom-build` (`build.rs`) target.
    pub has_build_script: bool,
}

/// Directed crate dependency edge extracted from `cargo metadata`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CrateDependencyEdge {
    /// Dependent package name.
    pub from_crate: String,
    /// Target package name.
    pub to_crate: String,
    /// Cargo dependency kind (`normal`, `dev`, `build`).
    pub dep_kind: String,
    /// `true` if `to_crate` is a member of the local Cargo workspace.
    pub is_workspace_member: bool,
    /// Confidence classification (`confirmed` for `cargo metadata`).
    pub confidence: EdgeConfidence,
}

/// Extracted Rust item kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    /// `fn` item.
    Function,
    /// Inherent or trait `impl` method.
    Method,
    /// `struct` definition.
    Struct,
    /// `enum` definition.
    Enum,
    /// `trait` definition.
    Trait,
    /// `type` alias.
    TypeAlias,
    /// `const` item.
    Const,
    /// `static` item.
    Static,
    /// `mod` declaration.
    Module,
}

/// Rust item visibility level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityKind {
    /// `pub`
    Public,
    /// `pub(crate)`
    PublicCrate,
    /// `pub(super)` or `pub(in ...)`
    Restricted,
    /// Private item.
    Private,
}

/// Normalized AST + SCIP symbol record stored in `PROJECT_MAP.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolRecord {
    /// Owning workspace crate name.
    pub crate_name: String,
    /// Logical module path (e.g. `crate::report`).
    pub module_path: String,
    /// Short identifier name.
    pub name: String,
    /// Qualified path (`<crate>::<module>::<name>`).
    pub qualified_name: String,
    /// Item kind.
    pub kind: SymbolKind,
    /// Visibility level.
    pub visibility: VisibilityKind,
    /// Normalized signature string (without body).
    pub signature: String,
    /// Normalized workspace-relative `.rs` file path.
    pub file: String,
    /// 1-based start line.
    pub line_start: u32,
    /// 1-based end line.
    pub line_end: u32,
    /// 0-based start column of the item's full span.
    #[serde(default)]
    pub col_start: u32,
    /// 0-based end column of the item's full span.
    #[serde(default)]
    pub col_end: u32,
    /// 1-based line of the item's identifier token (excluding doc comments and attributes).
    #[serde(default)]
    pub ident_line: u32,
    /// 0-based start column of the item's identifier token.
    #[serde(default)]
    pub ident_col_start: u32,
    /// 0-based end column of the item's identifier token.
    #[serde(default)]
    pub ident_col_end: u32,
    /// Whether this item lies under a test module or `tests/` directory.
    pub is_test: bool,
    /// Whether a non-empty `///` doc comment is present.
    pub has_doc: bool,
    /// Trimmed first line of doc comment, if any.
    pub doc_summary: Option<String>,
    /// `true` if doc comment is empty or contains placeholder-only markers (`TODO`, `TBD`, `FIXME`).
    pub doc_is_placeholder: bool,
    /// `true` if item body is an explicit stub (`todo!()`, `unimplemented!()`).
    pub is_stub_body: bool,
    /// Resolved SCIP symbol ID, if matched from `rust-analyzer scip`.
    pub scip_symbol: Option<String>,
}

/// Directed cross-file/cross-module reference or import edge with explicit provenance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReferenceEdge {
    /// Source workspace-relative file path.
    pub from_file: String,
    /// Owning source crate.
    pub from_crate: String,
    /// Optional source symbol or module.
    pub from_symbol: Option<String>,
    /// Target symbol or import path.
    pub to_symbol: String,
    /// Resolved target workspace file, if internal.
    pub to_file: Option<String>,
    /// Resolved target workspace crate, if internal.
    pub to_crate: Option<String>,
    /// Edge mechanism (`scip_reference`, `import`, `crate_dep`).
    pub edge_kind: String,
    /// Provenance classification.
    pub confidence: EdgeConfidence,
}

/// Non-Rust workspace file explicitly marked as `unsupported` by Rust semantic analysis.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NonRustFileEntry {
    /// Workspace-relative file path.
    pub file: String,
    /// Extension or file classification.
    pub file_type: String,
    /// Provenance classification (`unsupported`).
    pub confidence: EdgeConfidence,
}

/// Deterministic repository-level code intelligence index (`PROJECT_MAP.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMap {
    /// Map schema version.
    pub schema_version: u32,
    /// Workspace project name.
    pub workspace_name: String,
    /// Merkle SHA-256 over all Cargo manifests, lockfile, and mapped `.rs` files.
    pub source_tree_sha256: String,
    /// Whether `rust-analyzer scip` contributed semantic symbol resolution.
    pub scip_indexed: bool,
    /// Number of SCIP symbol definitions discovered.
    pub scip_symbol_count: usize,
    /// Workspace crate inventory.
    pub crates: Vec<CrateNode>,
    /// Directed crate dependencies (`cargo metadata`).
    pub crate_edges: Vec<CrateDependencyEdge>,
    /// Extracted Rust symbol records.
    pub symbols: Vec<SymbolRecord>,
    /// Directed reference & import edges with provenance tags.
    pub reference_edges: Vec<ReferenceEdge>,
    /// Non-Rust files marked `unsupported`.
    pub non_rust_files: Vec<NonRustFileEntry>,
}

/// On-demand crate-scoped projection (`MODULE_MAP.json`, not tracked in git).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleMap {
    /// Map schema version.
    pub schema_version: u32,
    /// Crate name.
    pub crate_name: String,
    /// Workspace source tree SHA-256 at generation time.
    pub source_tree_sha256: String,
    /// Symbols belonging to this crate.
    pub symbols: Vec<SymbolRecord>,
    /// Outbound crate dependencies.
    pub dependencies: Vec<CrateDependencyEdge>,
    /// Reference edges originating or targeting this crate.
    pub reference_edges: Vec<ReferenceEdge>,
}

/// Single impacted file or crate in a Change Impact analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactHit {
    /// Impacted workspace-relative file (or crate manifest).
    pub file: String,
    /// Impacted crate name.
    pub crate_name: String,
    /// Optional impacted symbol.
    pub symbol: Option<String>,
    /// Shortest hop distance from modified target.
    pub hop_distance: usize,
    /// Confidence of the propagation chain (weakest link along shortest path).
    pub confidence: EdgeConfidence,
    /// Reason / dependency mechanism.
    pub via: String,
}

/// Result of `aegis impact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReport {
    /// Target changed file.
    pub target_file: String,
    /// Optional target symbol filter.
    pub target_symbol: Option<String>,
    /// Directly impacted targets (`direct_hits` when symbol-filtered; confirmed dependents when file-level).
    pub affected: Vec<ImpactHit>,
    /// Confirmed symbol/call reverse-dependency hits.
    #[serde(default)]
    pub direct_hits: Vec<ImpactHit>,
    /// Lower-confidence (`inferred` import or structural `module_decl`) impact candidates.
    #[serde(default)]
    pub possible_hits: Vec<ImpactHit>,
}
