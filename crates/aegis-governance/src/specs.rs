//! Requirement Specifications (`specs/requirements.toml`), Algorithm Contracts (`specs/algorithms.toml`),
//! and automated traceability verification against `PROJECT_MAP.json` and workspace tests.

use crate::GovernanceError;
use aegis_codeintel::load_project_map;
use aegis_core::{GateEvidence, GateFinding, GateResult, GateStatus, GitInspector};
use aegis_policy::GovernanceSection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Instant;
use syn::visit::{self, Visit};
use syn::{Attribute, File, ItemFn};

/// Root structure parsed from `specs/requirements.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementsFile {
    /// Registered requirements.
    #[serde(default)]
    pub requirements: Vec<RequirementSpec>,
}

/// Individual requirement specification with acceptance criteria and traceability links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementSpec {
    /// Stable requirement ID (e.g., `REQ-001`).
    pub id: String,
    /// Concise title.
    pub title: String,
    /// Lifecycle status (`active`, `approved`, `draft`, `deprecated`).
    #[serde(default = "default_active")]
    pub status: String,
    /// Priority (`must`, `should`, `could`).
    #[serde(default = "default_must")]
    pub priority: String,
    /// Explicit verifiable acceptance criteria.
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    /// Linked qualified or short symbol names present in `PROJECT_MAP.json`.
    #[serde(default)]
    pub linked_symbols: Vec<String>,
    /// Linked `#[test]` function names present in workspace Rust tests.
    #[serde(default)]
    pub linked_tests: Vec<String>,
}

/// Root structure parsed from `specs/algorithms.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmsFile {
    /// Registered critical algorithm contracts.
    #[serde(default)]
    pub algorithms: Vec<AlgorithmSpec>,
}

/// Concrete input/output example for an algorithm contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmExample {
    /// Description of input state.
    pub input: String,
    /// Expected output state.
    pub expected_output: String,
}

/// Critical algorithm specification with explicit invariants, examples, and bounded limitations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmSpec {
    /// Stable algorithm ID (e.g., `ALG-001`).
    pub id: String,
    /// Algorithm name.
    pub name: String,
    /// Behavioral summary.
    pub summary: String,
    /// Required correctness/safety invariants.
    #[serde(default)]
    pub invariants: Vec<String>,
    /// Concrete worked examples.
    #[serde(default)]
    pub examples: Vec<AlgorithmExample>,
    /// Explicit scope limits and assumptions (honesty constraint).
    #[serde(default)]
    pub limitations: Vec<String>,
    /// Linked symbol names in `PROJECT_MAP.json`.
    #[serde(default)]
    pub linked_symbols: Vec<String>,
    /// Linked verification test names.
    #[serde(default)]
    pub linked_tests: Vec<String>,
}

fn default_active() -> String {
    "active".to_string()
}

fn default_must() -> String {
    "must".to_string()
}

/// Loads and parses `specs/requirements.toml` (or custom path).
pub fn load_requirements_file(path: &Path) -> Result<RequirementsFile, GovernanceError> {
    let raw = fs::read_to_string(path).map_err(|source| GovernanceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(toml::from_str(&raw)?)
}

/// Loads and parses `specs/algorithms.toml` (or custom path).
pub fn load_algorithms_file(path: &Path) -> Result<AlgorithmsFile, GovernanceError> {
    let raw = fs::read_to_string(path).map_err(|source| GovernanceError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(toml::from_str(&raw)?)
}

/// Verifies every active requirement has acceptance criteria, existing linked symbols, and existing tests.
pub fn run_requirement_traceability_gate(
    inspector: &GitInspector,
    gov: Option<&GovernanceSection>,
) -> Result<GateResult, GovernanceError> {
    let start = Instant::now();
    let workspace_root = inspector.root();
    let rel_path = gov
        .and_then(|g| g.requirements_path.as_deref())
        .unwrap_or("specs/requirements.toml");
    let spec_path = inspector.safe_join_within_root(rel_path)?;

    if !spec_path.is_file() {
        if gov.and_then(|g| g.requirements_path.as_ref()).is_some() {
            return Ok(GateResult {
                gate: "requirement_traceability".to_string(),
                status: GateStatus::Fail,
                required: true,
                rule_id: "REQ_UNVERIFIED".to_string(),
                file: Some(rel_path.to_string()),
                message: format!("Configured requirements spec `{rel_path}` does not exist"),
                suggestion: Some("Create specs/requirements.toml".to_string()),
                findings: Vec::new(),
                evidence: GateEvidence::internal("internal:requirement_traceability", 0),
            });
        }
        return Ok(GateResult {
            gate: "requirement_traceability".to_string(),
            status: GateStatus::NotApplicable,
            required: false,
            rule_id: "REQ_NOT_CONFIGURED".to_string(),
            file: None,
            message: "No requirements specification configured".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:requirement_traceability", 0),
        });
    }

    let reqs = load_requirements_file(&spec_path)?;
    let symbols = collect_known_symbols(workspace_root)?;
    let tests = collect_workspace_test_names(inspector)?;
    let mut findings = Vec::new();
    let mut active_count = 0usize;

    for req in &reqs.requirements {
        if req.status.eq_ignore_ascii_case("deprecated") || req.status.eq_ignore_ascii_case("draft")
        {
            continue;
        }
        active_count += 1;

        if req.acceptance_criteria.is_empty()
            || req.acceptance_criteria.iter().any(|c| c.trim().is_empty())
        {
            findings.push(GateFinding {
                rule_id: "REQ_UNVERIFIED".to_string(),
                file: Some(rel_path.to_string()),
                line: None,
                message: format!(
                    "Requirement `{}` lacks non-empty acceptance_criteria",
                    req.id
                ),
                suggestion: Some("Define explicit acceptance criteria".to_string()),
            });
        }

        if req.linked_symbols.is_empty() {
            findings.push(GateFinding {
                rule_id: "REQ_UNVERIFIED".to_string(),
                file: Some(rel_path.to_string()),
                line: None,
                message: format!(
                    "Requirement `{}` has no linked implementation symbols",
                    req.id
                ),
                suggestion: Some("Link implementing symbols from PROJECT_MAP.json".to_string()),
            });
        } else {
            for sym in &req.linked_symbols {
                if !symbols.contains(sym) {
                    findings.push(GateFinding {
                        rule_id: "REQ_UNVERIFIED".to_string(),
                        file: Some(rel_path.to_string()),
                        line: None,
                        message: format!(
                            "Requirement `{}` references unknown symbol `{sym}` not found in PROJECT_MAP.json",
                            req.id
                        ),
                        suggestion: Some("Update linked_symbols to match PROJECT_MAP.json".to_string()),
                    });
                }
            }
        }

        if req.linked_tests.is_empty() {
            findings.push(GateFinding {
                rule_id: "REQ_UNVERIFIED".to_string(),
                file: Some(rel_path.to_string()),
                line: None,
                message: format!("Requirement `{}` has no linked verification tests", req.id),
                suggestion: Some("Link existing `#[test]` functions".to_string()),
            });
        } else {
            for t in &req.linked_tests {
                if !tests.contains(t) {
                    findings.push(GateFinding {
                        rule_id: "REQ_UNVERIFIED".to_string(),
                        file: Some(rel_path.to_string()),
                        line: None,
                        message: format!("Requirement `{}` references missing test `{t}`", req.id),
                        suggestion: Some(
                            "Ensure linked_tests refer to real workspace tests".to_string(),
                        ),
                    });
                }
            }
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!("internal:requirement_traceability ({active_count} active reqs)"),
        duration_ms,
    );

    if findings.is_empty() {
        Ok(GateResult {
            gate: "requirement_traceability".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "REQ_TRACED".to_string(),
            file: Some(rel_path.to_string()),
            message: format!(
                "All {active_count} active requirements trace to real symbols and tests"
            ),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let count = findings.len();
        Ok(GateResult {
            gate: "requirement_traceability".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "REQ_UNVERIFIED".to_string(),
            file: Some(rel_path.to_string()),
            message: format!("Requirement traceability failed with {count} violation(s)"),
            suggestion: Some("Repair requirement links and acceptance criteria".to_string()),
            findings,
            evidence,
        })
    }
}

/// Verifies registered critical algorithm contracts have invariants, examples, explicit limitations,
/// and real linked symbols/tests.
pub fn run_algorithm_contract_gate(
    inspector: &GitInspector,
    gov: Option<&GovernanceSection>,
) -> Result<GateResult, GovernanceError> {
    let start = Instant::now();
    let workspace_root = inspector.root();
    let rel_path = gov
        .and_then(|g| g.algorithms_path.as_deref())
        .unwrap_or("specs/algorithms.toml");
    let spec_path = inspector.safe_join_within_root(rel_path)?;

    if !spec_path.is_file() {
        if gov.and_then(|g| g.algorithms_path.as_ref()).is_some() {
            return Ok(GateResult {
                gate: "algorithm_contract".to_string(),
                status: GateStatus::Fail,
                required: true,
                rule_id: "ALG_CONTRACT_VIOLATION".to_string(),
                file: Some(rel_path.to_string()),
                message: format!("Configured algorithm contract file `{rel_path}` does not exist"),
                suggestion: Some("Create specs/algorithms.toml".to_string()),
                findings: Vec::new(),
                evidence: GateEvidence::internal("internal:algorithm_contract", 0),
            });
        }
        return Ok(GateResult {
            gate: "algorithm_contract".to_string(),
            status: GateStatus::NotApplicable,
            required: false,
            rule_id: "ALG_NOT_CONFIGURED".to_string(),
            file: None,
            message: "No critical algorithm contracts configured".to_string(),
            suggestion: None,
            findings: Vec::new(),
            evidence: GateEvidence::internal("internal:algorithm_contract", 0),
        });
    }

    let algs = load_algorithms_file(&spec_path)?;
    let symbols = collect_known_symbols(workspace_root)?;
    let tests = collect_workspace_test_names(inspector)?;
    let mut findings = Vec::new();

    for alg in &algs.algorithms {
        if alg.invariants.is_empty() || alg.examples.is_empty() || alg.limitations.is_empty() {
            findings.push(GateFinding {
                rule_id: "ALG_CONTRACT_VIOLATION".to_string(),
                file: Some(rel_path.to_string()),
                line: None,
                message: format!(
                    "Algorithm `{}` ({}) must define non-empty invariants, examples, and explicit limitations",
                    alg.id, alg.name
                ),
                suggestion: Some("Document invariants, examples, and bounded limitations".to_string()),
            });
        }
        for sym in &alg.linked_symbols {
            if !symbols.contains(sym) {
                findings.push(GateFinding {
                    rule_id: "ALG_CONTRACT_VIOLATION".to_string(),
                    file: Some(rel_path.to_string()),
                    line: None,
                    message: format!("Algorithm `{}` references unknown symbol `{sym}`", alg.id),
                    suggestion: Some("Match symbol name to PROJECT_MAP.json".to_string()),
                });
            }
        }
        for t in &alg.linked_tests {
            if !tests.contains(t) {
                findings.push(GateFinding {
                    rule_id: "ALG_CONTRACT_VIOLATION".to_string(),
                    file: Some(rel_path.to_string()),
                    line: None,
                    message: format!("Algorithm `{}` references missing test `{t}`", alg.id),
                    suggestion: Some("Ensure linked_tests refer to real tests".to_string()),
                });
            }
        }
        if alg.linked_symbols.is_empty() || alg.linked_tests.is_empty() {
            findings.push(GateFinding {
                rule_id: "ALG_CONTRACT_VIOLATION".to_string(),
                file: Some(rel_path.to_string()),
                line: None,
                message: format!(
                    "Algorithm `{}` must link at least one implementation symbol and one verification test",
                    alg.id
                ),
                suggestion: Some("Add linked_symbols and linked_tests".to_string()),
            });
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let evidence = GateEvidence::internal(
        format!(
            "internal:algorithm_contract ({} contracts)",
            algs.algorithms.len()
        ),
        duration_ms,
    );

    if findings.is_empty() {
        Ok(GateResult {
            gate: "algorithm_contract".to_string(),
            status: GateStatus::Pass,
            required: true,
            rule_id: "ALG_CONTRACTS_OK".to_string(),
            file: Some(rel_path.to_string()),
            message: format!(
                "All {} critical algorithm contracts verified",
                algs.algorithms.len()
            ),
            suggestion: None,
            findings,
            evidence,
        })
    } else {
        let count = findings.len();
        Ok(GateResult {
            gate: "algorithm_contract".to_string(),
            status: GateStatus::Fail,
            required: true,
            rule_id: "ALG_CONTRACT_VIOLATION".to_string(),
            file: Some(rel_path.to_string()),
            message: format!("Algorithm contract check found {count} violation(s)"),
            suggestion: Some(
                "Complete invariants/examples/limitations and valid traceability links".to_string(),
            ),
            findings,
            evidence,
        })
    }
}

fn collect_known_symbols(workspace_root: &Path) -> Result<BTreeSet<String>, GovernanceError> {
    let mut set = BTreeSet::new();
    if let Ok(pm) = load_project_map(workspace_root) {
        let mut counts = std::collections::BTreeMap::new();
        for sym in pm.symbols {
            for key in [sym.qualified_name, sym.name] {
                *counts.entry(key).or_insert(0usize) += 1;
            }
        }
        set.extend(
            counts
                .into_iter()
                .filter_map(|(name, n)| (n == 1).then_some(name)),
        );
    }
    Ok(set)
}

/// Discovers all `#[test]` / `#[rstest]` function identifiers across workspace `.rs` files.
pub fn collect_workspace_test_names(
    inspector: &GitInspector,
) -> Result<BTreeSet<String>, GovernanceError> {
    let files = inspector.list_workspace_files()?;
    let mut names = BTreeSet::new();
    for rel in files {
        if !rel.ends_with(".rs") {
            continue;
        }
        let full = inspector.safe_join_within_root(&rel)?;
        let Ok(src) = fs::read_to_string(&full) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        collect_tests_in_ast(&ast, &rel, &mut names);
    }
    Ok(names)
}

fn collect_tests_in_ast(ast: &File, rel_file: &str, out: &mut BTreeSet<String>) {
    struct Visitor<'a> {
        rel_file: &'a str,
        mod_stack: Vec<String>,
        out: &'a mut BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for Visitor<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            self.mod_stack.push(node.ident.to_string());
            visit::visit_item_mod(self, node);
            self.mod_stack.pop();
        }
        fn visit_item_fn(&mut self, node: &'ast ItemFn) {
            if has_test_attr(&node.attrs) {
                let fn_name = node.sig.ident.to_string();
                self.out.insert(fn_name.clone());
                if !self.mod_stack.is_empty() {
                    self.out
                        .insert(format!("{}::{fn_name}", self.mod_stack.join("::")));
                }
                self.out.insert(format!("{}::{fn_name}", self.rel_file));
            }
            visit::visit_item_fn(self, node);
        }
    }
    let mut v = Visitor {
        rel_file,
        mod_stack: Vec::new(),
        out,
    };
    v.visit_file(ast);
}

fn has_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test" || s.ident == "rstest")
    })
}
