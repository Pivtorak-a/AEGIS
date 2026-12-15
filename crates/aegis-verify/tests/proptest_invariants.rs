//! Bounded property-based tests (256 random cases per invariant; not an unbounded proof).
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_codeintel::find_dependency_cycles;
use aegis_core::report::REPORT_SCHEMA_VERSION;
use aegis_core::{GateStatus, GitInspector, OverallStatus, ValidationReport};
use aegis_governance::ratchet::{compare_against_baseline, tighten_baseline_counts};
use proptest::prelude::*;
use std::collections::BTreeMap;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_dag_is_acyclic_and_back_edge_creates_cycle(
        n in 2usize..=20,
        edge_bits in prop::collection::vec(any::<bool>(), 200),
        src in 0usize..20,
        dst in 0usize..20,
    ) {
        let nodes: Vec<String> = (0..n).map(|i| format!("n{i}")).collect();
        let mut dag_edges = Vec::new();
        let mut idx = 0usize;
        for i in 0..n {
            for j in (i + 1)..n {
                if edge_bits.get(idx).copied().unwrap_or(false) {
                    dag_edges.push((nodes[i].clone(), nodes[j].clone()));
                }
                idx += 1;
            }
        }
        // Any forward-only graph i < j is strictly acyclic
        prop_assert!(find_dependency_cycles(&nodes, &dag_edges).is_empty());

        // Injecting edge u -> v together with v -> u guarantees a cycle containing u and v
        let u = src % n;
        let v = (dst % (n - 1) + u + 1) % n;
        let mut cyc_edges = dag_edges;
        cyc_edges.push((nodes[u].clone(), nodes[v].clone()));
        cyc_edges.push((nodes[v].clone(), nodes[u].clone()));
        let cycles = find_dependency_cycles(&nodes, &cyc_edges);
        prop_assert!(!cycles.is_empty());
    }

    #[test]
    fn prop_ratchet_monotonic_and_tightens(
        base_vals in prop::collection::vec(0usize..50, 1..=8),
        cur_vals in prop::collection::vec(0usize..50, 1..=8),
    ) {
        let mut base = BTreeMap::new();
        let mut cur = BTreeMap::new();
        for (i, &v) in base_vals.iter().enumerate() {
            base.insert(format!("rule:{i}"), v);
        }
        for (i, &v) in cur_vals.iter().enumerate() {
            cur.insert(format!("rule:{i}"), v);
        }

        let outcome = compare_against_baseline(&base, &cur);
        let expected_ok = cur.iter().all(|(k, &v)| v <= base.get(k).copied().unwrap_or(0));
        prop_assert_eq!(outcome.within_baseline, expected_ok);

        let tightened = tighten_baseline_counts(&base, &cur);
        for (k, &tv) in &tightened {
            let bv = base.get(k).copied().unwrap_or(0);
            prop_assert!(tv <= bv);
        }
    }

    #[test]
    fn prop_report_integrity_detects_single_byte_commit_tamper(
        head in "[0-9a-f]{8,40}",
        pos in 0usize..40,
        flip in 1u8..=15,
    ) {
        let mut rep = ValidationReport {
            schema_version: REPORT_SCHEMA_VERSION,
            run_id: "prop-run".into(),
            head_commit: head.clone(),
            base_commit: None,
            worktree_clean: true,
            tree_sha256: "tree".into(),
            policy_version: "1.0.0".into(),
            policy_sha256: "pol".into(),
            validator_version: "0.1.0".into(),
            validator_binary_sha256: "bin".into(),
            overall_status: OverallStatus::Pass,
            gates: vec![],
            generated_at_utc: "2026-12-14T00:00:00Z".into(),
            report_integrity_sha256: String::new(),
        };
        rep.seal().unwrap();
        prop_assert!(rep.verify_integrity().unwrap());

        let mut bytes = rep.head_commit.as_bytes().to_vec();
        let idx = pos % bytes.len();
        bytes[idx] ^= flip;
        rep.head_commit = String::from_utf8_lossy(&bytes).into_owned();
        if rep.head_commit != head {
            prop_assert!(!rep.verify_integrity().unwrap());
        }
        let _ = GateStatus::Pass;
    }

    #[test]
    fn prop_safe_join_always_rejects_parent_traversal(
        seg in "[a-z0-9_]{1,12}",
    ) {
        let insp = GitInspector::new("/tmp/aegis-prop-root");
        let bad1 = format!("../{seg}");
        let bad2 = format!("src/../../{seg}");
        prop_assert!(insp.safe_join(&bad1).is_err());
        prop_assert!(insp.safe_join(&bad2).is_err());
        let good = format!("src/{seg}.rs");
        prop_assert!(insp.safe_join(&good).is_ok());
    }
}
