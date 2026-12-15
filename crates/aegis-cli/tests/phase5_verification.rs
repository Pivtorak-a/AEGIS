//! Automated Phase 5 Deep Verification, PerformanceGate, and SBOM Gate Tests.
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_core::{GateStatus, ToolRunner};
use aegis_verify::{
    evaluate_perf_against_baseline, run_performance_gate, run_sbom_gate, save_perf_baseline,
    validate_cyclonedx_sbom, PerfBaseline, PerfEstimate, PerformancePolicy,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("aegis-p5-{name}-{}-{id}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap();
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn positive_p5_perf_within_noise_and_valid_spdx() {
    let mut base_map = BTreeMap::new();
    base_map.insert(
        "tarjan_scc_150_nodes".to_string(),
        PerfEstimate {
            mean_ns: 40_000.0,
            lower_ci_ns: 39_000.0,
            upper_ci_ns: 42_000.0,
        },
    );
    let baseline = PerfBaseline {
        schema_version: 1,
        benchmarks: base_map,
    };

    // Slight jitter within 25% + 50,000ns noise floor -> PASS
    let mut cur_map = BTreeMap::new();
    cur_map.insert(
        "tarjan_scc_150_nodes".to_string(),
        PerfEstimate {
            mean_ns: 70_000.0,
            lower_ci_ns: 65_000.0,
            upper_ci_ns: 75_000.0,
        },
    );
    let res = evaluate_perf_against_baseline(&baseline, &cur_map, &PerformancePolicy::default());
    assert_eq!(res.status, GateStatus::Pass);

    let dir = temp_dir("pos-perf");
    let baseline_path = dir.join(".aegis/perf-baseline.json");
    save_perf_baseline(&baseline_path, &baseline).unwrap();
    let gate_res = run_performance_gate(
        &dir,
        ".aegis/perf-baseline.json",
        &PerformancePolicy::default(),
    )
    .unwrap();
    assert_eq!(gate_res.status, GateStatus::Error);
    assert_eq!(
        evaluate_perf_against_baseline(&baseline, &BTreeMap::new(), &PerformancePolicy::default())
            .status,
        GateStatus::Error
    );
    let _ = fs::remove_dir_all(&dir);

    let valid_sbom = r#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            { "name": "serde", "licenses": [ { "expression": "MIT OR Apache-2.0" } ] }
        ]
    }"#;
    let (cnt, invalid) = validate_cyclonedx_sbom(valid_sbom).unwrap();
    assert_eq!(cnt, 1);
    assert!(invalid.is_empty());
}

#[test]
fn neg_p5_01_performance_regression_fails() {
    let mut base_map = BTreeMap::new();
    base_map.insert(
        "tarjan_scc_150_nodes".to_string(),
        PerfEstimate {
            mean_ns: 40_000.0,
            lower_ci_ns: 39_000.0,
            upper_ci_ns: 42_000.0,
        },
    );
    let baseline = PerfBaseline {
        schema_version: 1,
        benchmarks: base_map,
    };

    // Synthetic regression: 300,000 ns CI lower >> 42,000 * 1.25 + 50,000 (= 102,500 ns)
    let mut cur_map = BTreeMap::new();
    cur_map.insert(
        "tarjan_scc_150_nodes".to_string(),
        PerfEstimate {
            mean_ns: 320_000.0,
            lower_ci_ns: 300_000.0,
            upper_ci_ns: 340_000.0,
        },
    );
    let res = evaluate_perf_against_baseline(&baseline, &cur_map, &PerformancePolicy::default());
    assert_eq!(res.status, GateStatus::Fail);
    assert_eq!(res.rule_id, "PERF_REGRESSION");
}

#[test]
fn neg_p5_02_invalid_sbom_spdx_detected() {
    let bad_sbom = r#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            { "name": "bad_crate", "licenses": [ { "expression": "PROPRIETARY-NONEXISTENT-99" } ] }
        ]
    }"#;
    let (cnt, invalid) = validate_cyclonedx_sbom(bad_sbom).unwrap();
    assert_eq!(cnt, 1);
    assert_eq!(invalid.len(), 1);
}

#[test]
fn neg_p5_03_missing_sbom_tool_returns_error() {
    let dir = temp_dir("missing-sbom");
    if std::env::var_os("AEGIS_MISSING_SBOM_TEST").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "neg_p5_03_missing_sbom_tool_returns_error"])
            .env("AEGIS_MISSING_SBOM_TEST", "1")
            .env("PATH", &dir)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(2));
        return;
    }
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname='sample'\nversion='0.1.0'\n[lib]\npath='lib.rs'",
    )
    .unwrap();
    fs::write(dir.join("lib.rs"), "").unwrap();
    let result = run_sbom_gate(&dir, "deadbeef", "Cargo.toml", &ToolRunner::new(true)).unwrap();
    assert_eq!(result.gate, "sbom");
    assert_eq!(result.status, GateStatus::Error);
    assert_eq!(result.rule_id, "TOOL_MISSING");
    assert_eq!(result.evidence.exit_code, None);
    std::process::exit(aegis_core::report::exit_codes::ERROR)
}

#[test]
fn rejects_empty_or_unlicensed_boms() {
    for raw in [
        r#"{}"#,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"unlicensed"}]}"#,
    ] {
        assert!(!validate_cyclonedx_sbom(raw).unwrap().1.is_empty());
    }
}
