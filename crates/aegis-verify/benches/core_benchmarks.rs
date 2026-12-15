//! Criterion benchmarks for core AEGIS graph and policy parsing paths.
#![allow(missing_docs)]

use aegis_codeintel::find_dependency_cycles;
use aegis_policy::AegisConfig;
use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;

fn bench_tarjan_and_policy(c: &mut Criterion) {
    let nodes: Vec<String> = (0..150).map(|i| format!("crate_{i}")).collect();
    let mut edges = Vec::new();
    for i in 0..149 {
        edges.push((nodes[i].clone(), nodes[i + 1].clone()));
        if i + 3 < 150 {
            edges.push((nodes[i].clone(), nodes[i + 3].clone()));
        }
    }

    c.bench_function("tarjan_scc_150_nodes", |b| {
        b.iter(|| find_dependency_cycles(black_box(&nodes), black_box(&edges)));
    });

    let sample_toml = AegisConfig::default_toml("bench_sample");
    c.bench_function("parse_aegis_toml", |b| {
        b.iter(|| toml::from_str::<AegisConfig>(black_box(&sample_toml)));
    });
}

criterion_group!(benches, bench_tarjan_and_policy);
criterion_main!(benches);
