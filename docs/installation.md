# Installation and troubleshooting

## Build the executable

The reference platform is Linux x86-64 with Git, a C linker and Rust installed through rustup. The checked-in toolchain file selects stable and lists components. The reference build used Rust 1.100.1. Stable can move, so pin the exact tested toolchain in your build environment if repeatability matters.

```sh
rustup component add clippy rustfmt rust-analyzer rust-src
cargo fetch --locked
cargo build --workspace --locked --offline --release
./target/release/aegis --version
cargo install --path crates/aegis-cli --locked --offline
```

Keep Cargo's bin directory on PATH. The CLI launches other tools by name. Installation does not bundle them. Run `aegis doctor --workspace /path/to/project --json` in the same environment as validation. It probes versions for the configured tools. A version check cannot establish that the dependency cache, image or advisory database is ready.

## Tool inventory

| Purpose | Tested tool or version | When needed |
| --- | --- | --- |
| Git, Cargo, rustc, rustfmt, Clippy | Git 2.43 and Rust 1.100.1 distribution | Normal validation |
| Test execution and discovery | cargo-nextest 0.9.152 | Normal validation |
| Semantic map | rust-analyzer from matching Rust toolchain, rust-src | SCIP mode |
| Library compatibility | cargo-semver-checks 0.52.0 | Enabled on changed libraries |
| Dependency policy | cargo-deny 0.22.3 | deny.toml or configured gate |
| Advisories | cargo-audit 0.23.0 with a cached advisory database | Security settings |
| Component inventory | cargo-cyclonedx 0.5.10 | SBOM settings |
| Rego | OPA 1.23.2 | Configured policy paths |
| Benchmarks | Criterion from Cargo.lock | Performance settings |
| Model and mutation checks | Nightly Miri, Loom, cargo-mutants 27.1.0 | AEGIS development verification |
| Optional deep checks | cargo-fuzz 0.13.2, kani-verifier 0.68.0 with Kani setup | Explicit flags |
| Container checks | Rootless Podman and a locally provisioned image | Sandbox integration |

Install only the tools your policy calls for. For example, on a connected build machine with approved package sources

```sh
cargo install --locked cargo-nextest --version 0.9.152
cargo install --locked cargo-deny --version 0.22.3
cargo install --locked cargo-audit --version 0.23.0
cargo install --locked cargo-semver-checks --version 0.52.0
cargo install --locked cargo-cyclonedx --version 0.5.10
```

Use a reviewed distribution of OPA and Podman for the optional integrations. Full workspace integration tests exercise external tools including OPA, Podman, nextest, rust-analyzer and SemVer checks. Use the smaller library and documentation suites for a first build.

## Offline preparation

1. Fetch locked dependencies for the validator and each target repository. Use `cargo fetch --manifest-path fuzz/Cargo.toml --locked` for the separate fuzz workspace.
2. Before disconnecting, provision every toolchain component and required tool. Populate the advisory databases used by cargo-audit and cargo-deny through your organization's update process. Record the update date.
3. Record the compiler output from `rustc -Vv`, tool versions, Git SHA, target and `sha256sum target/release/aegis`. Keep the expected digest in a separate trusted location.
4. On the offline machine run `cargo metadata --offline --locked --format-version 1` in the target checkout, then run doctor and validate. Use an isolated environment to enforce network restrictions.

## Common failures

| Symptom | Action |
| --- | --- |
| TOOL_MISSING or exit 2 | Run doctor under the actual runner account. Check PATH and missing rustup components. |
| Cargo cannot resolve a package offline | Fetch for the matching lockfile and target during preparation. Check private registry configuration without copying credentials into the workspace. |
| No tests run | Add an executable unit or integration test. A doctest by itself does not satisfy nextest. |
| MAP_MISSING_OR_STALE | Regenerate with the same project policy and rust-analyzer version. Review the diff and commit it. |
| REPORT_STALE or exit 3 | Inspect Git status, HEAD, configuration and validator identity. Rerun after reviewing the changes. |
| PERF_INVALID_SAMPLE | Check the benchmark names, confidence intervals, schema and Criterion output directory. |
| Sandbox refused | Inspect `aegis sandbox-check` and the actual rootless runtime. Never fake a container marker. |
