# Architecture and development

## How a run works

The CLI loads the target policy, records Git and binary identity and resolves the review base. The pipeline checks file policy, task scope, protected files and prerequisites. Blocking security findings suppress compilation, tests and other execution stages. When checks run, the pipeline collects tool output, compares test syntax, builds a shared syntax snapshot, evaluates contracts and applies configured policy extensions. It seals a report and persists evidence. Consumers compare it against the current checkout when displaying a decision.

<!-- aegis:generated crates -->
| Crate | Purpose | Depends on |
| --- | --- | --- |
| `aegis-agent` | Agent integration: budget-enforced Context Engine, MCP JSON-RPC server, Agent Gateway, worktree concurrency, and Podman sandbox. | `aegis-codeintel`, `aegis-core`, `aegis-gates`, `aegis-governance`, `aegis-policy` |
| `aegis-cli` | AEGIS deterministic validation CLI binary (aegis). | `aegis-agent`, `aegis-codeintel`, `aegis-core`, `aegis-dashboard`, `aegis-gates`, `aegis-governance`, `aegis-policy`, `aegis-verify` |
| `aegis-codeintel` | Code intelligence: cargo metadata graph, SCIP semantic indexing, syn AST scanner, PROJECT_MAP.json, and Tarjan SCC architecture checks. | `aegis-core` |
| `aegis-core` | Core report schema, verified decision kernel, secret redactor, subprocess runner, and git inspector for AEGIS. | none |
| `aegis-dashboard` | Pure-Rust Axum SSR web dashboard and inline SVG dependency inspector for AEGIS. | `aegis-codeintel`, `aegis-core`, `aegis-governance`, `aegis-policy`, `aegis-verify` |
| `aegis-gates` | Deterministic quality, policy, scope, and test-integrity gates for AEGIS. | `aegis-codeintel`, `aegis-core`, `aegis-governance`, `aegis-policy`, `aegis-verify` |
| `aegis-governance` | Engineering governance: requirement & algorithm traceability, security gate, SARIF/JUnit evidence store, and adopt ratchet. | `aegis-codeintel`, `aegis-core`, `aegis-policy` |
| `aegis-policy` | Forward-compatible aegis.toml policy parser and OPA/Rego evaluator for AEGIS. | `aegis-core` |
| `aegis-verify` | Deep verification: proptest, loom concurrency, miri/kani harnesses, cargo-mutants kernel, Criterion PerformanceGate, and CycloneDX/SPDX SBOM. | `aegis-core` |
<!-- aegis:end -->

The AST provides declarations and identifier spans. rust-analyzer supplies symbol identities and references. The map distinguishes structural relationships from references used for change impact. Tarjan's algorithm detects strongly connected components. Symbol analysis remains conservative where resolution is incomplete.

## Development checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --offline --all-targets -- -D warnings
cargo test --workspace --locked --offline
cargo nextest run --workspace --offline --locked
cargo test --workspace --doc --offline --locked
cargo doc --workspace --no-deps --locked --offline
```

Nextest and cargo test exercise overlapping cases. Count them once. Run documentation examples separately when using nextest. Integration scenarios create disposable Git workspaces and run real command-line tools. The full suite needs the [external tools](installation.md). Tests that inspect host capabilities can return different results on an unprovisioned host.

### Deep verification

```sh
aegis verify --workspace . --fuzz --kani --json
```

This command targets the AEGIS workspace itself. It names AEGIS packages and test targets. It is not a generic deep test command for your application.

- Miri covers selected pure core tests and the verification library. Subprocess execution is excluded from the core Miri selection.
- Loom explores two threads using a shared bitmask lock model. It does not model OS file locks, Git, crash recovery or the entire worktree controller.
- cargo-mutants targets the production decision kernel. Inspect outcomes.json under the run's temporary directory. Missing results and timeouts cannot certify a pass.
- Each optional libFuzzer target runs at most 300 iterations with a 10-second fuzzing budget on x86_64-unknown-linux-gnu. Building the targets can take much longer.
- Kani checks bounded ratchet and integer threshold properties. Review [the assumptions](../crates/aegis-verify/src/kani_harnesses.rs). This does not prove correctness of floating point statistics or the complete pipeline.

### Performance policy

Enable performance only on a runner with repeatable hardware and load. Capture an approved [schema 1 baseline](../.aegis/perf-baseline.json) from a trusted Criterion run. Record each flat benchmark name with its mean and lower and upper confidence limits in nanoseconds. Use Criterion's default 95 percent interval. Store the file under review.

```toml
[performance]
enabled = true
baseline_path = ".aegis/perf-baseline.json"
max_regression_pct = 25.0
noise_floor_ns = 50000.0
```

Validation runs Cargo benchmarks with a new CRITERION_HOME. The gate expects one new/estimates.json per top-level benchmark and the same nonempty set as the baseline. A regression occurs when the current lower bound exceeds the baseline upper bound multiplied by 1.25 plus 50,000 ns for this example. The example tolerance can conceal changes in very fast functions. Calibrate per workload. AEGIS's own microbenchmarks cover a graph and TOML parsing. They cannot predict end-to-end migration performance.

### Component inventory

The SBOM gate stages Rust files, Cargo manifests and the lockfile in a temporary directory. cargo-cyclonedx generates a dependency inventory for the selected manifest. The gate checks key CycloneDX 1.5 fields, reference consistency and SPDX expressions. The pass message includes the artifact hash. This is a limited Cargo profile. Projects using external path dependencies, generated manifests or additional workspace inputs may require a separate inventory. A valid SPDX expression does not establish license compatibility.

## ADR 0091 — Linux proposal authority

The previous listener held root privileges, compiler control and the private key for its lifetime. Separate their responsibilities at OS boundaries. See [the operating procedure](agents.md#linux-proposal-service).

| Caller | Destination | Authority |
|---|---|---|
| Owner | aegis-launcher | Provision permissions, start bounded transient units, mount namespaces, drop privileges, approve a digest and cancel |
| Agent CLI or MCP | aegisd | Kernel peer UID plus task and session for a single submission |
| Launcher | aegisd | Begin and Finish under the owner identity |
| Launcher | aegis-validator | Immutable policy, candidate and toolchain mounted read-only |
| Launcher | aegis-signer | One-use approval bound to the exact successful verdict |
| Reviewer | aegis | Offline OpenSSH signature, policy, source, candidate and optional replay ledger |

Each directory contains one finite transition history. Validation runs outside the socket loop. Eight agent and two owner connections have separate quotas. Root runs the operator command and mounts the namespaces because unprivileged user namespaces are not assumed. Compiler and signing processes exist only for their respective operations. Future tree validation needs a new gate and a canonical manifest of paths, modes and content hashes. Do not reinterpret a file receipt as a tree attestation.
