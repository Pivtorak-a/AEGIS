<div align="center">

<img src="https://raw.githubusercontent.com/Pivtorak-a/Pivtorak-a/main/assets/aegis-banner.png" alt="AEGIS — Evidence-driven review for AI-assisted Rust development. Trust the evidence, not the agent." width="100%">

**Review AI-assisted Rust changes against a trusted Git baseline.**

[![Rust](https://img.shields.io/badge/Rust-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-0891b2)](LICENSE)
[![Preview 0.10.1](https://img.shields.io/badge/version-0.10.1%20preview-d97706)](CHANGELOG.md)
[![Rust checks](https://github.com/Pivtorak-a/AEGIS/actions/workflows/aegis-ci.yml/badge.svg)](https://github.com/Pivtorak-a/AEGIS/actions/workflows/aegis-ci.yml)
[![MCP](https://img.shields.io/badge/MCP-agent%20integration-334155)](docs/agents.md)

[Quickstart](QUICKSTART.md) · [Capabilities](#capabilities) · [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Contribute](CONTRIBUTING.md)


[Versioning policy](VERSIONING.md) · [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Demo](docs/DEMO.md)

</div>

---

## Why AEGIS?

A coding agent can make a failing test disappear, change a public method without updating its documentation, or touch files outside its task. A green build alone cannot answer those review questions. AEGIS compares the proposed change with an approved ancestor, runs local checks, and records the evidence for a human reviewer.

AEGIS works on Cargo workspaces in Git. It runs locally, uses no model API and requires no account. The same checks work for human-authored changes. Version 0.10.1 is a **preview**. Use it alongside normal review and CI. Start with a trusted repository and a disposable checkout.

## Review pipeline

```mermaid
flowchart TD
    A["Agent or human proposes a Git change"] --> B["Reviewed Git baseline and explicit policy"]
    B --> C["Scope, prerequisites and security checks"]
    C --> D["Configured deterministic gates"]
    D --> E["Evidence and findings"]
    E --> F{"Human review"}
    F --> G["Merge if independently accepted"]
    F --> H["Revise or reject"]
    C -->|"Blocking finding"| E
    classDef core fill:#0e7490,color:#fff,stroke:#22d3ee
    classDef result fill:#334155,color:#fff,stroke:#94a3b8
    class B,C,D core
    class E,F result
```

| Review question | AEGIS mechanism |
| --- | --- |
| Did changes stay inside the task? | Git baseline, allowed scope and protected files |
| Were tests weakened or skipped? | Test integrity checks and explicit gate status |
| What code may be affected? | Syntax analysis, dependency graph and optional SCIP references |
| What can the reviewer inspect? | JSON, SARIF, JUnit, CLI, dashboard and MCP |
| Who makes the merge decision? | A human reviewer, with independently retained evidence |

## What a review looks like

Suppose an agent may edit only the pricing module and its tests. The feature branch already contains its changes. From that branch, with a reviewed local main branch and an initialized policy, run

```sh
base=$(git merge-base main HEAD)
aegis doctor
aegis validate --strict-clean --require-base --base-commit "$base" \
  --scope 'src/pricing/**' --scope 'tests/pricing.rs'
aegis status --json
```

If the agent renames a protected file into the allowed directory, both paths matter. If it adds an ignore attribute to a baseline test, the integrity check can reject the change even when all remaining tests pass. Each gate explains which rule fired, where it applies and which command ran. Review the diff, the findings and any skipped checks before deciding whether to merge.

## Start here

Install Git and a stable Rust toolchain with rustfmt, Clippy, rust-analyzer and Rust sources. Provision cargo-nextest and build the CLI from this checkout.

```sh
git clone https://github.com/Pivtorak-a/AEGIS.git
cd AEGIS
cargo install --locked cargo-nextest --version 0.9.152
cargo install --locked --path crates/aegis-cli
aegis --version
```

Follow the [ten-minute walkthrough](QUICKSTART.md) to create a tiny project, observe a passing report and then deliberately break a rule. The AEGIS repository itself enables extra checks. See [tool provisioning](docs/installation.md) before validating AEGIS itself.

## Capabilities

- **Review a change** with scope, protected files, formatting, compilation, lint, test integrity and dependency checks.
- **Explore the code** with a Cargo dependency graph, Rust syntax analysis and optional rust-analyzer SCIP references. Inspect likely affected callers before editing.
- **Introduce checks incrementally** with a reviewed debt baseline and a ratchet that blocks new findings.
- **Keep evidence** in JSON, SARIF and JUnit. Inspect current status through the CLI, a read-only local dashboard or an MCP client.
- **Connect an agent** using bounded context packages and a Rust worktree controller. The reviewer keeps control of the merge.

## Documentation

| Goal | Guide |
| --- | --- |
| Run a first check | [Quickstart](QUICKSTART.md) |
| Prepare tools and offline caches | [Installation and troubleshooting](docs/installation.md) |
| Write policy and understand every status | [Configuration and gate reference](docs/policy.md) |
| Review changes in an existing codebase | [Workflows and evidence](docs/workflows.md) |
| Integrate an agent or MCP client | [Agent integration](docs/agents.md) |
| Give coding agents their working rules | [AGENTS.md](AGENTS.md), created by `aegis docs --init` |
| Keep reference documentation current | [Generated blocks](docs/workflows.md#keep-documentation-current) |
| Understand the nine crates and verification scope | [Architecture and development](docs/architecture.md) |
| Set trust boundaries and run independent CI | [Security and acceptance](docs/security.md) |
| See what changed | [Changelog](CHANGELOG.md) |

## Contributing

Reproducible bug reports, negative test cases and carefully scoped fixes are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md). For suspected vulnerabilities, see [SECURITY.md](SECURITY.md).

## Trust boundary

Cargo, tests, benchmarks, procedural macros and language tooling can execute project code. Offline Cargo settings do not isolate a process. For unfamiliar changes, use an independently provisioned disposable environment with no secrets and no host credentials. Report hashes support consistency checks. Anyone with write access to the report can recompute them. Keep authoritative results outside the candidate workspace.

## License

Choose either the [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE). Commercial use is welcome under either license. AEGIS adds no commercial-use restrictions. Third-party dependencies and external tools retain their own licenses.

See the [experimental native agent workflow](docs/agents.md#native-workflow) for Antigravity hooks, task locks and signed evidence.

The [Linux proposal service](docs/agents.md#linux-proposal-service) provides an optional isolated single-file Rust gate with signed receipts. Use only in a dedicated test environment.
