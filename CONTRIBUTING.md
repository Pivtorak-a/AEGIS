# Contributing to AEGIS

AEGIS is a public source preview. Its priority is reliable, inspectable evidence rather than autonomous acceptance.

## Before changing code

Read [architecture](docs/architecture.md), [policy](docs/policy.md) and [security](docs/security.md). Use a disposable development checkout and a trusted toolchain. Discuss changes to gate semantics, protected files, governance requirements or verification assumptions before editing them.

## Verify changes

Provision the tools described in [installation](docs/installation.md), then run the documented development checks:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --offline --all-targets -- -D warnings
cargo test --workspace --locked --offline
cargo nextest run --workspace --offline --locked
cargo test --workspace --doc --offline --locked
```

Some integration tests require additional host tools. Cargo test and nextest overlap; do not count their results twice. Report any skipped checks or limitations explicitly.

## Versioning

Every accepted main change advances the project version and changelog. Follow [VERSIONING.md](VERSIONING.md), including the versioned PR title and squash-merge convention.

## Pull requests

- Keep changes scoped and explain the problem and acceptance criteria.
- Add regression tests for failure paths and false acceptance scenarios.
- Preserve policy checks, protected files and evidence semantics unless the maintainer explicitly reviews a proposed change.
- Include the exact base and candidate revision, relevant commands and test results.
- Do not include secrets or confidential source in logs and reports.

The reviewer retains the merge decision. Contributions are licensed under the project's [MIT or Apache-2.0 terms](LICENSE).
