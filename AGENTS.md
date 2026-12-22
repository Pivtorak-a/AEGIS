# Instructions for coding agents

This repository is checked by AEGIS. Your change is compared with an approved base commit and reviewed by a human. A passing run is evidence for that reviewer, not permission to merge.

## Rules of this repository

This block is generated from `aegis.toml` by `aegis docs`. Do not edit it by hand.

<!-- aegis:generated policy -->
- Project: aegis (policy version 1.0.0)
- Protected files: `.aegis/baseline.json`, `.aegis/bootstrap/**`, `.aegis/perf-baseline.json`, `.config/nextest.toml`, `.github/workflows/**`, `AGENTS.md`, `aegis.toml`, `clippy.toml`, `crates/aegis-cli/tests/phase*_governance.rs`, `crates/aegis-cli/tests/phase*_negative.rs`, `crates/aegis-cli/tests/phase5_verification.rs`, `crates/aegis-cli/tests/phase7_audit_regressions.rs`, `crates/aegis-dashboard/tests/*.rs`, `deny.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `specs/**`
- Allowed languages: `rust`, `toml`, `markdown`, `json`, `yaml`, `shell`, `gitignore`
- Architecture layers, outermost first: `cli`, `dashboard`, `agent`, `gates`, `verify`, `governance`, `intelligence`, `policy`, `core`
- Approved external dependencies: `axum`, `cargo_metadata`, `clap`, `criterion`, `globset`, `hex`, `jiff`, `loom`, `proc-macro2`, `proptest`, `protobuf`, `quote`, `scip`, `serde`, `serde_json`, `sha2`, `spdx`, `syn`, `thiserror`, `tokio`, `toml`, `tower`
<!-- aegis:end -->

## Before you change anything

1. Read the task and list the files you expect to touch. If the task does not say what is in scope, ask.
2. Record the base commit: `base=$(git merge-base main HEAD)`. Use the base the reviewer gave you when there is one.
3. Run `aegis doctor`. A missing tool is a blocker to report. Do not work around it.
4. Look before editing: `aegis query <symbol>` and `aegis impact <file>` show definitions and likely callers, when `PROJECT_MAP.json` exists.

## While you work

- Stay within the task's files.
- Add tests for new behavior as new test functions or new test files.
- Do not change existing tests, their helpers or test data, `.cargo` or nextest settings, or manifest settings that select or build tests. If a test is wrong, explain why and ask the reviewer.
- Do not edit protected files. Never add approval entries or change the policy to make a check pass.
- Do not make code behave differently under test.
- Update documentation in the same change as the behavior. Run `aegis docs` to refresh generated blocks, and `aegis map` if `PROJECT_MAP.json` is tracked.

## Before you report

1. Commit the candidate so the worktree is clean.
2. Run the checks, with one `--scope` for each file pattern of the task:

   ```sh
   aegis validate --require-base --base-commit "$base" --strict-clean --scope 'src/**'
   aegis status
   ```

3. Act on the exit code of `validate`: `0` passed, `1` a rule failed, `2` the check could not run. Only `0` is a pass. `aegis status` returns `3` when the report no longer matches the checkout.
4. Fix the cause of a failure and run again. After three failed attempts at the same problem, stop and report it.

## What to report

- Base and candidate commit hashes.
- The command you ran, its exit code and every gate that did not pass, including skipped ones.
- Files changed and why.
- Anything you could not verify, and any change that needs human approval.

Report results as they are. Never describe a skipped or errored gate as passed.

## Working on AEGIS itself

- Read [architecture](docs/architecture.md), [policy](docs/policy.md), [security](docs/security.md) and [CONTRIBUTING](CONTRIBUTING.md) first.
- A change to a gate needs a test that shows the false acceptance it prevents, and a test that shows an honest change still passes.
- Development checks:

  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --locked --offline -- -D warnings
  cargo test --workspace --locked --offline
  cargo run --locked --offline -p aegis-cli --bin aegis -- docs --check
  ```

- Versions and pull requests follow [VERSIONING.md](VERSIONING.md).
