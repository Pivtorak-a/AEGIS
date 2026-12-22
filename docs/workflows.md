# Review workflows and evidence

## Introduce AEGIS to a large repository

Work in a separate clean checkout. Build a trusted validator once and keep it outside the target tree. Establish ordinary compilation and tests first. Inventory build scripts, macros and the dependency cache before running project code.

1. Choose one small, independently tested component. Record its public behavior, examples, expected latency and failure cases.
2. Run `aegis adopt --json` on a reviewed starting point. Inspect the new or updated policy and `.aegis/baseline.json`. Commit both in a dedicated onboarding change. Keep pre-existing source code unchanged during adoption.
3. Review the baseline by rule and file. Eligible debt includes formatting, lint, documentation, architecture, language, dependency, map and signature findings. Test failures, compilation failures, security findings, performance and SBOM failures cannot be waived by the ratchet.
4. Save the approved commit SHA before the agent starts. Give one task a narrow scope and preserve the original tests. Compare old and new implementations with the same input corpus.
5. Run validation with an explicit base and review each changed path. Run ordinary Cargo doctests separately. If two changes pass independently, validate their combined candidate too.
6. Use `aegis adopt --tighten` only after a deliberate reduction in debt. Inspect the baseline diff and commit it separately. The baseline uses per-finding fingerprints as well as counts. Line and diagnostic changes can move fingerprints.

A successful adoption only creates a baseline. Acceptance still requires a subsequent validation. Keep large migrations advisory until representative changes, regressions and missing-tool tests have been checked on your own machines.

## Find the affected code

```sh
aegis map
aegis map --check
aegis query --symbol verify_ratchet_step --json
aegis impact --file crates/aegis-core/src/kernel.rs --symbol verify_ratchet_step --json
aegis map --module aegis-core --output /tmp/aegis-core-map.json
```

These names come from this repository. Change them for your project. To work without rust-analyzer set `code_intel.use_scip = false` and regenerate. A single `map --no-scip` only changes that invocation. The symbol graph combines parsed declarations, resolved references and inferred relationships. Treat possible hits as leads. Macro expansion, conditional builds, dynamic dispatch and generated code may change the observed relationships.

## Read and keep evidence

```sh
aegis validate --workspace . --require-base --base-commit "$REVIEWED_SHA" --strict-clean --json
aegis status --json
aegis report --verify .aegis/reports/latest.json --trusted-validator-sha256 "$EXPECTED_SHA256"
```

Supply the two variables from an independent review process. Check the exit of each command. A setup error can happen before a new report exists.

| Path | Contents |
| --- | --- |
| .aegis/reports/latest.json | Latest recorded validation |
| .aegis/reports/COMMIT.json | Most recent report for a commit |
| .aegis/reports/runs/RUN_ID.json | Individual invocation |
| .aegis/evidence/COMMIT/ | With evidence enabled, validation-report.json, results.sarif.json and junit.xml |
| .aegis/evidence/COMMIT/runs/RUN_ID/ | Per-run copies of the three evidence files |
| .aegis/evidence/COMMIT/sbom.cdx.json | SBOM for the selected manifest |
| .aegis/evidence/COMMIT/deep-verification.json | Separate development verification run |

A report records the base and candidate commits, tree and policy hashes, binary identity, gate results, command excerpts and a digest over the serialized payload. Copy evidence to an access-controlled store promptly. The per-commit files can change on subsequent runs. JUnit represents gates. Use nextest's own report for case-level timing.

## Read-only dashboard

Run `aegis dashboard --workspace . --bind 127.0.0.1:8080`. Open the overview at /, the dependency diagram at /graph, decisions at /gates, specifications at /requirements, test inventory at /tests and machine status at /api/status. Keep the listener on loopback. A test symbol in the inventory does not establish that it was executed.

## Keep documentation current

`aegis docs` rewrites only the lines between a begin and end marker in the Markdown files of the workspace. Text outside the markers stays yours.

```md
<!-- aegis:generated policy -->
<!-- aegis:end -->
```

| Block | Source |
| --- | --- |
| policy | Protected paths, languages, layers and dependency rules from `aegis.toml` |
| crates | Workspace packages, their Cargo descriptions and internal dependencies |
| commands | Commands of the installed `aegis` binary |

Run `aegis docs` after a change and `aegis docs --check` in CI. The check exits with `1` when a block is stale. `aegis docs --init` also creates `AGENTS.md` with working rules for coding agents. Protect that file in `aegis.toml`, as new projects from `aegis init` do, so an agent cannot rewrite its own instructions. Generated descriptions come from the checkout, so review them like any other change.

Explanations, decisions and examples are still written by people. The `documentation` gate reports public items that lack them.

## Command reference

<!-- aegis:generated commands -->
| Command | Purpose |
| --- | --- |
| `aegis broker` | Access an independent Linux authority |
| `aegis integration` | List providers or install/remove Antigravity lifecycle hooks |
| `aegis setup` | Install Antigravity hooks |
| `aegis uninstall` | Remove managed Antigravity hooks, retain history |
| `aegis enable` | Activate control for future tasks here |
| `aegis disable` | Disable control for future tasks here |
| `aegis config` | Inspect project configuration |
| `aegis project` | Manage registration (add, remove, list, status, mode, enable, disable, approve, cancel) |
| `aegis history` | Show native task summaries |
| `aegis task` | Inspect, validate or verify a native task |
| `aegis hook` | Process an Antigravity lifecycle event on stdin |
| `aegis doctor` | Check local tools without building the workspace or installing packages |
| `aegis init` | Initialize aegis.toml in a repository |
| `aegis validate` | Run deterministic validation gates and write commit-bound report |
| `aegis status` | Display repository status and verify latest commit-bound validation report |
| `aegis report` | Verify or inspect a previously generated ValidationReport JSON file |
| `aegis bootstrap` | Manage .aegis/bootstrap frozen ancestor validator artifacts |
| `aegis map` | Generate, verify, or project Code Intelligence maps (PROJECT_MAP.json / MODULE_MAP.json) |
| `aegis docs` | Refresh generated documentation blocks and agent instructions |
| `aegis query` | Query indexed symbols from PROJECT_MAP.json |
| `aegis impact` | Compute Change Impact over confirmed (and labeled inferred) reverse dependencies |
| `aegis adopt` | Onboard an existing repository non-destructively with baseline debt ratcheting |
| `aegis context` | Assemble a budget-enforced ContextPackage for an agent task |
| `aegis mcp-server` | Run JSON-RPC 2.0 MCP server over stdin/stdout |
| `aegis sandbox-check` | Inspect host Podman rootless sandbox capability honestly |
| `aegis verify` | Run deep verification tools (Miri, Loom, cargo-mutants, optional fuzz and Kani) |
| `aegis dashboard` | Serve the read-only pure-Rust Axum web dashboard (default loopback 127.0.0.1:8080) |
<!-- aegis:end -->
