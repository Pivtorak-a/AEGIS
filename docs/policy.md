# Policy and gate reference

Use `aegis init` from the root of a Git repository with a Cargo manifest. Review the generated `aegis.toml`, commit it with the lockfile and treat later policy changes as separate review events. [The validator's own policy](../aegis.toml) is a larger example. Its crate names, performance baseline and SBOM path belong to this particular workspace.

## Configure an application

Append the sections you need to the generated policy. These examples assume a library named basket. Keep one table per section.

```toml
[scope]
allowed_globs = ["src/**", "tests/**", "PROJECT_MAP.json"]
forbidden_globs = ["src/generated/**"]

[code_intel]
require_map = true
use_scip = true
enable_semver_checks = true

[security]
enable_cargo_audit = true
scan_secrets = true
approved_build_scripts = []
approved_proc_macros = []
approved_external_build_scripts = []
approved_external_proc_macros = []

[governance]
emit_evidence = true

[sbom]
enabled = true
manifest_path = "Cargo.toml"
```

With those empty external lists, review and approve each dependency that builds code or provides procedural macros. Omitting both external lists accepts registry sources by default. Names alone cannot pin package contents. Review Cargo.lock, registry identities and the resolved dependency graph as well. A workspace member with a custom build script needs its own entry under approved_build_scripts.

### Names, scopes and protected files

- Each language entry needs a justification. File extensions omit the leading dot. Use filenames for extensionless files. For Rego policies add the rego extension.
- Paths are workspace-relative. Repeated CLI `--scope` options replace the allowed list for that invocation. Forbidden policy patterns still apply. Quote globs so the shell cannot expand them.
- [Mandatory protected paths](../crates/aegis-gates/src/protected.rs) cover CI, policy, selected lint and toolchain files, specifications and baselines. Both old and new names count when files move. A protected content change requires an approval in the reviewed baseline with path, approved_sha256, approved_by and reason. A string naming a reviewer does not authenticate that reviewer.
- Keep `policy.strict_lint = true`. The current profile rejects false and nonempty `gates.disabled_optional`. Add names to `gates.extra_required` to require configured checks. Unavailable requirements block validation. Extension sections may be preserved without execution. Check the actual gate list.
- Dependency allowlists and denylists use Cargo package names. Set `dependencies.require_cargo_deny = true` to require cargo-deny. Keep deny.toml under independent review.

### Architecture

Declare layers in order from entry points to dependencies. A lower-level crate should never depend on an upper layer.

```toml
[architecture]
check_dev_cycles = true
check_module_cycles = true
forbidden_crate_edges = [["basket-core", "basket-cli"]]

[[architecture.layers]]
name = "interface"
crates = ["basket-cli"]

[[architecture.layers]]
name = "domain"
crates = ["basket-core"]

[[architecture.forbidden_module_imports]]
from_glob = "crates/basket-core/**"
to_glob = "basket_cli::*"
reason = "Keep command parsing out of the domain."
```

### Contracts

Use [requirements](../specs/requirements.toml) and [algorithm contracts](../specs/algorithms.toml) as working examples. The defaults are specs/requirements.toml and specs/algorithms.toml. You can set requirements_path and algorithms_path under governance. A configured missing file blocks validation.

```toml
[[requirements]]
id = "BASKET-1"
title = "Total price"
status = "active"
priority = "must"
acceptance_criteria = ["Three items at 250 cents cost 750 cents."]
linked_symbols = ["basket::total"]
linked_tests = ["three_items"]
```

Use unique IDs and qualified symbols. Choose unique test names across the workspace. Active links are checked against the map, source and successful nextest output. A test name alone cannot establish that an assertion covers the whole requirement. A reviewer must inspect the example and its test together.

## Gate matrix

Nineteen policy checks are available. The clean-worktree option and debt ratchet add two conditional results. A given run may contain fewer checks. Look at required, status, rule_id and findings for each result.

| Gate | Decision and input |
| --- | --- |
| language_policy | File extensions and explicit names match the approved inventory. |
| scope | Both sides of changed paths match the task or repository constraints. |
| protected_files | Protected edits match an approval from the base. |
| dependency | Direct package rules and configured cargo-deny checks hold. |
| security | Build scripts, macros, workspace paths, secret patterns and optional offline advisories meet policy. |
| format | rustfmt accepts the workspace. |
| compile | Cargo checks all workspace targets. |
| lint | Clippy checks production targets and tests separately. |
| test | nextest succeeds with an executable test set. |
| test_integrity | Baseline test code, test helpers, test data and harness settings are unchanged, and every baseline test still runs. See [test integrity](#test-integrity). |
| map_freshness | An existing or required map matches a rebuild. |
| architecture | Cargo edges, layer boundaries, module imports and cycles satisfy policy. |
| documentation | Structural checks on public documentation and placeholder patterns pass. |
| signature_change | Public signature changes have documentation updates. Optional library SemVer checks compare with the base. |
| requirement_traceability | Active requirements carry criteria and resolvable test and symbol links. |
| algorithm_contract | Named algorithms include invariants, examples, limitations and verification links. |
| performance | Fresh Criterion estimates match the approved benchmark set and thresholds. |
| sbom | Cargo CycloneDX output meets the supported 1.5 profile and component license checks. |
| opa_policy | Configured Rego query returns an allowed decision. |
| clean_worktree | Added by --strict-clean. Rejects a dirty initial checkout. |
| ratchet | When enabled with a baseline, reviews debt counts and fingerprints. |

## Exit codes

| Code | Meaning | Next action |
| --- | --- | --- |
| 0 | PASS, possibly with WARNING or NOT_APPLICABLE entries | Review coverage and evidence. |
| 1 | FAIL, or a required check was skipped | Inspect the blocking gate. Resolve prerequisite failures first. |
| 2 | ERROR, missing tool, setup or execution problem | Restore the environment and rerun. |
| 3 | Report missing, stale or invalid | Obtain fresh evidence from a trusted run. |

An ERROR takes precedence over FAIL. A valid report can describe a failed build. Report verification returns the recorded outcome for a valid current report.

## Test integrity

Adding tests and test modules is allowed. Changing anything an existing test relies on fails the gate until a human approves the file hash in the base `aegis.toml`. This covers test bodies, helpers, test-only crates and modules, referenced data, `.cargo` and nextest settings, and manifest settings that select or build tests. When compilation succeeds, the gate also builds the base commit and requires every test it lists to be listed by the candidate.

The gate is not a sandbox and cannot prove that production code behaves the same outside tests. These still need human review:

- Production code that detects tests by other means, such as process arguments, the executable path or other environment variables.
- Assertion macros produced by other macros or by approved dependencies.
- Data files read by a bare file name, or by a path assembled at run time, outside `tests`, `benches`, `fixtures`, `snapshots` and `testdata` directories.
- Doctests, which this gate and the `test` gate do not run.
