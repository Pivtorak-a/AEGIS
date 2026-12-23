# Changelog

## 0.10.1

- Refuse to provision a broker session on hosts where Bubblewrap children cannot change user, and name the usual cause. Document the host requirement.
- Run the privileged broker test in CI on a disposable runner.

## 0.10.0

- Add `aegis docs` to generate and check marked documentation blocks, and `aegis docs --init` to create agent working rules in `AGENTS.md`. New projects protect that file.

## 0.9.2

- Close test integrity bypasses: compare the whole baseline test surface, test data and harness settings, and require every baseline test to still run. Legitimate edits to existing tests now need human approval.
- Run the whole workspace test suite in CI and audit regressions on every pull request.
- Report the privileged broker test as ignored instead of passing without running.

## 0.9.1

- Stage signed outputs privately until daemon acknowledgement. Recheck the approved digest and signature on publication recovery.
- Separate Linux session state, privileged launch, validation and signing. Replace the root daemon protocol with owner-pinned session grants.

## 0.9.0

- Add an isolated Linux proposal broker and authenticated local task service.
- Sign single-file compiler receipts, verify freshness, manage strict MCP entries and optimize read-only hook dispatch.

## 0.8.0

- Add an opt-in MCP Apps compatibility probe with a test receipt.
- Track registered Git projects and Antigravity tasks, pin validation and check detached signatures.
- Discover installed agent CLIs, install reversible Antigravity hooks and query native history over MCP.

## 0.7.2

- Add an executable isolated CLI and dashboard demonstration with explicit expected pass, stale and rejection results.
- Run the existing phase 7 audit regression suite in a dedicated CI job.
- Require the demonstration and regression workflow before tagging future accepted versions.

## 0.7.1

- Add public roadmap, issue templates, reproducible demo instructions and reviewed-PR evidence checks before version tags.
- Publish the initial source preview after successful validation; later releases remain maintainer-controlled.
- Host the banner outside the Rust workspace to preserve its existing language policy.

- Establish repository-wide development versioning, synchronized Cargo metadata, and a versioned change history.
- Document versioned PRs, immutable tags and maintainer-controlled release milestones.
- Add version validation and source snapshot tagging workflow for future accepted changes.

## 0.7.0

First public source preview.

- Added preflight checks, explicit Git base requirements, report freshness checks and per-run evidence.
- Improved Rust symbol matching, impact reports, nested module cycle detection and public method comparisons.
- Added scope reservation across controllers, committed candidate checks and MCP tool schemas.
- Required fresh performance samples, checked component inventory and preserved mutation test failures.
- Added environment diagnostics, documentation examples and a walkthrough for new projects.

See [security and acceptance](docs/security.md) for deployment assumptions and [architecture](docs/architecture.md) for verification limits.
