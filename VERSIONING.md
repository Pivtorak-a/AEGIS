# Project versioning

The repository uses **MAJOR.MINOR.PATCH** as a development-stage convention, based on Semantic Versioning. The canonical project version is in [VERSION.toml](VERSION.toml).

| Increment | Example | Meaning |
| --- | --- | --- |
| PATCH | 0.1.0 → 0.1.1 | Small fixes, documentation, refactoring or maintenance |
| MINOR | 0.1.4 → 0.2.0 | A substantial feature, module or development milestone |
| MAJOR | 0.9.8 → 1.0.0 | A new generation or stable product stage, explicitly approved by the maintainer |

Reset smaller components to zero on a MINOR or MAJOR increment. A version starting with zero is experimental. Once the public API is stable, backward-incompatible API changes require a MAJOR increment; compatible new functionality requires MINOR. Version numbers are not a claim of security, readiness or test success.

## Every accepted change

1. Read the current version on main and select the smallest appropriate increment. Never increment MAJOR without explicit maintainer approval.
2. Update VERSION.toml, the corresponding build metadata listed below, and the current README version indicator if present.
3. Add a new top-level version entry (a `## X.Y.Z` heading) to CHANGELOG.md, describing what actually changed. Do not rewrite older entries.
4. Run the normal project checks.
5. Use `vX.Y.Z | type: summary` as the PR title and final main commit subject (types: feat, fix, docs, refactor, perf, test, chore, build, ci, revert). Example: `v0.1.1 | fix: preserve agent memory`.
6. Use a squash merge with that exact title so one accepted change corresponds to one first-parent commit on main. Rebase or update the proposed version if another PR advances main first.

Intermediate feature-branch commits may share the proposed version. Each accepted main commit has its own version. Reverts are new versions, not a rollback of the version number. Do not rewrite published history or move existing version tags.

Synchronize the Cargo workspace package version, internal path dependency versions, and local AEGIS packages in Cargo.lock and fuzz/Cargo.lock. The fuzz harness's own independent 0.0.0 package version and the policy schema version are not product versions. Refresh generated code maps if their freshness checks require it. Workflow files and verification policy remain protected and require maintainer review.

## Git tags and releases

Use the immutable tag `vX.Y.Z` for the accepted main commit; create it only after checks pass, and never move an existing tag. Where the versioning workflow is enabled, it checks the version transition, verifies that the exact merged tree matches a reviewed PR with successful required workflows, and creates a tag only then. Direct main pushes do not receive tags. The initial source preview is published automatically; later releases remain deliberate maintainer decisions. A tag is a source snapshot, not a release certification. Publish GitHub Releases deliberately for significant milestones; label experimental releases as pre-releases.

This convention starts with 0.7.1. Earlier commits retain their original identity and were not retrospectively versioned.
