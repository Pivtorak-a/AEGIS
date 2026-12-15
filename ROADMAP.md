# AEGIS roadmap

This is a proposed development plan, not a promise of completed features or dates. Versions advance according to [VERSIONING.md](VERSIONING.md).

## Current preview — 0.7.x

Local Git baseline review, configurable gates, code intelligence, reports, CLI, dashboard and MCP integration. See [Quickstart](QUICKSTART.md) and [security model](docs/security.md).

## Next milestones

- [ ] Independently reproduce negative tests, with special attention to false acceptance and protected policy changes.
- [ ] Record trusted toolchain provisioning and full-workspace validation evidence; refresh generated maps.
- [ ] Demonstrate passing and rejected changes on a small disposable project.
- [ ] Harden versioning and release controls with protected main and independently retained reports.
- [ ] Evaluate usability with external Rust developers and agent users.
- [ ] Define supported CLI/report interfaces and package distribution criteria.

## Stable stage criteria

A stable 1.0 requires documented supported contracts, independently reproduced tests, explicit trust boundaries, regression coverage and maintainer approval. No automatic merge authority is implied. See [architecture](docs/architecture.md).
