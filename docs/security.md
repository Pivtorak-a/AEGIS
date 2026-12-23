# Security and independent acceptance

## What the validator trusts

Use the host CLI on reviewed code only. Even metadata, editor tooling and build configuration can influence external processes. Cargo offline mode controls package fetching. It cannot stop tests, build scripts or arbitrary tools from accessing the host or network. AEGIS does not install dependencies, create runtime users or manage machine security policy.

For an untrusted proposal, prepare an isolated disposable environment before invoking any project tool. Keep private keys, SSH agents, registry tokens, container sockets and other projects outside it. Use a reviewed base, a trusted toolchain, a separate cache and resource limits. Preserve a read-only input and use an isolated writable copy for validation. AEGIS needs writable locations for Git worktrees, build products, reports and temporary files.

## Validator and report identity

1. Build the validator from independently reviewed source. Record its full SHA-256 through a separate trusted channel. Keep the executable outside the proposed checkout.
2. Require the exact approved ancestor with `--base-commit` and `--require-base`. AEGIS verifies ancestry and rejects a base equal to HEAD in this mode. Ancestry alone cannot determine whether a reviewer approved the revision.
3. Check the exit status and the reported candidate, base, policy, validator digest and required gates. Recheck the checkout after running build tools.
4. Retain reports and their digests in a trusted store. A writer can forge an unsigned report, including its claimed binary hash. CLI, MCP and dashboard results from a candidate-controlled filesystem are advisory.
5. Revalidate the integrated change. A human decides whether to merge.

For a managed local bootstrap, `aegis bootstrap freeze --phase reviewed` copies the current executable into the bootstrap directory and writes a manifest. Run this only in a dedicated trusted checkout containing the source used to build the executable. It writes files and can replace a prior snapshot. On a later commit use `aegis bootstrap verify --expected-sha256 "$EXPECTED_SHA256"`. Never accept the expected digest from the change being reviewed. No precompiled bootstrap is included in this repository.

## GitHub workflows

[Development CI](../.github/workflows/aegis-ci.yml) runs formatting, Clippy, library tests and documentation examples for pull requests. It has read-only repository permissions and does not approve changes.

[Independent acceptance](../.github/workflows/acceptance.yml) is a manual template for maintainers. Run from protected main with two reviewed full commit SHAs. Set both repository variables before dispatch.

| Repository variable | Required value |
| --- | --- |
| AEGIS_VALIDATOR_IMAGE | Publicly pullable trusted Linux image reference pinned by @sha256 and its 64 hexadecimal digits |
| AEGIS_VALIDATOR_SHA256 | Independently recorded SHA-256 of /usr/local/bin/aegis inside the image |

Supply an image with a shell, Git, sha256sum, the CLI, configured tools, preloaded offline caches and a writable temporary directory. It must support the target's tests in a network-disabled container with dropped capabilities. No image or registry credentials are supplied here. The workflow mounts inputs read-only and validates a temporary copy. It cannot provision nested rootless Podman or satisfy every target policy. Adapt and independently test the runner before relying on it. Keep privileged jobs away from unreviewed changes.

## Podman and network services

The Rust adapter refuses rootful execution, extra mounts and arbitrary flags. It uses a read-only workspace, no network, dropped capabilities, no new privileges, a local image, resource limits and temporary scratch storage. Provision a matching image and rootless runtime separately. `sandbox-check` inspects the runtime. `validate --require-sandbox` checks for the marked Podman environment and blocks execution if absent. It does not start a container. Environment markers are not attestation.

The dashboard is intended for loopback use. The MCP server trusts its standard-input client. Keep both away from untrusted users. Secret detection is heuristic and log excerpts can include source text. Review any artifact before sharing it. Report suspected security problems privately to the maintainer without including credentials or confidential project files.

## Broker host requirements

The launcher needs root, systemd with cgroups v2, and a Bubblewrap whose children may change user. Ubuntu can ship the AppArmor profile `bwrap-userns-restrict` (the GitHub `ubuntu-26.04` runner does), which denies every capability to programs started by `bwrap`. The agent, validator and signer then cannot switch to their identities. `init` checks this and refuses to provision a session.

Use a dedicated broker VM without that profile. Removing it (`apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict`) also lifts the restriction for every other user of `bwrap` on the host until the next reload, so decide that for the whole machine. CI removes it only on its disposable runner.

## Session threat model

Trust the owner, kernel, systemd, read-only host tools and libraries, OpenSSH, time source and provisioned role identities. Keep the signer identity exclusive. Compromise of the signer or root defeats evidence authenticity. The compiler binary and validator are pinned individually. Review the entire sysroot separately. The owner must bind the supplied Git reference to the source file. Reject writable ancestors, reused accounts and agent-accessible control paths.

Only a launcher job receives OS containment. Host agents with alternate write access remain outside the guarantee. No external writes are applied by the broker. A crash between publishing a signature and persisting completion requires manual reconciliation. Session histories are finite, but retention of closed session directories is an operator responsibility.

Use CARGO_INCREMENTAL=0 for one-shot checks. Pass a fresh private --target-dir to the outer Cargo process only. Do not export a common CARGO_TARGET_DIR to nested test projects. Never share writable compiler caches, target directories or sccache between an agent and an independent reviewer. Retain evidence outside disposable build directories and run admission checks before new jobs. Scope TMPDIR with a supervising process for abrupt exits. Rust destructors do not run on SIGKILL.

### Publication boundary in 0.9.1

The launcher stages outputs under pending. The daemon acknowledges its durable decision before the launcher renames the complete directory to proof and syncs its parent. Only the published directory is eligible for export. The committed file is a checksum for completeness. It is unsigned and cannot authenticate a terminal transition to a disconnected verifier. Authenticate the export channel and independently check the final task state. Treat ambiguous recovery, expired grants, orphaned candidates and unverifiable exports as failures. Preserve the directory for investigation. The host administrator and a compromised signer are outside this isolation boundary.

An MCP connection does not place the provider process under the job cgroup. Only commands launched through job get the Linux job boundary. Use a sanitized, immutable snapshot with no secrets, sockets or nested mounts. Networked provider workers are outside the accepted scope.
