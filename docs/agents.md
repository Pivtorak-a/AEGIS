# Agent integration

AEGIS gives a reviewer control over the scope, evidence and acceptance of a proposed change. It does not choose an AI provider, send source to a model, merge branches or deploy code.

## Make a context package

From the sample basket project, create a task outside the working tree.

```sh
task=$(mktemp)
cat > "$task" <<TOML
task_id = "basket-total"
description = "Document quantity behavior and keep existing examples."
base_commit = "$(git rev-parse HEAD)"
allowed_files = ["src/lib.rs"]
focus_symbols = ["total"]
max_attempts = 3
TOML
aegis context --task "$task" --budget-bytes 4096
```

The compact JSON includes policy information, excerpts, symbol matches and nearby references when available. Budgeting measures the serialized UTF-8 bytes, including counters. Token counts are estimates. File excerpts are shortened before optional context is removed. A budget below the mandatory metadata size fails. Use actual file names for excerpts. The command does not expand scope globs into file contents.

## Native runtime preview (Unix)

See [the native workflow](#native-workflow) for optional Antigravity hooks and detached evidence.

## Connect over MCP

Launch the installed binary with a stable absolute path to the project. Adapt the configuration key to your client.

```json
{
  "mcpServers": {
    "aegis": {
      "command": "aegis",
      "args": ["mcp-server", "--workspace", "/work/basket"]
    }
  }
}
```

Transport is newline-delimited JSON-RPC 2.0 over standard input and output. A minimal client sends these messages on separate lines.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"reviewer","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aegis_get_status","arguments":{}}}
```

Expect replies for IDs 1, 2 and 3. Inspect the returned protocol version. Tool discovery includes inputSchema. Successful calls return text content and a structured object, with arrays under items. Handle JSON-RPC error responses explicitly.

| Tool | Arguments |
| --- | --- |
| aegis_get_context | Optional task_id, allowed_files, focus_symbols, budget_bytes |
| aegis_query_symbols | symbol |
| aegis_change_impact | file and optional symbol |
| aegis_get_status | Empty object |
| aegis_list_requirements | Empty object |
| aegis_read_file | path |
| aegis_run_validate | Optional base_commit and require_base. The server needs --allow-validate. |

Enable validation only for a trusted client and a trusted or isolated workspace. A read-capable client can still see sensitive application code. Pattern filtering cannot identify every confidential file. Use a sanitized checkout and keep credentials outside it.

## Coordinate local worktrees

The Rust API in [aegis-agent](../crates/aegis-agent/src/lib.rs) supports this sequence.

1. Create a TaskSpec with a unique ID, a reviewed base, a nonempty file scope and one to three attempts. Call ConcurrencyController::spawn_worktree. It resolves the base and reserves the scope before invoking Git.
2. Run the chosen provider in the returned checkout. LocalDeterministicProvider is an example proposal producer. An external integration supplies the actual code edits and commits.
3. For an isolated command, call run_isolated_check with an independently prepared rootless Podman image. Check ToolOutput::is_success. This is separate from the host validation API. Never follow it by running untrusted code on the host.
4. In a trusted environment, submit an ExecutionProposal listing the actual changed paths, including old names. validate_candidate checks the branch, clean checkout, exact diff and allowed scope. Rejected proposals consume attempts. A successful result contains a fresh report.
5. Review the candidate. A human creates the integration commit. Run verify_merged_integration on the clean combined checkout. Release the worktree once its contents are safe. The task branch is retained.

Scope reservations use an OS file lock and per-task records in .aegis/locks under the controller root. Share that root across controllers. Simple star globs are supported. Two wildcard patterns with overlapping literal prefixes may be refused conservatively. Locks coordinate cooperating clients. They cannot prevent arbitrary filesystem writes. A crash can leave a reservation behind. Inspect the corresponding worktree and branch with its owner before recovering it. Attempt counters live in the active controller.

## Native workflow

This experimental integration coordinates cooperating clients. The validator still runs without hooks, a daemon or a model. Only register reviewed Git repositories. Prefer a disposable user profile. Keep the validator and signer outside the agent account.

### Set up

From a trusted build, install the binary in a stable location before configuring the client.

```sh
cargo install --locked --path crates/aegis-cli
aegis integration list
aegis setup --dry-run
aegis setup
cd /path/to/reviewed-project
aegis project add .
aegis project mode . AUTO_ENABLE
aegis config
```

Setup installs the named aegis-native entry in ~/.gemini/config/hooks.json for Antigravity. It rewrites JSON formatting, keeps other entries, backs up an existing file beside it and refuses a conflicting entry. Keep backups private. Do this between sessions. Inspect the client's hook settings and start a fresh session. The version probe reports CLI help text, without claiming runtime support.

The registry lives in ~/.aegis-native/state.json. It keys Unix checkouts by Git common directory device and inode. Worktrees share a reservation. Nested Git roots need their own registration. A rename during an active task may require explicit cancellation. Avoid moving a repository across filesystems. Inode reuse can invalidate identity assumptions. Keep the state directory private and outside checkouts.

| Mode | Behavior |
|---|---|
| OFF | Record the task without a badge |
| MONITOR | Default at registration. Count proposed operations |
| AUTO_PROMPT | Deny the first controlled tool until local approval |
| AUTO_ENABLE | Lock at the first controlled tool |
| ALWAYS_ON | Lock at the first invocation |

Use `aegis project approve .` before retrying a blocked tool **in the same conversation**. Use `aegis project cancel .` to acknowledge a failed task or release a reservation. The command does not kill processes. `aegis enable` and `aegis disable` set future policy. Check the current lock separately with `aegis config`. An active edit survives Stop until validation or cancellation. If a process crashes, inspect history and the checkout before cancelling. Avoid concurrent editors.

Read tools and common documentation paths do not trigger validation. Opaque commands, including read-only shell commands, can trigger a lock. Hooks see proposed operations. They cannot confine child processes or prevent direct writes. Only the explicit validation command runs engineering gates. It requires a Cargo manifest and existing aegis.toml. Review the diff, commit the candidate and keep the checkout clean.

### Evidence

```sh
aegis history
aegis task validate /trusted/aegis "$PINNED_SHA256"
aegis task inspect "$TASK" > /trusted/receipt.json
```

Replace TASK with the ID from history. Obtain the expected digest through a separate trusted channel. Review the canonical single line including its final newline, the actual code, policy, validator identity, baseline, candidate and required gates independently. Never automatically sign agent-supplied JSON. Transfer the reviewed receipt to an isolated owner environment. With OpenSSH and an existing Ed25519 key, sign there.

```sh
ssh-keygen -Y sign -f /private/owner-key -n aegis-task /trusted/receipt.json
```

Return only the detached signature. Use an independently pinned allowed_signers file containing a line of the form `owner ssh-ed25519 PUBLIC_KEY_BASE64`. Run the following in a trusted environment with the corresponding state and checkout.

```sh
aegis task verify "$TASK" /trusted/allowed_signers /trusted/receipt.json.sig "$PINNED_SHA256"
```

Verified covers only the signed task and checked gates at inspection time. Stale indicates drift or a mismatch. A signature authenticates the signed bytes. It cannot establish the truth of agent-supplied history. Same-user processes can change the registry, call local approval commands, replace trust material or suppress hooks. This preview provides no mandatory isolation, secure owner channel, archival retention or automatic signing. Review history size periodically.

### Optional MCP

Add `--native` to the server arguments above for workspace-scoped queries. A server may expose sensitive project contents. Only use an authorized client and a fixed trusted workspace. Keep validation disabled. Existing status still describes the validator report. Use aegis_list_projects for this workspace's native lock, aegis_get_history for recent tasks and aegis_get_task_receipt or aegis_get_report with task_id for summaries. aegis_verify_task_receipt reads ~/.aegis-native/trust/allowed_signers, validator.sha256 and TASK_ID.sig. Treat same-account responses as advisory. Requests via aegis_request_enable, aegis_request_disable, aegis_set_mode and aegis_register_project never grant authority. Confirm separately using the CLI.

For UI testing only, add `--ui-probe`, invoke aegis_ui_probe and open the test resource. Each button sends tools/call to the host. Check the counter, network trace and model turn count. Reconnect and repeat. The counter resets with the server process. The test receipt is a public fixture signed in namespace aegis-probe. Its message is the single line starting with AEGIS including the trailing newline. This widget cannot enable production policy.

### Rollback

Finish or cancel outstanding work. Run `aegis project remove .`, then `aegis uninstall --dry-run` and `aegis uninstall` from the same binary path. Remove any manually added MCP entry through its client. Inspect backups before restoring specific fields. Preserve later changes. History and backups remain private local files. Use `cargo uninstall aegis-cli` if installed through Cargo.

## Linux proposal service

This opt-in Linux preview accepts one complete UTF-8 Rust 2021 library proposal (256 KiB maximum). The only signed gate runs rustc metadata generation with unsafe code forbidden. It does not execute tests, build dependencies, certify a Git tree, apply changes or authorize a merge. Use the independent workspace validator separately.

### Owner setup

Use a disposable systemd VM with cgroups v2 CPU, memory and PID controllers, Bubblewrap, util-linux, GNU coreutils, OpenSSH and a reviewed Rust sysroot. The host must not restrict programs started by Bubblewrap; see [broker host requirements](security.md#broker-host-requirements). Build with `cargo build --locked --release -p aegis-cli --bins`. Install aegis, aegisd, aegis-launcher, aegis-validator and aegis-signer together in a root-owned, non-writable directory accessible to the service identities. Check the bundle checksums against an independent copy. Never install setuid or give the agent sudo.

Reserve four distinct dedicated UID/GID pairs with no supplementary groups, login sessions or other access to host files. Never reuse an agent identity between providers or concurrent sessions. Keep all ancestors of RUN, binaries, allowed keys, working snapshot and sysroot under operator control. Use short absolute paths for Unix sockets. RUN must be new. BASE is a reviewed 40-digit Git commit. Verify that SOURCE belongs to BASE independently. Pin EXPECTED_RUSTC_SHA256 from the trusted distribution. Only the operator runs launcher commands.

```sh
umask 077
ssh-keygen -q -t ed25519 -N '' -f "$PRIVATE/test-key"
printf 'owner %s\n' "$(cat "$PRIVATE/test-key.pub")" > "$PRIVATE/allowed"
aegis-launcher "$RUN" init --agent "$AGENT_UID" --daemon "$DAEMON_UID" \
  --validator "$VALIDATOR_UID" --signer "$SIGNER_UID" --provider codex \
  --baseline "$BASE" --source "$SOURCE" --compiler "$EXPECTED_RUSTC_SHA256" \
  --allowed "$PRIVATE/allowed"
install -o "$SIGNER_UID" -g "$SIGNER_UID" -m 0600 "$PRIVATE/test-key" "$RUN/signing/key"
aegis-launcher "$RUN" serve
```

Record TASK and SESSION from init. Archive policy.json and allowed independently. Keep PRIVATE outside the session and every provider environment. Use a new key and policy on rotation. Preserve historical public keys and distribute the operator revocation list separately.

### Controlled job and decision

In another operator shell, mount only a disposable sanitized snapshot without secrets, submounts, devices or sockets. Commands have no network, a read-only /work and writable scratch in /tmp. No host paths, inherited credentials or candidate-controlled launcher arguments should be supplied. This example submits a synthetic proposal.

```sh
aegis-launcher "$RUN" job "$SANITIZED_DIR" -- /bin/sh -c \
  'echo "pub fn value()->u8{2}" | /aegis broker /ipc/service.sock submit "$1"' test "$TASK"
aegis broker "$RUN/ipc/service.sock" status
aegis-launcher "$RUN" validate "$TASK" "$REVIEWED_CANDIDATE_SHA256" "$SYSROOT"
aegis broker "$RUN/proof" verify "$RUN/policy.json" "$SOURCE" "$PRIVATE/allowed"
```

Review the exact candidate bytes independently before supplying the hash. For offline verification, export committed, candidate.rs, verdict.json and verdict.json.sig from the published proof directory to a read-only proof directory. Pass a separately trusted root-owned policy and allowed file. Supply `--revoked FILE` for OpenSSH revocations and `--consume DIR` with a persistent private ledger for single-use acceptance. Without consumption, historical signatures can be verified repeatedly. A signature binds the gate, times, policy and digests. It makes no claim about later task state or repository contents. Reject incomplete sessions even if a detached signature survived a crash.

The existing provider integration command can register `aegis broker SOCKET mcp` for status and submit. Registration alone does not put a host agent into the sandbox.

### Recovery and rollback

Use `aegis-launcher "$RUN" cancel "$TASK"` before final authorization. On interruption, restart serve with the same directory. Interrupted validation enters ERROR. If status instead shows PUBLISHING, the daemon persisted completion before the proof became visible. Before expiry, repeat validate with the original owner-approved task, candidate digest and compiler. This rechecks signature and candidate before publishing. Never promote pending files manually. Retain the old evidence and create a fresh session for retry. Stop the exact transient unit with `systemctl stop "aegis-$SESSION-service.service"` after closing jobs. Remove the MCP entry with `aegis integration remove --provider codex --socket "$RUN/ipc/service.sock"` from the account that installed it. Archive the public evidence and retire the test key per owner policy. Restore the previous standalone CLI if required. Never feed v2 state to the old root service.
