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

The optional aegisd service controls one immutable Rust library proposal per task directory. It enforces a single submission across client reconnects. Only the local owner may validate or cancel. The service runs a pinned rustc metadata check in a separate mount, PID and network namespace, then signs the result using a private OpenSSH key. This checks compilation of a standalone Rust 2021 library with unsafe code forbidden. It does not execute tests, build dependencies, certify a Git commit, modify your repository or authorize merging. Continue to run independent full-workspace validation.

### Deployment boundary

Use a disposable reviewed Linux VM with a trusted operator. This preview requires root for the small owner service and namespace launch. Do not grant the agent root, sudo, host container sockets, writable access to the original checkout, the toolchain or the service account. Use a dedicated unused host UID and matching GID. Keep the executable, configuration, socket directory and ancestors under owner control. The socket accepts connections from local users, then checks kernel peer credentials. The signing key and state must be inaccessible to the agent. One untrusted UID is one principal, regardless of provider or session.

Only jobs explicitly launched through isolate receive the read-only workspace. Ordinary provider commands and the cooperative hooks run with the provider's original permissions. A strict deployment needs a separate account and an independent host policy to prevent alternative write access. Never expose a checkout containing secrets, nested mounts or service sockets. The sandbox exposes system libraries and programs, a private temporary filesystem, procfs and a minimal device tree. It limits CPU time, address space per process, file size, process count and elapsed time. It does not impose aggregate memory or process-tree accounting like a dedicated cgroup. Do not use this preview as the sole containment for hostile workloads.

### Owner setup

Build both binaries with `cargo build --locked --release -p aegis-cli --bins`. Install them in a trusted directory on PATH. The Linux profile uses absolute paths in /usr/bin for bwrap, timeout, prlimit, setpriv and ssh-keygen. Verify the toolchain independently. Prepare the private key in a separate trusted account outside any agent session. This example uses a dedicated test key and assumes an operator-selected AGENT_UID, BASE, SOURCE, SYSROOT and EXPECTED_RUSTC_SHA256. BASE must be the full reviewed Git SHA. SOURCE is an absolute path to the reviewed original file. The owner is responsible for matching this file to BASE. The service hashes the actual source separately.

```sh
umask 077
RUN=$(mktemp -d)
chmod 0711 "$RUN"
mkdir -m 0700 "$RUN/private"
ssh-keygen -q -t ed25519 -N '' -f "$RUN/private/signing"
printf 'owner %s\n' "$(cat "$RUN/private/signing.pub")" > "$RUN/private/allowed"
aegisd --state "$RUN/private" --socket "$RUN/service.sock" \
  --agent-uid "$AGENT_UID" --baseline "$BASE" --source "$SOURCE" \
  --sysroot "$SYSROOT" --rustc-sha256 "$EXPECTED_RUSTC_SHA256" \
  --key "$RUN/private/signing"
```

Record RUN for a second owner terminal. Restart with the exact same arguments to recover a task. On interrupted validation, investigate and cancel the outstanding task. Use a fresh directory for a new job. Do not recycle old sockets or delete evidence to unlock a job. No background scan, startup registration or host changes are required.

### Agent workflow

The owner can launch a single bounded job against a sanitized read-only directory.

```sh
aegis isolate "$SANITIZED_DIR" --uid "$AGENT_UID" --socket "$RUN/service.sock" \
  -- /bin/sh -c '/aegis broker /broker.sock status'
```

Inside that environment, the client is /aegis and the broker is /broker.sock. Supply the entire candidate using `/aegis broker /broker.sock submit "$TASK" < /tmp/candidate.rs`. There is no host path argument. The maximum source size is 256 KiB. Status and submission are also available through `aegis broker /absolute/service.sock mcp` as aegis_strict_status and aegis_strict_submit. A client cannot authorize validation or cancellation via MCP.

For an existing isolated provider account with access to the socket, choose agy, codex or claude as PROVIDER. Run the following as that account, with the provider executable available and its config idle. Each command targets only the named provider. The Claude configuration uses user scope.

```sh
aegis integration install --provider "$PROVIDER" --socket "$SOCKET" --dry-run
aegis integration install --provider "$PROVIDER" --socket "$SOCKET"
aegis integration remove --provider "$PROVIDER" --socket "$SOCKET"
```

The installer uses vendor CLI commands, checks the resulting configuration, creates a private backup when a config already exists and refuses to replace a different entry. Use the same binary and socket paths to remove the entry. Backups may contain account settings and must stay private. Installing an MCP entry does not move an existing provider into a sandbox or enable Remote UI.

### Owner decision and rollback

```sh
aegis broker "$RUN/service.sock" status
aegis broker "$RUN/service.sock" validate "$TASK"
aegis broker "$RUN/service.sock" verify "$RUN/private" "$SOURCE" \
  "$RUN/private/allowed" "$EXPECTED_RUSTC_SHA256"
```

Verify the public key independently. The receipt namespace is aegis-strict-v1. Verification checks the signature, service task ID, policy, baseline, source, candidate bytes and compiler digest. The signed result applies only to rustc_metadata_v1. A nonzero gate exit fails acceptance even if signed. Failures starting isolation may also produce a nonpassing receipt. Missing signatures fail verification. No assertion protects against an administrator controlling the host or key.

Cancel unfinished tasks with `aegis broker "$RUN/service.sock" cancel "$TASK"`. Remove managed client entries, stop the foreground service and retain the private directory securely. A socket file may remain after termination. No system service is installed. On a dedicated test VM, run `AEGIS_TEST_SANDBOX_UID="$AGENT_UID" cargo test --locked --test strict_broker` to select the privileged regression. Without that variable the privileged body returns early.
