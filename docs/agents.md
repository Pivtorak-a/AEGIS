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
