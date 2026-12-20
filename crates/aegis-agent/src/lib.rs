//! Agent integration: budget-enforced Context Engine, MCP JSON-RPC 2.0 server,
//! provider-agnostic Agent Gateway, parallel worktree ConcurrencyController, and Podman sandbox.

/// Parallel task scope conflict guard and isolated git worktree coordinator.
pub mod concurrency;
/// Budget-enforced Context Engine with path-escape blocking and secret redaction.
pub mod context;
/// Error definitions for `aegis-agent`.
pub mod error;
/// Provider-agnostic Agent Gateway and 3-attempt execution contract.
pub mod gateway;
/// Read-only / gated JSON-RPC 2.0 MCP server with policy-tampering rejection.
pub mod mcp;
/// Rootless Podman sandbox argument validator and host capability inspector.
pub mod sandbox;

pub use concurrency::{ActiveTaskHandle, ConcurrencyController};
pub use context::{
    build_context_package, load_task_spec, safe_read_context_file, ContextFileExcerpt,
    ContextPackage, TaskSpec,
};
pub use error::AgentError;
pub use gateway::{
    AgentExecutionContract, AgentProvider, AttemptTracker, ExecutionProposal,
    LocalDeterministicProvider, TaskRequest,
};
pub use mcp::{McpServer, McpServerConfig};
pub use sandbox::{PodmanSandbox, SandboxConfig, SandboxHostInfo};
/// Coordinate registered Git projects, native task locks and signed validation evidence.
pub mod native;

/// Shared Linux task, evidence and IPC contracts.
#[cfg(target_os = "linux")]
pub mod session;
