use aegis_agent::native;
use clap::Subcommand;
use std::{io::Read, path::PathBuf};
#[derive(Subcommand)]
pub(crate) enum Task {
    /// Print canonical JSON for an offline reviewer.
    Inspect { id: String },
    /// Run the pinned validator in the current registered checkout.
    Validate { binary: PathBuf, digest: String },
    /// Verify detached signature and recheck freshness.
    Verify {
        id: String,
        signers: PathBuf,
        signature: PathBuf,
        digest: String,
    },
}
pub(crate) fn run(task: Task) -> Result<i32, String> {
    print_result(match task {
        Task::Inspect { id } => native::history(Some(&id)),
        Task::Validate { binary, digest } => native::validate(".".as_ref(), &binary, &digest),
        Task::Verify {
            id,
            signers,
            signature,
            digest,
        } => native::verify(&id, &signers, &signature, &digest),
    })
}
pub(crate) fn print_result(
    result: Result<serde_json::Value, Box<dyn std::error::Error>>,
) -> Result<i32, String> {
    let v = result.map_err(|e| e.to_string())?;
    println!("{v}");
    Ok(
        if matches!(v["phase"].as_str(), Some("REJECTED" | "ERROR"))
            || matches!(v["status"].as_str(), Some("Stale" | "Incomplete"))
        {
            1
        } else {
            0
        },
    )
}
pub(crate) fn hook() -> i32 {
    let event: serde_json::Result<serde_json::Value> =
        serde_json::from_reader(std::io::stdin().take(4 * 1024 * 1024));
    let pre = event
        .as_ref()
        .is_ok_and(|v| v["hookEventName"] == "PreToolUse");
    let result = event
        .ok()
        .and_then(|v| native::hook(&v).ok())
        .unwrap_or_else(
            || serde_json::json!({"decision":"deny","reason":"AEGIS event unavailable"}),
        );
    let result = if pre && result == serde_json::json!({}) {
        serde_json::json!({"decision":"allow"})
    } else {
        result
    };
    println!("{result}");
    0
}
