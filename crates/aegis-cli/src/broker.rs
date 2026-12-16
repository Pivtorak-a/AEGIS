//! Strict client. Only the local CLI exposes owner actions.
use clap::Subcommand;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub(crate) enum Action {
    /// Show the one locked task.
    Status,
    /// Recheck a detached signature, task binding, current source and candidate.
    Verify {
        state: std::path::PathBuf,
        source: std::path::PathBuf,
        signers: std::path::PathBuf,
        rustc_sha256: String,
    },
    /// Submit a complete replacement library via stdin.
    Submit { task: String },
    /// Run the locked compiler gate and sign its outcome (owner).
    Validate { task: String },
    /// Cancel unfinished work (owner).
    Cancel { task: String },
    /// Serve only status and submission tools over MCP stdio.
    Mcp,
}
fn call(path: &Path, msg: Value) -> Result<Value> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(55), async {
            let mut s = UnixStream::connect(path).await?;
            if s.peer_cred()?.uid() != 0 {
                return Err("expected owner service".into());
            }
            s.write_all(format!("{msg}\n").as_bytes()).await?;
            let mut data = Vec::new();
            s.take(65536).read_to_end(&mut data).await?;
            let result: Value = serde_json::from_slice(&data)?;
            if result.get("error").is_some() {
                return Err("request denied".into());
            }
            Ok(result)
        })
        .await?
    })
}
fn tool(path: &Path, params: &Value) -> Result<Value> {
    let args = &params["arguments"];
    let request = match params["name"].as_str() {
        Some("aegis_strict_status") if args.is_null() || args == &json!({}) => {
            json!({"op":"status"})
        }
        Some("aegis_strict_submit")
            if args.as_object().is_some_and(|o| o.len() == 2)
                && args["source"].is_string()
                && args["task"].is_string() =>
        {
            json!({"op":"submit","task":args["task"],"source":args["source"]})
        }
        _ => return Err("unsupported action".into()),
    };
    call(path, request)
}
fn dispatch(path: &Path, v: &Value) -> Value {
    let result = match v["method"].as_str() {
        Some("initialize") => {
            json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"aegis-strict","version":env!("CARGO_PKG_VERSION")}})
        }
        Some("ping") => json!({}),
        Some("tools/list") => json!({"tools":[
        {"name":"aegis_strict_status","description":"Inspect the independent task lock. Completion is not approval.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"aegis_strict_submit","description":"Submit one immutable Rust library proposal for owner validation.","inputSchema":{"type":"object","properties":{"source":{"type":"string","maxLength":262144},"task":{"type":"string"}},"required":["task","source"],"additionalProperties":false}}
        ]}),
        Some("tools/call") => match tool(path, &v["params"]) {
            Ok(r) => {
                json!({"structuredContent":r,"content":[{"type":"text","text":r.to_string()}]})
            }
            Err(_) => {
                json!({"isError":true,"content":[{"type":"text","text":"Denied or unavailable. Check owner service."}]})
            }
        },
        _ => {
            return json!({"jsonrpc":"2.0","id":v["id"],"error":{"code":-32601,"message":"Unsupported method"}})
        }
    };
    json!({"jsonrpc":"2.0","id":v["id"],"result":result})
}
fn serve(path: &Path) -> Result<i32> {
    let mut input = io::stdin().lock();
    loop {
        let mut bytes = Vec::new();
        if Read::by_ref(&mut input)
            .take(1048577)
            .read_until(b'\n', &mut bytes)?
            == 0
        {
            return Ok(0);
        }
        if bytes.len() > 1048576 {
            return Err("oversized request".into());
        }
        let v: Value = serde_json::from_slice(&bytes)?;
        if v["jsonrpc"] == "2.0" && (v["id"].is_number() || v["id"].is_string()) {
            writeln!(io::stdout().lock(), "{}", dispatch(path, &v))?;
        }
    }
}
pub(crate) fn run(path: &Path, action: Action) -> Result<i32> {
    let msg = match action {
        Action::Mcp => return serve(path),
        Action::Verify {
            state,
            source,
            signers,
            rustc_sha256,
        } => {
            let current = call(path, json!({"op":"status"}))?;
            let file = state.join("receipt.json");
            let bytes = std::fs::read(&file)?;
            let mut child = std::process::Command::new("/usr/bin/ssh-keygen")
                .args(["-Y", "verify", "-I", "owner", "-n", "aegis-strict-v1", "-f"])
                .arg(signers.canonicalize()?)
                .arg("-s")
                .arg(state.join("receipt.json.sig"))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()?;
            child
                .stdin
                .take()
                .ok_or("verification pipe unavailable")?
                .write_all(&bytes)?;
            if !child.wait()?.success() {
                return Err("signature mismatch".into());
            }
            let r: Value = serde_json::from_slice(&bytes)?;
            let t = &current["task"];
            if r["schema"] != 1
                || r["task"] != t["id"]
                || r["policy"] != t["policy"]
                || r["baseline"] != current["baseline"]
                || r["phase"] != t["phase"]
                || r["candidate_sha256"] != t["candidate"]
                || r["candidate_sha256"]
                    != aegis_core::compute_sha256_file(&state.join("candidate.rs"))?
                || r["baseline_sha256"] != aegis_core::compute_sha256_file(&source)?
                || r["validator_sha256"] != rustc_sha256
                || r["gate"] != "rustc_metadata_v1"
            {
                return Err("stale or unrelated evidence".into());
            }
            let ok = r["phase"] == "COMPLETED" && r["exit"] == 0;
            println!(
                "{}",
                json!({"signature":true,"gate":r["gate"],"task":r["task"],"passed":ok})
            );
            return Ok(if ok { 0 } else { 1 });
        }
        Action::Status => json!({"op":"status"}),
        Action::Submit { task } => {
            let mut text = String::new();
            io::stdin().take(262145).read_to_string(&mut text)?;
            if text.len() > 262144 {
                return Err("oversized source".into());
            }
            json!({"op":"submit","task":task,"source":text})
        }
        Action::Validate { task } => json!({"op":"validate","task":task}),
        Action::Cancel { task } => json!({"op":"cancel","task":task}),
    };
    let response = call(path, msg)?;
    println!("{response}");
    Ok(
        if matches!(response["phase"].as_str(), Some("REJECTED" | "ERROR")) {
            1
        } else {
            0
        },
    )
}
