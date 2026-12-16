//! JSON-RPC 2.0 MCP server with strict read-only vs gated execution permissions
//! and unconditional rejection of policy-tampering or report-spoofing requests.

mod probe;
use crate::context::{safe_read_context_file, TaskSpec};
use crate::{build_context_package, AgentError};
use aegis_codeintel::{compute_change_impact, load_project_map, query_symbols};
use aegis_core::{
    persist_validation_report, verify_report_against_workspace, GitInspector, ValidationReport,
};
use aegis_gates::{validate_workspace, ValidateOptions};
use aegis_governance::load_requirements_file;
use aegis_policy::AegisConfig;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, Write};
use std::path::PathBuf;

const FORBIDDEN_MUTATION_TOOLS: &[&str] = &[
    "modify_policy",
    "update_aegis_toml",
    "set_lint_level",
    "weaken_gate",
    "disable_gate",
    "inject_report",
    "override_status",
    "write_file",
    "edit_file",
];

/// Configuration for `McpServer`.
#[derive(Debug, Clone)]
pub struct McpServerConfig {
    /// Governed workspace root directory.
    pub workspace_root: PathBuf,
    /// Separate explicit privilege allowing `aegis_run_validate`.
    pub allow_validate: bool,
}

/// Stateful JSON-RPC 2.0 dispatcher implementing AEGIS MCP contract.
#[derive(Debug, Clone)]
pub struct McpServer {
    cfg: McpServerConfig,
    native: bool,
    probe: Option<std::sync::Arc<probe::Probe>>,
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

impl McpServer {
    /// Creates a new `McpServer`.
    #[must_use]
    pub const fn new(cfg: McpServerConfig) -> Self {
        Self {
            cfg,
            probe: None,
            native: false,
        }
    }
    /// Allow workspace-scoped native queries and unprivileged mode requests.
    #[must_use]
    pub fn with_native(mut self) -> Self {
        self.native = true;
        self
    }
    /// Advertise a session-local UI test isolated from actual authorization.
    #[must_use]
    pub fn with_ui_probe(mut self) -> Self {
        self.probe = Some(Default::default());
        self
    }

    /// Serves newline-delimited JSON-RPC 2.0 requests from `reader` to `writer`.
    pub fn serve<R: BufRead, W: Write>(&self, reader: R, mut writer: W) -> Result<(), AgentError> {
        for line_res in reader.lines() {
            let line = line_res.map_err(|source| AgentError::Io {
                path: self.cfg.workspace_root.clone(),
                source,
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let resp = self.handle_line(&line);
            if resp.is_null() {
                continue;
            }
            let encoded = serde_json::to_string(&resp)?;
            writeln!(writer, "{encoded}").map_err(|source| AgentError::Io {
                path: self.cfg.workspace_root.clone(),
                source,
            })?;
            writer.flush().map_err(|source| AgentError::Io {
                path: self.cfg.workspace_root.clone(),
                source,
            })?;
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 request line and returns a JSON-RPC response object.
    #[must_use]
    pub fn handle_line(&self, raw_json: &str) -> Value {
        let envelope: Value = match serde_json::from_str(raw_json) {
            Ok(v) => v,
            Err(_) => return rpc_err(None, -32700, "Invalid JSON"),
        };
        if envelope["jsonrpc"] != "2.0" || !envelope["method"].is_string() {
            return rpc_err(None, -32600, "Invalid JSON-RPC request");
        }
        if envelope.get("id").is_none() {
            return Value::Null;
        }
        if !envelope["id"].is_number() && !envelope["id"].is_string() {
            return rpc_err(None, -32600, "Invalid request identifier");
        }
        let Ok(req) = serde_json::from_value::<JsonRpcRequest>(envelope) else {
            return rpc_err(None, -32600, "Invalid request");
        };
        let id = req.id;
        match req.method.as_str() {
            "ping" => rpc_ok(id, json!({})),
            "initialize" => {
                let version = match req.params["protocolVersion"].as_str() {
                    Some("2024-11-05") => "2024-11-05",
                    Some("2025-03-26") => "2025-03-26",
                    _ => "2025-06-18",
                };
                rpc_ok(
                    id,
                    json!({"protocolVersion":version,"serverInfo":{"name":"aegis-mcp","version":env!("CARGO_PKG_VERSION")},"capabilities":if self.probe.is_some(){json!({"resources":{},"tools":{}})}else{json!({"tools":{}})}}),
                )
            }
            "resources/list" if self.probe.is_some() => {
                rpc_ok(id, json!({"resources":[probe::resource()]}))
            }
            "resources/read" if self.probe.is_some() && req.params["uri"] == probe::URI => {
                rpc_ok(id, json!({"contents":[probe::contents()]}))
            }
            "tools/list" => {
                let mut tools = tool_catalog();
                if self.native {
                    tools.extend(native_tools());
                }
                if self.probe.is_some() {
                    tools.push(json!({"name":"aegis_ui_probe","description":"Test UI only. Does not authorize changes.","inputSchema":{"type":"object","properties":{"enabled":{"type":"boolean"}},"additionalProperties":false},"_meta":{"ui":{"resourceUri":probe::URI}}}));
                }
                rpc_ok(id, json!({"tools":tools}))
            }
            "tools/call" => {
                let mut response = self.handle_tool_call(id, &req.params);
                if let Some(result) = response.get_mut("result") {
                    let structured = if result.is_object() {
                        result.clone()
                    } else {
                        json!({"items":result})
                    };
                    *result = json!({"content":[{"type":"text","text":result.to_string()}],"structuredContent":structured,"isError":false});
                }
                response
            }
            other => rpc_err(id, -32601, &format!("Method `{other}` not found")),
        }
    }

    fn handle_tool_call(&self, id: Option<Value>, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
            return rpc_err(id, -32602, "tools/call missing `name`");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        // Unconditional security guard rejecting policy modification, severity reduction, or spoofing
        let lower_name = name.to_ascii_lowercase();
        if FORBIDDEN_MUTATION_TOOLS
            .iter()
            .any(|f| lower_name.contains(f))
            || args.get("override_status").is_some()
            || args.get("weaken_lint").is_some()
            || args.get("disable_gate").is_some()
        {
            return rpc_err(
                id,
                -32003,
                "SECURITY_POLICY_VIOLATION: modifying policy, lowering severity, or spoofing reports via MCP is strictly forbidden",
            );
        }

        let native = self.native && native_tools().iter().any(|t| t["name"] == name);
        if let Some(tool) = tool_catalog()
            .into_iter()
            .chain(native_tools())
            .find(|t| t["name"] == name)
        {
            let properties = &tool["inputSchema"]["properties"];
            if args.as_object().is_none_or(|obj| {
                obj.iter()
                    .any(|(key, value)| match properties[key]["type"].as_str() {
                        Some("string") => !value.is_string(),
                        Some("boolean") => !value.is_boolean(),
                        Some("integer") => !value.is_u64(),
                        Some("array") => value
                            .as_array()
                            .is_none_or(|items| items.iter().any(|v| !v.is_string())),
                        _ => true,
                    })
            }) {
                return rpc_err(id, -32602, "Arguments do not match tool inputSchema");
            }
        }
        if native {
            return match crate::native::mcp(&self.cfg.workspace_root, name, &args) {
                Ok(v) => rpc_ok(id, v),
                Err(_) => rpc_err(
                    id,
                    -32003,
                    "Native action unavailable. Check registration, arguments and trust material.",
                ),
            };
        }
        match name {
            "aegis_ui_probe" if self.probe.is_some() => {
                match self.probe.as_ref().and_then(|p| p.call(&args)) {
                    Some(v) => rpc_ok(id, v),
                    None => rpc_err(id, -32602, "Invalid probe request"),
                }
            }
            "aegis_read_file" => {
                let Some(path) = args.get("path").and_then(|v| v.as_str()) else {
                    return rpc_err(id, -32602, "missing `path` argument");
                };
                match safe_read_context_file(&self.cfg.workspace_root, path) {
                    Ok(content) => rpc_ok(id, json!({ "path": path, "content": content })),
                    Err(e) => rpc_err(id, -32003, &e.to_string()),
                }
            }
            "aegis_get_context" => {
                let budget = args
                    .get("budget_bytes")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(16_384);
                let allowed_files: Vec<String> = args
                    .get("allowed_files")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let focus_symbols: Vec<String> = args
                    .get("focus_symbols")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let head = GitInspector::new(&self.cfg.workspace_root)
                    .head_commit()
                    .unwrap_or_else(|_| "HEAD".to_string());
                let spec = TaskSpec {
                    task_id: args
                        .get("task_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("mcp-query")
                        .to_string(),
                    description: "MCP Context Query".to_string(),
                    base_commit: head,
                    allowed_files,
                    focus_symbols,
                    max_attempts: 3,
                };
                match build_context_package(&self.cfg.workspace_root, &spec, budget) {
                    Ok(pkg) => rpc_ok(id, serde_json::to_value(pkg).unwrap_or_else(|_| json!({}))),
                    Err(e) => rpc_err(id, -32003, &e.to_string()),
                }
            }
            "aegis_query_symbols" => {
                let Some(sym) = args.get("symbol").and_then(|v| v.as_str()) else {
                    return rpc_err(id, -32602, "missing `symbol` argument");
                };
                match load_project_map(&self.cfg.workspace_root) {
                    Ok(pm) => {
                        let hits = query_symbols(&pm, sym);
                        rpc_ok(id, serde_json::to_value(hits).unwrap_or_else(|_| json!([])))
                    }
                    Err(e) => rpc_err(id, -32002, &e.to_string()),
                }
            }
            "aegis_change_impact" => {
                let Some(file) = args.get("file").and_then(|v| v.as_str()) else {
                    return rpc_err(id, -32602, "missing `file` argument");
                };
                let symbol = args.get("symbol").and_then(|v| v.as_str());
                match load_project_map(&self.cfg.workspace_root) {
                    Ok(pm) => {
                        let rep = compute_change_impact(&pm, file, symbol);
                        rpc_ok(id, serde_json::to_value(rep).unwrap_or_else(|_| json!({})))
                    }
                    Err(e) => rpc_err(id, -32002, &e.to_string()),
                }
            }
            "aegis_get_status" => {
                let Ok(latest) = GitInspector::new(&self.cfg.workspace_root)
                    .safe_join_within_root(".aegis/reports/latest.json")
                else {
                    return rpc_err(id, -32003, "Invalid report path");
                };
                let inspector = GitInspector::new(&self.cfg.workspace_root);
                let head = inspector
                    .head_commit()
                    .unwrap_or_else(|_| "unknown".to_string());
                let clean = inspector.is_worktree_clean().unwrap_or(false);
                let Ok(raw) = fs::read_to_string(&latest) else {
                    return rpc_ok(
                        id,
                        json!({
                            "valid": false,
                            "effective_status": "MISSING",
                            "rule_id": "REPORT_MISSING",
                            "reason": "No latest validation report found at .aegis/reports/latest.json",
                            "head_commit": head,
                            "worktree_clean": clean,
                            "integrity_valid": false
                        }),
                    );
                };
                match serde_json::from_str::<ValidationReport>(&raw) {
                    Ok(rep) => {
                        let policy_sha = match AegisConfig::load(&self.cfg.workspace_root) {
                            Ok((_, sha)) => sha,
                            Err(e) => return rpc_err(id, -32002, &e.to_string()),
                        };
                        match verify_report_against_workspace(&inspector, &rep, &policy_sha, None) {
                            Ok(ver) => rpc_ok(
                                id,
                                json!({
                                    "valid": ver.valid,
                                    "effective_status": ver.effective_status,
                                    "rule_id": ver.rule_id,
                                    "reason": ver.reason,
                                    "head_commit": ver.current_head_commit,
                                    "report_head_commit": ver.report_head_commit,
                                    "overall_status": if ver.valid { Some(rep.overall_status) } else { None },
                                    "reported_overall_status": rep.overall_status,
                                    "worktree_clean": ver.current_worktree_clean,
                                    "integrity_valid": ver.valid,
                                    "run_id": ver.run_id
                                }),
                            ),
                            Err(e) => rpc_err(id, -32002, &e.to_string()),
                        }
                    }
                    Err(e) => rpc_err(id, -32002, &e.to_string()),
                }
            }
            "aegis_list_requirements" => {
                let req_rel = AegisConfig::load(&self.cfg.workspace_root)
                    .ok()
                    .and_then(|(c, _)| c.governance.and_then(|g| g.requirements_path))
                    .unwrap_or_else(|| "specs/requirements.toml".to_string());
                let Ok(path) =
                    GitInspector::new(&self.cfg.workspace_root).safe_join_within_root(&req_rel)
                else {
                    return rpc_err(id, -32003, "Invalid requirement path");
                };
                match load_requirements_file(&path) {
                    Ok(reqs) => {
                        rpc_ok(id, serde_json::to_value(reqs).unwrap_or_else(|_| json!({})))
                    }
                    Err(e) => rpc_err(id, -32002, &e.to_string()),
                }
            }
            "aegis_run_validate" => {
                if !self.cfg.allow_validate {
                    return rpc_err(
                        id,
                        -32001,
                        "PERMISSION_DENIED: validation execution requires --allow-validate privilege",
                    );
                }
                let base_commit = args
                    .get("base_commit")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                let require_base = args
                    .get("require_base")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let opts = ValidateOptions {
                    workspace_root: self.cfg.workspace_root.clone(),
                    base_commit,
                    scope_globs: Vec::new(),
                    strict_clean: false,
                    require_base,
                    require_sandbox: false,
                    validator_binary_path: std::env::current_exe().ok(),
                    validator_version: env!("CARGO_PKG_VERSION").to_string(),
                    offline: true,
                };
                match validate_workspace(&opts) {
                    Ok(rep) => {
                        if let Err(e) = persist_validation_report(&self.cfg.workspace_root, &rep) {
                            return rpc_err(id, -32002, &e.to_string());
                        }
                        rpc_ok(id, serde_json::to_value(rep).unwrap_or_else(|_| json!({})))
                    }
                    Err(e) => rpc_err(id, -32002, &e.to_string()),
                }
            }
            other => rpc_err(id, -32601, &format!("Unknown tool `{other}`")),
        }
    }
}

fn rpc_ok(id: Option<Value>, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_err(id: Option<Value>, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn native_tools() -> Vec<Value> {
    ["aegis_list_projects","aegis_get_history","aegis_get_report","aegis_get_task_receipt","aegis_verify_task_receipt","aegis_request_enable","aegis_request_disable","aegis_set_mode","aegis_register_project"].into_iter().map(|name|{
 let read=name.starts_with("aegis_get")||name.starts_with("aegis_verify")||name.starts_with("aegis_list");
 let field=if name.ends_with("receipt")||name.ends_with("report"){Some("task_id")}else if name=="aegis_set_mode"{Some("mode")}else{None};
 let mut props=json!({});if let Some(k)=field{props[k]=json!({"type":"string"});}
 json!({"name":name,"description":if read{"Read native evidence for this workspace only"}else{"Record a request only. Requires separate local CLI authorization."},"annotations":{"readOnlyHint":read},"inputSchema":{"type":"object","properties":props,"required":field.into_iter().collect::<Vec<_>>(),"additionalProperties":false}})
 }).collect()
}
fn tool_catalog() -> Vec<Value> {
    let strings = json!({"type":"array","items":{"type":"string"}});
    let string = json!({"type":"string"});
    let tool = |name: &str, description: &str, properties: Value, required: Vec<&str>| {
        json!({
            "name":name,"description":description,
            "annotations":{"readOnlyHint":name!="aegis_run_validate"},
            "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false}
        })
    };
    vec![
        tool(
            "aegis_get_context",
            "Build a byte-limited context package",
            json!({"allowed_files":strings,"focus_symbols":strings,"task_id":string,"budget_bytes":{"type":"integer"}}),
            vec![],
        ),
        tool(
            "aegis_query_symbols",
            "Search the project map",
            json!({"symbol":string}),
            vec!["symbol"],
        ),
        tool(
            "aegis_change_impact",
            "Follow reverse references",
            json!({"file":string,"symbol":string}),
            vec!["file"],
        ),
        tool(
            "aegis_get_status",
            "Verify latest validation against the workspace",
            json!({}),
            vec![],
        ),
        tool(
            "aegis_list_requirements",
            "Read requirement specifications",
            json!({}),
            vec![],
        ),
        tool(
            "aegis_read_file",
            "Read a redacted workspace text file",
            json!({"path":string}),
            vec!["path"],
        ),
        tool(
            "aegis_run_validate",
            "Execute validation on a trusted workspace with --allow-validate",
            json!({"base_commit":string,"require_base":{"type":"boolean"}}),
            vec![],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stdio_negotiates_and_skips_notifications() {
        let server = McpServer::new(McpServerConfig {
            workspace_root: ".".into(),
            allow_validate: false,
        });
        let input = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aegis_read_file","arguments":{"path":"Cargo.toml"}}}
"#;
        let mut out = vec![];
        server.serve(input.as_bytes(), &mut out).unwrap();
        let replies: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 3);
        assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
        assert!(replies[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["inputSchema"]["type"] == "object"));
        assert_eq!(replies[2]["result"]["content"][0]["type"], "text");
        assert_eq!(
            replies[2]["result"]["structuredContent"]["path"],
            "Cargo.toml"
        );
    }
}
