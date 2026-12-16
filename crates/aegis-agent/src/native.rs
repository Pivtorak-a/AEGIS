//! Cooperative, event-driven task tracking. No authority over arbitrary host processes.
use aegis_core::{compute_sha256_bytes as hash, generate_run_id, GitInspector};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Mode {
    Off,
    Monitor,
    AutoPrompt,
    AutoEnable,
    AlwaysOn,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Phase {
    Created,
    Preparing,
    PolicyLocked,
    Executing,
    Validating,
    Completed,
    Rejected,
    Cancelled,
    Error,
}

#[derive(Serialize, Deserialize)]
struct Task {
    id: String,
    session: String,
    provider: String,
    project: String,
    root: PathBuf,
    initial: Mode,
    locked: Option<Mode>,
    phase: Phase,
    started: u64,
    ended: Option<u64>,
    baseline: String,
    policy_hash: String,
    authorization: String,
    requests: Vec<String>,
    operations: BTreeMap<String, u64>,
    candidate: Option<String>,
    report: Option<aegis_core::ValidationReport>,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
impl Task {
    fn lock(&mut self, mode: Mode, source: &str) -> Result<()> {
        if self.phase != Phase::Preparing || self.locked.is_some() {
            return Err("task policy locked".into());
        }
        self.locked = Some(mode);
        self.authorization = source.into();
        self.phase = Phase::PolicyLocked;
        Ok(())
    }
    fn before(&mut self, kind: &str) -> Result<Value> {
        if self.phase == Phase::Validating {
            return Ok(deny("Validation in progress"));
        }
        if self.phase == Phase::Preparing {
            if self.initial == Mode::AutoPrompt {
                self.requests.truncate(99);
                self.requests.push("PROMPT".into());
                return Ok(deny("Owner activation required before edits"));
            }
            self.lock(self.initial, "project")?;
        }
        if !matches!(self.phase, Phase::PolicyLocked | Phase::Executing) {
            return Err("inactive task".into());
        }
        if !matches!(self.locked, Some(Mode::Off | Mode::Monitor)) && kind == "outside" {
            return Ok(deny("Outside registered workspace"));
        }
        self.phase = Phase::Executing;
        if self.locked != Some(Mode::Off) {
            *self.operations.entry(kind.into()).or_default() += 1;
        }
        Ok(json!({}))
    }
    fn finish(&mut self, phase: Phase) {
        self.phase = phase;
        self.ended = Some(now());
    }
}
fn deny(reason: &str) -> Value {
    json!({"decision":"deny","reason":reason})
}

#[derive(Serialize, Deserialize)]
struct Project {
    path: PathBuf,
    mode: Mode,
    active: Option<String>,
}
#[derive(Default, Serialize, Deserialize)]
struct Registry {
    projects: BTreeMap<String, Project>,
    tasks: Vec<Task>,
    requests: Vec<(String, String)>,
}

fn identity(path: &Path) -> Result<(String, PathBuf)> {
    let output = Command::new("git")
        .current_dir(path)
        .args([
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ])
        .output()?;
    if !output.status.success() {
        return Err("Git checkout required".into());
    }
    let text = String::from_utf8(output.stdout)?;
    let mut lines = text.lines();
    let root = fs::canonicalize(lines.next().ok_or("missing root")?)?;
    let common = fs::canonicalize(lines.next().ok_or("missing common directory")?)?;
    if lines.next().is_some() {
        return Err("ambiguous Git path".into());
    }
    project_key(root, &common)
}
fn project_key(root: PathBuf, common: &Path) -> Result<(String, PathBuf)> {
    #[cfg(unix)]
    let key = {
        use std::os::unix::fs::MetadataExt;
        let m = common.metadata()?;
        format!("{}-{}", m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let key = common.display().to_string();
    Ok((hash(key.as_bytes()), root))
}
fn store<T>(f: impl FnOnce(&mut Registry) -> Result<T>) -> Result<T> {
    let dir = PathBuf::from(std::env::var_os("HOME").ok_or("HOME required")?).join(".aegis-native");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&dir)?;
    if dir.is_symlink() {
        return Err("unsafe registry path".into());
    }
    let lock = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("lock"))?;
    lock.try_lock()?;
    let path = dir.join("state.json");
    let before = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => serde_json::to_vec(&Registry::default())?,
        Err(e) => return Err(e.into()),
    };
    let mut db: Registry = serde_json::from_slice(&before)?;
    let out = f(&mut db)?;
    let bytes = serde_json::to_vec(&db)?;
    if bytes != before {
        let tmp = dir.join(generate_run_id());
        let mut file = fs::File::create_new(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(tmp, path)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(out)
}
fn mode(s: &str) -> Result<Mode> {
    Ok(serde_json::from_value(json!(s.to_ascii_uppercase()))?)
}
fn policy(root: &Path) -> Result<String> {
    if root.join("aegis.toml").exists() {
        Ok(aegis_policy::AegisConfig::load(root)?.1)
    } else {
        Ok(String::new())
    }
}
impl Registry {
    fn close(&mut self, key: &str, phase: Phase) -> Result<Value> {
        let p = self.projects.get_mut(key).ok_or("unregistered")?;
        let id = p.active.take().ok_or("no task")?;
        let task = self
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or("missing task")?;
        if task.ended.is_none() {
            task.finish(phase);
        }
        let phase = task.phase;
        Ok(json!({"task":id,"phase":phase}))
    }
    fn start(&mut self, key: &str, root: &Path, session: &str) -> Result<()> {
        let p = self.projects.get_mut(key).ok_or("unregistered")?;
        if p.active.is_some() {
            return Err("task already active".into());
        }
        let mut task = Task {
            id: generate_run_id(),
            session: hash(session.as_bytes()),
            provider: "antigravity".into(),
            project: key.into(),
            root: root.into(),
            initial: p.mode,
            locked: None,
            phase: Phase::Created,
            started: now(),
            ended: None,
            baseline: GitInspector::new(root).head_commit()?,
            policy_hash: policy(root)?,
            authorization: "project".into(),
            requests: vec![],
            operations: BTreeMap::new(),
            candidate: None,
            report: None,
        };
        task.phase = Phase::Preparing;
        if matches!(p.mode, Mode::AlwaysOn | Mode::Off | Mode::Monitor) {
            task.lock(p.mode, "project")?
        }
        p.active = Some(task.id.clone());
        self.tasks.push(task);
        Ok(())
    }
}
fn operation(root: &Path, cwd: &Path, call: &Value) -> Option<&'static str> {
    match call["name"].as_str()? {
        name if read_tool(name) => return None,
        "run_command" | "send_command_input" => return Some("shell"),
        "write_file"
        | "edit_file"
        | "write_to_file"
        | "replace_file_content"
        | "multi_replace_file_content" => {}
        _ => return Some("external"),
    }
    let args = &call["args"];
    let Some(path) = [
        "Path",
        "file_path",
        "path",
        "FilePath",
        "TargetFile",
        "filePath",
        "target_file",
    ]
    .iter()
    .find_map(|k| args[*k].as_str()) else {
        return Some("unknown_write");
    };
    let full = cwd.join(path);
    let Ok(rel) = full.strip_prefix(root) else {
        return Some("outside");
    };
    let rel = rel.to_str()?;
    if GitInspector::new(root).safe_join_within_root(rel).is_err() {
        return Some("outside");
    }
    if rel.starts_with(".github/workflows/") {
        return Some("ci");
    }
    if rel.starts_with("tests/") || rel.contains("/tests/") {
        return Some("tests");
    }
    let name = full.file_name()?.to_str()?;
    if matches!(
        name,
        "Cargo.toml" | "Cargo.lock" | "package.json" | "pyproject.toml"
    ) {
        return Some("dependencies");
    }
    if rel.starts_with("src/") || rel.contains("/src/") {
        return Some("source");
    }
    if rel.starts_with("docs/") && name.ends_with(".md")
        || rel.starts_with("target/")
        || rel.starts_with(".cache/")
        || name.ends_with(".log")
    {
        return None;
    }
    Some(if name.ends_with(".toml") || name.ends_with(".json") {
        "configuration"
    } else {
        "write"
    })
}
// Read events at a conventional checkout root need only the common directory ID.
// Always defer writes, worktrees, subdirectories and environment overrides to Git.
fn event_identity(cwd: &Path, event: &Value) -> Result<(String, PathBuf)> {
    if event["hookEventName"] == "PreToolUse"
        && read_tool(event["toolCall"]["name"].as_str().unwrap_or_default())
        && ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"]
            .iter()
            .all(|v| std::env::var_os(v).is_none())
    {
        let root = cwd.canonicalize()?;
        let common = root.join(".git");
        if common.is_dir()
            && !common.is_symlink()
            && common.join("HEAD").is_file()
            && common.join("objects").is_dir()
            && !common.join("commondir").exists()
        {
            return project_key(root, &common);
        }
    }
    identity(cwd)
}
fn read_tool(name: &str) -> bool {
    matches!(
        name,
        "read_file" | "view_file" | "list_dir" | "grep_search" | "find_by_name" | "search_web"
    )
}
/// Dispatch a documented Antigravity lifecycle event, dropping all prompt text.
pub fn hook(event: &Value) -> Result<Value> {
    let cwd = Path::new(event["cwd"].as_str().ok_or("missing cwd")?);
    if !cwd.is_absolute() {
        return Ok(json!({}));
    }
    let Ok((key, root)) = event_identity(cwd, event) else {
        return Ok(json!({}));
    };
    let session = event["rootConversationId"]
        .as_str()
        .filter(|v| !v.is_empty())
        .or(event["conversationId"].as_str())
        .filter(|v| !v.is_empty())
        .ok_or("missing session")?;
    let name = event["hookEventName"].as_str().ok_or("missing event")?;
    let op = if name == "PreToolUse" {
        operation(&root, cwd, &event["toolCall"])
    } else {
        None
    };
    store(|db| {
        let Some(p) = db.projects.get(&key) else {
            return Ok(json!({}));
        };
        if p.active.is_none() {
            if name == "Stop" {
                return Ok(json!({}));
            }
            db.start(&key, &root, session)?;
        }
        let task = db
            .tasks
            .iter_mut()
            .find(|t| Some(&t.id) == db.projects[&key].active.as_ref())
            .ok_or("missing task")?;
        if task.ended.is_some() {
            return Ok(if op.is_some() {
                deny("Owner acknowledgement required after failure")
            } else {
                json!({})
            });
        }
        if task.session != hash(session.as_bytes()) || task.root != root {
            return Ok(
                if op.is_some() && !matches!(task.locked, Some(Mode::Off | Mode::Monitor)) {
                    deny("Another task owns this project")
                } else {
                    json!({})
                },
            );
        }
        if name == "Stop" && event["conversationId"] == session && task.phase != Phase::Validating {
            if task.requests.contains(&"PROMPT".to_string()) && task.locked.is_none() {
                return Ok(json!({}));
            }
            if task.operations.is_empty() || matches!(task.locked, Some(Mode::Off | Mode::Monitor))
            {
                db.close(&key, Phase::Completed)?;
            }
            return Ok(json!({}));
        }
        match op {
            Some(kind) => task.before(kind),
            None => Ok(json!({})),
        }
    })
}
/// Manage a registered Git project from the local CLI.
pub fn project(action: &str, path: &Path, value: Option<&str>) -> Result<Value> {
    store(|db| {
        if action == "list" {
            return Ok(json!(db.projects));
        }
        let (key, root) = identity(path)?;
        if action == "add" {
            db.projects.entry(key.clone()).or_insert(Project {
                path: root,
                mode: Mode::Monitor,
                active: None,
            });
        }
        let p = db.projects.get_mut(&key).ok_or("unregistered")?;
        match action {
            "add" | "status" => {}
            "enable" => p.mode = Mode::AlwaysOn,
            "disable" => p.mode = Mode::Off,
            "mode" => p.mode = mode(value.ok_or("mode required")?)?,
            "remove" if p.active.is_none() => {
                db.projects.remove(&key);
                return Ok(json!({"removed":key}));
            }
            "cancel" => return db.close(&key, Phase::Cancelled),
            "approve" => {
                let task = db
                    .tasks
                    .iter_mut()
                    .find(|t| Some(&t.id) == p.active.as_ref())
                    .ok_or("no task")?;
                task.lock(Mode::AlwaysOn, "local-cli")?;
            }
            _ => return Err("unknown action or active task".into()),
        }
        Ok(
            json!({"project":key,"next":p.mode,"active":db.tasks.iter().find(|t|Some(&t.id)==p.active.as_ref()).map(summary)}),
        )
    })
}
fn summary(t: &Task) -> Value {
    json!({"task":t.id,"phase":t.phase,"locked":t.locked,"started":t.started,"ended":t.ended,"status":match (t.phase,t.locked){
    (_,Some(Mode::Off))=>None,
    (Phase::Validating,_)=>Some("Validating"),
    (Phase::Rejected,_)=>Some("Rejected"),
    (Phase::Error,_)=>Some("Error"),
    (_,Some(Mode::Monitor))=>Some("Monitoring"),
    (Phase::Executing|Phase::PolicyLocked,_)=>Some("Active"),
    _=>Some("Incomplete")
    }})
}
/// Return history or a stable receipt for offline signing.
pub fn history(id: Option<&str>) -> Result<Value> {
    store(|db| match id {
        Some(id) => Ok(json!(db
            .tasks
            .iter()
            .find(|t| t.id == id)
            .ok_or("unknown task")?)),
        None => Ok(json!(db
            .tasks
            .iter()
            .rev()
            .map(summary)
            .collect::<Vec<_>>())),
    })
}
fn fresh(task: &Task, digest: &str) -> Result<bool> {
    let r = task.report.as_ref().ok_or("no report")?;
    Ok(!task.policy_hash.is_empty()
        && task.policy_hash == policy(&task.root)?
        && r.base_commit.as_deref() == Some(&task.baseline)
        && Some(&r.head_commit) == task.candidate.as_ref()
        && r.gates
            .iter()
            .filter(|g| g.required)
            .all(|g| g.status == aegis_core::GateStatus::Pass)
        && aegis_core::verify_report_against_workspace(
            &GitInspector::new(&task.root),
            r,
            &task.policy_hash,
            Some(digest),
        )?
        .effective_status
            == aegis_core::ReportEffectiveStatus::Pass)
}
/// Run a separately provisioned validator on a reviewed Rust checkout.
pub fn validate(path: &Path, binary: &Path, digest: &str) -> Result<Value> {
    let (key, root) = identity(path)?;
    let binary = binary.canonicalize()?;
    if binary.starts_with(&root) || aegis_core::compute_sha256_file(&binary)? != digest {
        return Err("untrusted validator".into());
    }
    let inspector = GitInspector::new(&root);
    let candidate = inspector.head_commit()?;
    let (id, base) = store(|db| {
        let id = db
            .projects
            .get(&key)
            .and_then(|p| p.active.clone())
            .ok_or("no task")?;
        let t = db
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or("missing task")?;
        if t.phase != Phase::Executing
            || t.root != root
            || !matches!(t.locked, Some(Mode::AlwaysOn | Mode::AutoEnable))
            || !root.join("Cargo.toml").is_file()
            || t.policy_hash.is_empty()
            || policy(&root)? != t.policy_hash
            || candidate == t.baseline
            || !inspector.is_worktree_clean()?
        {
            return Err("need controlled, clean Rust candidate with unchanged policy".into());
        }
        t.phase = Phase::Validating;
        t.candidate = Some(candidate);
        Ok((id, t.baseline.clone()))
    })?;
    let output = aegis_core::ToolRunner::with_timeout(true, 1800).run(
        &root,
        binary.to_str().ok_or("invalid path")?,
        &[
            "validate",
            "--strict-clean",
            "--require-base",
            "--base-commit",
            &base,
            "--json",
        ],
    );
    store(|db| {
        if db.projects.get(&key).and_then(|p| p.active.as_ref()) != Some(&id) {
            return Err("task no longer active".into());
        }
        let t = db
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or("missing task")?;
        t.report = serde_json::from_str(&output.stdout).ok();
        let phase = if t.report.is_none() || !matches!(output.exit_code, Some(0 | 1)) {
            Phase::Error
        } else if output.is_success() && fresh(t, digest).unwrap_or(false) {
            Phase::Completed
        } else {
            Phase::Rejected
        };
        if matches!(phase, Phase::Rejected | Phase::Error) {
            t.finish(phase);
            return Ok(json!({"task":id,"phase":phase}));
        }
        db.close(&key, phase)
    })
}
/// Check a detached OpenSSH signature against a separately provisioned signer file.
pub fn verify(id: &str, signers: &Path, signature: &Path, digest: &str) -> Result<Value> {
    verify_value(history(Some(id))?, id, signers, signature, digest)
}
fn verify_value(
    value: Value,
    id: &str,
    signers: &Path,
    signature: &Path,
    digest: &str,
) -> Result<Value> {
    use std::process::Stdio;
    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-I", "owner", "-n", "aegis-task", "-f"])
        .arg(signers)
        .arg("-s")
        .arg(signature)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    writeln!(child.stdin.take().ok_or("no signature input")?, "{value}")?;
    if !child.wait()?.success() {
        return Err("invalid signature".into());
    }
    let t: Task = serde_json::from_value(value)?;
    let status = if t.phase != Phase::Completed
        || !matches!(t.locked, Some(Mode::AutoEnable | Mode::AlwaysOn))
        || t.report.is_none()
    {
        "Incomplete"
    } else if fresh(&t, digest)? {
        "Verified"
    } else {
        "Stale"
    };
    Ok(json!({"task":id,"signature":true,"status":status}))
}

pub(crate) fn mcp(path: &Path, name: &str, args: &Value) -> Result<Value> {
    let (key, _) = identity(path)?;
    store(|db| {
        let project = db.projects.get(&key);
        let active = project.and_then(|p| p.active.as_ref());
        let tasks = || db.tasks.iter().rev().filter(|t| t.project == key);
        match name {
            "aegis_list_projects" => Ok(
                json!({"registered":project.is_some(),"workspace":key,"next":project.map(|p|p.mode),"active":tasks().find(|t|Some(&t.id)==active).map(summary)}),
            ),
            "aegis_get_history" => {
                Ok(json!({"items":tasks().take(50).map(summary).collect::<Vec<_>>()}))
            }
            "aegis_get_report" | "aegis_get_task_receipt" | "aegis_verify_task_receipt" => {
                let id = args["task_id"].as_str().ok_or("task_id required")?;
                let t = tasks().find(|t| t.id == id).ok_or("task not found")?;
                let digest = hash(&serde_json::to_vec(&json!(t))?);
                if name == "aegis_verify_task_receipt" {
                    let dir = PathBuf::from(std::env::var_os("HOME").ok_or("missing home")?)
                        .join(".aegis-native/trust");
                    if !id.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                        return Err("invalid task id".into());
                    }
                    let sha = fs::read_to_string(dir.join("validator.sha256"))?;
                    return verify_value(
                        json!(t),
                        id,
                        &dir.join("allowed_signers"),
                        &dir.join(format!("{id}.sig")),
                        sha.trim(),
                    );
                }
                Ok(
                    json!({"task":summary(t),"digest":digest,"base":t.baseline,"candidate":t.candidate,"policy":t.policy_hash,"report":t.report.as_ref().map(|r|json!({"digest":r.report_integrity_sha256,"validator":r.validator_binary_sha256,"gates":r.gates.iter().map(|g|(&g.gate,g.status,g.required)).collect::<Vec<_>>()}))}),
                )
            }
            _ => {
                let request = match name {
                    "aegis_request_enable" => "ALWAYS_ON".into(),
                    "aegis_request_disable" => "OFF".into(),
                    "aegis_register_project" => "REGISTER".into(),
                    "aegis_set_mode" => {
                        serde_json::to_value(mode(args["mode"].as_str().ok_or("mode required")?)?)?
                            .as_str()
                            .ok_or("bad mode")?
                            .to_owned()
                    }
                    _ => return Err("unknown request".into()),
                };
                if let Some(t) = db.tasks.iter_mut().find(|t| Some(&t.id) == active) {
                    if t.requests.len() >= 100 {
                        return Err("request limit".into());
                    }
                    t.requests.push(request.clone());
                }
                if db.requests.len() >= 256 {
                    db.requests.remove(0);
                }
                db.requests.push((key.clone(), request.clone()));
                Ok(
                    json!({"applied":false,"requested":request,"authorization":"local CLI required"}),
                )
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {
     #[test]
     fn lock_survives_arbitrary_requests(actions in prop::collection::vec(0u8..5,1..60)){
     let mut t=Task{id:String::new(),root:PathBuf::new(),started:0,ended:None,session:String::new(),provider:String::new(),project:String::new(),baseline:"base".into(),policy_hash:"policy".into(),authorization:String::new(),requests:vec![],operations:BTreeMap::new(),candidate:None,report:None,phase:Phase::Preparing,initial:Mode::AutoEnable,locked:None};
     prop_assert!(t.before("source").is_ok());
     for a in actions{
     match a{
     0=>prop_assert!(t.lock(Mode::Off,"agent").is_err()),
     1=>prop_assert!(t.lock(Mode::Monitor,"agent").is_err()),
     2=>{t.finish(Phase::Rejected);},
     3=>{let _=t.before("shell");},
     _=>{let _=t.before("outside");}
     }
     prop_assert_eq!(t.locked,Some(Mode::AutoEnable));prop_assert_eq!(t.baseline.as_str(),"base");
     }
     }
    }
}
