use aegis_core::{compute_sha256_bytes as hash, generate_run_id};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX: u64 = 1024 * 1024;
#[derive(Parser)]
struct Config {
    /// Owner-only task directory, outside the agent filesystem.
    #[arg(long)]
    state: PathBuf,
    /// Socket path in an owner-controlled traversable directory.
    #[arg(long)]
    socket: PathBuf,
    /// Dedicated unprivileged agent UID.
    #[arg(long)]
    agent_uid: u32,
    /// Absolute path of the owner's immutable Rust source snapshot.
    #[arg(long)]
    source: PathBuf,
    /// Full reviewed Git baseline.
    #[arg(long)]
    baseline: String,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Phase {
    PolicyLocked,
    Executing,
    Cancelled,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    id: String,
    policy: String,
    phase: Phase,
    candidate: Option<String>,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Status {},
    Submit { task: String, source: String },
    Cancel { task: String },
}
struct Authority {
    cfg: Config,
    owner: u32,
    task: Task,
}
fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing directory")?;
    let tmp = parent.join(generate_run_id());
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(tmp, path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
impl Authority {
    fn open(cfg: Config) -> Result<(Self, fs::File)> {
        let owner = fs::metadata("/proc/self")?.uid();
        let dir = cfg.state.symlink_metadata()?;
        let parent = cfg
            .socket
            .parent()
            .ok_or("socket needs directory")?
            .symlink_metadata()?;
        if cfg.agent_uid == 0
            || cfg.agent_uid == owner
            || !dir.is_dir()
            || dir.uid() != owner
            || dir.mode() & 0o077 != 0
            || !parent.is_dir()
            || parent.uid() != owner
            || parent.mode() & 0o022 != 0
        {
            return Err("unsafe account or directories".into());
        }
        if !cfg.source.is_absolute()
            || !cfg.source.is_file()
            || cfg.baseline.len() != 40
            || !cfg.baseline.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("expected absolute source and full Git SHA".into());
        }
        let lock = fs::File::open(&cfg.state)?;
        lock.try_lock()?;
        let source = fs::read(&cfg.source)?;
        let policy = hash(&serde_json::to_vec(
            &json!({"uid":cfg.agent_uid,"baseline":cfg.baseline,"source":hash(&source),"mode":"ALWAYS_ON","scope":"single Rust library"}),
        )?);
        let file = cfg.state.join("task.json");
        let task: Task = match fs::read(&file) {
            Ok(v) => serde_json::from_slice(&v)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let t = Task {
                    id: generate_run_id(),
                    policy: policy.clone(),
                    phase: Phase::PolicyLocked,
                    candidate: None,
                };
                save(&file, &serde_json::to_vec(&t)?)?;
                t
            }
            Err(e) => return Err(e.into()),
        };
        if task.policy != policy {
            return Err("policy or baseline drift".into());
        }
        Ok((Self { cfg, owner, task }, lock))
    }
    fn handle(&mut self, uid: u32, request: Request) -> Result<Value> {
        let mut next = None;
        match request {
            Request::Status {} => {}
            Request::Cancel { task } if uid == self.owner && task == self.task.id => {
                next = Some(Phase::Cancelled)
            }
            Request::Submit { task, source }
                if uid == self.cfg.agent_uid
                    && task == self.task.id
                    && self.task.phase == Phase::PolicyLocked
                    && !source.is_empty()
                    && source.len() <= 256 * 1024 =>
            {
                save(&self.cfg.state.join("candidate.rs"), source.as_bytes())?;
                self.task.candidate = Some(hash(source.as_bytes()));
                next = Some(Phase::Executing);
            }
            _ => return Err("rejected".into()),
        }
        if let Some(phase) = next {
            self.task.phase = phase;
            save(
                &self.cfg.state.join("task.json"),
                &serde_json::to_vec(&self.task)?,
            )?;
        }
        Ok(json!({"task":self.task,"mode":"ALWAYS_ON","baseline":self.cfg.baseline}))
    }
    async fn serve(&mut self, socket: UnixStream) -> Result<()> {
        let uid = socket.peer_cred()?.uid();
        if uid != self.owner && uid != self.cfg.agent_uid {
            return Err("unauthorized peer".into());
        }
        let mut bytes = Vec::new();
        let mut stream = BufReader::new(socket);
        (&mut stream)
            .take(MAX + 1)
            .read_until(b'\n', &mut bytes)
            .await?;
        let reply = if bytes.len() as u64 <= MAX && bytes.last() == Some(&b'\n') {
            serde_json::from_slice(&bytes)
                .ok()
                .and_then(|req| self.handle(uid, req).ok())
        } else {
            None
        };
        let mut data = serde_json::to_vec(&reply.unwrap_or_else(|| json!({"error":"denied"})))?;
        data.push(b'\n');
        stream.get_mut().write_all(&data).await?;
        Ok(())
    }
}
pub(super) fn run() -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let (mut auth, _lock) = Authority::open(Config::parse())?;
    let path = &auth.cfg.socket;
    let parent = fs::File::open(path.parent().ok_or("missing socket directory")?)?;
    parent.try_lock()?;
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.file_type().is_socket()
            || meta.uid() != auth.owner
            || std::os::unix::net::UnixStream::connect(path).is_ok()
        {
            return Err("occupied socket".into());
        }
        fs::remove_file(path)?;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let listener = UnixListener::bind(&auth.cfg.socket)?;
        fs::set_permissions(&auth.cfg.socket, fs::Permissions::from_mode(0o622))?;
        loop {
            let (socket, _) = listener.accept().await?;
            let _ = timeout(Duration::from_secs(2), auth.serve(socket)).await;
        }
    })
}
