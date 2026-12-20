//! Unprivileged session state, bounded client handling and durable transitions.
#[cfg(test)]
#[path = "../../fixture.rs"]
mod fixture;
use aegis_agent::session::*;
use aegis_core::compute_sha256_bytes as hash;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};
#[derive(Serialize, Deserialize, Clone)]
struct State {
    policy: Policy,
    phase: Phase,
    candidate: Option<String>,
    history: Vec<(u64, Phase)>,
}
struct Authority {
    state: State,
    dir: PathBuf,
}
impl Authority {
    fn transition(&mut self, phase: Phase, candidate: Option<String>) -> Result<()> {
        let mut s = self.state.clone();
        s.phase = phase;
        if candidate.is_some() {
            s.candidate = candidate;
        }
        s.history.push((now(), phase));
        atomic(&self.dir.join("task.json"), &serde_json::to_vec(&s)?)?;
        self.state = s;
        Ok(())
    }
    fn open(dir: PathBuf, p: Policy) -> Result<Self> {
        let file = dir.join("task.json");
        let mut a = Self {
            dir,
            state: State {
                policy: p.clone(),
                phase: Phase::PolicyLocked,
                candidate: None,
                history: vec![],
            },
        };
        match fs::read(&file) {
            Ok(raw) => {
                a.state = serde_json::from_slice(&raw)?;
                if a.state.policy != p {
                    return Err("policy drift".into());
                }
                if a.state.phase == Phase::Validating
                    || (a.state.phase == Phase::PolicyLocked
                        && a.dir.join("candidate.rs").try_exists()?)
                {
                    a.transition(Phase::Error, None)?
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if a.dir.join("candidate.rs").try_exists()? {
                    return Err("missing task journal".into());
                }
                a.transition(Phase::PolicyLocked, None)?
            }
            Err(e) => return Err(e.into()),
        }
        Ok(a)
    }
    fn handle(&mut self, who: u32, req: Request) -> Result<Value> {
        let p = &self.state.policy;
        let active = now() <= p.expires;
        let phase = self.state.phase;
        let candidate = self.dir.join("candidate.rs");
        match req {
            Request::Status {} => {}
            Request::Submit {
                task,
                session,
                source,
            } if who == p.agent
                && active
                && task == p.task
                && session == p.session
                && phase == Phase::PolicyLocked
                && !candidate.try_exists()?
                && !source.is_empty()
                && source.len() <= 262144 =>
            {
                atomic(&candidate, source.as_bytes())?;
                self.transition(Phase::Executing, Some(hash(source.as_bytes())))?;
            }
            Request::Begin {
                task,
                candidate: expected,
            } if who == 0
                && task == p.task
                && active
                && phase == Phase::Executing
                && self.state.candidate.as_ref() == Some(&expected) =>
            {
                let source = fs::read_to_string(candidate)?;
                if hash(source.as_bytes()) != expected {
                    return Err("candidate drift".into());
                }
                self.transition(Phase::Validating, None)?;
                return Ok(json!({"source":source}));
            }
            Request::Finish { task, phase: next }
                if who == 0
                    && task == p.task
                    && phase == Phase::Validating
                    && matches!(next, Phase::Error | Phase::Rejected | Phase::Completed) =>
            {
                self.transition(next, None)?
            }
            Request::Cancel { task }
                if who == 0
                    && task == p.task
                    && matches!(
                        phase,
                        Phase::Executing | Phase::PolicyLocked | Phase::Validating | Phase::Error
                    ) =>
            {
                self.transition(Phase::Cancelled, None)?
            }
            _ => return Err("denied".into()),
        }
        let visible = if self.state.phase == Phase::Completed
            && !self
                .dir
                .parent()
                .ok_or("missing session")?
                .join("proof")
                .is_dir()
        {
            json!("PUBLISHING")
        } else {
            json!(self.state.phase)
        };
        Ok(
            json!({"task":{"id":self.state.policy.task,"session":self.state.policy.session,"provider":self.state.policy.provider,"phase":visible,"candidate":self.state.candidate},"mode":"ALWAYS_ON","baseline":self.state.policy.baseline}),
        )
    }
}
async fn serve(socket: UnixStream, who: u32, authority: Arc<Mutex<Authority>>) -> Result<()> {
    let mut stream = BufReader::new(socket);
    let mut bytes = Vec::new();
    (&mut stream)
        .take(LIMIT + 1)
        .read_until(b'\n', &mut bytes)
        .await?;
    if bytes.len() as u64 > LIMIT || bytes.last() != Some(&b'\n') {
        return Err("frame".into());
    }
    let result = tokio::task::spawn_blocking(move || {
        let mut a = authority.lock().map_err(|_| "state lock")?;
        let reply = serde_json::from_slice(&bytes)
            .ok()
            .and_then(|req| a.handle(who, req).ok())
            .unwrap_or_else(|| json!({"error":"denied"}));
        let mut data = serde_json::to_vec(&reply)?;
        data.push(b'\n');
        Result::Ok(data)
    })
    .await??;
    stream.get_mut().write_all(&result).await?;
    Ok(())
}
pub(super) fn run() -> Result<()> {
    let root = PathBuf::from(std::env::args_os().nth(1).ok_or("run directory required")?);
    let p = Policy::load(&root.join("policy.json"))?;
    if uid()? != p.daemon {
        return Err("wrong service account".into());
    }
    let dir = root.join("state");
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != p.daemon || meta.mode() & 0o077 != 0 {
        return Err("unsafe state".into());
    }
    let _lock = fs::File::open(&dir)?;
    _lock.try_lock()?;
    let agent = p.agent;
    let authority = Arc::new(Mutex::new(Authority::open(dir, p)?));
    let path = root.join("ipc/service.sock");
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.file_type().is_socket() || meta.uid() != uid()? {
            return Err("foreign socket".into());
        }
        fs::remove_file(&path)?;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o622))?;
        let slots = Arc::new(tokio::sync::Semaphore::new(8));
        let control = Arc::new(tokio::sync::Semaphore::new(2));
        loop {
            let (socket, _) = listener.accept().await?;
            let Ok(cred) = socket.peer_cred() else {
                continue;
            };
            let who = cred.uid();
            let pool = if who == 0 {
                &control
            } else if who == agent {
                &slots
            } else {
                continue;
            };
            let Ok(permit) = pool.clone().try_acquire_owned() else {
                continue;
            };
            let a = authority.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = timeout(Duration::from_secs(2), serve(socket, who, a)).await;
            });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restart_never_reopens_submission() -> Result<()> {
        let scratch = super::fixture::Fixture::new()?;
        let path = scratch.0.clone();

        let policy = Policy {
            task: nonce()?,
            session: nonce()?,
            provider: "test".into(),
            agent: 101,
            daemon: 102,
            validator: 103,
            signer: 104,
            created: now(),
            expires: now() + 60,
            schema: 2,
            gate: "rustc_metadata_v2".into(),
            baseline: "a".repeat(40),
            source_hash: nonce()?,
            compiler_hash: nonce()?,
            validator_hash: nonce()?,
            key_id: nonce()?,
        };
        let submit = |session: String| Request::Submit {
            task: policy.task.clone(),
            session,
            source: "fn test(){}".into(),
        };
        let mut a = Authority::open(path.clone(), policy.clone())?;
        assert!(a.handle(101, submit(nonce()?)).is_err());
        assert!(a.handle(104, submit(policy.session.clone())).is_err());
        a.handle(101, submit(policy.session.clone()))?;
        let candidate = a.state.candidate.clone().ok_or("missing")?;
        a.handle(
            0,
            Request::Begin {
                task: policy.task.clone(),
                candidate,
            },
        )?;
        let mut b = Authority::open(path.clone(), policy.clone())?;
        assert_eq!(b.state.phase, Phase::Error);
        assert_eq!(b.state.history.len(), 4);
        assert!(b.handle(101, submit(policy.session.clone())).is_err());
        drop(scratch);
        Ok(())
    }
}
