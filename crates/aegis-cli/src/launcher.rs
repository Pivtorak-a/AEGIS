//! Owner-only launcher for one provisioned session. Never grant setuid or agent sudo.
use aegis_agent::session::*;
use aegis_core::{compute_sha256_bytes as hash, compute_sha256_file as digest};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{chown, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Parser)]
struct Cli {
    run: PathBuf,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Create the owner policy in a fresh session directory.
    Init {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        agent: u32,
        #[arg(long)]
        daemon: u32,
        #[arg(long)]
        validator: u32,
        #[arg(long)]
        signer: u32,
        #[arg(long)]
        compiler: String,
        #[arg(long)]
        allowed: PathBuf,
    },
    /// Run the unprivileged listener in a bounded transient unit.
    Serve,
    /// Run a temporary job with a read-only sanitized checkout.
    Job {
        workspace: PathBuf,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Approve exactly the reviewed candidate and toolchain.
    Validate {
        task: String,
        candidate: String,
        sysroot: PathBuf,
    },
    /// Revoke a pending task and stop the corresponding sandbox units.
    Cancel { task: String },
}
fn sibling(name: &str) -> Result<PathBuf> {
    let exe = std::env::current_exe()?.with_file_name(name);
    let m = exe.symlink_metadata()?;
    if m.uid() != 0 || m.mode() & 0o022 != 0 || !m.is_file() {
        return Err("unsafe executable".into());
    }
    Ok(exe)
}
fn publish(path: &Path, data: &[u8]) -> Result<()> {
    atomic(path, data)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))?;
    fs::File::open(path)?.sync_all()?;
    Ok(())
}
fn directory(path: &Path, user: u32, group: u32, mode: u32) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)?;
    chown(path, Some(user), Some(group))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}
fn invoke(dir: &Path, p: &Policy, req: Request) -> Result<Value> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(4), async {
            let mut s = UnixStream::connect(dir.join("ipc/service.sock")).await?;
            if s.peer_cred()?.uid() != p.daemon {
                return Err("wrong session peer".into());
            }
            let mut data = serde_json::to_vec(&req)?;
            data.push(b'\n');
            s.write_all(&data).await?;
            let mut reply = Vec::new();
            s.take(LIMIT).read_to_end(&mut reply).await?;
            let value: Value = serde_json::from_slice(&reply)?;
            if value.get("error").is_some() {
                return Err("operation denied".into());
            }
            Result::Ok(value)
        })
        .await?
    })
}
fn unit(p: &Policy, role: &str) -> String {
    format!("aegis-{}-{role}.service", p.session)
}
fn bounded(p: &Policy, role: &str) -> Command {
    let mut c = Command::new("/usr/bin/systemd-run");
    c.current_dir("/").env_clear().args([
        "--quiet",
        "--pipe",
        "--wait",
        "--collect",
        "--unit",
        &unit(p, role),
        "-p",
        "MemoryMax=512M",
        "-p",
        "MemorySwapMax=0",
        "-p",
        "CPUQuota=100%",
        "-p",
        "TasksMax=64",
        "-p",
        "KillMode=control-group",
        "-p",
        "TimeoutStopSec=3s",
        "-p",
        "NoNewPrivileges=yes",
        "-p",
        "LimitCORE=0",
        "-p",
        if role == "service" {
            "RuntimeMaxSec=86400"
        } else {
            "RuntimeMaxSec=60"
        },
        "--",
    ]);
    c
}
fn low(p: &Policy, role: &str, user: u32, exe: &str, dir: &Path) -> Result<Command> {
    let mut c = bounded(p, role);
    c.args([
        "/usr/bin/setpriv",
        "--reuid",
        &user.to_string(),
        "--regid",
        &user.to_string(),
        "--clear-groups",
        "--bounding-set=-all",
        "--no-new-privs",
        "--",
    ])
    .arg(sibling(exe)?)
    .arg(dir)
    .stdin(Stdio::null());
    Ok(c)
}
fn wrap(p: &Policy, role: &str, profile: &Command) -> Command {
    let mut c = bounded(p, role);
    c.arg(profile.get_program())
        .args(profile.get_args())
        .stdin(Stdio::null());
    c
}
fn validate(dir: &Path, p: &Policy, expected: &str, sysroot: &Path, msg: Value) -> Result<Phase> {
    let validator = sibling("aegis-validator")?;
    let rust = sysroot.canonicalize()?;
    if digest(&validator)? != p.validator_hash
        || digest(&rust.join("bin/rustc"))? != p.compiler_hash
    {
        return Err("validator identity mismatch".into());
    }
    let proof = dir.join("pending");
    let candidate = msg["source"]
        .as_str()
        .ok_or("missing candidate")?
        .as_bytes();
    if hash(candidate) != expected || candidate.len() > 262144 || candidate.is_empty() {
        return Err("candidate mismatch".into());
    }
    publish(&proof.join("candidate.rs"), candidate)?;
    let mut job = crate::isolation::isolated();
    job.arg("--ro-bind")
        .arg(&rust)
        .args(["/rust", "--ro-bind"])
        .arg(validator)
        .args(["/validator", "--ro-bind"])
        .arg(proof.join("candidate.rs"))
        .args(["/candidate.rs", "--ro-bind"])
        .arg(dir.join("policy.json"))
        .args(["/policy.json", "--chdir", "/tmp"]);
    crate::isolation::drop_to(&mut job, p.validator).arg("/validator");
    let output = wrap(p, "validator", &job).output()?;
    if !output.status.success() {
        return Err("isolated validator failed".into());
    }
    let verdict: Verdict = serde_json::from_slice(&output.stdout)?;
    if verdict.exit == 1 {
        return Ok(Phase::Rejected);
    }
    verdict.check(p, candidate)?;
    let final_lock = fs::File::open(dir)?;
    final_lock.try_lock()?;
    let status = invoke(dir, p, Request::Status {})?;
    if status["task"]["phase"] != "VALIDATING"
        || status["task"]["id"] != p.task
        || status["task"]["candidate"] != expected
        || dir.join("cancelled").exists()
    {
        return Err("session no longer authorized".into());
    }
    let approval = Approval {
        task: p.task.clone(),
        session: p.session.clone(),
        candidate: expected.into(),
        evidence: hash(&output.stdout),
        approved: now(),
    };
    publish(&proof.join("verdict.json"), &output.stdout)?;
    publish(
        &proof.join("approval.json"),
        &serde_json::to_vec(&approval)?,
    )?;
    let mut signing = crate::isolation::isolated();
    signing
        .args(["--perms", "0755", "--dir", "/etc", "--ro-bind"])
        .arg(dir.join("passwd"))
        .args(["/etc/passwd", "--ro-bind"])
        .arg(sibling("aegis-signer")?)
        .args(["/signer", "--ro-bind"])
        .arg(dir)
        .args(["/session", "--bind"])
        .arg(dir.join("signing"))
        .arg("/session/signing");
    crate::isolation::drop_to(&mut signing, p.signer).args(["/signer", "/session"]);
    let signature = wrap(p, "signer", &signing).output()?;
    if !signature.status.success()
        || !signature
            .stdout
            .starts_with(b"-----BEGIN SSH SIGNATURE-----")
    {
        return Err("signer refused".into());
    }
    publish(&proof.join("verdict.json.sig"), &signature.stdout)?;
    verify_signature(&proof, &dir.join("allowed"), None)?;
    // Publish only after a durable acknowledgement from the same authority.
    let response = invoke(
        dir,
        p,
        Request::Finish {
            task: p.task.clone(),
            phase: Phase::Completed,
        },
    )?;
    if response["task"]["phase"] != "PUBLISHING"
        || response["task"]["id"] != p.task
        || response["task"]["candidate"] != expected
        || response["task"]["session"] != p.session
    {
        return Err("unconfirmed completion".into());
    }
    publish_verified(dir, p, expected)?;
    Ok(Phase::Completed)
}

// Safe to retry only after the daemon persisted the owner's terminal decision.
fn publish_verified(dir: &Path, p: &Policy, expected: &str) -> Result<()> {
    let proof = dir.join("pending");
    if now() > p.expires || dir.join("cancelled").try_exists()? || dir.join("proof").try_exists()? {
        return Err("expired or closed publication".into());
    }
    let v = verify_signature(&proof, &dir.join("allowed"), None)?;
    v.check(p, &trusted(&proof.join("candidate.rs"))?)?;
    let body = trusted(&proof.join("verdict.json"))?;
    if v.candidate != expected || serde_json::from_slice::<Verdict>(&body)? != v {
        return Err("publication mismatch".into());
    }
    publish(&proof.join("committed"), hash(&body).as_bytes())?;
    fs::rename(&proof, dir.join("proof"))?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
// Some hosts deny capabilities to everything bwrap starts, so no role could ever run. Find that
// out before provisioning a session instead of failing at the first job.
fn sandbox_can_drop(user: u32) -> Result<()> {
    let mut probe = crate::isolation::isolated();
    crate::isolation::drop_to(&mut probe, user).arg("/usr/bin/true");
    let output = probe.output()?;
    if output.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&output.stderr);
    let hint = if reason.contains("Operation not permitted") {
        ". On Ubuntu the AppArmor profile bwrap-userns-restrict causes this; see docs/security.md"
    } else {
        ""
    };
    Err(format!("sandbox probe failed: {}{hint}", reason.trim()).into())
}
pub(super) fn run() -> Result<()> {
    if uid()? != 0 {
        return Err("owner launcher requires root".into());
    }
    if !["cpu", "memory", "pids"].iter().all(|c| {
        fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")
            .is_ok_and(|s| s.split_whitespace().any(|v| v == *c))
    }) {
        return Err("cgroups v2 unavailable".into());
    }
    let Cli { run: dir, action } = Cli::parse();
    if !dir.is_absolute() {
        return Err("absolute session directory required".into());
    }
    let path = dir.join("policy.json");
    if let Action::Init {
        provider,
        baseline,
        source,
        agent,
        daemon,
        validator,
        signer,
        compiler,
        allowed,
    } = action
    {
        let trust = trusted(&allowed)?;
        if !trust.starts_with(b"owner ssh-ed25519 ")
            || trust
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .count()
                != 1
        {
            return Err("one Ed25519 owner required".into());
        }
        let policy = Policy {
            task: nonce()?,
            session: nonce()?,
            created: now(),
            expires: now() + 86400,
            provider,
            baseline,
            source_hash: digest(&source)?,
            agent,
            daemon,
            validator,
            signer,
            compiler_hash: compiler,
            validator_hash: digest(&sibling("aegis-validator")?)?,
            key_id: hash(&trust),
            schema: 2,
            gate: "rustc_metadata_v2".into(),
        };
        sandbox_can_drop(agent)?;
        directory(&dir, 0, 0, 0o711)?;
        publish(&path, &serde_json::to_vec(&policy)?)?;
        Policy::load(&path)?;
        publish(&dir.join("allowed"), &trust)?;
        publish(
            &dir.join("passwd"),
            format!("signer:x:{signer}:{signer}::/tmp:/bin/false\n").as_bytes(),
        )?;
        directory(&dir.join("state"), daemon, daemon, 0o700)?;
        directory(&dir.join("ipc"), daemon, daemon, 0o711)?;
        directory(&dir.join("signing"), signer, signer, 0o700)?;
        directory(&dir.join("pending"), 0, signer, 0o710)?;
        publish(&dir.join("ready"), policy.session.as_bytes())?;
        fs::File::open(dir.parent().ok_or("missing session parent")?)?.sync_all()?;
        println!("{}", serde_json::to_string(&policy)?);
        return Ok(());
    }
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("unsafe job".into());
    }
    let p = Policy::load(&path)?;
    if trusted(&dir.join("ready"))? != p.session.as_bytes() {
        return Err("incomplete provisioning".into());
    }
    match action {
        Action::Serve => {
            if !low(&p, "service", p.daemon, "aegisd", &dir)?
                .status()?
                .success()
            {
                return Err("service terminated".into());
            }
        }
        Action::Job { workspace, command } => {
            let work = workspace.canonicalize()?;
            if !work.is_dir()
                || work.parent().is_none()
                || dir.starts_with(&work)
                || work.starts_with(&dir)
                || now() > p.expires
                || dir.join("cancelled").exists()
            {
                return Err("invalid or expired workspace".into());
            }
            let status = invoke(&dir, &p, Request::Status {})?;
            if status["task"]["phase"] != "POLICY_LOCKED" {
                return Err("not open for submission".into());
            }
            let mut job = crate::isolation::isolated();
            job.arg("--ro-bind")
                .arg(work)
                .args(["/work", "--ro-bind"])
                .arg(&path)
                .args(["/policy.json", "--ro-bind"])
                .arg(dir.join("ipc/service.sock"))
                .args(["/ipc/service.sock", "--chmod", "0755", "/ipc", "--ro-bind"])
                .arg(sibling("aegis")?)
                .args(["/aegis", "--chdir", "/work"]);
            crate::isolation::drop_to(&mut job, p.agent).args(command);
            if !wrap(&p, "agent", &job).status()?.success() {
                return Err("isolated job failed".into());
            }
        }
        Action::Validate {
            task,
            candidate,
            sysroot,
        } if task == p.task => {
            let lock = fs::File::open(dir.join("pending"))?;
            lock.try_lock()?;
            let status = invoke(&dir, &p, Request::Status {})?;
            if status["task"]["phase"] == "PUBLISHING" {
                let owner = fs::File::open(&dir)?;
                owner.try_lock()?;
                if status["task"]["candidate"] != candidate
                    || status["task"]["id"] != task
                    || status["task"]["session"] != p.session
                {
                    return Err("recovery mismatch".into());
                }
                publish_verified(&dir, &p, &candidate)?;
                let result = invoke(&dir, &p, Request::Status {})?;
                if result["task"]["phase"] != "COMPLETED" {
                    return Err("publication not confirmed".into());
                }
                println!("{result}");
                return Ok(());
            }
            let msg = invoke(
                &dir,
                &p,
                Request::Begin {
                    task: p.task.clone(),
                    candidate: candidate.clone(),
                },
            )?;
            let result = validate(&dir, &p, &candidate, &sysroot, msg);
            let phase = result.as_ref().copied().unwrap_or(Phase::Error);
            let reply = if phase == Phase::Completed {
                invoke(&dir, &p, Request::Status {})
            } else {
                invoke(&dir, &p, Request::Finish { task, phase })
            };
            result?;
            let reply = reply?;
            if phase == Phase::Completed && reply["task"]["phase"] != "COMPLETED" {
                return Err("publication not visible".into());
            }
            println!("{reply}");
            if phase != Phase::Completed {
                return Err("rejected".into());
            }
        }
        Action::Cancel { task } if task == p.task => {
            let lock = fs::File::open(&dir)?;
            lock.try_lock()?;
            if dir.join("proof/committed").exists() {
                return Err("already signed".into());
            }
            let response = invoke(&dir, &p, Request::Cancel { task })?;
            publish(&dir.join("cancelled"), b"cancelled")?;
            for role in ["agent", "validator"] {
                let _ = Command::new("/usr/bin/systemctl")
                    .env_clear()
                    .args(["stop", &unit(&p, role)])
                    .output()?;
            }
            println!("{response}");
        }
        _ => return Err("task mismatch".into()),
    }
    Ok(())
}
