//! Sign one complete validation, authorized by a root-owned, one-use approval.
#[cfg(target_os = "linux")]
fn main() -> aegis_agent::session::Result<()> {
    use aegis_agent::session::*;
    use aegis_core::compute_sha256_bytes as hash;
    use std::{
        fs,
        io::Write,
        os::unix::fs::MetadataExt,
        path::PathBuf,
        process::{Command, Stdio},
    };
    let dir = PathBuf::from(std::env::args_os().nth(1).ok_or("job required")?);
    let p = Policy::load(&dir.join("policy.json"))?;
    if uid()? != p.signer || now() > p.expires {
        return Err("wrong principal or expired grant".into());
    }
    let key = dir.join("signing/key");
    let m = key.symlink_metadata()?;
    let trust = trusted(&dir.join("allowed"))?;
    if m.uid() != p.signer
        || !m.is_file()
        || m.mode() & 0o077 != 0
        || hash(&trust) != p.key_id
        || !trust.starts_with(b"owner ssh-ed25519 ")
    {
        return Err("untrusted key".into());
    }
    let body = trusted(&dir.join("pending/verdict.json"))?;
    let v: Verdict = serde_json::from_slice(&body)?;
    let bytes = trusted(&dir.join("pending/candidate.rs"))?;
    v.check(&p, &bytes)?;
    let approval: Approval = serde_json::from_slice(&trusted(&dir.join("pending/approval.json"))?)?;
    if approval.task != p.task
        || approval.session != p.session
        || approval.candidate != v.candidate
        || approval.evidence != hash(&body)
        || approval.approved < v.ended
        || approval.approved > now()
    {
        return Err("unauthorized verdict".into());
    }
    let claim = fs::File::create_new(dir.join("signing/consumed"))?;
    claim.sync_all()?;
    fs::File::open(dir.join("signing"))?.sync_all()?;
    let mut child = Command::new("/usr/bin/ssh-keygen")
        .env_clear()
        .args(["-Y", "sign", "-n", "aegis-session-v2", "-f"])
        .arg(key)
        .stdin(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("no signing channel")?
        .write_all(&body)?;
    if !child.wait()?.success() {
        return Err("signature unavailable".into());
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2)
}
