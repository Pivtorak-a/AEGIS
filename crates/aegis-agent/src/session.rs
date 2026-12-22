//! Shared versioned contracts for one locked job.
use aegis_core::{compute_sha256_bytes as hash, generate_run_id};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
/// Failure boundary for local service operations.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
/// Maximum encoded frame size in bytes.
pub const LIMIT: u64 = 2 * 1024 * 1024;
/// Read the effective service identity from Linux procfs.
pub fn uid() -> Result<u32> {
    Ok(fs::metadata("/proc/self")?.uid())
}
/// Return Unix time in seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
/// Allocate an independent random identifier from the OS.
pub fn nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(hash(&bytes))
}
/// Publish a synchronized file inside a private directory.
pub fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing directory")?;
    let tmp = parent.join(generate_run_id());
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(tmp, path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
/// Load bounded owner-controlled input from a trusted directory.
pub fn trusted(path: &Path) -> Result<Vec<u8>> {
    let m = path.symlink_metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > LIMIT {
        return Err("untrusted owner file".into());
    }
    Ok(fs::read(path)?)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Immutable owner authorization for one principal and one submission.
pub struct Policy {
    /// Unique task identifier.
    pub task: String,
    /// Independent session identifier.
    pub session: String,
    /// Owner-selected provider name.
    pub provider: String,
    /// Reviewed Git revision.
    pub baseline: String,
    /// Digest of the original source bytes.
    pub source_hash: String,
    /// Unprivileged controller UID.
    pub daemon: u32,
    /// Exclusive submitting UID.
    pub agent: u32,
    /// Dedicated signing UID.
    pub signer: u32,
    /// Isolated compiler UID.
    pub validator: u32,
    /// Approved compiler binary digest.
    pub compiler_hash: String,
    /// Approved validator binary digest.
    pub validator_hash: String,
    /// Digest of the authorized public key.
    pub key_id: String,
    /// Authorization issue time.
    pub created: u64,
    /// Last permitted validation time.
    pub expires: u64,
    /// Policy format revision.
    pub schema: u32,
    /// Exact required validation profile.
    pub gate: String,
}
impl Policy {
    /// Check ownership, schema, identities and validity interval.
    pub fn load(file: &Path) -> Result<Self> {
        let p: Self = serde_json::from_slice(&trusted(file)?)?;
        let ids = [p.daemon, p.agent, p.signer, p.validator];
        if p.schema != 2
            || p.gate != "rustc_metadata_v2"
            || ids.iter().any(|id| *id < 100 || *id == u32::MAX)
            || ids
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != 4
            || p.task.len() != 64
            || p.session.len() != 64
            || [
                &p.session,
                &p.task,
                &p.source_hash,
                &p.compiler_hash,
                &p.validator_hash,
                &p.key_id,
            ]
            .iter()
            .any(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
            || p.provider.is_empty()
            || p.provider.len() > 64
            || p.baseline.len() != 40
            || !p.baseline.bytes().all(|b| b.is_ascii_hexdigit())
            || p.created >= p.expires
        {
            return Err("invalid policy".into());
        }
        Ok(p)
    }
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
/// Bounded local protocol with explicit owner-only transitions.
pub enum Request {
    /// Read session metadata.
    Status {},
    /// Submit one complete replacement.
    Submit {
        /// Unique task identifier.
        task: String,
        /// Independent session identifier.
        session: String,
        /// UTF-8 library text.
        source: String,
    },
    /// Owner cancellation.
    Cancel {
        /// Unique task identifier.
        task: String,
    },
    /// Reserve a reviewed candidate for validation.
    Begin {
        /// Unique task identifier.
        task: String,
        /// Digest of submitted bytes.
        candidate: String,
    },
    /// Owner reports a terminal result.
    Finish {
        /// Unique task identifier.
        task: String,
        /// Requested terminal state.
        phase: Phase,
    },
}
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
/// Durable task phase, independent of provider messages.
pub enum Phase {
    /// Awaiting an immutable proposal.
    PolicyLocked,
    /// Candidate recorded.
    Executing,
    /// Isolated check in progress.
    Validating,
    /// Validation and signing finished.
    Completed,
    /// Candidate failed a required check.
    Rejected,
    /// Work withdrawn by owner.
    Cancelled,
    /// Interrupted or unavailable check.
    Error,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Compiler observation bound to an immutable authorization.
pub struct Verdict {
    /// Exact session authorization.
    pub policy: Policy,
    /// Digest of submitted bytes.
    pub candidate: String,
    /// Validator package version.
    pub validator_version: String,
    /// Validation start time.
    pub started: u64,
    /// Validation end time.
    pub ended: u64,
    /// Compiler exit code.
    pub exit: i32,
}
impl Verdict {
    /// Reject incomplete, unrelated, unsuccessful or inconsistent results.
    pub fn check(&self, p: &Policy, candidate: &[u8]) -> Result<()> {
        if &self.policy != p
            || self.candidate != hash(candidate)
            || candidate.is_empty()
            || candidate.len() > 262144
            || self.validator_version != env!("CARGO_PKG_VERSION")
            || self.started < p.created
            || self.started > self.ended
            || self.ended > p.expires
            || self.ended > now()
            || self.exit != 0
        {
            return Err("incomplete or invalid verdict".into());
        }
        Ok(())
    }
}

/// Owner authorization sealed only after checking a validator response.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Locked task.
    pub task: String,
    /// Exclusive provider session.
    pub session: String,
    /// Digest approved by the operator.
    pub candidate: String,
    /// Hash of the exact trusted observation.
    pub evidence: String,
    /// Owner authorization timestamp.
    pub approved: u64,
}

/// Check detached OpenSSH evidence using independent trust and optional revocations.
pub fn verify_signature(proof: &Path, allowed: &Path, revoked: Option<&Path>) -> Result<Verdict> {
    use std::process::{Command, Stdio};
    let bytes = fs::read(proof.join("verdict.json"))?;
    if bytes.len() as u64 > LIMIT {
        return Err("oversized verdict".into());
    }
    let v: Verdict = serde_json::from_slice(&bytes)?;
    if hash(&fs::read(allowed)?) != v.policy.key_id {
        return Err("signer not pinned".into());
    }
    let mut cmd = Command::new("/usr/bin/ssh-keygen");
    cmd.env_clear()
        .args([
            "-Y",
            "verify",
            "-I",
            "owner",
            "-n",
            "aegis-session-v2",
            "-f",
        ])
        .arg(allowed)
        .arg("-s")
        .arg(proof.join("verdict.json.sig"));
    if let Some(list) = revoked {
        cmd.arg("-r").arg(list);
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
    child
        .stdin
        .take()
        .ok_or("verification channel closed")?
        .write_all(&bytes)?;
    if !child.wait()?.success() {
        return Err("invalid or revoked signature".into());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Result<Policy> {
        let p = Policy {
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
        Ok(p)
    }
    proptest::proptest! {
        #[test]
        fn reject_nonzero_or_wrong_session(code in 1..i32::MAX,session in "[0-9a-f]{64}"){
            let p=sample().map_err(|e|proptest::test_runner::TestCaseError::fail(e.to_string()))?;
            let mut v=Verdict{policy:p.clone(),candidate:hash(b"x"),validator_version:env!("CARGO_PKG_VERSION").into(),started:p.created,ended:p.created,exit:code};
            proptest::prop_assert!(v.check(&p,b"x").is_err());
            v.exit=0;
            v.policy.session=session;
            proptest::prop_assert_eq!(v.check(&p,b"x").is_ok(),v.policy.session==p.session);
        }
    }
    #[test]
    fn invalid_gates_never_authorize() -> Result<()> {
        let p = sample()?;
        let mut v = Verdict {
            policy: p.clone(),
            candidate: hash(b"payload"),
            validator_version: env!("CARGO_PKG_VERSION").into(),
            started: now(),
            ended: now(),
            exit: 0,
        };
        assert!(v.check(&p, b"payload").is_ok());
        assert!(v.check(&p, b"other").is_err());
        for code in [-1, 1, 2, 124, 127] {
            v.exit = code;
            assert!(v.check(&p, b"payload").is_err());
        }
        v.exit = 0;
        v.policy.session = nonce()?;
        assert!(v.check(&p, b"payload").is_err());
        Ok(())
    }
}
