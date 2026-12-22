//! Single-use checker. Only compiler output status crosses the isolation boundary.
#[cfg(target_os = "linux")]
fn main() -> aegis_agent::session::Result<()> {
    use aegis_agent::session::*;
    use aegis_core::compute_sha256_file;
    use std::{
        path::Path,
        process::{Command, Stdio},
    };
    let p = Policy::load(Path::new("/policy.json"))?;
    let input = Path::new("/candidate.rs");
    let compiler = Path::new("/rust/bin/rustc");
    if uid()? != p.validator
        || now() > p.expires
        || compute_sha256_file(compiler)? != p.compiler_hash
        || compute_sha256_file(&std::env::current_exe()?)? != p.validator_hash
    {
        return Err("identity mismatch".into());
    }
    let started = now();
    let result = Command::new(compiler)
        .env_clear()
        .env("TMPDIR", "/tmp")
        .args([
            "--crate-name",
            "candidate",
            "--edition",
            "2021",
            "--crate-type",
            "lib",
            "--emit",
            "metadata",
            "-Funsafe-code",
            "/candidate.rs",
            "-o",
            "/tmp/check.rmeta",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    let exit = result.code().ok_or("compiler terminated")?;
    if !matches!(exit, 0 | 1) {
        return Err("compiler unavailable".into());
    }
    let report = Verdict {
        policy: p,
        candidate: compute_sha256_file(input)?,
        started,
        ended: now(),
        exit,
        validator_version: env!("CARGO_PKG_VERSION").into(),
    };
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2)
}
