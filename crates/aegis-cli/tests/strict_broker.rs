//! Strict Linux broker regression tests. Privileged tests require an isolated test host.
#![cfg(target_os = "linux")]
#[path = "../../fixture.rs"]
mod fixture;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Child, Command, Stdio},
    time::Duration,
};

const CLIENT: &str = env!("CARGO_BIN_EXE_aegis");
const SERVER: &str = env!("CARGO_BIN_EXE_aegisd");
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn no_service_no_approval() -> Result<()> {
    let path = std::env::temp_dir().join(aegis_core::generate_run_id());
    let mut start = Command::new(CLIENT);
    start.arg("broker").arg(&path);
    assert!(!start.arg("status").output()?.status.success());
    let mut p = Command::new(CLIENT)
        .arg("broker")
        .arg(path)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = p.stdin.take().ok_or("pipe")?;
    for name in ["aegis_strict_status", "cancel", "aegis_strict_submit"] {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{}}})
        )?;
    }
    drop(input);
    let text = String::from_utf8(p.wait_with_output()?.stdout)?;
    assert_eq!(text.lines().count(), 3);
    for line in text.lines() {
        assert_eq!(
            serde_json::from_str::<Value>(line)?["result"]["isError"],
            true
        );
    }
    Ok(())
}

struct Service(Child, String);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["stop", &self.1])
            .status();
        let _ = self.0.wait();
    }
}

#[test]
fn isolated_submission_and_signature() -> Result<()> {
    let Ok(uid) = std::env::var("AEGIS_TEST_SANDBOX_UID") else {
        eprintln!("privileged broker exercise not selected");
        return Ok(());
    };
    let scratch = crate::fixture::Fixture::new()?;
    let dir = scratch.0.clone();

    let private = dir.join("private");
    fs::create_dir(&private)?;
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700))?;
    let source = dir.join("input");
    fs::create_dir(&source)?;
    let lib = source.join("lib.rs");
    fs::write(&lib, "pub fn value()->u8{1}")?;
    let key = private.join("key");
    assert!(Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .status()?
        .success());
    let sysroot = String::from_utf8(
        Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()?
            .stdout,
    )?;
    let rustc = std::path::Path::new(sysroot.trim()).join("bin/rustc");
    let digest = aegis_core::compute_sha256_file(&rustc)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    for (name, path) in [
        ("aegis", CLIENT),
        ("aegisd", SERVER),
        ("aegis-launcher", env!("CARGO_BIN_EXE_aegis-launcher")),
        ("aegis-validator", env!("CARGO_BIN_EXE_aegis-validator")),
        ("aegis-signer", env!("CARGO_BIN_EXE_aegis-signer")),
    ] {
        fs::copy(path, dir.join(name))?;
    }
    let run = dir.join("session");
    let launch = || {
        let mut cmd = Command::new(dir.join("aegis-launcher"));
        cmd.arg(&run);
        cmd
    };
    let allowed = private.join("allowed");
    fs::write(
        &allowed,
        format!("owner {}", fs::read_to_string(private.join("key.pub"))?),
    )?;
    let n = uid.parse::<u32>()?;
    let init = launch()
        .args([
            "init",
            "--provider",
            "test",
            "--baseline",
            "413eeed5a530c65c62427f2f4040d1b485a1f598",
            "--agent",
            &uid,
            "--daemon",
            &(n + 1).to_string(),
            "--validator",
            &(n + 2).to_string(),
            "--signer",
            &(n + 3).to_string(),
            "--compiler",
            &digest,
            "--allowed",
        ])
        .arg(&allowed)
        .arg("--source")
        .arg(&lib)
        .output()?;
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let p: Value = serde_json::from_slice(&init.stdout)?;
    let id = p["task"].as_str().ok_or("task")?;
    let unit = format!(
        "aegis-{}-service.service",
        p["session"].as_str().ok_or("session")?
    );
    std::os::unix::fs::chown(&key, Some(n + 3), Some(n + 3))?;
    fs::rename(key, run.join("signing/key"))?;
    let socket = run.join("ipc/service.sock");
    let start = || -> Result<Service> {
        let service = Service(launch().arg("serve").spawn()?, unit.clone());
        for _ in 0..100 {
            if Command::new(CLIENT)
                .arg("broker")
                .arg(&socket)
                .arg("status")
                .output()?
                .status
                .success()
            {
                return Ok(service);
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        Err("listener timeout".into())
    };
    let service = start()?;
    let inside = |script: &str| {
        launch()
            .arg("job")
            .arg(&source)
            .args(["--", "/bin/sh", "-c", script, "test", id, &uid])
            .status()
    };
    assert!(inside(
        r#"test "$(id -u)" = "$2" || exit 1
echo overwrite >lib.rs && exit 1
sh -c 'echo child > child' && exit 1
ln -s /work/lib.rs /tmp/link && echo changed >/tmp/link && exit 1
echo scratch >/tmp/local || exit 1
/aegis broker /ipc/service.sock cancel "$1" && exit 1
echo 'pub fn value()->u8{2}' | /aegis broker /ipc/service.sock submit "$1""#
    )?
    .success());
    assert_eq!(fs::read_to_string(&lib)?, "pub fn value()->u8{1}");
    assert!(!source.join("child").exists());
    drop(service);
    let service = start()?;
    assert!(!inside(r#"echo replay | /aegis broker /ipc/service.sock submit "$1""#)?.success());
    let candidate = b"pub fn value()->u8{2}\n";
    let validate = |hash: &str| {
        launch()
            .args(["validate", id, hash, sysroot.trim()])
            .status()
    };
    assert!(!validate("incorrect")?.success());
    assert!(validate(&aegis_core::compute_sha256_bytes(candidate))?.success());
    drop(service);
    let proof = run.join("proof");
    let verify = || {
        let mut cmd = Command::new(CLIENT);
        cmd.arg("broker")
            .arg(&proof)
            .arg("verify")
            .arg(run.join("policy.json"))
            .arg(&lib)
            .arg(&allowed);
        cmd
    };
    assert!(verify().status()?.success());
    assert!(!verify()
        .arg("--revoked")
        .arg(private.join("key.pub"))
        .status()?
        .success());
    assert!(verify().arg("--consume").arg(&private).status()?.success());
    assert!(!verify().arg("--consume").arg(&private).status()?.success());
    fs::write(proof.join("candidate.rs"), "modified")?;
    assert!(!verify().status()?.success());
    fs::write(proof.join("candidate.rs"), candidate)?;
    fs::write(proof.join("verdict.json"), "{}")?;
    assert!(!verify().status()?.success());
    drop(scratch);
    Ok(())
}
