//! Strict Linux broker regression tests. Privileged tests require an isolated test host.
#![cfg(target_os = "linux")]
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

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn isolated_submission_and_signature() -> Result<()> {
    let Ok(uid) = std::env::var("AEGIS_TEST_SANDBOX_UID") else {
        eprintln!("privileged broker exercise not selected");
        return Ok(());
    };
    let dir = std::env::temp_dir().join(aegis_core::generate_run_id());
    fs::create_dir(&dir)?;
    let private = dir.join("private");
    fs::create_dir(&private)?;
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700))?;
    let source = dir.join("input");
    fs::create_dir(&source)?;
    let lib = source.join("lib.rs");
    fs::write(&lib, "pub fn value()->u8{1}")?;
    let socket = dir.join("socket");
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
    let mut server = Command::new(SERVER);
    server
        .arg("--state")
        .arg(&private)
        .arg("--socket")
        .arg(&socket)
        .args(["--agent-uid", &uid, "--source"])
        .arg(&lib)
        .args([
            "--baseline",
            &"a".repeat(40),
            "--sysroot",
            sysroot.trim(),
            "--rustc-sha256",
            &digest,
            "--key",
        ])
        .arg(key);
    let start = || -> Result<Service> {
        let mut child = Service(server_for(&server)?);
        for _ in 0..100 {
            if child.0.try_wait()?.is_some() {
                return Err("authority stopped".into());
            }
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                return Ok(child);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("startup timeout".into())
    };
    let broker = || {
        let mut cmd = Command::new(CLIENT);
        cmd.arg("broker").arg(&socket);
        cmd
    };
    let service = start()?;
    let status: Value = serde_json::from_slice(&broker().arg("status").output()?.stdout)?;
    let id = status["task"]["id"].as_str().ok_or("task")?;
    let inside = |script: &str| {
        Command::new(CLIENT)
            .arg("isolate")
            .arg(&source)
            .arg("--socket")
            .arg(&socket)
            .args(["--uid", &uid, "--", "/bin/sh", "-c", script, "test", id])
            .status()
    };
    assert!(inside(
        r#"echo overwrite >lib.rs && exit 1
 sh -c 'echo child > child' && exit 1
 /aegis broker /broker.sock cancel "$1" && exit 1
 echo 'pub fn value()->u8{2}' | /aegis broker /broker.sock submit "$1""#
    )?
    .success());
    assert_eq!(fs::read_to_string(&lib)?, "pub fn value()->u8{1}");
    assert!(!source.join("child").exists());
    drop(service);
    let service = start()?;
    assert!(!inside(r#"echo replay | /aegis broker /broker.sock submit "$1""#)?.success());
    assert!(broker().args(["validate", id]).status()?.success());
    let allowed = private.join("allowed");
    fs::write(
        &allowed,
        format!("owner {}", fs::read_to_string(private.join("key.pub"))?),
    )?;
    let verify = || {
        broker()
            .arg("verify")
            .arg(&private)
            .arg(&lib)
            .arg(&allowed)
            .arg(&digest)
            .status()
    };
    assert!(verify()?.success());
    fs::write(private.join("candidate.rs"), "modified")?;
    assert!(!verify()?.success());
    fs::write(private.join("receipt.json"), "{}")?;
    assert!(!verify()?.success());
    drop(service);
    fs::remove_dir_all(dir)?;
    Ok(())
}
fn server_for(cmd: &Command) -> std::io::Result<Child> {
    Command::new(cmd.get_program()).args(cmd.get_args()).spawn()
}
