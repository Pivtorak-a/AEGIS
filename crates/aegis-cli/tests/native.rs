//! Exercise the real CLI across separate lifecycle processes.
#![cfg(unix)]
use serde_json::{json, Value};
use std::{
    io::Write,
    os::unix::fs::symlink,
    process::{Command, Stdio},
};

#[test]
fn task_lock_survives_restart_and_alternate_sessions() -> Result<(), Box<dyn std::error::Error>> {
    let home = std::env::temp_dir().join(aegis_core::generate_run_id());
    let root = home.join("repo");
    std::fs::create_dir_all(&root)?;
    for args in [
        vec!["init", "-q"],
        vec![
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "init",
            "--allow-empty",
        ],
    ] {
        assert!(Command::new("git")
            .current_dir(&root)
            .args(args)
            .status()?
            .success());
    }
    symlink(&home, root.join("escape"))?;
    let cli = |args: &[&str], input: Value| -> Result<Value, Box<dyn std::error::Error>> {
        let mut p = Command::new(env!("CARGO_BIN_EXE_aegis"))
            .env("HOME", &home)
            .current_dir(&root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        writeln!(p.stdin.take().ok_or("stdin")?, "{input}")?;
        let o = p.wait_with_output()?;
        assert!(o.status.success());
        Ok(serde_json::from_slice(&o.stdout)?)
    };
    let send = |id: &str, tool: &str, path: &str| {
        cli(
            &["hook"],
            json!({"hookEventName":"PreToolUse","cwd":root,"conversationId":id,"toolCall":{"name":tool,"args":{"file_path":path}}}),
        )
    };
    let cmd = |args: &[&str]| cli(args, Value::Null);
    assert_eq!(
        send("a", "write_file", "src/a.rs")?,
        json!({"decision":"allow"})
    );
    assert_eq!(cmd(&["history"])?, json!([]));
    cmd(&["project", "add"])?;
    cmd(&["project", "mode", ".", "AUTO_PROMPT"])?;
    for (tool, path) in [("read_file", "src/lib.rs"), ("write_file", "docs/one.md")] {
        assert_eq!(send("a", tool, path)?, json!({"decision":"allow"}));
    }
    assert_eq!(send("a", "edit_file", "tests/demo.rs")?["decision"], "deny");
    cmd(&["project", "approve"])?;
    assert_eq!(send("a", "write_file", "escape/x")?["decision"], "deny");
    assert_eq!(
        send("a", "edit_file", "Cargo.toml")?,
        json!({"decision":"allow"})
    );
    assert_eq!(
        cmd(&["project", "disable"])?["active"]["locked"],
        "ALWAYS_ON"
    );
    assert_eq!(send("b", "run_command", "")?["decision"], "deny");
    cmd(&["project", "cancel"])?;
    send("b", "run_command", "")?;
    assert_eq!(cmd(&["history"])?[0]["locked"], "OFF");
    cmd(&["project", "cancel"])?;
    cmd(&["project", "enable"])?;
    send("c", "read_file", "")?;
    assert_eq!(cmd(&["history"])?[0]["phase"], "POLICY_LOCKED");
    std::fs::remove_dir_all(home)?;
    Ok(())
}
