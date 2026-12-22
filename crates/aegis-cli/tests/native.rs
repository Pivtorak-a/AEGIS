//! Exercise the real CLI across separate lifecycle processes.
#![cfg(unix)]
#[path = "../../fixture.rs"]
mod fixture;
use serde_json::{json, Value};
use std::{
    io::Write,
    os::unix::fs::symlink,
    process::{Command, Stdio},
};

#[test]
fn task_lock_survives_restart_and_alternate_sessions() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = crate::fixture::Fixture::new()?;
    let home = scratch.0.clone();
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
            json!({"hookEventName":"PreToolUse","cwd":root,"conversationId":id,"toolCall":{"name":tool,"args":{"Path":path}}}),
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
    drop(scratch);
    Ok(())
}

#[test]
fn installer_preserves_other_hooks() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = crate::fixture::Fixture::new()?;
    let home = scratch.0.clone();
    let dir = home.join(".gemini/config");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("hooks.json");
    let original = br#"{"other":{"enabled":false}}"#;
    std::fs::write(&path, original)?;
    let run = |args: &[&str]| -> Result<Value, Box<dyn std::error::Error>> {
        let o = Command::new(env!("CARGO_BIN_EXE_aegis"))
            .env("HOME", &home)
            .args(args)
            .output()?;
        assert!(o.status.success());
        Ok(serde_json::from_slice(&o.stdout)?)
    };
    run(&["setup", "--dry-run"])?;
    assert_eq!(std::fs::read(&path)?, original);
    let result = run(&["setup"])?;
    assert_eq!(
        std::fs::read(result["backup"].as_str().ok_or("missing backup")?)?,
        original
    );
    assert_eq!(run(&["setup"])?["changed"], false);
    let mut config: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    config["later"] = json!({});
    std::fs::write(&path, config.to_string())?;
    run(&["uninstall"])?;
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(path)?)?,
        json!({"other":{"enabled":false},"later":{}})
    );
    drop(scratch);
    Ok(())
}
