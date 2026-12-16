//! Local discovery and reversible Antigravity hook registration.
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

struct Provider(&'static str, &'static str);
trait Probe {
    async fn capabilities(self) -> Value;
}
impl Probe for Provider {
    async fn capabilities(self) -> Value {
        let Self(name, bin) = self;
        tokio::task::spawn_blocking(move||{
 let runner=aegis_core::ToolRunner::with_timeout(true,5);
 let run=|flag:&str|runner.run(Path::new("."),bin,&[flag]);
 let version=run("--version");
 if !version.is_success(){return json!({"provider":name,"available":false})}
 let help=run("--help");
 let text=format!("{} {}",help.stdout,help.stderr);
 let flags=["mcp","acp","app-server","plugin","remote-control"].into_iter().filter(|s|text.contains(s)).collect::<Vec<_>>();
 json!({"provider":name,"available":true,"version":version.stdout.trim(),"advertised":flags})
 }).await.unwrap_or_else(|_|json!({"provider":name,"available":false}))
    }
}
fn discover() -> io::Result<Value> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(2)
        .build()?;
    Ok(rt.block_on(async {
        let mut result = Vec::new();
        for provider in [
            Provider("Antigravity", "agy"),
            Provider("Codex", "codex"),
            Provider("Claude Code", "claude"),
        ] {
            result.push(provider.capabilities().await);
        }
        Value::Array(result)
    }))
}

#[cfg(unix)]
fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

#[cfg(unix)]
fn configure(remove: bool, dry: bool) -> Result<Value, Box<dyn std::error::Error>> {
    let home = std::env::home_dir().ok_or("missing home")?.canonicalize()?;
    let dir = home.join(".gemini/config");
    if home.join(".gemini").is_symlink() || dir.is_symlink() {
        return Err("inspect linked config directory manually".into());
    }
    let file = dir.join("hooks.json");
    if file.is_symlink() {
        return Err("linked hooks file".into());
    }
    let exe = std::env::current_exe()?.canonicalize()?;
    let cmd = format!(
        "'{}' hook",
        exe.to_str()
            .ok_or("invalid executable path")?
            .replace('\'', "'\"'\"'")
    );
    let handler = json!({"type":"command","command":cmd});
    let entry = json!({"PreInvocation":[handler],"PreToolUse":[{"matcher":".*","hooks":[handler]}],"Stop":[handler]});
    let read = || match fs::read(&file) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    let old = read()?;
    let mut v: Value = serde_json::from_slice(old.as_deref().unwrap_or(b"{}"))?;
    let map = v.as_object_mut().ok_or("invalid hooks file")?;
    let key = "aegis-native";
    match map.get(key) {
        Some(value) if value != &entry => {
            return Err("conflicting entry, refusing to overwrite".into())
        }
        Some(_) if remove => {
            map.remove(key);
        }
        None if !remove => {
            map.insert(key.into(), entry);
        }
        _ => return Ok(json!({"changed":false})),
    }
    if dry {
        return Ok(json!({"would_change":file}));
    }
    fs::create_dir_all(&dir)?;
    let lock = fs::File::open(&dir)?;
    lock.try_lock()?;
    let id = aegis_core::generate_run_id();
    let backup = dir.join(format!("hooks.{id}.bak"));
    if let Some(data) = &old {
        write_new(&backup, data)?;
    }
    let tmp = dir.join(format!(".hooks.{id}.tmp"));
    write_new(&tmp, &serde_json::to_vec_pretty(&v)?)?;
    if read()? != old {
        return Err("concurrent edit".into());
    }
    fs::rename(tmp, &file)?;
    lock.sync_all()?;
    Ok(json!({"changed":true,"backup":old.map(|_|backup)}))
}

pub(crate) fn run(action: &str, dry: bool) -> Result<i32, String> {
    let result = match action {
        "list" => discover().map_err(|e| e.to_string())?,
        #[cfg(unix)]
        "install" | "remove" => configure(action == "remove", dry).map_err(|e| e.to_string())?,
        _ => return Err("expected list, install or remove on Unix".into()),
    };
    println!("{result}");
    Ok(0)
}

#[cfg(target_os = "linux")]
pub(crate) fn connect(
    action: &str,
    provider: &str,
    socket: &Path,
    dry: bool,
) -> Result<i32, Box<dyn std::error::Error>> {
    use std::{
        env,
        path::PathBuf,
        process::{Command, Stdio},
    };
    const NAME: &str = "aegis-strict";
    if !socket.is_absolute() {
        return Err("absolute broker socket required".into());
    }
    let home = env::home_dir().ok_or("missing home")?;
    let config = match provider {
        "agy" => home.join(".gemini/config/mcp_config.json"),
        "codex" => env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".codex"))
            .join("config.toml"),
        "claude" => env::var_os("CLAUDE_CONFIG_DIR")
            .map(PathBuf::from)
            .unwrap_or(home)
            .join(".claude.json"),
        _ => return Err("expected agy, codex or claude".into()),
    };
    if !config.is_absolute() || config.is_symlink() {
        return Err("unsafe provider path".into());
    }
    let binary = env::current_exe()?.canonicalize()?;
    let mut expected = json!({"command":binary,"args":["broker",socket,"mcp"]});
    if provider == "agy" {
        expected["disabled"] = json!(false);
    }
    if provider == "claude" {
        expected["type"] = json!("stdio");
        expected["env"] = json!({});
    }
    let load = || -> Result<(Option<String>, Option<Value>), Box<dyn std::error::Error>> {
        let raw = match fs::read_to_string(&config) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((None, None)),
            Err(e) => return Err(e.into()),
        };
        let object: Value = if provider == "codex" {
            serde_json::to_value(toml::from_str::<toml::Value>(&raw)?)?
        } else {
            serde_json::from_str(&raw)?
        };
        let servers = &object[if provider == "codex" {
            "mcp_servers"
        } else {
            "mcpServers"
        }];
        if !servers.is_null() && !servers.is_object() {
            return Err("invalid MCP config".into());
        }
        Ok((Some(raw), servers.get(NAME).cloned()))
    };
    let (old, entry) = load()?;
    let install = match action {
        "install" => true,
        "remove" => false,
        _ => return Err("expected install or remove".into()),
    };
    if entry.as_ref().is_some_and(|v| v != &expected) {
        return Err("conflicting or edited MCP entry, refusing replacement".into());
    }
    if install == entry.is_some() {
        println!("unchanged");
        return Ok(0);
    }
    if dry {
        println!("would {action} {NAME} for {provider}");
        return Ok(0);
    }
    if let Some(text) = &old {
        let file = config.with_extension(format!("{}.bak", aegis_core::generate_run_id()));
        write_new(&file, text.as_bytes())?;
        println!("backup {}", file.display());
    }
    if load()?.0 != old {
        return Err("provider configuration changed".into());
    }
    let mut c = Command::new("/usr/bin/timeout");
    c.args([
        "-k",
        "2",
        "25",
        provider,
        "mcp",
        if install { "add" } else { "remove" },
    ]);
    if provider == "claude" {
        c.args(["-s", "user"]);
    }
    c.arg(NAME);
    if install {
        c.arg("--").arg(binary).arg("broker").arg(socket).arg("mcp");
    }
    let result = c
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !result.success() || load()?.1 != install.then_some(expected) {
        return Err("provider update unconfirmed, check settings and backup".into());
    }
    println!("{provider} {action} confirmed");
    Ok(0)
}
