#![no_main]

use aegis_agent::{McpServer, McpServerConfig};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
static ROOT: OnceLock<std::path::PathBuf> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let srv = McpServer::new(McpServerConfig {
            workspace_root: ROOT.get_or_init(|| {
                let root = std::env::temp_dir().join(format!("aegis-fuzz-{}", std::process::id()));
                std::fs::create_dir(&root).expect("isolated fuzz fixture");
                root
            }).clone(),
            allow_validate: false,
        });
        let _ = srv.handle_line(raw);
    }
});
