#![no_main]

use aegis_agent::{McpServer, McpServerConfig};
use libfuzzer_sys::fuzz_target;
#[path = "../../crates/fixture.rs"]
mod fixture;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let scratch = fixture::Fixture::new().expect("isolated fuzz fixture");
        let srv = McpServer::new(McpServerConfig {
            workspace_root: scratch.0.clone(),
            allow_validate: false,
        });
        let _ = srv.handle_line(raw);
    }
});
