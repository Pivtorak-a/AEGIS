#![no_main]

use aegis_policy::AegisConfig;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(cfg) = toml::from_str::<AegisConfig>(raw) {
            let _ = cfg.validate();
        }
    }
});
