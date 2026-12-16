//! Opt-in MCP Apps interoperability probe. No control over task policy.
use serde_json::{json, Value};
use std::sync::Mutex;

pub(super) const URI: &str = "ui://aegis/probe.html";
const MIME: &str = "text/html;profile=mcp-app";
pub(super) fn resource() -> Value {
    json!({"uri":URI,"name":"AEGIS compatibility probe","mimeType":MIME})
}
pub(super) fn contents() -> Value {
    json!({"uri":URI,"mimeType":MIME,"text":HTML})
}

#[derive(Default, Debug)]
pub(super) struct Probe(Mutex<(bool, u64)>);
impl Probe {
    pub(super) fn call(&self, args: &Value) -> Option<Value> {
        let mut state = self.0.lock().ok()?;
        if args != &json!({}) {
            let enabled = args.get("enabled")?.as_bool()?;
            if args != &json!({"enabled":enabled}) {
                return None;
            }
            state.0 = enabled;
            state.1 = state.1.checked_add(1)?;
        }
        Some(json!({"probeOnly":true,"enabled":state.0,"clicks":state.1,
 "testReceipt":RECEIPT}))
    }
}

const HTML: &str = r#"<!doctype html><meta charset=utf-8><strong>AEGIS · Test</strong>
<output>Connecting</output> <button disabled>Enable</button><button disabled>Disable</button>
<details><summary>Test receipt</summary><pre></pre></details>
<script>
let id=0;
const send=(method,params,notify=false)=>parent.postMessage({jsonrpc:'2.0',...notify?{}:{id:++id},method,params},'*');
const buttons=[...document.querySelectorAll('button')];
function call(args){
 buttons.forEach(b=>b.disabled=true);
 send('tools/call',{name:'aegis_ui_probe',arguments:args});
}
window.addEventListener('message',e=>{
 const m=e.data;
 if(e.source!==parent||m?.jsonrpc!=='2.0'||m.id!==id)return;
 if(m.error){document.querySelector('output').textContent='Unavailable';return}
 if(id===1){send('ui/notifications/initialized',{},true);call({});return}
 const s=m.result?.structuredContent;
 if(!s?.probeOnly)return;
 document.querySelector('output').textContent=(s.enabled?'On':'Off')+' · '+s.clicks;
 document.querySelector('pre').textContent=s.testReceipt;
 buttons.forEach((b,i)=>{b.disabled=false;b.onclick=()=>call({enabled:i===0})});
});
send('ui/initialize',{appInfo:{name:'AEGIS probe',version:'1'},appCapabilities:{},protocolVersion:'2026-01-26'});
</script>"#;
const RECEIPT: &str = r#"
AEGIS test receipt | Incomplete | no validation
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgo5lZ5po9GUbdWpkG8SGkaWjWVU
/v/A2bN9b74BDa9eAAAAALYWVnaXMtcHJvYmUAAAAAAAAABnNoYTUxMgAAAFMAAAALc3No
LWVkMjU1MTkAAABAyN0dtpdnKPMdxGLU3+5k6m14px6kuG5qOwKPQgmUWdMcWk2QQjZTNj
Zz/tReEi6XUbeg6p2DYZacRFrnGy8IAQ==
-----END SSH SIGNATURE-----
probe ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKOZWeaaPRlG3VqZBvEhpGlo1lVP7/wNmzfW++AQ2vXg test-only
"#;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clicks_only_affect_the_current_probe() {
        let p = Probe::default();
        for (i, enabled) in [true, false].into_iter().enumerate() {
            let v = p.call(&json!({"enabled":enabled})).unwrap_or_default();
            assert_eq!(v["enabled"], enabled);
            assert_eq!(v["clicks"], i + 1);
        }
        assert!(p.call(&json!({"enabled":true,"mode":"OFF"})).is_none());
        assert_eq!(
            Probe::default().call(&json!({})).unwrap_or_default()["clicks"],
            0
        );
    }
}
