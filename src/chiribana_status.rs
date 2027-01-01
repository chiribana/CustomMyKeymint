//! Read-only process metadata shared by the module and standalone Android diagnostics.
use serde_json::{json, Value};
use std::process::Command;

pub(crate) fn process_pid(name: &str) -> Value {
    match Command::new("pidof").arg(name).output() {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            json!({"running": true, "pids": text})
        }
        _ => json!({"running": false, "pids": ""}),
    }
}

pub(crate) fn snapshot() -> Value {
    json!({
        "keymint": process_pid("keymint"),
        "keystore2": process_pid("keystore2"),
    })
}
