use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn ok(data: Value) -> ! {
    println!("{}", chiribana_native::success(data));
    std::process::exit(0);
}

fn ok_with_events(data: Value, events: Value) -> ! {
    println!("{}", chiribana_native::success_with_events(data, events));
    std::process::exit(0);
}

fn module_id() -> String {
    chiribana_native::module_id().unwrap_or_else(|| "oh_my_keymint".to_string())
}

fn event(name: &str, payload: Value, key: Option<&str>) -> Value {
    chiribana_native::event(&format!("{}:{name}", module_id()), payload, key)
}

fn err(code: &str, message: &str) -> ! {
    eprintln!("{}", message);
    println!("{}", chiribana_native::error(code, message));
    std::process::exit(0);
}

fn keybox_path() -> String {
    env::var("CHIRIBANA_OMK_KEYBOX")
        .unwrap_or_else(|_| "/data/misc/keystore/omk/keybox.xml".to_string())
}

fn config_path() -> String {
    env::var("CHIRIBANA_OMK_CONFIG")
        .unwrap_or_else(|_| "/data/misc/keystore/omk/config.toml".to_string())
}

fn keymint_bin() -> String {
    env::var("CHIRIBANA_OMK_KEYMINT").unwrap_or_else(|_| {
        let module_dir = env::var("CHIRIBANA_MODULE_DIR")
            .unwrap_or_else(|_| "/data/adb/modules/oh_my_keymint".to_string());
        format!("{module_dir}/libs/arm64-v8a/keymint")
    })
}

fn run_keymint(args: &[String]) -> Result<String, String> {
    let output =
        Command::new(keymint_bin()).args(args).output().map_err(|error| error.to_string())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(if stderr.is_empty() { stdout } else { stderr });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn keymint_json(args: &[String], code: &str) -> Value {
    let output = match run_keymint(args) {
        Ok(output) => output,
        Err(error) => err(code, &error),
    };
    serde_json::from_str::<Value>(&output).unwrap_or_else(|_| json!({"raw": output}))
}

fn rkp_local(args: &[String]) -> ! {
    let protocol = args.first().map(String::as_str).unwrap_or("auto");
    let command = vec![
        "--webui-rkp-issue".to_string(),
        "--confirm-issuance".to_string(),
        protocol.to_string(),
    ];
    let value = keymint_json(&command, "rkp_local_failed");
    let events = json!([event("tee.keystore.changed", json!({"reason": "rkp-local"}), None)]);
    ok_with_events(value, events)
}

fn rkp_repair() -> ! {
    let command = vec!["--webui-repair-rkp".to_string(), "--confirm-persistent-write".to_string()];
    let output = match run_keymint(&command) {
        Ok(output) => output,
        Err(error) => err("rkp_repair_failed", &error),
    };
    let value = json!({
        "result": output,
        "completed": output == "rkp_tool_completed",
    });
    let events = json!([event("tee.keystore.changed", json!({"reason": "rkp-repair"}), None)]);
    ok_with_events(value, events)
}

fn rkp_status() -> ! {
    let value = keymint_json(&["--webui-rkp-status".to_string()], "rkp_status_failed");
    ok(value)
}

fn rkp_list() -> ! {
    let value = keymint_json(&["--webui-rkp-list".to_string()], "rkp_list_failed");
    ok(value)
}

fn rkp_import(args: &[String]) -> ! {
    if args.len() != 2 || args[1] != "--confirm-replace" {
        err("invalid_arguments", "RKP import requires an artifact ID and --confirm-replace");
    }
    let id = &args[0];
    if id.len() != 32 || !id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        err("invalid_arguments", "RKP artifact ID must be 32 lowercase hex characters");
    }
    let command =
        vec!["--webui-rkp-import".to_string(), id.clone(), "--confirm-replace".to_string()];
    let output = match run_keymint(&command) {
        Ok(output) => output,
        Err(error) => err("rkp_import_failed", &error),
    };
    let events = json!([
        event(
            "tee.keybox.changed",
            json!({"reason": "rkp-import", "artifactId": id}),
            Some(&format!("keybox-{id}"))
        ),
        event("tee.keystore.changed", json!({"reason": "rkp-import", "artifactId": id}), None),
    ]);
    ok_with_events(
        json!({
            "imported": output == "rkp_imported",
            "result": output,
        }),
        events,
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn keybox_metadata(path: &str) -> Result<Value, String> {
    let metadata = fs::metadata(path).map_err(|error| error.to_string())?;
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    let digest = digest(&SHA256, &bytes);
    Ok(json!({
        "path": path,
        "exists": true,
        "size": metadata.len(),
        "sha256": hex(digest.as_ref()),
        "active": true,
    }))
}

fn keybox_read() -> ! {
    let path = keybox_path();
    match keybox_metadata(&path) {
        Ok(data) => ok(data),
        Err(_) => ok(json!({
            "path": path,
            "exists": false,
            "size": 0,
            "sha256": null,
            "active": false,
        })),
    }
}

fn valid_keybox_bytes(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.contains("<Keybox") && text.contains("</Keybox>")
}

fn keybox_validate() -> ! {
    let path = keybox_path();
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => ok(json!({"path": path, "valid": false, "error": error.to_string()})),
    };
    ok(json!({
        "path": path,
        "valid": valid_keybox_bytes(&bytes),
        "size": bytes.len(),
        "sha256": hex(digest(&SHA256, &bytes).as_ref()),
    }))
}

fn keybox_replace(args: &[String]) -> ! {
    let source = match args.first() {
        Some(value) => value,
        None => err("invalid_arguments", "keybox path is required"),
    };
    let bytes = match fs::read(source) {
        Ok(bytes) => bytes,
        Err(error) => err("read_failed", &error.to_string()),
    };
    if !valid_keybox_bytes(&bytes) {
        err("invalid_keybox", "file is not a valid Keybox XML");
    }
    let path = keybox_path();
    let parent = std::path::Path::new(&path).parent().map(|value| value.to_path_buf());
    if let Some(parent) = parent {
        fs::create_dir_all(&parent).unwrap_or_else(|error| err("write_failed", &error.to_string()));
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or_default();
    let temp = format!("{path}.chiribana.{nonce}");
    if let Err(error) = fs::write(&temp, &bytes) {
        err("write_failed", &error.to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o600));
    }
    if let Err(error) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        err("write_failed", &error.to_string());
    }

    let payload = json!({
        "path": path,
        "size": bytes.len(),
        "sha256": hex(digest(&SHA256, &bytes).as_ref()),
    });
    let key = format!("keybox-{}", payload["sha256"].as_str().unwrap_or("unknown"));
    let events = json!([
        event("tee.keybox.changed", payload.clone(), Some(&key)),
        event(
            "tee.keystore.changed",
            json!({"reason": "keybox-replace", "sha256": payload["sha256"]}),
            None
        ),
    ]);
    ok_with_events(
        json!({
            "path": path,
            "size": bytes.len(),
            "sha256": payload["sha256"],
        }),
        events,
    )
}

fn identity_get() -> ! {
    let path = config_path();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => ok(json!({"path": path, "error": error.to_string()})),
    };
    let mut in_device = false;
    let mut values = std::collections::BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_device = line == "[device]";
            continue;
        }
        if !in_device {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').replace("\\\"", "\"");
        values.insert(key.trim().to_string(), value);
    }
    let get = |key: &str| values.get(key).cloned().unwrap_or_default();
    ok(json!({
        "manufacturer": get("manufacturer"),
        "brand": get("brand"),
        "model": get("model"),
        "device": get("device"),
        "product": get("product"),
        "source": path,
    }))
}

fn rkp_remove(args: &[String]) -> ! {
    if args.len() != 2 || args[1] != "--confirm-remove" {
        err("invalid_arguments", "RKP removal requires an artifact ID and --confirm-remove");
    }
    let id = &args[0];
    if id.len() != 32 || !id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        err("invalid_arguments", "RKP artifact ID must be 32 lowercase hex characters");
    }
    let command =
        vec!["--webui-rkp-remove".to_string(), id.clone(), "--confirm-remove".to_string()];
    let output = match run_keymint(&command) {
        Ok(output) => output,
        Err(error) => err("rkp_remove_failed", &error),
    };
    ok(json!({
        "removed": output == "rkp_removed",
        "artifactId": id,
        "result": output,
    }))
}

fn process_pid(name: &str) -> Value {
    match Command::new("pidof").arg(name).output() {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            json!({"running": true, "pids": text})
        }
        _ => json!({"running": false, "pids": ""}),
    }
}

fn keystore_status() -> ! {
    ok(json!({
        "keymint": process_pid("keymint"),
        "keystore2": process_pid("keystore2"),
        "injector": process_pid("daemon-injector"),
        "keybox": keybox_metadata(&keybox_path()).ok(),
    }))
}

fn events_accept(args: &[String]) -> ! {
    ok(json!({
        "accepted": true,
        "event": args.first().cloned().unwrap_or_default(),
    }))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let capability = args.get(1).map(String::as_str).unwrap_or("");
    let method = args.get(2).map(String::as_str).unwrap_or("");
    match (capability, method) {
        ("tee.keybox", "read") => keybox_read(),
        ("tee.keybox", "validate") => keybox_validate(),
        ("tee.keybox", "replace") => keybox_replace(&args[3..]),
        ("tee.identity", "get") => identity_get(),
        ("tee.keystore", "status") => keystore_status(),
        ("tee.rkp.local", "local") => rkp_local(&args[3..]),
        ("tee.rkp.local", "status") => rkp_status(),
        ("tee.rkp.local", "list") => rkp_list(),
        ("tee.rkp.local", "import") => rkp_import(&args[3..]),
        ("tee.rkp.local", "remove") => rkp_remove(&args[3..]),
        ("tee.rkp.repair", "repair") => rkp_repair(),
        ("events", "accept") => events_accept(&args[3..]),
        ("events", "poll") => ok(json!({"events": []})),
        _ => err("not_supported", "unsupported provider method"),
    }
}
