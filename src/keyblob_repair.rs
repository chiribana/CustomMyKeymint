//! Explicit repair for OMK KeyBlob decryption failures.
//!
//! Pins the current system vbmeta trust inputs and removes the old OMK data
//! that was encrypted with a different boot key. The caller must reboot after
//! this succeeds so the service is recreated against the pinned inputs.

use std::{collections::HashSet, fs, io, path::Path, time::Duration};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::{
    config::{self, TrustValueSpec},
    plat::vbmeta,
};

const OMK_DATA_DIR: &str = "/data/misc/keystore/omk/data";
const OMK_STATE_DIR: &str = "/data/adb/omk";
const OMK_MODULE_MARKER: &str = "/oh_my_keymint/";

#[derive(Serialize)]
struct RepairResult {
    vb_key: String,
    vb_hash: String,
}

#[derive(Clone, Debug)]
struct ProcInfo {
    pid: i32,
    ppid: i32,
    args: Vec<String>,
}

pub fn run() -> Result<String> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("KeyBlob repair requires root");
    }

    let mut config = config::load_config_file().context("failed to load OMK config.toml")?;
    let device_locked = config.trust.device_locked;
    let (vb_key, vb_hash) = vbmeta::current_system_trust_values(device_locked)
        .context("failed to resolve the current system vbmeta trust values")?;

    // Stop the writers before deleting their data. Otherwise the daemon can
    // recreate the stale keymaster database immediately after deletion.
    stop_omk_processes().context("failed to stop OMK daemons")?;

    config.trust.vb_key = TrustValueSpec::Hex(vb_key);
    config.trust.vb_hash = TrustValueSpec::Hex(vb_hash);
    config::persist_config_file(&config).context("failed to persist pinned vbmeta trust values")?;

    let persisted = config::load_config_file().context("failed to verify persisted OMK config")?;
    if persisted.trust.vb_key != TrustValueSpec::Hex(vb_key)
        || persisted.trust.vb_hash != TrustValueSpec::Hex(vb_hash)
    {
        bail!("persisted vbmeta trust values did not match the repaired values");
    }

    clear_directory(Path::new(OMK_DATA_DIR))
        .with_context(|| format!("failed to clear OMK data directory {OMK_DATA_DIR}"))?;
    if fs::read_dir(OMK_DATA_DIR)
        .with_context(|| format!("failed to verify cleared OMK data directory {OMK_DATA_DIR}"))?
        .next()
        .is_some()
    {
        bail!("OMK data directory {OMK_DATA_DIR} is not empty after cleanup");
    }
    remove_pid_files(Path::new(OMK_STATE_DIR)).context("failed to remove OMK pid files")?;

    // The WebUI reboots immediately after this command returns. Flush the
    // config and deletion so the old database cannot reappear after the reboot.
    unsafe {
        libc::sync();
    }

    serde_json::to_string(&RepairResult {
        vb_key: hex::encode(vb_key),
        vb_hash: hex::encode(vb_hash),
    })
    .context("failed to encode KeyBlob repair result")
}

fn clear_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect directory {}", path.display()))?;
    if !metadata.file_type().is_dir() {
        bail!("{} is not a directory", path.display());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child)?;
        if metadata.file_type().is_dir() {
            fs::remove_dir_all(&child)
                .with_context(|| format!("failed to remove {}", child.display()))?;
        } else {
            fs::remove_file(&child)
                .with_context(|| format!("failed to remove {}", child.display()))?;
        }
    }
    Ok(())
}

fn remove_pid_files(state_dir: &Path) -> Result<()> {
    for entry in fs::read_dir(state_dir)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().ends_with(".pid") {
            let path = entry.path();
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("failed to remove pid file {}", path.display()))
                }
            }
        }
    }
    Ok(())
}

fn stop_omk_processes() -> Result<()> {
    let self_pid = std::process::id() as i32;
    for _ in 0..5 {
        let processes = list_processes();
        let daemon_roots = pid_file_roots(&processes);
        let targets = collect_targets(&processes, &daemon_roots, self_pid);
        if targets.is_empty() {
            return Ok(());
        }

        // Kill the shell daemons first so they cannot restart the child while
        // the rest of the process set is being stopped.
        for pid in targets
            .iter()
            .filter(|pid| is_daemon_pid(&processes, **pid))
            .copied()
            .collect::<Vec<_>>()
        {
            kill_pid(pid)?;
        }
        for pid in &targets {
            kill_pid(*pid)?;
        }

        std::thread::sleep(Duration::from_millis(150));
    }
    let processes = list_processes();
    let remaining = collect_targets(&processes, &pid_file_roots(&processes), self_pid);
    if remaining.is_empty() {
        Ok(())
    } else {
        bail!("OMK processes are still running: {remaining:?}")
    }
}

fn kill_pid(pid: i32) -> Result<()> {
    if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(error).with_context(|| format!("failed to stop process {pid}"))
}

fn list_processes() -> Vec<ProcInfo> {
    let mut processes = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return processes;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|pid| *pid > 1)
        else {
            continue;
        };
        let args = read_cmdline(pid);
        if args.is_empty() {
            continue;
        }
        let Some(ppid) = read_ppid(pid) else {
            continue;
        };
        processes.push(ProcInfo { pid, ppid, args });
    }
    processes
}

fn read_cmdline(pid: i32) -> Vec<String> {
    let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return Vec::new();
    };
    bytes
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

fn read_ppid(pid: i32) -> Option<i32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after_comm) = stat.rsplit_once(')')?;
    let mut fields = after_comm.split_whitespace();
    fields.next()?;
    fields.next()?.parse::<i32>().ok()
}

fn pid_file_roots(processes: &[ProcInfo]) -> HashSet<i32> {
    let mut roots = HashSet::new();
    for name in ["keymint-daemon.pid", "injector-daemon.pid"] {
        let path = Path::new(OMK_STATE_DIR).join(name);
        let Ok(contents) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(pid) = contents.trim().parse::<i32>() else {
            continue;
        };
        if let Some(process) = processes.iter().find(|process| process.pid == pid) {
            if is_omk_daemon(process) {
                roots.insert(pid);
            }
        }
    }
    roots
}

fn collect_targets(processes: &[ProcInfo], roots: &HashSet<i32>, self_pid: i32) -> HashSet<i32> {
    let mut targets = HashSet::new();
    let mut pending: Vec<i32> = roots.iter().copied().collect();
    while let Some(pid) = pending.pop() {
        if !targets.insert(pid) {
            continue;
        }
        for process in processes.iter().filter(|process| process.ppid == pid) {
            pending.push(process.pid);
        }
    }
    for process in processes {
        if process.pid == self_pid {
            continue;
        }
        if is_omk_daemon(process) || is_omk_service(process) {
            targets.insert(process.pid);
        }
    }
    targets.remove(&1);
    targets.remove(&self_pid);
    targets
}

fn is_omk_daemon(process: &ProcInfo) -> bool {
    process.args.iter().any(|arg| {
        arg.contains(OMK_MODULE_MARKER)
            && (arg.ends_with("/daemon") || arg.ends_with("/daemon-injector"))
    })
}

fn is_omk_service(process: &ProcInfo) -> bool {
    let Some(executable) = process.args.first() else {
        return false;
    };
    if !executable.contains(OMK_MODULE_MARKER) {
        return false;
    }
    Path::new(executable)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "keymint" || name == "injector")
}

fn is_daemon_pid(processes: &[ProcInfo], pid: i32) -> bool {
    processes.iter().any(|process| process.pid == pid && is_omk_daemon(process))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("omk-keyblob-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }

    #[test]
    fn clear_directory_removes_files_and_subdirectories_but_keeps_root() {
        let root = temp_dir("clear");
        fs::write(root.join("keymaster.db"), b"old").unwrap();
        fs::create_dir(root.join("rkp-artifacts")).unwrap();
        fs::write(root.join("rkp-artifacts").join("result"), b"data").unwrap();

        clear_directory(&root).unwrap();

        assert!(root.is_dir());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn clear_directory_rejects_non_directory_paths() {
        let root = temp_dir("file");
        let file = root.join("not-a-dir");
        fs::write(&file, b"data").unwrap();
        assert!(clear_directory(&file).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn omk_process_matching_ignores_unrelated_processes() {
        let daemon = ProcInfo {
            pid: 10,
            ppid: 1,
            args: vec!["sh".into(), "/data/adb/modules/oh_my_keymint/daemon".into()],
        };
        let service = ProcInfo {
            pid: 11,
            ppid: 10,
            args: vec!["/data/adb/modules/oh_my_keymint/libs/arm64-v8a/keymint".into()],
        };
        let helper = ProcInfo {
            pid: 12,
            ppid: 1,
            args: vec!["/data/adb/modules/oh_my_keymint/libs/arm64-v8a/keymint".into()],
        };
        let unrelated = ProcInfo {
            pid: 13,
            ppid: 1,
            args: vec!["/system/bin/sh".into(), "/data/adb/modules/other/daemon".into()],
        };
        assert!(is_omk_daemon(&daemon));
        assert!(is_omk_service(&service));
        assert!(is_omk_service(&helper));
        assert!(!is_omk_daemon(&unrelated));

        let processes = vec![daemon, service, helper, unrelated];
        let mut roots = HashSet::new();
        roots.insert(10);
        let targets = collect_targets(&processes, &roots, 12);
        assert!(targets.contains(&10));
        assert!(targets.contains(&11));
        assert!(!targets.contains(&12));
        assert!(!targets.contains(&13));
    }
}
