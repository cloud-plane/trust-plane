// SPDX-License-Identifier: Apache-2.0
//! Starting the per-ceremony audit file (design 12.3).

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use trust_ops_core::audit::{AuditLog, Detail, FileSink};

/// Milliseconds since the epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The run before this one, if the directory holds any: its file stem and the
/// hash of its last entry. A run's header names them, so the files form one
/// chain and a removed run shows as a break.
fn previous_run(dir: &Path) -> Option<(String, String)> {
    let mut newest: Option<(u64, String, String)> = None;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|x| x != "jsonl") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let (Some(first), Some(last)) = (text.lines().next(), text.lines().last()) else {
            continue;
        };
        let (Ok(first), Ok(last)) = (
            serde_json::from_str::<serde_json::Value>(first),
            serde_json::from_str::<serde_json::Value>(last),
        ) else {
            continue;
        };
        let (Some(ts), Some(head)) = (first["ts"].as_u64(), last["line_hash"].as_str()) else {
            continue;
        };
        let stem = path.file_stem()?.to_string_lossy().into_owned();
        if newest.as_ref().is_none_or(|(t, ..)| ts >= *t) {
            newest = Some((ts, stem, head.to_owned()));
        }
    }
    newest.map(|(_, stem, head)| (stem, head))
}

/// Create the audit directory (0700) and the ceremony file, and write the
/// header. The id carries the millisecond clock and the process id so two
/// ceremonies never share a file.
pub fn start(
    dir: &Path,
    actor: &str,
    label: &str,
    operation: &str,
    header: Detail,
) -> Result<(AuditLog, PathBuf), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    // the label becomes part of a file name, and the session opens before the
    // manifest's validation verdict is acted on
    if !trust_ops_core::roster::tier0::is_root_name(label) {
        return Err(format!(
            "root_of_trust {label:?} cannot name an audit file (see `roster validate`)"
        ));
    }
    let header = match previous_run(dir).and_then(|(stem, head)| {
        let sha = trust_ops_core::audit::Sha256Hex::from_hex(&head)?;
        Some((stem, sha))
    }) {
        Some((stem, head)) => header
            .text("prev_run", &stem)
            .and_then(|d| d.sha256("prev_run_head", &head)),
        None => header.text("prev_run", "none"),
    }
    .map_err(|e| e.to_string())?;
    let ceremony_id = format!("{label}-{}-{}-{operation}", now_ms(), std::process::id());
    let path = dir.join(format!("{ceremony_id}.jsonl"));
    let sink = FileSink::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let log = AuditLog::start(
        Box::new(sink),
        Box::new(now_ms),
        actor,
        &ceremony_id,
        header,
    )
    .map_err(|e| e.to_string())?;
    Ok((log, path))
}
