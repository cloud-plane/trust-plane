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
