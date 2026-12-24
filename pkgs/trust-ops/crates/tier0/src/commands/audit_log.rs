// SPDX-License-Identifier: Apache-2.0
//! The audit files of a ceremony directory (design 12.3): starting the one for
//! this run, and reading them all back in order.
//!
//! One file per run. A run's header names the file before it and that file's
//! last hash (`prev_run`, `prev_run_head`), so the files form one chain and a
//! removed or altered run shows as a break. The order is that chain, never the
//! clock: a run made with a wrong clock stays where it was made.

use std::fs::File;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FlockOperation, flock};
use serde_json::Value;
use trust_ops_core::audit::{self, AuditLog, Detail, FileSink, Sha256Hex};
use trust_ops_core::roster::tier0::is_root_name;

/// A clock before this (2020-09-13, in ms) is not set.
const UNSET_CLOCK_MS: u64 = 1_600_000_000_000;

/// How far behind the newest run the clock may be: hosts differ a little.
const CLOCK_TOLERANCE_MS: u64 = 10 * 60 * 1000;

/// Milliseconds since the epoch; 0 for a clock before it.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// One run's file, its hash chain verified.
pub struct Run {
    /// File name without `.jsonl`.
    pub stem: String,
    /// Its complete entries, the header first.
    pub entries: Vec<Value>,
    /// Hash of its last complete entry.
    pub head: String,
    /// The file ends in a line that was not finished: a crash while writing.
    pub unfinished: bool,
}

impl Run {
    /// A text field of the header.
    pub fn header(&self, key: &str) -> Option<&str> {
        self.entries.first()?["detail"][key].as_str()
    }

    /// Time of the header.
    fn ts(&self) -> u64 {
        self.entries
            .first()
            .and_then(|e| e["ts"].as_u64())
            .unwrap_or(0)
    }

    /// Time of the latest entry.
    fn newest_ts(&self) -> u64 {
        self.entries
            .iter()
            .filter_map(|e| e["ts"].as_u64())
            .max()
            .unwrap_or(0)
    }

    /// Whether this run says it came right after `before`.
    fn follows(&self, before: &Self) -> bool {
        self.header("prev_run") == Some(before.stem.as_str())
            && self.header("prev_run_head") == Some(before.head.as_str())
    }
}

/// Read and verify one file. `None` for a file with no complete line: a run
/// that crashed before it wrote its header.
fn read_run(path: &Path) -> Result<Option<Run>, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let complete = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    if complete == 0 {
        return Ok(None);
    }
    let report = audit::verify_reader(&bytes[..complete], None).map_err(|e| e.to_string())?;
    let entries = bytes[..complete]
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    Ok(Some(Run {
        stem: path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        entries,
        head: report.head,
        unfinished: complete != bytes.len(),
    }))
}

/// The runs of an audit directory, in chain order, and what is wrong with them.
pub struct Runs {
    /// Oldest first. Runs outside the chain come last, by time.
    pub runs: Vec<Run>,
    /// How many of `runs`, from the start, form the chain.
    chained: usize,
    /// Unreadable files and breaks in the chain.
    pub problems: Vec<String>,
}

impl Runs {
    /// The last run of the chain, which the next one follows.
    pub fn tip(&self) -> Option<&Run> {
        self.chained.checked_sub(1).map(|i| &self.runs[i])
    }
}

/// Read every `*.jsonl` of `dir` and put them in chain order.
pub fn read_runs(dir: &Path) -> Runs {
    let mut problems = Vec::new();
    let mut loose = Vec::new();
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    paths.sort();
    for path in paths {
        match read_run(&path) {
            Ok(Some(run)) => loose.push(run),
            Ok(None) => {}
            Err(e) => problems.push(format!(
                "{}: {e}",
                path.file_name().unwrap_or_default().to_string_lossy()
            )),
        }
    }
    loose.sort_by(|a, b| (a.ts(), &a.stem).cmp(&(b.ts(), &b.stem)));

    let mut runs: Vec<Run> = Vec::new();
    if let Some(first) = loose
        .iter()
        .position(|r| r.header("prev_run") == Some("none"))
    {
        runs.push(loose.remove(first));
        while let Some(last) = runs.last() {
            let Some(next) = loose.iter().position(|r| r.follows(last)) else {
                break;
            };
            runs.push(loose.remove(next));
        }
    }
    let chained = runs.len();
    for run in &loose {
        let prev = run.header("prev_run").unwrap_or("nothing");
        problems.push(format!(
            "{}.jsonl follows {prev}, which is not the run before it in the chain: a run was \
             removed, altered, or two ran at once",
            run.stem
        ));
    }
    runs.append(&mut loose);
    Runs {
        runs,
        chained,
        problems,
    }
}

/// The audit directory held for one run. Dropping it lets go; so does the
/// kernel after a crash.
pub struct RunLock(File);

impl Drop for RunLock {
    fn drop(&mut self) {
        // by hand: a child process being started holds a copy of the handle
        // until it execs, and closing ours alone would leave the lock with it
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

/// Take the audit directory for this run.
fn lock(dir: &Path) -> Result<RunLock, String> {
    let at = |e: std::io::Error| format!("{}: {e}", dir.display());
    let handle = File::open(dir).map_err(at)?;
    flock(&handle, FlockOperation::NonBlockingLockExclusive).map_err(|e| {
        if e == rustix::io::Errno::WOULDBLOCK {
            format!("another run is using {}; let it end first", dir.display())
        } else {
            at(e.into())
        }
    })?;
    Ok(RunLock(handle))
}

/// Create the audit directory (0700) and the file of this run, and write its
/// header. The id carries the millisecond clock and the process id so two
/// ceremonies never share a file.
///
/// A clock that is not set, or behind the newest run by more than a few
/// minutes, is refused: certificates are dated by it. `accept_clock_step`
/// overrides the second, and the header records that it did.
pub fn start(
    dir: &Path,
    actor: &str,
    label: &str,
    operation: &str,
    mut header: Detail,
    accept_clock_step: bool,
) -> Result<(AuditLog, PathBuf, RunLock), String> {
    // the label becomes part of a file name, and the session opens before the
    // manifest's validation verdict is acted on
    if !is_root_name(label) {
        return Err(format!(
            "root_of_trust {label:?} cannot name an audit file (see `roster validate`)"
        ));
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let held = lock(dir)?;
    let now = now_ms();
    if now < UNSET_CLOCK_MS {
        return Err("this host's clock is not set; set the date first".into());
    }
    let before = read_runs(dir);
    let newest = before.runs.iter().map(Run::newest_ts).max().unwrap_or(0);
    if now + CLOCK_TOLERANCE_MS < newest {
        if !accept_clock_step {
            return Err(format!(
                "this host's clock is {} minutes behind the newest audit run; set the date, or \
                 pass --accept-clock-step if this clock is the right one",
                (newest - now) / 60_000
            ));
        }
        header = header
            .flag("clock_step_accepted", true)
            .map_err(|e| e.to_string())?;
    }
    let header = match before
        .tip()
        .and_then(|r| Some((r.stem.clone(), Sha256Hex::from_hex(&r.head)?)))
    {
        Some((stem, head)) => header
            .identifier("prev_run", &stem)
            .and_then(|d| d.sha256("prev_run_head", &head)),
        None if before.runs.is_empty() => header.identifier("prev_run", "none"),
        None => {
            return Err(format!(
                "{} holds runs but no readable first one; run `verify` and repair the tree",
                dir.display()
            ));
        }
    }
    .map_err(|e| e.to_string())?;
    let ceremony_id = format!("{label}-{now}-{}-{operation}", std::process::id());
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
    // the lines are synced as they are written; the new name needs its own
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok((log, path, held))
}

#[cfg(test)]
mod tests;
