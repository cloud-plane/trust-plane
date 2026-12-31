// SPDX-License-Identifier: Apache-2.0
//! One run of the reconciler (design 14.3): take the commit, validate its file,
//! compare the whole of SPIRE with it and write the differences.

use std::fs::{self, File};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use rustix::fs::{FlockOperation, flock};
use serde::Deserialize;
use serde_json::Value;

use crate::Update;
use crate::{Config, Declaration, Entry, Plan, Source, data_json, parse, parse_show, plan};

/// The node's configuration of its reconciler.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Site repository.
    pub url: String,
    /// Protected branch.
    pub branch: String,
    /// Clone, lock and marks of the reconciler.
    pub state_dir: PathBuf,
    /// SSH signer keys.
    pub ssh_keys: Vec<String>,
    /// GPG signer keys.
    pub gpg_key_files: Vec<PathBuf>,
    /// Trust domain of the site.
    pub trust_domain: String,
    /// Declared federation peers.
    pub peers: Vec<String>,
    /// Deletions a run may make unattended.
    pub delete_limit: usize,
    /// How long the node may stay behind the branch before it is alerted on.
    pub stale_after_seconds: u64,
    /// Admin socket of the SPIRE server.
    pub socket: PathBuf,
    /// The `spire-server` program.
    pub spire_server: PathBuf,
}

/// What a run may do.
pub enum Mode {
    /// Compare and report, write nothing.
    Verify,
    /// Write the differences.
    Apply {
        /// Unmanaged entries to delete, by ID.
        prune: Vec<String>,
        /// Deletion limit of this run, instead of the configured one.
        max_deletions: Option<usize>,
    },
}

/// What a run found and did.
#[derive(Debug, Default)]
pub struct Report {
    /// Writes made, or for [`Mode::Verify`] the writes that would be made.
    pub changes: Vec<String>,
    /// What a person has to look at.
    pub alerts: Vec<String>,
    /// Whether SPIRE may not hold the declaration.
    pub failed: bool,
    /// The commit whose declaration this run set out to write.
    pub accepted: Option<String>,
    /// The commit SPIRE holds after this run.
    pub applied: Option<String>,
}

impl Report {
    fn fail(&mut self, why: String) {
        self.alerts.push(why);
        self.failed = true;
    }
}

/// The run could not look at SPIRE or the repository.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct ReconcileError {
    /// Why the run could not go on.
    pub why: String,
    /// What it had found by then, which is alerted on as well.
    pub alerts: Vec<String>,
}

impl ReconcileError {
    fn new(why: String) -> Self {
        Self {
            why,
            alerts: Vec::new(),
        }
    }
}

macro_rules! from {
    ($($from:ty),*) => {$(
        impl From<$from> for ReconcileError {
            fn from(e: $from) -> Self {
                Self::new(e.to_string())
            }
        }
    )*};
}
from!(
    std::io::Error,
    rustix::io::Errno,
    crate::SourceError,
    crate::LiveError
);

struct Spire<'a>(&'a Settings);

impl Spire<'_> {
    fn run(&self, args: &[&str]) -> Result<Vec<u8>, ReconcileError> {
        let out = Command::new(&self.0.spire_server)
            .args(args)
            .arg("-socketPath")
            .arg(&self.0.socket)
            .args(["-output", "json"])
            .output()?;
        if !out.status.success() {
            return Err(ReconcileError::new(format!(
                "spire-server {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(out.stdout)
    }

    /// Peers of the declaration whose bundle SPIRE lacks.
    fn without_bundle(&self, declaration: &Declaration) -> Result<Vec<String>, ReconcileError> {
        let shown: Value = serde_json::from_slice(&self.run(&["bundle", "list"])?)
            .map_err(|e| ReconcileError::new(format!("spire-server bundle list: {e}")))?;
        let held: Vec<&str> = shown["bundles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| b["trust_domain"].as_str())
            .collect();
        let mut missing: Vec<String> = declaration
            .entries
            .iter()
            .flat_map(|e| &e.federates_with)
            .filter(|peer| !held.contains(&peer.as_str()))
            .cloned()
            .collect();
        missing.sort();
        missing.dedup();
        Ok(missing)
    }

    /// One command, and what SPIRE said of each entry in it: a refused entry
    /// does not change the exit status.
    fn results(&self, args: &[&str], count: usize) -> Result<Vec<Value>, ReconcileError> {
        let what = || format!("spire-server {}", args.join(" "));
        let mut out: Value = serde_json::from_slice(&self.run(args)?)
            .map_err(|e| ReconcileError::new(format!("{}: {e}", what())))?;
        match out["results"].take() {
            Value::Array(found) if found.len() == count => Ok(found),
            _ => Err(ReconcileError::new(format!(
                "{}: not a result for every entry",
                what()
            ))),
        }
    }

    /// Lists a write as made, or alerts that it was refused.
    fn record(change: &str, result: &Value, gone_is_ok: bool, report: &mut Report) {
        let code = result["status"]["code"].as_i64();
        if code == Some(0) || (gone_is_ok && code == Some(5)) {
            report.changes.push(change.to_owned());
        } else {
            report.fail(format!("{change}: {}", result["status"]));
        }
    }

    fn delete(&self, id: &str, report: &mut Report) {
        let change = format!("delete {id}");
        match self.results(&["entry", "delete", "-entryID", id], 1) {
            Ok(found) => Self::record(&change, &found[0], true, report),
            Err(e) => report.fail(format!("{change}: {}", e.why)),
        }
    }

    /// `entry create` or `update` of every entry in one command.
    fn write(&self, verb: &str, writes: &[(String, &Entry)], report: &mut Report) {
        if writes.is_empty() {
            return;
        }
        let data = self.0.state_dir.join("data.json");
        let path = data.display().to_string();
        let written = fs::write(&data, data_json(writes.iter().map(|(_, e)| *e)))
            .map_err(ReconcileError::from)
            .and_then(|()| self.results(&["entry", verb, "-data", &path], writes.len()));
        match written {
            Ok(found) => {
                for ((change, _), result) in writes.iter().zip(&found) {
                    Self::record(change, result, false, report);
                }
            }
            Err(e) => report.fail(format!("{verb}: {}", e.why)),
        }
    }
}

/// The writes of a plan, as they are listed.
fn updates(planned: &Plan) -> Vec<(String, &Entry)> {
    let change = |u: &Update| format!("update git.{} ({})", u.entry.name, u.fields.join(", "));
    planned
        .update
        .iter()
        .map(|u| (change(u), &u.entry))
        .collect()
}

fn creates(planned: &Plan) -> Vec<(String, &Entry)> {
    let change = |e: &Entry| format!("create git.{}", e.name);
    planned.create.iter().map(|e| (change(e), e)).collect()
}

/// The declaration of the picked commit, or else of the accepted one.
fn declaration(
    settings: &Settings,
    source: &Source,
    commit: &str,
    report: &mut Report,
) -> Result<(String, Declaration), ReconcileError> {
    let site = crate::Site {
        trust_domain: &settings.trust_domain,
        peers: &settings.peers,
    };
    let path = format!("spire/{}.json", settings.trust_domain);
    let read = |commit: &str| -> Result<Declaration, String> {
        let file = source.read(commit, &path).map_err(|e| e.0)?;
        parse(&file, &site).map_err(|e| e.0)
    };
    match read(commit) {
        Ok(found) => Ok((commit.to_owned(), found)),
        Err(why) => {
            let why = format!("{commit}: {path} is refused: {why}");
            match source.accepted()? {
                Some(before) if before != commit => {
                    let found = read(&before).map_err(ReconcileError::new)?;
                    report.fail(why);
                    Ok((before, found))
                }
                _ => Err(ReconcileError::new(why)),
            }
        }
    }
}

/// Alerts when the node has not held the head of the branch for too long.
fn watch(settings: &Settings, current: bool, report: &mut Report) -> Result<(), ReconcileError> {
    let mark = settings.state_dir.join("current");
    if current || !mark.exists() {
        File::create(&mark)?;
        return Ok(());
    }
    let age = fs::metadata(&mark)?
        .modified()?
        .elapsed()
        .unwrap_or_default();
    if age > Duration::from_secs(settings.stale_after_seconds) {
        report.alerts.push(format!(
            "behind the branch, or unable to fetch it, for {} seconds",
            age.as_secs()
        ));
    }
    Ok(())
}

/// One run.
pub fn reconcile(settings: &Settings, mode: &Mode) -> Result<Report, ReconcileError> {
    let mut report = Report::default();
    match run(settings, mode, &mut report) {
        Ok(()) => Ok(report),
        Err(mut e) => {
            e.alerts = report.alerts;
            Err(e)
        }
    }
}

fn run(settings: &Settings, mode: &Mode, report: &mut Report) -> Result<(), ReconcileError> {
    fs::create_dir_all(&settings.state_dir)?;
    // the timer and an operator must not write at once
    let lock = File::create(settings.state_dir.join("lock"))?;
    flock(&lock, FlockOperation::LockExclusive)?;

    let source = Source::open(Config {
        url: settings.url.clone(),
        branch: settings.branch.clone(),
        state_dir: settings.state_dir.join("clone"),
        ssh_keys: settings.ssh_keys.clone(),
        gpg_key_files: settings.gpg_key_files.clone(),
    })?;
    let pick = source.pick()?;
    if let Some(why) = &pick.refused {
        report.fail(why.clone());
    }
    let (commit, declared) = declaration(settings, &source, &pick.commit, report)?;

    let spire = Spire(settings);
    let missing = spire.without_bundle(&declared)?;
    if !missing.is_empty() {
        report.fail(format!(
            "no bundle of {}: nothing is written",
            missing.join(", ")
        ));
        return Ok(());
    }

    let (prune, limit) = match mode {
        Mode::Verify => (&[][..], usize::MAX),
        Mode::Apply {
            prune,
            max_deletions,
        } => (&prune[..], max_deletions.unwrap_or(settings.delete_limit)),
    };
    let live = parse_show(&spire.run(&["entry", "show"])?)?;
    let planned = match plan(&declared, &live, limit) {
        Ok(planned) => planned,
        Err(e) => {
            report.fail(e.to_string());
            return Ok(());
        }
    };
    for id in &planned.foreign {
        if !prune.contains(id) {
            report.alerts.push(format!("entry {id} is not declared"));
        }
    }
    if let Some(id) = prune.iter().find(|id| !planned.foreign.contains(id)) {
        return Err(ReconcileError::new(format!(
            "{id} is not an unmanaged entry: nothing is written"
        )));
    }
    let deletes = planned.delete.iter().chain(prune);
    if matches!(mode, Mode::Verify) {
        let writes = updates(&planned).into_iter().chain(creates(&planned));
        report.changes = deletes
            .map(|id| format!("delete {id}"))
            .chain(writes.map(|(change, _)| change))
            .collect();
        return Ok(());
    }

    // before the writes: a partly written declaration is not rolled back
    source.accept(&commit)?;
    report.accepted = Some(commit.clone());
    // every step is tried: a refused write must not hold back the others
    let before = report.alerts.len();
    for id in deletes {
        spire.delete(id, report);
    }
    spire.write("update", &updates(&planned), report);
    spire.write("create", &creates(&planned), report);
    if report.alerts.len() == before {
        report.applied = Some(commit);
    }
    let current = !report.failed && pick.unfetched.is_none();
    watch(settings, current, report)
}
