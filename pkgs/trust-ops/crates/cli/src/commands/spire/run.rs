// SPDX-License-Identifier: Apache-2.0
//! `trust-ops spire verify` and `apply`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use trust_ops_spire::{Mode, Report, Settings, reconcile};

use crate::commands::bao::shown;

/// Arguments of `verify`.
#[derive(Args)]
pub struct VerifyArgs {
    /// Configuration of the reconciler (JSON), as the node's module writes it.
    #[arg(long)]
    config: PathBuf,
}

/// Arguments of `apply`.
#[derive(Args)]
pub struct ApplyArgs {
    /// Configuration of the reconciler (JSON), as the node's module writes it.
    #[arg(long)]
    config: PathBuf,
    /// Delete this entry that the declaration does not manage (repeatable).
    #[arg(long, value_name = "ENTRY_ID")]
    prune: Vec<String>,
    /// Deletion limit of this run, instead of the configured one.
    #[arg(long, value_name = "N")]
    max_deletions: Option<usize>,
}

/// Compare and report: 0 as declared, 2 not so, 1 could not look.
pub fn verify(args: &VerifyArgs) -> ExitCode {
    match run(&args.config, &Mode::Verify) {
        Ok(report) if report.changes.is_empty() && report.alerts.is_empty() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(2),
        Err(e) => failed(&e),
    }
}

/// Write the declaration: 1 when SPIRE may not hold it.
pub fn apply(args: ApplyArgs) -> ExitCode {
    let mode = Mode::Apply {
        prune: args.prune,
        max_deletions: args.max_deletions,
    };
    match run(&args.config, &mode) {
        Ok(report) if !report.failed => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(e) => failed(&e),
    }
}

/// One run, printed.
fn run(config: &Path, mode: &Mode) -> Result<Report, String> {
    let settings: Settings = serde_json::from_slice(
        &fs::read(config).map_err(|e| format!("{}: {e}", config.display()))?,
    )
    .map_err(|e| format!("{}: {e}", config.display()))?;
    let report = reconcile(&settings, mode).map_err(|e| {
        // found before the run could not go on
        for alert in &e.alerts {
            alerted(alert);
        }
        e.why
    })?;
    for change in &report.changes {
        println!("{}", shown(change));
    }
    for alert in &report.alerts {
        alerted(alert);
    }
    if let Some(commit) = &report.accepted {
        println!("accepted {}", shown(commit));
    }
    if let Some(commit) = &report.applied {
        println!("applied {}", shown(commit));
    }
    Ok(report)
}

/// An alert: in the journal, an entry of priority `err`.
fn alerted(what: &str) {
    let priority = if std::env::var_os("JOURNAL_STREAM").is_some() {
        "<3>"
    } else {
        ""
    };
    for line in what.lines() {
        println!("{priority}ALERT: {}", shown(line));
    }
}

/// The run that could not be made.
fn failed(why: &str) -> ExitCode {
    alerted(why);
    ExitCode::FAILURE
}
