// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 roster validate` (design 4.1.3, 4.1.5).
//!
//! The shared start (provenance, host gate, audit header) is the session; this
//! command renders the verdict and appends it to the log.

use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Detail, Outcome};
use trust_ops_core::roster::Report;

use super::super::session::SessionArgs;
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Provenance, host gate, audit and the roster, shared by every ceremony command.
    #[command(flatten)]
    session: SessionArgs,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    match execute(args, &LinuxProbe::host()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            error!("roster validate refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Returns whether the roster is valid; `Err` means the tool refused to run.
fn execute(args: &Args, probe: &dyn HostProbe) -> Result<bool, String> {
    let mut session = args
        .session
        .open("tier0-validate", probe)
        .map_err(|e| e.to_string())?;
    render(&session.report);
    let verdict = if session.report.ok() {
        Outcome::Ok
    } else {
        Outcome::Failed
    };
    let detail = Detail::new()
        .number("errors", session.report.errors.len() as u64)
        .and_then(|d| d.number("warnings", session.report.warnings.len() as u64))
        .map_err(|e| e.to_string())?;
    let target = args.session.manifest_path().display().to_string();
    session.record(Action::RosterValidate, &target, verdict, detail)?;
    info!("audit log: {}", session.log_path.display());
    Ok(session.report.ok())
}

/// Print the verdict.
fn render(report: &Report) {
    for w in &report.warnings {
        println!("warning {}: {}", w.code, w.message);
    }
    for e in &report.errors {
        println!("error {}: {}", e.code, e.message);
    }
    if report.ok() {
        println!("tier 0 roster ok ({} warnings)", report.warnings.len());
    } else {
        println!("tier 0 roster INVALID ({} errors)", report.errors.len());
    }
}

#[cfg(test)]
mod tests;
