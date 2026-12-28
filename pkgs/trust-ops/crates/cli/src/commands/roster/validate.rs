// SPDX-License-Identifier: Apache-2.0
//! `trust-ops roster validate <manifest>`

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::roster;

use crate::commands::connect::SiteArgs;
use crate::commands::custodians::CustodianArgs;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Path to the roster JSON (default: `<site-dir>/roster.json`).
    roster: Option<PathBuf>,
    /// The roster and the site directory.
    #[command(flatten)]
    site: SiteArgs,
    /// The check against the Tier 0 custodians.
    #[command(flatten)]
    custodians: CustodianArgs,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let path = match args
        .roster
        .clone()
        .map_or_else(|| args.site.manifest_path(), Ok)
    {
        Ok(p) => p,
        Err(e) => {
            error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            error!("cannot read {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };
    if let Some(pin) = &args.site.roster_sha256 {
        if let Err(e) = roster::verify_pin(text.as_bytes(), pin) {
            error!("roster pin: {e}");
            return ExitCode::FAILURE;
        }
    }
    let manifest = match roster::parse(&text) {
        Ok(m) => m,
        Err(e) => {
            error!("manifest does not parse: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut report = roster::validate(&manifest);
    match args.custodians.check(&path, &manifest) {
        Ok(c) => {
            report.errors.extend(c.report.errors);
            report.warnings.extend(c.report.warnings);
        }
        Err(e) => {
            error!("{e}");
            return ExitCode::FAILURE;
        }
    }
    for w in &report.warnings {
        println!("warning {}: {}", w.code, w.message);
    }
    for e in &report.errors {
        println!("error {}: {}", e.code, e.message);
    }
    if report.ok() {
        println!("roster ok ({} warnings)", report.warnings.len());
        ExitCode::SUCCESS
    } else {
        println!("roster INVALID ({} errors)", report.errors.len());
        ExitCode::FAILURE
    }
}
