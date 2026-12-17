// SPDX-License-Identifier: Apache-2.0
//! `trust-ops roster validate <manifest>`

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::roster;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Path to the inventory manifest JSON.
    manifest: PathBuf,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let text = match std::fs::read_to_string(&args.manifest) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args.manifest.display());
            return ExitCode::FAILURE;
        }
    };
    let manifest = match roster::parse(&text) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("manifest does not parse: {e}");
            return ExitCode::FAILURE;
        }
    };
    let report = roster::validate(&manifest);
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
