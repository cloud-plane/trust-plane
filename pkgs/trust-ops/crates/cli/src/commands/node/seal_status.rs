// SPDX-License-Identifier: Apache-2.0
//! `trust-ops node seal-status`

use std::process::ExitCode;

use clap::Args as ClapArgs;

use crate::commands::connect::{ConnectArgs, build_client, load_manifest};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Where to connect and who is connecting.
    #[command(flatten)]
    connect: ConnectArgs,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let result = load_manifest(&args.connect.site)
        .and_then(|l| build_client(&args.connect, &l.manifest))
        .and_then(|c| c.seal_status().map_err(|e| e.to_string()));
    match result {
        Ok(s) => {
            println!(
                "initialized={} sealed={} progress={}/{} shares={}",
                s.initialized, s.sealed, s.progress, s.threshold, s.shares
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("seal-status failed: {e}");
            ExitCode::FAILURE
        }
    }
}
