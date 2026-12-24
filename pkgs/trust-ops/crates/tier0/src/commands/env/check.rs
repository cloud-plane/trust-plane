// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 env check`

use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::roster::Env;

use crate::hostcheck::{self, HostProbe, LinuxProbe};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Environment the host is meant for.
    #[arg(long)]
    env: Option<Env>,
    /// Report a failing check without failing. Only a dev build has the
    /// option, and it is refused for prod.
    #[cfg_attr(feature = "dev", arg(long))]
    #[cfg_attr(not(feature = "dev"), arg(skip))]
    degraded: bool,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    execute(args, &LinuxProbe::host())
}

/// Probe the host and print the verdict; `probe` is the host or a test double.
fn execute(args: &Args, probe: &dyn HostProbe) -> ExitCode {
    let report = hostcheck::run(probe);
    for c in &report.checks {
        println!(
            "{} {}: {}",
            if c.ok { "ok  " } else { "FAIL" },
            c.name,
            c.detail
        );
    }
    println!("iso: unchecked (the ceremony ISO hash check is not implemented)");
    match hostcheck::admit(&report, args.env, cfg!(feature = "dev") && args.degraded) {
        Ok(a) if a.degraded && !report.ok() => {
            println!("DEGRADED: the host would be refused");
            ExitCode::SUCCESS
        }
        Ok(_) => {
            println!("host ok");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
