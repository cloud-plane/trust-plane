// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 env ...`

mod check;

use std::process::ExitCode;

use clap::Subcommand;

/// Host environment commands.
#[derive(Subcommand)]
pub enum Env {
    /// Run the host environment check alone.
    Check(check::Args),
}

impl Env {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Check(args) => check::run(&args),
        }
    }
}
