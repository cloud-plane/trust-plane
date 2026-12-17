// SPDX-License-Identifier: Apache-2.0
//! `trust-ops audit ...`

mod verify;

use std::process::ExitCode;

use clap::Subcommand;

/// Audit commands.
#[derive(Subcommand)]
pub enum Audit {
    /// Re-derive the hash chain of a log file.
    Verify(verify::Args),
}

impl Audit {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Verify(args) => verify::run(&args),
        }
    }
}
