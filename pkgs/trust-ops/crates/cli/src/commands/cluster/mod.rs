// SPDX-License-Identifier: Apache-2.0
//! `trust-ops cluster ...`

mod status;

use std::process::ExitCode;

use clap::Subcommand;

/// Cluster commands.
#[derive(Subcommand)]
pub enum Cluster {
    /// Every node of the roster, Raft and audit devices (read-only). Takes an
    /// operator's token on stdin; exits 2 when something is wrong.
    Status(status::Args),
}

impl Cluster {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Status(args) => status::run(&args),
        }
    }
}
