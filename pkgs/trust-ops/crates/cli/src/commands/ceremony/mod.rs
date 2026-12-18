// SPDX-License-Identifier: Apache-2.0
//! `trust-ops ceremony ...`

mod init;

use std::process::ExitCode;

use clap::Subcommand;

/// Ceremony commands.
#[derive(Subcommand)]
pub enum Ceremony {
    /// Day-0 wrapped init: shares and root token only as PGP ciphertext.
    Init(init::Args),
}

impl Ceremony {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Init(args) => init::run(&args),
        }
    }
}
