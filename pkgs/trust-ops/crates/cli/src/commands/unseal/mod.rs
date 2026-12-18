// SPDX-License-Identifier: Apache-2.0
//! `trust-ops unseal ...`

mod submit;

use std::process::ExitCode;

use clap::Subcommand;

/// Unseal commands.
#[derive(Subcommand)]
pub enum Unseal {
    /// Submit this operator's decrypted share (read from stdin).
    Submit(submit::Args),
}

impl Unseal {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Submit(args) => submit::run(&args),
        }
    }
}
