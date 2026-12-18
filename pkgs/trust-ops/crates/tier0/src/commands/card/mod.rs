// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 card ...`: PIV data objects on the custodians' cards.

mod attest;
mod common;
mod read;
mod write;

use std::process::ExitCode;

use clap::Subcommand;

/// Card object commands.
#[derive(Subcommand)]
pub enum Card {
    /// Write a file into a PIV data object and read it back.
    Write(Box<write::Args>),
    /// Export a PIV data object to a file.
    Read(Box<read::Args>),
    /// Print (and optionally check) the sha256 of a PIV data object.
    Attest(Box<attest::Args>),
}

impl Card {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Write(args) => write::run(&args),
            Self::Read(args) => read::run(&args),
            Self::Attest(args) => attest::run(&args),
        }
    }
}
