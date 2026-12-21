// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 card ...`: PIV data objects on the custodians' cards.

mod attest;
pub(crate) mod clear;
mod common;
pub(crate) mod list;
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
    /// Show what a card holds: its manifest objects by tag and hash, its
    /// touch setting and PIN tries.
    List(Box<list::Args>),
    /// Empty a PIV data object (there is no delete; this overwrites it with
    /// nothing).
    Clear(Box<clear::Args>),
}

impl Card {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Write(args) => write::run(&args),
            Self::Read(args) => read::run(&args),
            Self::Attest(args) => attest::run(&args),
            Self::List(args) => list::run(&args),
            Self::Clear(args) => clear::run(&args),
        }
    }
}
