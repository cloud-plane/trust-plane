// SPDX-License-Identifier: Apache-2.0
//! Offline Tier 0 CLI. A thin adapter over the core (design 12.1). It links no
//! HTTP, TLS or SSH client: the tier boundary is files only. Every command
//! lives in its own module under `commands/`; this file parses and dispatches.
//!
//! The modules, from the outside in:
//!
//! - `commands`: one module per command. `commands::session` is how every
//!   command starts (pin, gate, host check, audit header).
//! - `ca`: the CA key, shares, certificates and records. `ca::policy` is the
//!   whole of what may be signed, shared by `ca sign` and `verify`.
//! - `card`: the share cards, hardware or in memory.
//! - `gpg`: the only subprocess, wrapping and on-card decryption of shares.
//! - `hostcheck`: what the ceremony host must be.
//!
//! What the tool relies on, the measures it takes and what it does not protect
//! against are in `docs/development/tier0-audit.md`.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
// Every item is documented, private ones too: the code is read to be audited.
#![warn(clippy::missing_docs_in_private_items)]

#[macro_use]
extern crate trust_ops_core;

mod ca;
mod card;
mod commands;
mod gpg;
mod hostcheck;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// The command line of `trust-ops-tier0`.
#[derive(Parser)]
#[command(
    name = "trust-ops-tier0",
    version,
    about = "trust-plane operator tooling (Tier 0, offline)"
)]
struct Cli {
    /// The command to run.
    #[command(subcommand)]
    command: Command,
}

/// The top-level commands.
#[derive(Subcommand)]
enum Command {
    /// Validate the Tier 0 custody document.
    #[command(subcommand)]
    Roster(commands::roster::Roster),
    /// CA ceremony commands.
    #[command(subcommand)]
    Ca(commands::ca::Ca),
    /// Card object commands.
    #[command(subcommand)]
    Card(commands::card::Card),
    /// Host environment check.
    #[command(subcommand)]
    Env(commands::env::Env),
    /// Check a ceremony directory (a clone of the ceremony repository): records,
    /// certificates, issuances and audit files agree. Needs no card.
    Verify(Box<commands::verify::Args>),
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Roster(cmd) => cmd.run(),
        Command::Ca(cmd) => cmd.run(),
        Command::Card(cmd) => cmd.run(),
        Command::Env(cmd) => cmd.run(),
        Command::Verify(args) => commands::verify::run(&args),
    }
}
