// SPDX-License-Identifier: Apache-2.0
//! Online operator CLI (Tier 1). A thin adapter: parse arguments, call the
//! core, render the result (design 12.1). Every command lives in its own
//! module under `commands/`; this file only parses and dispatches.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
// Every item is documented, private ones too: the code is read to be audited.
#![warn(clippy::missing_docs_in_private_items)]

#[macro_use]
extern crate trust_ops_core;

mod commands;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "trust-ops",
    version,
    about = "trust-plane operator tooling (Tier 1)"
)]
/// The command line of `trust-ops`.
struct Cli {
    /// The command to run.
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
/// The top-level command groups.
enum Command {
    /// Inspect and validate the roster manifest.
    #[command(subcommand)]
    Roster(commands::roster::Roster),
    /// Work with ceremony audit logs.
    #[command(subcommand)]
    Audit(commands::audit::Audit),
    /// Ceremony drivers (day-0 init).
    #[command(subcommand)]
    Ceremony(commands::ceremony::Ceremony),
    /// Operator unseal.
    #[command(subcommand)]
    Unseal(commands::unseal::Unseal),
    /// Node status.
    #[command(subcommand)]
    Node(commands::node::Node),
    /// Health of the whole cluster.
    #[command(subcommand)]
    Cluster(commands::cluster::Cluster),
    /// OpenBao's day-0 bootstrap configuration.
    #[command(subcommand)]
    Bao(commands::bao::Bao),
    /// Declared SPIRE registration entries.
    #[command(subcommand)]
    Spire(commands::spire::Spire),
}

/// Parse the command line and dispatch.
fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Roster(cmd) => cmd.run(),
        Command::Audit(cmd) => cmd.run(),
        Command::Ceremony(cmd) => cmd.run(),
        Command::Unseal(cmd) => cmd.run(),
        Command::Node(cmd) => cmd.run(),
        Command::Cluster(cmd) => cmd.run(),
        Command::Bao(cmd) => cmd.run(),
        Command::Spire(cmd) => cmd.run(),
    }
}
