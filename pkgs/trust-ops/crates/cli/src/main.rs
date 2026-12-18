// SPDX-License-Identifier: Apache-2.0
//! Online operator CLI (Tier 1). A thin adapter: parse arguments, call the
//! core, render the result (design 12.1). Every command lives in its own
//! module under `commands/`; this file only parses and dispatches.

mod commands;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "trust-ops",
    version,
    about = "trust-plane operator tooling (Tier 1)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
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
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Roster(cmd) => cmd.run(),
        Command::Audit(cmd) => cmd.run(),
        Command::Ceremony(cmd) => cmd.run(),
        Command::Unseal(cmd) => cmd.run(),
        Command::Node(cmd) => cmd.run(),
    }
}
