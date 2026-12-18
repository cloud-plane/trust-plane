// SPDX-License-Identifier: Apache-2.0
//! Offline Tier 0 CLI. A thin adapter over the core (design 12.1). It links no
//! HTTP, TLS or SSH client: the tier boundary is files only. Every command
//! lives in its own module under `commands/`; this file parses and dispatches.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod commands;
mod hostcheck;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "trust-ops-tier0",
    version,
    about = "trust-plane operator tooling (Tier 0, offline)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the Tier 0 custody document.
    #[command(subcommand)]
    Roster(commands::roster::Roster),
    /// Host environment check.
    #[command(subcommand)]
    Env(commands::env::Env),
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Roster(cmd) => cmd.run(),
        Command::Env(cmd) => cmd.run(),
    }
}
