// SPDX-License-Identifier: Apache-2.0
//! `trust-ops audit verify <log> [--head H]`

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Path to the `<ceremony-id>.jsonl` file.
    log: PathBuf,
    /// Recorded or signed head hash; detects a truncated tail.
    #[arg(long)]
    head: Option<String>,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    match audit::verify(&args.log, args.head.as_deref()) {
        Ok(rep) => {
            println!("ok: {} lines, head {}", rep.lines, rep.head);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("audit verify failed: {e}");
            ExitCode::FAILURE
        }
    }
}
