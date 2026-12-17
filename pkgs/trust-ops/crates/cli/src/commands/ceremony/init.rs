// SPDX-License-Identifier: Apache-2.0
//! `trust-ops ceremony init`

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_bao::ceremony::{self, InitPlan, PlanOperator};
use trust_ops_core::roster;

use crate::commands::connect::{AuditArgs, ConnectArgs, build_client, load_manifest, start_audit};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    #[command(flatten)]
    connect: ConnectArgs,
    #[command(flatten)]
    audit: AuditArgs,
    /// Directory for the encrypted artifacts and the key-free manifest.
    #[arg(long)]
    out_dir: PathBuf,
    /// Custodian whose key wraps the root token (default: the first).
    #[arg(long)]
    root_token_recipient: Option<String>,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    match execute(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ceremony init failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn execute(args: &Args) -> Result<(), String> {
    let loaded = load_manifest(&args.connect.manifest)?;
    let report = roster::validate(&loaded.manifest);
    for f in &report.warnings {
        eprintln!("warning {}: {}", f.code, f.message);
    }
    if !report.ok() {
        for f in &report.errors {
            eprintln!("error {}: {}", f.code, f.message);
        }
        return Err("the roster is invalid (fail closed)".into());
    }
    let custodians: Vec<PlanOperator<'_>> = loaded
        .manifest
        .operators
        .iter()
        .filter(|o| o.role == "custodian")
        .map(|o| PlanOperator {
            name: &o.name,
            fingerprint: &o.fingerprint,
            public_key_armor: &o.public_key_armor,
        })
        .collect();
    let recipient = match &args.root_token_recipient {
        Some(name) => custodians
            .iter()
            .position(|c| c.name == name)
            .ok_or_else(|| format!("`{name}` is not a custodian"))?,
        None => 0,
    };
    let plan = InitPlan {
        operators: custodians,
        threshold: loaded.manifest.threshold,
        root_token_recipient: recipient,
    };
    let client = build_client(&args.connect, &loaded.manifest)?;
    let mut log = start_audit(&args.audit, &loaded, &client, "init")?;
    let outcome = ceremony::init(&client, &plan, &args.out_dir, &mut log, &args.audit.actor)
        .map_err(|e| e.to_string())?;
    for a in &outcome.shares {
        println!("{}  {}", a.sha256, a.path.display());
    }
    println!(
        "{}  {}",
        outcome.root_token.sha256,
        outcome.root_token.path.display()
    );
    println!("manifest: {}", outcome.manifest.display());
    println!("audit head: {}", log.head());
    Ok(())
}
