// SPDX-License-Identifier: Apache-2.0
//! `trust-ops ceremony init`

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_bao::ceremony::{self, InitPlan, PlanOperator};
use trust_ops_core::roster;

use crate::commands::connect::{
    AuditArgs, ConnectArgs, build_client, load_manifest, start_audit_with,
};
use crate::commands::custodians::CustodianArgs;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Where to connect and who is connecting.
    #[command(flatten)]
    connect: ConnectArgs,
    /// The audit directory and the actor.
    #[command(flatten)]
    audit: AuditArgs,
    /// The check against the Tier 0 custodians.
    #[command(flatten)]
    custodians: CustodianArgs,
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
            error!("ceremony init failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Validate the roster, run the init ceremony and print its artifacts.
fn execute(args: &Args) -> Result<(), String> {
    let loaded = load_manifest(&args.connect.site)?;
    let mut report = roster::validate(&loaded.manifest);
    let checked = args
        .custodians
        .check(&args.connect.site.manifest_path()?, &loaded.manifest)?;
    report.errors.extend(checked.report.errors);
    report.warnings.extend(checked.report.warnings);
    for f in &report.warnings {
        warn!("{}: {}", f.code, f.message);
    }
    if !report.ok() {
        for f in &report.errors {
            error!("{}: {}", f.code, f.message);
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
    let mut log = start_audit_with(
        &args.audit,
        &args.connect.site,
        &loaded,
        &client,
        "init",
        |d| match &checked.sha256 {
            Some(hash) => d.sha256("custodians_sha256", hash),
            None => d.flag("no_custodians", true),
        },
    )?;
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
