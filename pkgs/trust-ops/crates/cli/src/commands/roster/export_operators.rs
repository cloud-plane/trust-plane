// SPDX-License-Identifier: Apache-2.0
//! `trust-ops roster export-operators`: the identity-only export the offline
//! Tier 0 tool uses for the disjointness check (design 4.1.3).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::{self, cross};

use crate::commands::connect::{SiteArgs, load_manifest};
use crate::commands::custodians::CustodianArgs;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// The roster and the site directory.
    #[command(flatten)]
    site: SiteArgs,
    /// The check against the Tier 0 custodians.
    #[command(flatten)]
    custodians: CustodianArgs,
    /// Where to write the export (refuses to overwrite).
    #[arg(long)]
    out: PathBuf,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    match execute(args) {
        Ok(digest) => {
            println!("wrote {} (sha256 {digest})", args.out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("roster export-operators failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Validate the roster and write the export; returns the export's digest.
fn execute(args: &Args) -> Result<String, String> {
    let manifest = load_manifest(&args.site)?.manifest;
    // A broken roster must not produce an export the offline side would trust.
    let mut report = roster::validate(&manifest);
    let custodians = args
        .custodians
        .check(&args.site.manifest_path()?, &manifest)?;
    report.errors.extend(custodians.report.errors);
    if !report.ok() {
        for f in &report.errors {
            error!("{}: {}", f.code, f.message);
        }
        return Err("the roster is invalid (fail closed)".into());
    }
    let mut out = serde_json::to_string_pretty(&cross::export(&manifest))
        .map_err(|e| format!("cannot encode the export: {e}"))?;
    out.push('\n');
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args.out)
        .map_err(|e| format!("cannot create {}: {e}", args.out.display()))?;
    std::io::Write::write_all(&mut file, out.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", args.out.display()))?;
    Ok(Sha256Hex::of(out.as_bytes()).as_str().to_owned())
}
