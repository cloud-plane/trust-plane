// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 roster export-custodians` (design 4.1.3).
//!
//! Writes the identities the online tool checks a site's operators against:
//! name, fingerprint and card serial, and the overlap exceptions. No card and
//! no audit file, so it runs on any clone of the ceremony repository; the pin
//! says which document was exported.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::{cross, tier0};

use super::super::ca::create_file;
use super::super::session::{MANIFEST_FILE, load_manifest};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// The ceremony directory holding `tier0.json`.
    #[arg(long, value_hint = clap::ValueHint::DirPath)]
    ceremony_dir: PathBuf,
    /// sha256 the operators pinned for `tier0.json`.
    #[arg(long)]
    manifest_sha256: String,
    /// The file to write (`custodians.json` of a site directory). It must not
    /// exist.
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    out: PathBuf,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    match execute(args) {
        Ok(hash) => {
            println!("{hash}  {}", args.out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("roster export-custodians refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Returns the sha256 of the written export.
fn execute(args: &Args) -> Result<String, String> {
    let (_, t0) = load_manifest(&args.ceremony_dir, Some(&args.manifest_sha256))?;
    let report = tier0::validate(&t0);
    if let Some(e) = report.errors.first() {
        return Err(format!("{MANIFEST_FILE}: {}: {}", e.code, e.message));
    }
    let mut body =
        serde_json::to_string_pretty(&cross::export_custodians(&t0)).map_err(|e| e.to_string())?;
    body.push('\n');
    create_file(&args.out, body.as_bytes(), 0o644)?;
    Ok(Sha256Hex::of(body.as_bytes()).as_str().to_owned())
}
