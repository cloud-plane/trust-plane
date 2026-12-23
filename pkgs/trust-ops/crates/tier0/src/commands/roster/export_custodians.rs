// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 roster export-custodians` (design 12.5).
//!
//! Writes the identities the online tool checks a site's operators against:
//! name, fingerprint and card serial, and the overlap exceptions. No card and
//! no audit file, so it runs on any clone of the ceremony repository; the pin
//! says which document was exported.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::{self, cross, tier0};

use super::super::session::MANIFEST_FILE;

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
    let path = args.ceremony_dir.join(MANIFEST_FILE);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    roster::verify_pin(text.as_bytes(), &args.manifest_sha256).map_err(|e| e.to_string())?;
    let t0 = tier0::parse(&text).map_err(|e| format!("{MANIFEST_FILE}: {e}"))?;
    let report = tier0::validate(&t0);
    if let Some(e) = report.errors.first() {
        return Err(format!("{MANIFEST_FILE}: {}: {}", e.code, e.message));
    }
    let mut body =
        serde_json::to_string_pretty(&cross::export_custodians(&t0)).map_err(|e| e.to_string())?;
    body.push('\n');
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args.out)
        .and_then(|mut f| f.write_all(body.as_bytes()))
        .map_err(|e| format!("{}: {e}", args.out.display()))?;
    Ok(Sha256Hex::of(body.as_bytes()).as_str().to_owned())
}
