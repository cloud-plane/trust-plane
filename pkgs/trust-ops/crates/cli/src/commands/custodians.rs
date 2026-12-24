// SPDX-License-Identifier: Apache-2.0
//! The disjointness check against the Tier 0 custodians (design 4.1.3).
//!
//! `custodians.json` sits beside the roster, in the site directory. It is what
//! `trust-ops-tier0 roster export-custodians` wrote: identities only. It
//! catches a mistake while the roster is edited; whoever edits the roster can
//! edit the file too, so the offline check remains the control.

use std::path::Path;

use clap::Args as ClapArgs;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::{Manifest, Report, cross};

/// The file beside the roster.
const CUSTODIANS_FILE: &str = "custodians.json";

/// Arguments.
#[derive(ClapArgs)]
pub struct CustodianArgs {
    /// This site has no Tier 0, so there is no `custodians.json` beside the
    /// roster. Refused when there is one.
    #[arg(long)]
    no_custodians: bool,
}

/// What the check found.
pub struct Checked {
    /// The findings; errors refuse the roster.
    pub report: Report,
    /// sha256 of the export compared with; `None` when there is no Tier 0.
    pub sha256: Option<Sha256Hex>,
}

impl CustodianArgs {
    /// Compare the operators of `manifest`, read from `roster`, with the
    /// custodians exported beside it.
    ///
    /// # Errors
    /// When the export is missing or unreadable, or skipped while present.
    pub fn check(&self, roster: &Path, manifest: &Manifest) -> Result<Checked, String> {
        let path = roster.with_file_name(CUSTODIANS_FILE);
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let present = path.try_exists().map_err(|e| at(&e))?;
        if self.no_custodians {
            if present {
                return Err(at(&"--no-custodians is refused: the file is there"));
            }
            warn!("no Tier 0 custodians: disjointness was not checked");
            return Ok(Checked {
                report: Report::default(),
                sha256: None,
            });
        }
        if !present {
            return Err(at(&"missing (from `trust-ops-tier0 roster \
                            export-custodians`); --no-custodians for a site with no Tier 0"));
        }
        let text = std::fs::read_to_string(&path).map_err(|e| at(&e))?;
        let custodians = cross::parse_custodians(&text).map_err(|e| at(&e))?;
        Ok(Checked {
            report: cross::check_custodians(&custodians, manifest),
            sha256: Some(Sha256Hex::of(text.as_bytes())),
        })
    }
}
