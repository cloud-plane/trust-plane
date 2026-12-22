// SPDX-License-Identifier: Apache-2.0
//! What the `bao` commands share: the token, the desired state, the audit log.

use std::io::Read;
use std::path::PathBuf;

use clap::Args;
use trust_ops_bao::config::{Declared, Finding, State, digest};
use trust_ops_core::audit::{Action, AuditLog, Detail, Outcome};
use trust_ops_core::secret::Secret;
use zeroize::Zeroizing;

use crate::commands::connect::SiteArgs;

/// The declared configuration.
#[derive(Args)]
pub struct Declaration {
    /// The configuration file `lib.mkBaoConfig` renders; by default
    /// `<site-dir>/bao.json`.
    #[arg(long, env = "TRUST_OPS_BAO_CONFIG", value_hint = clap::ValueHint::FilePath)]
    pub config: Option<PathBuf>,
}

impl Declaration {
    /// The declaration and its sha256.
    pub fn load(&self, site: &SiteArgs) -> Result<(Declared, String), String> {
        let path = match (&self.config, &site.site_dir) {
            (Some(file), _) => file.clone(),
            (None, Some(dir)) => dir.join(CONFIG_FILE),
            (None, None) => return Err("give --config, or --site-dir with bao.json".into()),
        };
        let bytes =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let declared = Declared::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok((declared, digest(&bytes)))
    }
}

/// The declaration inside the site directory.
const CONFIG_FILE: &str = "bao.json";

/// Read the token from stdin, at most 4096 bytes.
pub fn read_token() -> Result<Secret, String> {
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(4096)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read the token from stdin: {e}"))?;
    let token = raw.trim_ascii();
    if token.is_empty() {
        return Err("no token on stdin".into());
    }
    Ok(Secret::new(token.to_vec()))
}

/// Print the findings and return how many are not as declared. With `all`,
/// those that are as declared too.
pub fn report(findings: &[Finding], all: bool) -> usize {
    let mut drift = 0;
    for finding in findings {
        let (mark, detail) = match &finding.state {
            State::Same => ("ok", String::new()),
            State::Missing => ("missing", String::new()),
            State::Differs(keys) => ("differs", format!(" ({})", keys.join(", "))),
            State::Unknown(reason) => ("unknown", format!(" ({reason})")),
        };
        if finding.state != State::Same {
            drift += 1;
        } else if !all {
            continue;
        }
        println!("{mark:<8}{}{}", shown(&finding.id), shown(&detail));
        if finding.state != State::Same || all {
            if let Some(why) = &finding.why {
                println!("        why: {}", shown(why));
            }
            for line in finding.command.iter().flat_map(|c| c.lines()) {
                println!("        {line}");
            }
        }
    }
    drift
}

/// A name from OpenBao, without what would steer the terminal.
fn shown(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let escape = c.is_control();
            escape
                .then(|| c.escape_default())
                .into_iter()
                .flatten()
                .chain((!escape).then_some(c))
        })
        .collect()
}

/// Append to the audit log, with one `(key, text)` of detail if there is one.
pub fn record(
    log: &mut AuditLog,
    actor: &str,
    target: &str,
    outcome: Outcome,
    note: Option<(&str, &str)>,
) -> Result<(), String> {
    let detail = note.and_then(|(key, text)| {
        let text: String = text.chars().take(200).collect();
        Detail::new().text(key, &text).ok()
    });
    log.append(actor, Action::BaoConfigure, target, outcome, None, detail)
        .map(drop)
        .map_err(|e| e.to_string())
}
