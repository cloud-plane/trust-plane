// SPDX-License-Identifier: Apache-2.0
//! What the `bao` commands share: the token, the desired state, the audit log.

use std::io::Read;
use std::path::PathBuf;

use clap::Args;
use trust_ops_bao::config::{Declared, Finding, State};
use trust_ops_core::audit::{Action, AuditLog, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster;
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
    /// The sha256 the configuration file must have, taken from the signed
    /// commit that declares it.
    #[arg(long, env = "TRUST_OPS_BAO_CONFIG_SHA256")]
    pub config_sha256: Option<String>,
}

impl Declaration {
    /// The declaration and its sha256, checked against the pin if there is one.
    pub fn load(&self, site: &SiteArgs) -> Result<(Declared, Sha256Hex), String> {
        let path = match (&self.config, &site.site_dir) {
            (Some(file), _) => file.clone(),
            (None, Some(dir)) => dir.join(CONFIG_FILE),
            (None, None) => return Err("give --config, or --site-dir with bao.json".into()),
        };
        let bytes =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let sha256 = match &self.config_sha256 {
            Some(pin) => {
                roster::verify_pin(&bytes, pin).map_err(|e| format!("configuration pin: {e}"))?
            }
            None => {
                let sha256 = Sha256Hex::of(&bytes);
                warn!(
                    "configuration not pinned: sha256 {} (compare it with the signed commit, \
                     or pass --config-sha256)",
                    sha256.as_str()
                );
                sha256
            }
        };
        let declared = Declared::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok((declared, sha256))
    }
}

/// The declaration inside the site directory.
const CONFIG_FILE: &str = "bao.json";

/// Read the token from stdin, at most 4096 bytes.
pub fn read_token() -> Result<Secret, String> {
    let raw = read_stdin()?;
    let token = raw.trim_ascii();
    if token.is_empty() {
        return Err("no token on stdin".into());
    }
    Ok(Secret::new(token.to_vec()))
}

/// Read two tokens from stdin, one per line.
pub fn read_two_tokens() -> Result<(Secret, Secret), String> {
    let raw = read_stdin()?;
    let mut lines = raw
        .split(|b| *b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|l| !l.is_empty());
    match (lines.next(), lines.next(), lines.next()) {
        (Some(first), Some(second), None) => {
            Ok((Secret::new(first.to_vec()), Secret::new(second.to_vec())))
        }
        _ => Err("expected two tokens on stdin, one per line: root, then the writer's".into()),
    }
}

/// Stdin, at most 4096 bytes.
fn read_stdin() -> Result<Zeroizing<Vec<u8>>, String> {
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(4096)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read the token from stdin: {e}"))?;
    Ok(raw)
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
pub fn shown(text: &str) -> String {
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

/// One line of text as audit detail. Text the log refuses as secret-shaped is
/// replaced by a note of that, so that the entry still says there was some.
pub fn text_detail(key: &str, text: &str) -> Result<Detail, String> {
    let text: String = text.chars().take(200).collect();
    Detail::new()
        .text(key, &text)
        .or_else(|_| Detail::new().text(key, "withheld: looks like key material"))
        .map_err(|e| e.to_string())
}

/// Append to the audit log.
pub fn record(
    log: &mut AuditLog,
    actor: &str,
    target: &str,
    outcome: Outcome,
    detail: Option<Detail>,
) -> Result<(), String> {
    log.append(actor, Action::BaoConfigure, target, outcome, None, detail)
        .map(drop)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_shaped_like_a_secret_is_noted_and_not_dropped() {
        let detail = text_detail("error", &"a".repeat(64)).unwrap();
        assert!(format!("{detail:?}").contains("withheld"));
        assert!(!format!("{detail:?}").contains("aaaa"));
    }
}
