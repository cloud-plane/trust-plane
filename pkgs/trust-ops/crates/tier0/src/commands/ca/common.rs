// SPDX-License-Identifier: Apache-2.0
//! What `ca init` and `ca sign` share: which CA a run is about, its roster
//! entry, its holders resolved against the custodian pool, and the creation of
//! output files that never overwrite.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use clap::{Args as ClapArgs, ValueEnum};
use trust_ops_core::roster::Env;
use trust_ops_core::roster::tier0::{CaKind, CaRecord, CardPolicy, Tier0Manifest};

/// Which CA a run is about.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub enum Which {
    /// The global root.
    Root,
    /// The env's transport CA.
    Transport,
    /// The env's optional admin CA.
    Admin,
}

/// `dev`, `stage`, `prod`.
pub fn env_name(env: Env) -> String {
    format!("{env:?}").to_ascii_lowercase()
}

/// The common name of the root CA certificate. A dev build marks it "(DEV)",
/// and `ca sign` accepts exactly the name its own build makes, so a root made
/// by a dev build, with its lowered floor and software or degraded cards,
/// is refused by the shipped binary and cannot pass as a prod root.
pub fn root_cn(root_of_trust: &str) -> String {
    if cfg!(feature = "dev") {
        format!("{root_of_trust} Root CA (DEV)")
    } else {
        format!("{root_of_trust} Root CA")
    }
}

/// Which CA of the roster `which` names in `env`.
pub fn kind_of(env: Env, which: Which) -> CaKind {
    match which {
        Which::Root => CaKind::Root,
        Which::Transport => CaKind::Transport(env),
        Which::Admin => CaKind::Admin(env),
    }
}

/// What a run on `which` acts on: the root is global, so it counts as prod
/// for every gate.
pub fn scope_of(which: Which) -> crate::commands::session::Scope<'static> {
    use crate::commands::session::Scope;
    match which {
        Which::Root => Scope::Root,
        Which::Transport | Which::Admin => Scope::Env,
    }
}

/// The CA's label and roster entry for `env`.
pub fn select(t0: &Tier0Manifest, env: Env, which: Which) -> Result<(String, CaRecord), String> {
    // the root belongs to no env, so a manifest without a dev env still has one
    if which == Which::Root {
        return Ok(("root".into(), t0.root.clone()));
    }
    let name = env_name(env);
    let envcas = t0
        .env(env)
        .ok_or_else(|| format!("the manifest defines no {name} env"))?;
    match which {
        Which::Root => unreachable!("returned above"),
        Which::Transport => envcas
            .transport
            .clone()
            .map(|r| (format!("{name}-transport"), r))
            .ok_or_else(|| format!("{name} has no transport CA in the roster")),
        Which::Admin => envcas
            .admin
            .clone()
            .map(|r| (format!("{name}-admin"), r))
            .ok_or_else(|| format!("{name} has no admin CA in the roster")),
    }
}

/// The card policy the manifest sets for this CA: the root has its own, an
/// env's transport and admin CAs share their env's.
pub fn policy_for(t0: &Tier0Manifest, env: Env, which: Which) -> Result<CardPolicy, String> {
    match which {
        Which::Root => Ok(t0.root_policy()),
        Which::Transport | Which::Admin => t0
            .env_policy(env)
            .ok_or_else(|| format!("the manifest defines no {} env", env_name(env))),
    }
}

/// Read what a card reports and refuse it if it is weaker than `policy`. The
/// check comes before the card is written to or sent a PIN.
pub fn check_card(
    card: &dyn crate::card::Card,
    policy: &CardPolicy,
) -> Result<crate::card::CardState, String> {
    let state = card.state().map_err(|e| e.to_string())?;
    crate::card::enforce(card.serial(), &state, policy)?;
    Ok(state)
}

/// What a card's object holds now: `None` when it was never written or is
/// empty. A write replaces it, so every command that writes asks first.
pub fn occupied(
    card: &dyn crate::card::Card,
    object: &str,
) -> Result<Option<crate::ca::object::Held>, String> {
    use crate::card::CardError;
    match card.read_object(object) {
        Ok(b) if b.is_empty() => Ok(None),
        Ok(b) => Ok(Some(crate::ca::object::Held::of(&b))),
        Err(CardError::NoObject { .. }) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Tell the operator which phase of the ceremony is starting. One line on
/// stderr at info level, so the screen (and a transcript of it) reads as the ceremony's own
/// log; the audit file records the facts.
pub fn progress(phase: &str) {
    info!("phase: {phase}");
}

/// Whether a write may replace what an object holds. A share of this tool and
/// foreign data are different risks, so each has its own flag.
#[derive(ClapArgs, Debug, Clone, Copy, Default)]
pub struct ReplaceArgs {
    /// Replace a trust-ops share already on the card. Without it, an object
    /// that holds anything is left alone; the replaced hash is audited.
    #[arg(long)]
    pub replace: bool,
    /// Replace data that is not a trust-ops share (another program's).
    #[arg(long)]
    pub replace_foreign: bool,
}

impl ReplaceArgs {
    /// The refusal for an object that holds something this run may not
    /// replace, or `None` when it may (or holds nothing).
    pub fn refusal(
        &self,
        serial: &str,
        object: &str,
        held: Option<&crate::ca::object::Held>,
    ) -> Option<String> {
        let held = held?;
        let (allowed, flag) = if held.tag.is_some() {
            (self.replace, "--replace")
        } else {
            (self.replace_foreign, "--replace-foreign")
        };
        (!allowed).then(|| {
            format!(
                "card {serial} object {object} already holds {} (sha256 {}); writing replaces \
                 it for good, so rerun with {flag} only if that is meant to go",
                held.describe(),
                held.digest.as_str()
            )
        })
    }
}

/// A holder name becomes a file name.
pub fn file_safe(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Create `path`, which must not exist, with `mode`.
pub fn create_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// A holder resolved against the custodian pool.
pub struct Resolved<'a> {
    /// Custodian name.
    pub name: &'a str,
    /// OpenPGP fingerprint.
    pub fingerprint: &'a str,
    /// Armored public key.
    pub armor: &'a str,
    /// Card serial.
    pub serial: &'a str,
    /// PIV object holding this CA's share (derived from the CA, unless the
    /// roster overrides it).
    pub piv_object: &'a str,
}

impl<'a> Resolved<'a> {
    /// This holder's card, as a step asks for it.
    pub fn wanted(&self) -> crate::card::Wanted<'a> {
        crate::card::Wanted {
            holder: self.name,
            serial: self.serial,
            key: Some(crate::card::HolderKey {
                fingerprint: self.fingerprint,
                armor: self.armor,
            }),
        }
    }
}

/// The holders of `rec`, in roster order.
pub fn resolve<'a>(
    t0: &'a Tier0Manifest,
    rec: &'a CaRecord,
    kind: CaKind,
) -> Result<Vec<Resolved<'a>>, String> {
    rec.holders
        .iter()
        .map(|h| {
            let c = t0
                .custodians
                .iter()
                .find(|c| c.name == h.name)
                .ok_or_else(|| format!("holder {} is not a custodian", h.name))?;
            if !file_safe(&h.name) {
                return Err(format!(
                    "holder name {:?} cannot be used as a file name",
                    h.name
                ));
            }
            Ok(Resolved {
                name: &h.name,
                fingerprint: &c.fingerprint,
                armor: &c.public_key_armor,
                serial: &c.card_serial,
                piv_object: h.piv_object_for(kind),
            })
        })
        .collect()
}

/// How long to wait for the operator to insert or remove a card. A fleet of
/// cards is rarely plugged in at once, so the ceremony asks and waits; Ctrl-C
/// ends it. Fixed, not an option: a ceremony does not run on a timer chosen
/// at the keyboard.
const WAIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The YubiKeys on this machine (through [`crate::gpg::Gpg::system`]), with the
/// operator prompted at the terminal.
pub fn hardware() -> crate::card::hw::HwCards {
    crate::card::hw::HwCards::new(
        crate::gpg::Gpg::system(),
        std::rc::Rc::new(crate::card::hw::TtyPrompt),
    )
    .waiting(WAIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_from_holder_names_are_restricted() {
        assert!(file_safe("t0-1"));
        for bad in ["", ".hidden", "a/b", "..", "a b", "a\\b"] {
            assert!(!file_safe(bad), "{bad:?}");
        }
    }
}
