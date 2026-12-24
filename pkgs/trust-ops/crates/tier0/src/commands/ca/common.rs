// SPDX-License-Identifier: Apache-2.0
//! What `ca init`, `ca sign` and the `card` commands share: which CA a run is
//! about, what is asked of a card before it is written to or sent a PIN, and
//! the creation of output files that never overwrite.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use clap::{Args as ClapArgs, ValueEnum};
use trust_ops_core::roster::tier0::{CaKind, CardPolicy, Tier0Manifest};
use trust_ops_core::roster::{Env, SiteName};

use crate::ca::policy::Holder;
use crate::commands::session::Scope;

/// Which CA a run is about, as `--ca` names it. With the env and, for a
/// transport CA, the site it is a [`CaKind`], and everything past the command line works with that.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub enum Which {
    /// The global root.
    Root,
    /// The transport CA of `--site` in the env.
    Transport,
    /// The env's optional admin CA.
    Admin,
}

impl Which {
    /// The CA of the roster this names in `env`. `site` goes with a
    /// transport CA and with no other.
    pub fn ca(self, env: Env, site: Option<SiteName>) -> Result<CaKind, String> {
        match (self, site) {
            (Self::Root, None) => Ok(CaKind::Root),
            (Self::Admin, None) => Ok(CaKind::Admin(env)),
            (Self::Transport, Some(site)) => Ok(CaKind::Transport(env, site)),
            (Self::Transport, None) => {
                Err("--ca transport needs --site: each site has its own".into())
            }
            (Self::Root | Self::Admin, Some(_)) => {
                Err("--site goes with --ca transport only".into())
            }
        }
    }

    /// What a run on this CA acts on: the root is global, so it counts as
    /// prod for every gate.
    pub fn scope(self) -> Scope<'static> {
        match self {
            Self::Root => Scope::Root,
            Self::Transport | Self::Admin => Scope::Env,
        }
    }
}

/// The card policy the manifest sets for `ca`: the root has its own, an env's
/// transport and admin CAs share their env's.
pub fn policy_for(t0: &Tier0Manifest, ca: CaKind) -> Result<CardPolicy, String> {
    match ca.env() {
        None => Ok(t0.root_policy()),
        Some(env) => t0
            .env_policy(env)
            .ok_or_else(|| format!("the manifest defines no {} env", env.name())),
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

/// What a card's object holds now, byte for byte: `None` when it was never
/// written or is empty. A write replaces it, so every command that writes asks
/// first.
pub fn contents(card: &dyn crate::card::Card, object: &str) -> Result<Option<Vec<u8>>, String> {
    use crate::card::CardError;
    match card.read_object(object) {
        Ok(b) if b.is_empty() => Ok(None),
        Ok(b) => Ok(Some(b)),
        Err(CardError::NoObject { .. }) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// [`contents`], described.
pub fn occupied(
    card: &dyn crate::card::Card,
    object: &str,
) -> Result<Option<crate::ca::object::Held>, String> {
    Ok(contents(card, object)?.map(|b| crate::ca::object::Held::of(&b)))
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

/// Create `path`, which must not exist, with `mode`, and have it on disk (the
/// file and its name) before returning.
pub fn create_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(failed)?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(failed)?;
    match path.parent() {
        Some(dir) => File::open(dir).and_then(|d| d.sync_all()).map_err(failed),
        None => Ok(()),
    }
}

impl<'a> Holder<'a> {
    /// This holder's card, as a step asks for it.
    pub fn wanted(&self) -> crate::card::Wanted<'a> {
        crate::card::Wanted {
            holder: self.name,
            serial: self.serial,
            key: Some(self.key()),
        }
    }

    /// The key the holder's share is wrapped to.
    pub fn key(&self) -> crate::card::HolderKey<'a> {
        crate::card::HolderKey {
            fingerprint: self.fingerprint,
            armor: self.armor,
        }
    }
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
    fn a_site_goes_with_a_transport_ca_and_no_other() {
        let site: SiteName = "site-a".parse().unwrap();
        assert_eq!(
            Which::Transport.ca(Env::Dev, Some(site)),
            Ok(CaKind::Transport(Env::Dev, site))
        );
        assert!(Which::Transport.ca(Env::Dev, None).is_err());
        for ca in [Which::Root, Which::Admin] {
            assert!(ca.ca(Env::Dev, None).is_ok());
            assert!(ca.ca(Env::Dev, Some(site)).is_err());
        }
    }
}
