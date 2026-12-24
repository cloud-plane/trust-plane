// SPDX-License-Identifier: Apache-2.0
//! Which builds and flags may act on what (design 4.1.5). This is the whole
//! rule, in one place.
//!
//! `--env` selects the CAs of a run, but the root is global: it signs every
//! env's transport CA, prod included. So a run that touches the root, or a card
//! object holding a root or prod share, counts as prod whatever `--env` says.
//!
//! | build   | `--env`     | touches      | result                              |
//! |---------|-------------|--------------|-------------------------------------|
//! | shipped | any         | any          | host check must pass                |
//! | dev     | `prod`      | any          | refused                             |
//! | dev     | dev, stage  | own env      | allowed, `--degraded` allowed       |
//! | dev     | dev, stage  | root or prod | refused, unless exempt (see below)  |
//!
//! Exempt: a dev build's own root ceremonies (`ca init`, `ca sign`; the root's
//! certificate is then marked "(DEV)", which the shipped build refuses), and
//! the test hook `TRUST_OPS_SIMULATED_ROOT_OK` on virtual cards.

use trust_ops_core::roster::Env;
use trust_ops_core::roster::tier0::{CaKind, Tier0Manifest};

/// What a command acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope<'a> {
    /// The CAs of `--env`, nothing beyond.
    Env,
    /// The root CA's own ceremony (`ca init`, `ca sign`).
    Root,
    /// A read that exports nothing secret (`card list`, `card attest`: tags and
    /// hashes). Gated by `--env` alone, so a dev `--degraded` run may inspect a
    /// root holder's card.
    Inspect,
    /// One PIV object of one card, written, cleared or exported.
    Object {
        /// The card's serial.
        serial: &'a str,
        /// The PIV object.
        object: &'a str,
    },
}

/// The strictest CA `scope` touches, when that is stricter than `--env`: the
/// root, or a prod CA.
fn prod_ca(t0: &Tier0Manifest, scope: Scope<'_>) -> Option<CaKind> {
    match scope {
        Scope::Env | Scope::Inspect => None,
        Scope::Root => Some(CaKind::Root),
        Scope::Object { serial, object } => {
            let holder = &t0.custodians.iter().find(|c| c.card_serial == serial)?.name;
            t0.cas()
                .into_iter()
                .filter(|(ca, _)| matches!(ca.env(), None | Some(Env::Prod)))
                .find(|(ca, record)| {
                    record.holders.iter().any(|h| {
                        &h.name == holder
                            && t0
                                .holder_object(h, *ca)
                                .is_some_and(|o| o.eq_ignore_ascii_case(object))
                    })
                })
                .map(|(ca, _)| ca)
        }
    }
}

/// What the run is.
#[derive(Debug, Clone, Copy)]
pub struct Run {
    /// Built with `--features dev`.
    pub dev_build: bool,
    /// `--degraded` was given (only a dev build has it).
    pub degraded: bool,
    /// `--env`; a root ceremony may give none.
    pub env: Option<Env>,
    /// The test hook is set (only honoured in a dev build).
    pub simulated_root: bool,
}

/// Refuse a run the build may not make, and name the env whose rules the host
/// check must apply.
pub fn admit_scope(run: Run, t0: &Tier0Manifest, scope: Scope<'_>) -> Result<Env, String> {
    let env = run.env.unwrap_or(Env::Dev);
    if run.dev_build && run.env == Some(Env::Prod) {
        return Err("a dev build refuses prod".into());
    }
    let Some(ca) = prod_ca(t0, scope) else {
        return Ok(env);
    };
    if env == Env::Prod {
        return Ok(env);
    }
    let exempt = run.dev_build && (scope == Scope::Root || run.simulated_root);
    if exempt {
        return Ok(env);
    }
    let (what, why) = if ca == CaKind::Root {
        (
            "the root CA",
            "it signs every env, so it always counts as prod",
        )
    } else {
        ("a prod CA's share", "it counts as prod whatever --env says")
    };
    if run.degraded {
        return Err(format!("--degraded is refused for {what}: {why}"));
    }
    if run.dev_build {
        return Err(format!("a dev build refuses {what}: {why}"));
    }
    Ok(Env::Prod)
}

#[cfg(test)]
mod tests;
