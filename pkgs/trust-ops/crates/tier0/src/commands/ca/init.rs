// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 ca init` (design 4.1, 12.7).
//!
//! Generate one CA key, split it with the roster's threshold, wrap each share
//! to its holder's OpenPGP key, stage the wrapped share on the holder's card
//! and write the public record. The root also self-signs its certificate; a
//! transport or admin CA emits a PKCS#10 request for the root to sign.
//!
//! Everything that can fail on policy fails before a key exists or a file is
//! written: the session (pin, gate, validation), the roster entry, the cards
//! being present, able to decrypt what they will hold, and the output
//! directory being new. The shares are shown to rebuild the key, and every
//! one is wrapped, before the first card is written. A write that fails puts
//! back what the cards already written held before.

use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::tier0::{CaKind, CardPolicy, Tier0Manifest};
use trust_ops_core::roster::{Env, SiteName};
use trust_ops_core::shamir::{self, Share};

use super::super::audit_log::now_ms;
use super::super::entries::CaMade;
use super::super::session::{Session, SessionArgs};
use super::common::{
    ReplaceArgs, Which, check_card, contents, create_file, hardware, policy_for, progress,
};
use crate::ca::key::CaKey;
use crate::ca::object::{self, Held};
use crate::ca::policy::{self, Holder, ca_cn};
use crate::ca::record::{CaRecordFile, RecordHolder};
use crate::ca::share::{self, Header, SET_ID_LEN};
use crate::ca::x509::{self, CaCertParams};
use crate::card::{Card, CardSet, CardState};
use crate::gpg::Gpg;
use crate::hostcheck::{HostProbe, LinuxProbe};

/// How long the root's own certificate is valid.
const ROOT_DAYS: u32 = 3650;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Provenance, host gate, audit and the roster, shared by every ceremony command.
    #[command(flatten)]
    pub(super) session: SessionArgs,
    /// The CA to create.
    #[arg(long)]
    pub(super) ca: Which,
    /// The site, for `--ca transport`.
    #[arg(long)]
    pub(super) site: Option<SiteName>,
    /// What this run may overwrite on a card.
    #[command(flatten)]
    pub(super) replace: ReplaceArgs,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let mut cards: Box<dyn CardSet> = Box::new(hardware());
    match execute(args, &LinuxProbe::host(), cards.as_mut(), now_ms() / 1000) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("ca init refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Run `ca init` against `cards`; the real entry point wraps it with the host probe and the clock.
pub(super) fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    let ca = args.ca.ca(args.session.env(), args.site)?;
    let mut session = args
        .session
        .open_scoped("tier0-ca-init", probe, args.ca.scope())
        .map_err(|e| e.to_string())?;
    session.audited(Action::CaInit, &ca.label(), |session| {
        init_ca(args, session, ca, probe, cards, now_secs)
    })
}

/// A card as `inspect` found it.
struct Inspected {
    /// The card, held until the share is written.
    card: Box<dyn Card>,
    /// What the card reported, for the audit entry.
    state: CardState,
    /// What the object held before this run, if anything.
    old: Option<Vec<u8>>,
}

/// The card of whichever holder in `left` (indices into `holders`) brings
/// theirs next, as it stands: held to the policy, and what its object holds.
/// Also says whose it is.
fn inspect(
    cards: &mut dyn CardSet,
    holders: &[Holder<'_>],
    left: &[usize],
    policy: &CardPolicy,
) -> Result<(usize, Inspected), String> {
    let wanted: Vec<_> = left.iter().map(|&i| holders[i].wanted()).collect();
    let (at, card) = cards.fetch(&wanted).map_err(|e| {
        let who: Vec<&str> = wanted.iter().map(|w| w.holder).collect();
        format!("{}: {e}", who.join(" or "))
    })?;
    let at = left[at];
    let h = &holders[at];
    let state = check_card(card.as_ref(), policy).map_err(|e| format!("{}: {e}", h.name))?;
    let old = contents(card.as_ref(), h.piv_object).map_err(|e| format!("{}: {e}", h.name))?;
    Ok((at, Inspected { card, state, old }))
}

/// What round one learned about a card.
struct Checked {
    /// What the card reported, for the audit entry.
    state: CardState,
    /// What the object held before this run, if anything: put back if the
    /// run cannot finish.
    old: Option<Vec<u8>>,
}

/// A fresh CA key, split and wrapped to its holders.
struct Generated {
    /// The CA key. It stays in memory until the certificate material is made.
    key: CaKey,
    /// Names this generation of shares; written on every card and in the record.
    set_id: [u8; SET_ID_LEN],
    /// Each holder's wrapped share, in roster order.
    artifacts: Vec<Vec<u8>>,
}

/// The certificate or the request that goes with the key.
struct Material {
    /// The root's self-signed certificate (DER).
    cert: Option<Vec<u8>>,
    /// A transport or admin CA's PKCS#10 request (DER).
    csr: Option<Vec<u8>>,
}

/// A file written to the output directory, for the audit log.
struct Written {
    /// What the file is (`certificate`, `csr`, `ca-record`).
    role: &'static str,
    /// Where it is.
    path: PathBuf,
    /// Its hash.
    digest: Sha256Hex,
}

/// Show that the shares rebuild the key before anything depends on them: every
/// share takes part in at least one quorum.
fn trial_reconstruction(shares: &[Share], threshold: usize, key: &CaKey) -> Result<(), String> {
    let mut start = 0;
    loop {
        let at = start.min(shares.len().saturating_sub(threshold));
        let quorum = shares
            .get(at..at + threshold)
            .ok_or("fewer shares than the threshold")?;
        let scalar = shamir::combine(quorum).map_err(|e| e.to_string())?;
        let rebuilt = CaKey::from_scalar(scalar.expose()).map_err(|e| e.to_string())?;
        if rebuilt.public_point() != key.public_point() {
            return Err("the shares do not rebuild the generated key; nothing was written".into());
        }
        if at + threshold >= shares.len() {
            return Ok(());
        }
        start += threshold;
    }
}

/// One `ca init` run: what the phases share.
struct Init<'a> {
    /// The command line.
    args: &'a Args,
    /// The pinned manifest.
    t0: &'a Tier0Manifest,
    /// The CA to make.
    ca: CaKind,
    /// Its label (`root`, `dev-transport`, ...).
    label: String,
    /// Shares needed to rebuild it.
    threshold: u8,
    /// `ca/<label>`, which must not exist yet.
    dir: PathBuf,
    /// The CA's holders, in roster order.
    holders: Vec<Holder<'a>>,
    /// The manifest's policy for the holders' cards.
    policy: CardPolicy,
}

impl<'a> Init<'a> {
    /// Phase 1: what can be refused from the manifest and the file system
    /// alone, before a card is touched.
    fn plan(args: &'a Args, t0: &'a Tier0Manifest, ca: CaKind) -> Result<Self, String> {
        let label = ca.label();
        let record = t0
            .ca(ca)
            .ok_or_else(|| format!("the manifest defines no {label} CA"))?;
        if record.passphrase_layer {
            return Err(format!(
                "{label} sets passphrase_layer, which is not implemented; refusing rather than \
                 create a CA without the layer the roster asks for"
            ));
        }
        let dir = args.session.ceremony_dir.join("ca").join(&label);
        if dir.exists() {
            return Err(format!(
                "{} already exists; remove it deliberately after checking what it holds",
                dir.display()
            ));
        }
        Ok(Self {
            holders: policy::holders(t0, ca)?,
            policy: policy_for(t0, ca)?,
            threshold: record.threshold,
            args,
            t0,
            ca,
            label,
            dir,
        })
    }

    /// Phase 2, round one: every card is looked at and held to the manifest's
    /// policy before a key exists, so a card that is too weak, holds a share
    /// already or could not decrypt its new one stops the ceremony with
    /// nothing written. A card is handed back as soon as it is read: the
    /// holders need not all be present at once.
    fn check_cards(&self, cards: &mut dyn CardSet) -> Result<Vec<Checked>, String> {
        let mut left: Vec<usize> = (0..self.holders.len()).collect();
        let mut checked = Vec::new();
        while !left.is_empty() {
            let (at, Inspected { card, state, old }) =
                inspect(cards, &self.holders, &left, &self.policy)?;
            left.retain(|&i| i != at);
            let h = &self.holders[at];
            let held = old.as_deref().map(Held::of);
            if let Some(why) = self
                .args
                .replace
                .refusal(h.serial, h.piv_object, held.as_ref())
            {
                return Err(format!("{}: {why}", h.name));
            }
            card.check_key(h.key())
                .map_err(|e| format!("{}: {e}", h.name))?;
            checked.push((at, Checked { state, old }));
            cards
                .release(card)
                .map_err(|e| format!("{}: {e}", h.name))?;
        }
        // in roster order, whatever order the cards came in
        checked.sort_by_key(|(i, _)| *i);
        Ok(checked.into_iter().map(|(_, c)| c).collect())
    }

    /// Phase 3: generate the key, split it, rebuild it from the shares and
    /// wrap every share. Nothing is written until every share is wrapped.
    fn generate_and_wrap(&self) -> Result<Generated, String> {
        let key = CaKey::generate().map_err(|e| e.to_string())?;
        let scalar = key.scalar().map_err(|e| e.to_string())?;
        let threshold = usize::from(self.threshold);
        let shares =
            shamir::split(&scalar, self.holders.len(), threshold).map_err(|e| e.to_string())?;
        drop(scalar);
        trial_reconstruction(&shares, threshold, &key)?;
        let mut set_id = [0u8; SET_ID_LEN];
        getrandom::fill(&mut set_id).map_err(|e| e.to_string())?;
        let gpg = Gpg::system();
        let mut artifacts: Vec<Vec<u8>> = Vec::new();
        for (h, s) in self.holders.iter().zip(&shares) {
            let header = Header {
                set_id,
                ca: self.label.clone(),
                threshold: self.threshold,
                x: s.x,
            };
            let plain = share::encode(&header, s).map_err(|e| e.to_string())?;
            artifacts.push(
                gpg.wrap(h.armor, h.fingerprint, plain.expose())
                    .map_err(|e| format!("{}: {e}", h.name))?,
            );
        }
        drop(shares);
        Ok(Generated {
            key,
            set_id,
            artifacts,
        })
    }

    /// Phase 4: the root self-signs; any other CA makes a request for the
    /// root to sign.
    fn certificate_material(&self, key: &CaKey, now_secs: u64) -> Result<Material, String> {
        let cn = ca_cn(&self.t0.root_of_trust, self.ca);
        if self.ca != CaKind::Root {
            return Ok(Material {
                cert: None,
                csr: Some(x509::csr(key, &self.t0.ca_names, &cn).map_err(|e| e.to_string())?),
            });
        }
        let der = x509::self_signed_root(
            key,
            &CaCertParams {
                cn: &cn,
                names: &self.t0.ca_names,
                serial: x509::random_serial().map_err(|e| e.to_string())?,
                not_before: now_secs,
                days: ROOT_DAYS,
                // two CAs may follow: `pki-spire`, then the CA SPIRE makes
                // below it (design 4.1, 4.4)
                path_len: 2,
            },
        )
        .map_err(|e| e.to_string())?;
        Ok(Material {
            cert: Some(der),
            csr: None,
        })
    }

    /// Phase 5: `ca/<label>/` in the ceremony directory, which is new. What
    /// goes in it is public (records, certificates, requests), so it is
    /// world-readable.
    fn make_dirs(&self) -> Result<(), String> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(self.dir.parent().unwrap_or(&self.dir))
            .and_then(|()| std::fs::DirBuilder::new().mode(0o755).create(&self.dir))
            .map_err(|e| format!("{}: {e}", self.dir.display()))
    }

    /// Phases 6 to 9, the ones that change something. A failure at any of them
    /// puts back what the cards held.
    fn commit(
        &self,
        cards: &mut dyn CardSet,
        session: &mut Session,
        checked: &[Checked],
        generated: &Generated,
        material: &Material,
    ) -> Result<(), String> {
        progress("round 2: writing each share to its card, then reading it back");
        let record_holders = self.stage_shares(cards, session, checked, generated)?;
        let mut files = Vec::new();
        let recorded = self
            .write_material(material, &mut files)
            .and_then(|certificate_sha256| {
                self.write_record(generated, record_holders, certificate_sha256, &mut files)
            })
            .and_then(|made| self.finish(session, &files, &made));
        recorded.map_err(|e| {
            let written = (0..self.holders.len()).collect();
            format!("{e}{}", self.restore(cards, session, checked, written))
        })
    }

    /// Phase 6, round two: write each share to its card, one card at a time.
    /// The card is back in a reader and must be as round one left it. The
    /// object is read back and compared, and the write is audited. If one
    /// card fails, the cards already written get back what they held.
    fn stage_shares(
        &self,
        cards: &mut dyn CardSet,
        session: &mut Session,
        checked: &[Checked],
        generated: &Generated,
    ) -> Result<Vec<RecordHolder>, String> {
        let mut record_holders = Vec::new();
        let mut written = Vec::new();
        let mut left: Vec<usize> = (0..self.holders.len()).collect();
        while !left.is_empty() {
            let step =
                inspect(cards, &self.holders, &left, &self.policy).and_then(|(at, inspected)| {
                    left.retain(|&i| i != at);
                    // the write may half happen, so it counts from here on
                    written.push(at);
                    let Inspected {
                        mut card,
                        state,
                        old,
                    } = inspected;
                    let out = if state != checked[at].state || old != checked[at].old {
                        written.pop();
                        Err(format!(
                            "{}: card {} changed since it was checked",
                            self.holders[at].name, self.holders[at].serial
                        ))
                    } else {
                        self.stage_one(session, card.as_mut(), at, &checked[at], generated)
                    };
                    // handed back whatever happened, so it can be asked again
                    let released = cards.release(card).map_err(|e| e.to_string());
                    let holder = out?;
                    released?;
                    record_holders.push((at, holder));
                    Ok(())
                });
            if let Err(e) = step {
                return Err(format!(
                    "{e}{}",
                    self.restore(cards, session, checked, written)
                ));
            }
        }
        // the record lists the holders in roster order
        record_holders.sort_by_key(|(i, _)| *i);
        Ok(record_holders.into_iter().map(|(_, r)| r).collect())
    }

    /// Write holder `at`'s share to `card`, read it back and audit it.
    fn stage_one(
        &self,
        session: &mut Session,
        card: &mut dyn Card,
        at: usize,
        before: &Checked,
        generated: &Generated,
    ) -> Result<RecordHolder, String> {
        let h = &self.holders[at];
        // the card holds the tag line and the share
        let object = object::wrap(&self.label, &generated.set_id, &generated.artifacts[at]);
        let digest = Sha256Hex::of(&object);
        card.write_object(h.piv_object, &object)
            .map_err(|e| format!("{}: {e}", h.name))?;
        let back = card
            .read_object(h.piv_object)
            .map_err(|e| format!("{}: read-back failed: {e}", h.name))?;
        if back != object {
            return Err(format!("{}: the card returned different bytes", h.name));
        }
        let mut detail = Detail::new()
            .text("piv_object", h.piv_object)
            .and_then(|d| d.sha256("artifact_sha256", &digest))
            .and_then(|d| d.text("card_touch", before.state.touch.name()))
            .and_then(|d| d.number("card_pin_retries", u64::from(before.state.pin_retries)))
            .map_err(|e| e.to_string())?;
        if let Some(old) = &before.old {
            detail = detail
                .sha256("replaced_sha256", &Sha256Hex::of(old))
                .map_err(|e| e.to_string())?;
        }
        session.record(Action::CardWrite, h.serial, Outcome::Ok, detail)?;
        Ok(RecordHolder {
            name: h.name.to_owned(),
            fingerprint: h.fingerprint.to_owned(),
            piv_object: h.piv_object.to_owned(),
            artifact_sha256: digest.as_str().to_owned(),
        })
    }

    /// Put back what the `written` cards held before this run, so that a run
    /// that replaces shares and fails does not leave the old set short. Says
    /// what became of each card; the run has failed already.
    fn restore(
        &self,
        cards: &mut dyn CardSet,
        session: &mut Session,
        checked: &[Checked],
        written: Vec<usize>,
    ) -> String {
        let mut unusable = Vec::new();
        let mut left = Vec::new();
        for at in written {
            if checked[at].old.is_some() {
                left.push(at);
            } else {
                unusable.push(self.holders[at].name);
            }
        }
        let mut lost = Vec::new();
        while !left.is_empty() {
            progress("putting back what the cards held before this run");
            let wanted: Vec<_> = left.iter().map(|&i| self.holders[i].wanted()).collect();
            let Ok((found, mut card)) = cards.fetch(&wanted) else {
                lost.extend(left.iter().map(|&i| self.holders[i].name));
                break;
            };
            let at = left.remove(found);
            let h = &self.holders[at];
            let old = checked[at].old.as_deref().unwrap_or_default();
            let back = card.read_object(h.piv_object).is_ok_and(|now| now == old)
                || (card.write_object(h.piv_object, old).is_ok()
                    && card.read_object(h.piv_object).is_ok_and(|now| now == old));
            let logged = Detail::new()
                .text("piv_object", h.piv_object)
                .and_then(|d| d.sha256("restored_sha256", &Sha256Hex::of(old)))
                .map_err(|e| e.to_string())
                .and_then(|d| {
                    let outcome = if back { Outcome::Ok } else { Outcome::Failed };
                    session.record(Action::CardWrite, h.serial, outcome, d)
                });
            if let Err(e) = logged {
                error!("{}: restoring the card could not be logged: {e}", h.name);
            }
            if let Err(e) = cards.release(card) {
                error!("{}: {e}", h.name);
            }
            if !back {
                lost.push(h.name);
            }
        }
        let mut report = String::new();
        if !lost.is_empty() {
            report.push_str(&format!(
                "; NOT restored, check these cards before anything else: {}",
                lost.join(", ")
            ));
        }
        if !unusable.is_empty() {
            report.push_str(&format!(
                "; cards that held nothing may hold a share of this failed run, which is of no \
                 use (`card clear`): {}",
                unusable.join(", ")
            ));
        }
        report
    }

    /// Phase 7: the certificate or the request, as PEM. Returns the
    /// certificate's hash for the record.
    fn write_material(
        &self,
        material: &Material,
        files: &mut Vec<Written>,
    ) -> Result<Option<String>, String> {
        let mut certificate_sha256 = None;
        if let Some(der) = &material.cert {
            let path = self.dir.join("ca.crt.pem");
            create_file(&path, x509::pem("CERTIFICATE", der).as_bytes(), 0o644)?;
            let digest = Sha256Hex::of(der);
            certificate_sha256 = Some(digest.as_str().to_owned());
            files.push(Written {
                role: "certificate",
                path,
                digest,
            });
        }
        if let Some(der) = &material.csr {
            let path = self.dir.join("ca.csr.pem");
            create_file(
                &path,
                x509::pem("CERTIFICATE REQUEST", der).as_bytes(),
                0o644,
            )?;
            files.push(Written {
                role: "csr",
                path,
                digest: Sha256Hex::of(der),
            });
        }
        Ok(certificate_sha256)
    }

    /// Phase 8: the public record, last, so a half-finished run leaves none.
    /// Returns what the audit entry says of the run.
    fn write_record(
        &self,
        generated: &Generated,
        holders: Vec<RecordHolder>,
        certificate_sha256: Option<String>,
        files: &mut Vec<Written>,
    ) -> Result<CaMade, String> {
        let public_key_sha256 = Sha256Hex::of(generated.key.public_point());
        let record = CaRecordFile {
            ca: self.label.clone(),
            // the root belongs to no env
            env: self.ca.env().map_or("root", Env::name).to_owned(),
            build: crate::ca::record::BUILD.to_owned(),
            set_id: hex::encode(generated.set_id),
            curve: "P-384".into(),
            public_key_sha256: public_key_sha256.as_str().to_owned(),
            threshold: self.threshold,
            holders,
            certificate_sha256: certificate_sha256.clone(),
        };
        let json = record.to_json()?;
        let path = self.dir.join("ca-record.json");
        create_file(&path, json.as_bytes(), 0o644)?;
        let digest = Sha256Hex::of(json.as_bytes());
        let made = CaMade {
            public_key_sha256: public_key_sha256.as_str().to_owned(),
            record_sha256: digest.as_str().to_owned(),
            certificate_sha256,
            set: record.set_id.chars().take(8).collect(),
            threshold: u64::from(self.threshold),
            holders: self.holders.len() as u64,
        };
        files.push(Written {
            role: "ca-record",
            path,
            digest,
        });
        Ok(made)
    }

    /// Phase 9: audit every file written, then the ceremony, and tell the
    /// operator where things are.
    fn finish(
        &self,
        session: &mut Session,
        files: &[Written],
        made: &CaMade,
    ) -> Result<(), String> {
        for f in files {
            session.record_file(f.role, &f.path, &f.digest)?;
        }
        let detail = made.detail(&self.label).map_err(|e| e.to_string())?;
        session.record(Action::CaInit, &self.label, Outcome::Ok, detail)?;

        println!(
            "{}: {} shares staged (threshold {}), public key sha256 {}",
            self.label,
            self.holders.len(),
            self.threshold,
            made.public_key_sha256
        );
        println!("record: {}", self.dir.join("ca-record.json").display());
        info!("audit log: {}", session.log_path.display());
        Ok(())
    }
}

/// The ceremony: check every card and object first, generate the key, split
/// it, write the shares, write the record. Each step is a method of [`Init`];
/// this is the order they run in, and the order is the security property.
fn init_ca(
    args: &Args,
    session: &mut Session,
    ca: CaKind,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    // a copy, so the holders can borrow the document while the session logs
    let t0 = session.t0.clone();
    progress(&format!(
        "ca init {}: checking the manifest and the output",
        ca.label()
    ));
    let init = Init::plan(args, &t0, ca)?;
    progress(&format!(
        "round 1: checking {} cards against the policy; nothing is written",
        init.holders.len()
    ));
    let checked = init.check_cards(cards)?;
    // collecting cards takes time; the host is asked again before the key
    // exists
    session.recheck_host(probe)?;
    progress(&format!(
        "generating the key, splitting it {} of {} and wrapping each share",
        init.threshold,
        init.holders.len()
    ));
    let generated = init.generate_and_wrap()?;
    let material = init.certificate_material(&generated.key, now_secs)?;
    init.make_dirs()?;
    let committed = init.commit(cards, session, &checked, &generated, &material);
    if committed.is_err() {
        // this run made the directory, and without its record it is of no use
        if let Err(e) = std::fs::remove_dir_all(&init.dir) {
            error!("{}: remove it before the next run: {e}", init.dir.display());
        }
    }
    committed
}

#[cfg(test)]
pub(super) mod tests;
