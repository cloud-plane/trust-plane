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
//! being present and the output directory being new. The wrapping is done for
//! every holder before the first card is written.

use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::tier0::{CaRecord, CardPolicy, Tier0Manifest};
use trust_ops_core::shamir;

use super::super::audit_log::now_ms;
use super::super::session::{Session, SessionArgs};
use super::common::{
    ReplaceArgs, Resolved, Which, check_card, create_file, env_name, hardware, kind_of, occupied,
    policy_for, progress, resolve, scope_of, select,
};
use crate::ca::key::CaKey;
use crate::ca::object::{self, Held};
use crate::ca::record::{CaRecordFile, RecordHolder};
use crate::ca::share::{self, Header, SET_ID_LEN};
use crate::ca::x509::{self, CaCertParams};
use crate::card::{Card, CardSet, CardState};
use crate::gpg::Gpg;
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Provenance, host gate, audit and the roster, shared by every ceremony command.
    #[command(flatten)]
    pub(super) session: SessionArgs,
    /// The CA to create.
    #[arg(long)]
    pub(super) ca: Which,
    /// Also keep each wrapped share as a file under `<share-dir>/<ca>/`, for a
    /// ceremony that wants a copy outside the cards. The directory must be
    /// outside the ceremony directory, which is meant to be committed.
    /// Without it no share is written anywhere but its card.
    #[arg(long)]
    share_dir: Option<PathBuf>,
    /// What this run may overwrite on a card.
    #[command(flatten)]
    pub(super) replace: ReplaceArgs,
}

/// Whether `path` is `dir` or inside it. The path is walked one component at
/// a time: what exists is resolved through symlinks as it is reached, and a
/// `..` is applied to that resolved prefix, so neither a link nor a `..` behind
/// a directory that is not made yet can hide where the path ends up.
fn within(dir: &std::path::Path, path: &std::path::Path) -> bool {
    use std::path::Component;
    let Ok(dir) = dir.canonicalize() else {
        return false;
    };
    let Ok(abs) = std::path::absolute(path) else {
        return false;
    };
    let mut at = std::path::PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                at.pop();
            }
            Component::CurDir => {}
            other => {
                at.push(other);
                if let Ok(real) = at.canonicalize() {
                    at = real;
                }
            }
        }
    }
    at.starts_with(&dir)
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
    let mut session = args
        .session
        .open_scoped("tier0-ca-init", probe, scope_of(args.ca))?;
    if session.log.is_none() {
        return Err("--actor is required (every ceremony is audited)".into());
    }
    if !session.report.ok() {
        for e in &session.report.errors {
            error!("{}: {}", e.code, e.message);
        }
        return Err(session.refuse(
            Action::CaInit,
            "roster",
            "the roster is invalid; run `roster validate`",
        ));
    }
    // A copy, so the holders can borrow the document while the session logs.
    let t0 = session.t0.clone();
    let (label, rec) = select(&t0, args.session.env(), args.ca)?;
    let outcome = init_ca(args, &t0, &mut session, &label, &rec, cards, now_secs);
    if let Err(e) = &outcome {
        let detail = Detail::new()
            .text("ca", &label)
            .and_then(|d| d.text("reason", &e.replace('\n', " ")))
            .map_err(|x| x.to_string())?;
        session.record(Action::CaInit, &label, Outcome::Failed, detail)?;
    }
    outcome
}

/// A card as `inspect` found it.
struct Inspected {
    /// The card, held until the share is written.
    card: Box<dyn Card>,
    /// What the card reported, for the audit entry.
    state: CardState,
    /// What the object held before this run, if anything.
    old: Option<Held>,
}

/// The card of whichever holder in `left` (indices into `holders`) brings
/// theirs next, as it stands: held to the policy, and what its object holds.
/// Also says whose it is.
fn inspect(
    cards: &mut dyn CardSet,
    holders: &[Resolved<'_>],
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
    let old = occupied(card.as_ref(), h.piv_object).map_err(|e| format!("{}: {e}", h.name))?;
    Ok((at, Inspected { card, state, old }))
}

/// What round one learned about a card.
struct Checked {
    /// What the card reported, for the audit entry.
    state: CardState,
    /// What the object held before this run, if anything.
    old: Option<Held>,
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
    /// What the file is (`share`, `certificate`, `csr`, `ca-record`).
    role: &'static str,
    /// Where it is.
    path: PathBuf,
    /// Its hash.
    digest: Sha256Hex,
}

/// One `ca init` run: what the phases share.
struct Init<'a> {
    /// The command line.
    args: &'a Args,
    /// The pinned manifest.
    t0: &'a Tier0Manifest,
    /// The CA's label (`root`, `dev-transport`, ...).
    label: &'a str,
    /// The CA's roster entry.
    rec: &'a CaRecord,
    /// `<out>/<label>`, which must not exist yet.
    dir: PathBuf,
    /// The CA's holders, in roster order.
    holders: Vec<Resolved<'a>>,
    /// The manifest's policy for the holders' cards.
    policy: CardPolicy,
}

impl<'a> Init<'a> {
    /// Phase 1: what can be refused from the manifest and the file system
    /// alone, before a card is touched.
    fn plan(
        args: &'a Args,
        t0: &'a Tier0Manifest,
        label: &'a str,
        rec: &'a CaRecord,
    ) -> Result<Self, String> {
        if rec.passphrase_layer {
            return Err(format!(
                "{label} sets passphrase_layer, which is not implemented; refusing rather than \
                 create a CA without the layer the roster asks for"
            ));
        }
        let dir = args.session.ceremony_dir.join("ca").join(label);
        if let Some(shares) = &args.share_dir {
            if within(&args.session.ceremony_dir, shares) {
                return Err(format!(
                    "--share-dir {} is inside the ceremony directory, which is meant to be \
                     committed; wrapped shares do not belong in it",
                    shares.display()
                ));
            }
        }
        if dir.exists() {
            return Err(format!(
                "{} already exists; remove it deliberately after checking what it holds",
                dir.display()
            ));
        }
        let holders = resolve(t0, rec, kind_of(args.session.env(), args.ca))?;
        let policy = policy_for(t0, args.session.env(), args.ca)?;
        Ok(Self {
            args,
            t0,
            label,
            rec,
            dir,
            holders,
            policy,
        })
    }

    /// Phase 2, round one: every card is looked at and held to the manifest's
    /// policy before a key exists, so a card that is too weak or already holds
    /// a share stops the ceremony with nothing written. A card is handed back
    /// as soon as it is read: the holders need not all be present at once.
    fn check_cards(&self, cards: &mut dyn CardSet) -> Result<Vec<Checked>, String> {
        let mut left: Vec<usize> = (0..self.holders.len()).collect();
        let mut checked = Vec::new();
        while !left.is_empty() {
            let (at, Inspected { card, state, old }) =
                inspect(cards, &self.holders, &left, &self.policy)?;
            left.retain(|&i| i != at);
            let h = &self.holders[at];
            if let Some(why) = self
                .args
                .replace
                .refusal(h.serial, h.piv_object, old.as_ref())
            {
                return Err(format!("{}: {why}", h.name));
            }
            checked.push((at, Checked { state, old }));
            cards
                .release(card)
                .map_err(|e| format!("{}: {e}", h.name))?;
        }
        // in roster order, whatever order the cards came in
        checked.sort_by_key(|(i, _)| *i);
        Ok(checked.into_iter().map(|(_, c)| c).collect())
    }

    /// Phase 3: generate the key, split it and wrap every share. Nothing is
    /// written until every share is wrapped.
    fn generate_and_wrap(&self) -> Result<Generated, String> {
        let key = CaKey::generate().map_err(|e| e.to_string())?;
        let scalar = key.scalar().map_err(|e| e.to_string())?;
        let shares = shamir::split(&scalar, self.holders.len(), usize::from(self.rec.threshold))
            .map_err(|e| e.to_string())?;
        drop(scalar);
        let mut set_id = [0u8; SET_ID_LEN];
        getrandom::fill(&mut set_id).map_err(|e| e.to_string())?;
        let gpg = Gpg::new("gpg");
        let mut artifacts: Vec<Vec<u8>> = Vec::new();
        for (h, s) in self.holders.iter().zip(&shares) {
            let header = Header {
                set_id,
                ca: self.label.to_owned(),
                threshold: self.rec.threshold,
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
        if self.label == "root" {
            let mut serial = [0u8; 20];
            getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
            serial[0] &= 0x7f;
            let cn = super::common::root_cn(&self.t0.root_of_trust);
            let der = x509::self_signed_root(
                key,
                &CaCertParams {
                    cn: &cn,
                    names: &self.t0.ca_names,
                    serial,
                    not_before: now_secs,
                    days: 3650,
                    // two CAs may follow: `pki-spire`, then the CA SPIRE
                    // makes below it (design 4.1, 4.4)
                    path_len: 2,
                },
            )
            .map_err(|e| e.to_string())?;
            Ok(Material {
                cert: Some(der),
                csr: None,
            })
        } else {
            let cn = format!("{} {} CA", self.t0.root_of_trust, self.label);
            Ok(Material {
                cert: None,
                csr: Some(x509::csr(key, &self.t0.ca_names, &cn).map_err(|e| e.to_string())?),
            })
        }
    }

    /// Phase 5: `ca/<label>/` in the ceremony directory, which is new. What
    /// goes in it is public (records, certificates, requests), so it is
    /// world-readable; the wrapped shares, if kept, have a directory of their
    /// own, owner-only.
    fn make_dirs(&self) -> Result<(), String> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(self.dir.parent().unwrap_or(&self.dir))
            .map_err(|e| format!("{}: {e}", self.dir.display()))?;
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&self.dir)
            .map_err(|e| format!("{}: {e}", self.dir.display()))?;
        if let Some(shares) = &self.args.share_dir {
            let dir = shares.join(self.label);
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        Ok(())
    }

    /// Phase 6, round two: write each share to its card, one card at a time.
    /// The card is back in a reader and must be as round one left it. The
    /// object is read back and compared, and the write is audited.
    fn stage_shares(
        &self,
        cards: &mut dyn CardSet,
        session: &mut Session,
        checked: &[Checked],
        generated: &Generated,
    ) -> Result<(Vec<Written>, Vec<RecordHolder>), String> {
        let mut made = Vec::new();
        let out = self.stage_each(cards, session, checked, generated, &mut made);
        if out.is_err() {
            // a rerun must not meet the share files of this attempt; the cards
            // already written are the operator's to clear (`card clear`)
            for path in &made {
                let _ = std::fs::remove_file(path);
            }
        }
        out
    }

    /// The loop of `stage_shares`; `made` collects the share files it wrote.
    fn stage_each(
        &self,
        cards: &mut dyn CardSet,
        session: &mut Session,
        checked: &[Checked],
        generated: &Generated,
        made: &mut Vec<PathBuf>,
    ) -> Result<(Vec<Written>, Vec<RecordHolder>), String> {
        let mut files = Vec::new();
        let mut record_holders = Vec::new();
        let mut left: Vec<usize> = (0..self.holders.len()).collect();
        while !left.is_empty() {
            let (
                at,
                Inspected {
                    mut card,
                    state: again,
                    old: now,
                },
            ) = inspect(cards, &self.holders, &left, &self.policy)?;
            left.retain(|&i| i != at);
            let (h, artifact, before) = (&self.holders[at], &generated.artifacts[at], &checked[at]);
            let file_digest = Sha256Hex::of(artifact);
            // the card holds the tag line and the share; the file the share alone
            let object = object::wrap(self.label, &generated.set_id, artifact);
            let digest = Sha256Hex::of(&object);
            if again != before.state || now != before.old {
                return Err(format!(
                    "{}: card {} changed since it was checked",
                    h.name, h.serial
                ));
            }
            card.write_object(h.piv_object, &object)
                .map_err(|e| format!("{}: {e}", h.name))?;
            let back = card
                .read_object(h.piv_object)
                .map_err(|e| format!("{}: read-back failed: {e}", h.name))?;
            if back != object {
                return Err(format!("{}: the card returned different bytes", h.name));
            }
            // the copy outside the cards is made only once the card holds the
            // share, so a refused card leaves nothing behind but earlier ones
            let kept = match &self.args.share_dir {
                Some(shares) => {
                    let path = shares
                        .join(self.label)
                        .join(format!("{}.share.pgp", h.name));
                    create_file(&path, artifact, 0o600)?;
                    made.push(path.clone());
                    Some(path)
                }
                None => None,
            };
            let mut detail = Detail::new()
                .text("piv_object", h.piv_object)
                .and_then(|d| d.sha256("artifact_sha256", &digest))
                .and_then(|d| d.text("card_touch", before.state.touch.name()))
                .and_then(|d| d.number("card_pin_retries", u64::from(before.state.pin_retries)))
                .map_err(|e| e.to_string())?;
            if let Some(old) = &before.old {
                detail = detail
                    .sha256("replaced_sha256", &old.digest)
                    .map_err(|e| e.to_string())?;
            }
            session.record(Action::CardWrite, h.serial, Outcome::Ok, detail)?;
            cards
                .release(card)
                .map_err(|e| format!("{}: {e}", h.name))?;
            if let Some(path) = kept {
                files.push(Written {
                    role: "share",
                    path,
                    digest: file_digest,
                });
            }
            record_holders.push((
                at,
                RecordHolder {
                    name: h.name.to_owned(),
                    fingerprint: h.fingerprint.to_owned(),
                    piv_object: h.piv_object.to_owned(),
                    artifact_sha256: digest.as_str().to_owned(),
                },
            ));
        }
        // the record lists the holders in roster order
        record_holders.sort_by_key(|(i, _)| *i);
        Ok((files, record_holders.into_iter().map(|(_, r)| r).collect()))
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
    fn write_record(
        &self,
        generated: &Generated,
        public_key_sha256: &Sha256Hex,
        holders: Vec<RecordHolder>,
        certificate_sha256: Option<String>,
        files: &mut Vec<Written>,
    ) -> Result<CaRecordFile, String> {
        let record = CaRecordFile {
            ca: self.label.to_owned(),
            // the root belongs to no env
            env: if self.label == "root" {
                "root".to_owned()
            } else {
                env_name(self.args.session.env())
            },
            build: crate::ca::record::BUILD.to_owned(),
            set_id: hex::encode(generated.set_id),
            curve: "P-384".into(),
            public_key_sha256: public_key_sha256.as_str().to_owned(),
            threshold: self.rec.threshold,
            holders,
            certificate_sha256,
        };
        let json = record.to_json()?;
        let path = self.dir.join("ca-record.json");
        create_file(&path, json.as_bytes(), 0o644)?;
        files.push(Written {
            role: "ca-record",
            path,
            digest: Sha256Hex::of(json.as_bytes()),
        });
        Ok(record)
    }

    /// Phase 9: audit every file written, then the ceremony, and tell the
    /// operator where things are.
    fn finish(
        &self,
        session: &mut Session,
        files: &[Written],
        record: &CaRecordFile,
        public_key_sha256: &Sha256Hex,
    ) -> Result<(), String> {
        for f in files {
            let detail = Detail::new()
                .text("role", f.role)
                .and_then(|d| d.sha256("sha256", &f.digest))
                .map_err(|e| e.to_string())?;
            session.record(
                Action::FileTransfer,
                &session.target(&f.path),
                Outcome::Ok,
                detail,
            )?;
        }
        let detail = Detail::new()
            .text("ca", self.label)
            .and_then(|d| d.text("set", &record.set_id[..8]))
            .and_then(|d| d.sha256("public_key_sha256", public_key_sha256))
            .and_then(|d| d.number("threshold", u64::from(self.rec.threshold)))
            .and_then(|d| d.number("holders", self.holders.len() as u64))
            .map_err(|e| e.to_string())?;
        session.record(Action::CaInit, self.label, Outcome::Ok, detail)?;

        println!(
            "{}: {} shares staged (threshold {}), public key sha256 {}",
            self.label,
            self.holders.len(),
            self.rec.threshold,
            public_key_sha256.as_str()
        );
        println!("record: {}", self.dir.join("ca-record.json").display());
        if let Some((_, p)) = &session.log {
            info!("audit log: {}", p.display());
        }
        Ok(())
    }
}

/// The ceremony: check every card and object first, generate the key, split
/// it, write the shares, write the record. Each step is a method of [`Init`];
/// this is the order they run in, and the order is the security property.
fn init_ca(
    args: &Args,
    t0: &Tier0Manifest,
    session: &mut Session,
    label: &str,
    rec: &CaRecord,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    progress(&format!(
        "ca init {label}: checking the manifest and the output"
    ));
    let init = Init::plan(args, t0, label, rec)?;
    progress(&format!(
        "round 1: checking {} cards against the policy; nothing is written",
        init.holders.len()
    ));
    let checked = init.check_cards(cards)?;
    progress(&format!(
        "generating the key, splitting it {} of {} and wrapping each share",
        init.rec.threshold,
        init.holders.len()
    ));
    let generated = init.generate_and_wrap()?;
    let material = init.certificate_material(&generated.key, now_secs)?;
    init.make_dirs()?;
    progress("round 2: writing each share to its card, then reading it back");
    let (mut files, record_holders) = init.stage_shares(cards, session, &checked, &generated)?;
    let certificate_sha256 = init.write_material(&material, &mut files)?;
    let public_key_sha256 = Sha256Hex::of(generated.key.public_point());
    let record = init.write_record(
        &generated,
        &public_key_sha256,
        record_holders,
        certificate_sha256,
        &mut files,
    )?;
    init.finish(session, &files, &record, &public_key_sha256)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::card::testing::MemCards;
    use crate::gpg::testing::{TestKey, make_key};
    use crate::hostcheck::testing::Fake;
    use serde_json::json;
    use trust_ops_core::roster::Env;

    pub fn keys() -> Vec<TestKey> {
        let g = Gpg::new("gpg");
        (1..=4)
            .map(|i| make_key(&g, &format!("t0-{i}"), "cv25519"))
            .collect()
    }

    /// Holders with no object named: the roster derives it from the CA.
    fn holders() -> serde_json::Value {
        (1..=4)
            .map(|i| json!({"name": format!("t0-{i}")}))
            .collect()
    }

    pub struct Setup {
        pub dir: tempfile::TempDir,
        pub args: Args,
    }

    pub fn setup(keys: &[TestKey]) -> Setup {
        setup_with(keys, |_| {})
    }

    /// [`setup`] with a manifest changed by `tweak` before it is pinned.
    pub fn setup_with(keys: &[TestKey], tweak: impl FnOnce(&mut serde_json::Value)) -> Setup {
        let mut doc = json!({
            "root_of_trust": "example",
            "custodians": keys.iter().enumerate().map(|(i, k)| json!({
                "name": format!("t0-{}", i + 1), "fingerprint": k.fingerprint,
                "public_key_armor": k.public_armor, "card_serial": format!("T0-{}", i + 1)
            })).collect::<Vec<_>>(),
            "root": {"threshold": 3, "holders": holders(),
                     "card_policy": {"touch": "on", "min_pin_retries": 3}},
            "envs": {"dev": {"transport": {"threshold": 3, "holders": holders()}}}
        });
        tweak(&mut doc);
        let dir = tempfile::tempdir().unwrap();
        let m = dir.path().join("tier0.json");
        let text = serde_json::to_string(&doc).unwrap();
        std::fs::write(&m, &text).unwrap();
        std::fs::create_dir(dir.path().join("tier1")).unwrap();
        let e = dir.path().join("tier1").join("export.json");
        std::fs::write(
            &e,
            r#"{"version":1,"env":"dev","site":"loc","operators":[
                {"name":"op1","fingerprint":"0000000000000000000000000000000000002001","card_serial":"T1-1"}]}"#,
        )
        .unwrap();
        let args = Args {
            session: SessionArgs {
                ceremony_dir: dir.path().to_path_buf(),
                env: Some(Env::Dev),
                manifest_sha256: Some(Sha256Hex::of(text.as_bytes()).as_str().to_owned()),
                degraded: true,
                actor: Some("tester".into()),
                no_tier1_exports: false,
            },
            ca: Which::Root,
            share_dir: None,
            replace: ReplaceArgs::default(),
        };
        Setup { dir, args }
    }

    fn serials() -> Vec<String> {
        (1..=4).map(|i| format!("T0-{i}")).collect()
    }

    #[test]
    fn a_card_that_fails_midway_leaves_no_record_and_is_audited() {
        let s = setup(&keys());
        let mut cards = MemCards::with(&serials());
        cards.fail_writes_on = Some("T0-3".into());
        let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
        assert!(err.contains("t0-3"), "{err}");
        let dir = s.args.session.ceremony_dir.join("ca/root");
        assert!(
            !dir.join("ca-record.json").exists(),
            "no record, so ca sign has nothing to trust"
        );
        let log = std::fs::read_dir(s.dir.path().join("audit"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = std::fs::read_to_string(log).unwrap();
        assert!(text.contains(r#""outcome":"failed""#), "{text}");
        // the failed run must be retried only after the directory is removed
        let again = execute(&s.args, &Fake::good(), &mut MemCards::with(&serials()), 1);
        assert!(again.unwrap_err().contains("already exists"));
    }

    /// One reader, holders in turn: every card is looked at and handed back
    /// before a key exists, then fetched again to be written. A second card is
    /// never asked for while the first is still in the reader.
    #[test]
    fn the_holders_can_come_one_at_a_time() {
        let s = setup(&keys());
        let mut cards = MemCards::with(&serials());
        cards.one_reader = true;
        execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap();
        let order: Vec<&str> = cards.fetched.iter().map(String::as_str).collect();
        assert_eq!(
            order,
            [
                "T0-1", "T0-2", "T0-3", "T0-4", "T0-1", "T0-2", "T0-3", "T0-4"
            ],
            "a check round, then a write round"
        );
        for i in 1..=4 {
            assert!(cards.store.borrow()[&format!("T0-{i}")].contains_key("5fc10d"));
        }
    }

    /// Whichever holder is there goes next, in both rounds; the record still
    /// lists them in roster order.
    #[test]
    fn the_holders_can_come_in_any_order() {
        let s = setup(&keys());
        let mut cards = MemCards::with(&serials());
        cards.one_reader = true;
        cards.brought = ["T0-3", "T0-1", "T0-4", "T0-2"].map(String::from).to_vec();
        execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap();
        assert_eq!(
            cards.fetched,
            [
                "T0-3", "T0-1", "T0-4", "T0-2", "T0-3", "T0-1", "T0-4", "T0-2"
            ]
        );
        let path = s.args.session.ceremony_dir.join("ca/root/ca-record.json");
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let names: Vec<&str> = record["holders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["t0-1", "t0-2", "t0-3", "t0-4"]);
    }

    /// A card that cannot be used stops the ceremony in the check round, so a
    /// holder who never comes costs nothing.
    #[test]
    fn a_holder_who_does_not_come_stops_the_ceremony_before_any_write() {
        let s = setup(&keys());
        let mut cards = MemCards::with(&serials()[..3]);
        cards.one_reader = true;
        let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
        assert!(err.contains("t0-4") && err.contains("not present"), "{err}");
        assert!(
            cards.store.borrow().values().all(|o| o.is_empty()),
            "no write"
        );
        assert!(!s.args.session.ceremony_dir.join("ca").exists());
    }

    #[test]
    fn the_cards_hold_what_the_files_hold_and_the_record_is_last() {
        let mut s = setup(&keys());
        let shares = tempfile::tempdir().unwrap();
        s.args.share_dir = Some(shares.path().to_path_buf());
        let mut cards = MemCards::with(&serials());
        execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap();
        let dir = s.args.session.ceremony_dir.join("ca/root");
        assert!(
            !dir.read_dir().unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("share")),
            "no share in the ceremony directory"
        );
        for i in 1..=4 {
            let file = std::fs::read(shares.path().join(format!("root/t0-{i}.share.pgp"))).unwrap();
            // the root's share is in the root's derived object, behind a tag
            let on_card = cards.store.borrow()[&format!("T0-{i}")]["5fc10d"].clone();
            let (tag, share) = object::parse(&on_card).expect("a tagged share");
            assert_eq!(share, file, "the file holds the share alone");
            assert_eq!(tag.ca, "root");
            assert_eq!(tag.set.len(), SET_ID_LEN * 2);
        }
        let record =
            CaRecordFile::parse(&std::fs::read_to_string(dir.join("ca-record.json")).unwrap())
                .unwrap();
        let on_card = cards.store.borrow()["T0-1"]["5fc10d"].clone();
        assert_eq!(record.holders[0].piv_object, "5fc10d");
        assert_eq!(
            record.holders[0].artifact_sha256,
            Sha256Hex::of(&on_card).as_str(),
            "the record names the object on the card"
        );
    }

    /// The ceremony directory is meant to be committed: wrapped shares are
    /// refused there, and nowhere by default.
    #[test]
    fn a_share_directory_inside_the_ceremony_directory_is_refused() {
        let mut s = setup(&keys());
        s.args.share_dir = Some(s.dir.path().join("ca/shares"));
        let mut cards = MemCards::with(&serials());
        let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
        assert!(err.contains("inside the ceremony directory"), "{err}");
        assert!(!s.dir.path().join("ca").exists());
        // by default no share is written anywhere
        let s = setup(&keys());
        let mut cards = MemCards::with(&serials());
        execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap();
        let tree: Vec<_> = std::fs::read_dir(s.dir.path().join("ca/root"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            {
                let mut t = tree;
                t.sort();
                t
            },
            ["ca-record.json", "ca.crt.pem"]
        );
    }

    /// A `..` behind a directory that does not exist yet must not hide that
    /// the path ends up inside the ceremony directory.
    #[test]
    fn a_dotdot_cannot_hide_a_share_directory_inside_the_ceremony_directory() {
        let s = setup(&keys());
        let d = s.dir.path();
        assert!(within(d, &d.join("nope/../shares")));
        assert!(within(d, &d.join("a/b/../../ca")));
        assert!(!within(d, &d.join("../elsewhere")));
        assert!(!within(d, &d.join("ca/../../elsewhere")));
        let mut s = setup(&keys());
        s.args.share_dir = Some(s.dir.path().join("nope/../shares"));
        let mut cards = MemCards::with(&serials());
        let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
        assert!(err.contains("inside the ceremony directory"), "{err}");
        assert!(!s.dir.path().join("nope").exists());
    }

    /// A failed run leaves no wrapped share outside the cards, so the rerun
    /// does not meet the files of the attempt before it.
    #[test]
    fn a_failed_run_removes_the_share_files_it_made() {
        let shares = tempfile::tempdir().unwrap();
        let mut s = setup(&keys());
        s.args.share_dir = Some(shares.path().to_path_buf());
        let mut cards = MemCards::with(&serials());
        cards.fail_writes_on = Some("T0-3".into());
        assert!(execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).is_err());
        let left: Vec<_> = std::fs::read_dir(shares.path().join("root"))
            .map(|d| d.map(|e| e.unwrap().file_name()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "{left:?}");
    }

    /// With no card in any reader the hardware backend refuses before a key
    /// exists, and nothing is written.
    #[test]
    fn with_no_card_inserted_nothing_is_made() {
        use crate::card::hw::{HwCards, TtyPrompt};
        let s = setup(&keys());
        let finder: crate::card::hw::Finder =
            std::rc::Rc::new(|serial| Err(trust_ops_card::Error::NoSuchCard(serial.to_owned())));
        let mut cards = HwCards::with_finder(Gpg::new("gpg"), std::rc::Rc::new(TtyPrompt), finder);
        let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
        assert!(err.contains("not present"), "{err}");
        assert!(
            !s.args.session.ceremony_dir.join("ca").exists(),
            "nothing written"
        );
    }
}
