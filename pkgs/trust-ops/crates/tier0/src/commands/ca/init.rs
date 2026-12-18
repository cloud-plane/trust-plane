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
    ReplaceArgs, Resolved, WaitArgs, Which, check_card, create_file, env_name, hardware,
    holder_keys, kind_of, occupied, policy_for, resolve, select,
};
use crate::ca::card::{Card, CardSet, CardState, Wanted};
use crate::ca::gpg::Gpg;
use crate::ca::key::CaKey;
use crate::ca::object::{self, Held};
use crate::ca::record::{CaRecordFile, RecordHolder};
use crate::ca::share::{self, Header, SET_ID_LEN};
use crate::ca::x509::{self, CaCertParams};
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    #[command(flatten)]
    session: SessionArgs,
    /// The CA to create.
    #[arg(long)]
    ca: Which,
    /// Output directory; `<out>/<ca>/` is created and must not exist.
    #[arg(long)]
    out: PathBuf,
    /// The `gpg` executable used to wrap shares.
    #[arg(long, default_value = "gpg")]
    gpg: PathBuf,
    #[command(flatten)]
    replace: ReplaceArgs,
    #[command(flatten)]
    wait: WaitArgs,
    /// Directory of simulated cards (one subdirectory per serial). Without
    /// it, the YubiKeys on this machine are used.
    #[cfg(feature = "simulate")]
    #[arg(long)]
    cards: Option<PathBuf>,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    #[cfg(feature = "simulate")]
    let mut cards: Box<dyn CardSet> = match &args.cards {
        Some(dir) => Box::new(crate::ca::card::SimCards::new(dir, Gpg::new(&args.gpg))),
        None => Box::new(hardware(&args.gpg, &args.wait)),
    };
    #[cfg(not(feature = "simulate"))]
    let mut cards: Box<dyn CardSet> = Box::new(hardware(&args.gpg, &args.wait));
    match execute(args, &LinuxProbe::host(), cards.as_mut(), now_ms() / 1000) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ca init refused: {e}");
            ExitCode::FAILURE
        }
    }
}

pub(super) fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    if cfg!(feature = "simulate") && args.session.env == trust_ops_core::roster::Env::Prod {
        return Err("a binary built with the software card simulator refuses prod".into());
    }
    let mut session = args.session.open("tier0-ca-init", probe)?;
    if session.log.is_none() {
        return Err("--audit-dir and --actor are required (every ceremony is audited)".into());
    }
    if !session.report.ok() {
        for e in &session.report.errors {
            eprintln!("error {}: {}", e.code, e.message);
        }
        return Err(session.refuse(
            Action::CaInit,
            "roster",
            "the roster is invalid; run `roster validate`",
        ));
    }
    // A copy, so the holders can borrow the document while the session logs.
    let t0 = session.t0.clone();
    cards.provide_holder_keys(holder_keys(&t0));
    let (label, rec) = select(&t0, args.session.env, args.ca)?;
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
    card: Box<dyn Card>,
    state: CardState,
    old: Option<Held>,
}

/// One holder's card, as it stands: held to the policy, and what its object
/// holds.
fn inspect(
    cards: &mut dyn CardSet,
    h: &Resolved<'_>,
    policy: &CardPolicy,
) -> Result<Inspected, String> {
    let (_, card) = cards
        .fetch(&[Wanted {
            holder: h.name,
            serial: h.serial,
        }])
        .map_err(|e| format!("{}: {e}", h.name))?;
    let state = check_card(card.as_ref(), policy).map_err(|e| format!("{}: {e}", h.name))?;
    let old = occupied(card.as_ref(), h.piv_object).map_err(|e| format!("{}: {e}", h.name))?;
    Ok(Inspected { card, state, old })
}

fn init_ca(
    args: &Args,
    t0: &Tier0Manifest,
    session: &mut Session,
    label: &str,
    rec: &CaRecord,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    if rec.passphrase_layer {
        return Err(format!(
            "{label} sets passphrase_layer, which is not implemented; refusing rather than \
             create a CA without the layer the roster asks for"
        ));
    }
    let dir = args.out.join(label);
    if dir.exists() {
        return Err(format!(
            "{} already exists; remove it deliberately after checking what it holds",
            dir.display()
        ));
    }
    let holders = resolve(t0, rec, kind_of(args.session.env, args.ca))?;
    // Round one: every card is looked at and held to the manifest's policy
    // before a key exists, so a card that is too weak or already holds a share
    // stops the ceremony with nothing written. A card is handed back as soon as
    // it is read: the holders need not all be present at once.
    let policy = policy_for(t0, args.session.env, args.ca)?;
    let mut states = Vec::new();
    let mut replaced = Vec::new();
    for h in &holders {
        let Inspected { card, state, old } = inspect(cards, h, &policy)?;
        if let Some(why) = args.replace.refusal(h.serial, h.piv_object, old.as_ref()) {
            return Err(format!("{}: {why}", h.name));
        }
        states.push(state);
        replaced.push(old);
        cards
            .release(card)
            .map_err(|e| format!("{}: {e}", h.name))?;
    }

    // Key, split, wrap: nothing is written until every share is wrapped.
    let key = CaKey::generate().map_err(|e| e.to_string())?;
    let scalar = key.scalar().map_err(|e| e.to_string())?;
    let shares = shamir::split(&scalar, holders.len(), usize::from(rec.threshold))
        .map_err(|e| e.to_string())?;
    drop(scalar);
    let mut set_id = [0u8; SET_ID_LEN];
    getrandom::fill(&mut set_id).map_err(|e| e.to_string())?;
    let gpg = Gpg::new(&args.gpg);
    let mut artifacts: Vec<Vec<u8>> = Vec::new();
    for (h, s) in holders.iter().zip(&shares) {
        let header = Header {
            set_id,
            ca: label.to_owned(),
            threshold: rec.threshold,
            x: s.x,
        };
        let plain = share::encode(&header, s).map_err(|e| e.to_string())?;
        artifacts.push(
            gpg.wrap(h.armor, h.fingerprint, plain.expose())
                .map_err(|e| format!("{}: {e}", h.name))?,
        );
    }
    drop(shares);

    // Certificate material, still in memory.
    let (cert_der, csr_der) = if label == "root" {
        let mut serial = [0u8; 20];
        getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
        serial[0] &= 0x7f;
        let cn = format!("{} Root CA", t0.root_of_trust);
        let der = x509::self_signed_root(
            &key,
            &CaCertParams {
                cn: &cn,
                serial,
                not_before: now_secs,
                days: 3650,
                path_len: 1,
            },
        )
        .map_err(|e| e.to_string())?;
        (Some(der), None)
    } else {
        let cn = format!("{} {label} CA", t0.root_of_trust);
        (None, Some(x509::csr(&key, &cn).map_err(|e| e.to_string())?))
    };

    // Outputs.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&args.out)
        .map_err(|e| format!("{}: {e}", args.out.display()))?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut files: Vec<(&'static str, PathBuf, Sha256Hex)> = Vec::new();
    let mut record_holders = Vec::new();
    for (((h, artifact), state), old) in holders.iter().zip(&artifacts).zip(&states).zip(&replaced)
    {
        let path = dir.join(format!("{}.share.pgp", h.name));
        create_file(&path, artifact, 0o600)?;
        let file_digest = Sha256Hex::of(artifact);
        // the card holds the tag line and the share; the file the share alone
        let object = object::wrap(label, &set_id, artifact);
        let digest = Sha256Hex::of(&object);
        // Round two: the card is back in a reader, and must be as it was.
        let Inspected {
            mut card,
            state: again,
            old: now,
        } = inspect(cards, h, &policy)?;
        if &again != state || &now != old {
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
        let mut detail = Detail::new()
            .text("piv_object", h.piv_object)
            .and_then(|d| d.sha256("artifact_sha256", &digest))
            .and_then(|d| d.text("card_touch", state.touch.name()))
            .and_then(|d| d.number("card_pin_retries", u64::from(state.pin_retries)))
            .map_err(|e| e.to_string())?;
        if let Some(old) = old {
            detail = detail
                .sha256("replaced_sha256", &old.digest)
                .map_err(|e| e.to_string())?;
        }
        session.record(Action::CardWrite, h.serial, Outcome::Ok, detail)?;
        cards
            .release(card)
            .map_err(|e| format!("{}: {e}", h.name))?;
        files.push(("share", path, file_digest));
        record_holders.push(RecordHolder {
            name: h.name.to_owned(),
            fingerprint: h.fingerprint.to_owned(),
            piv_object: h.piv_object.to_owned(),
            artifact_sha256: digest.as_str().to_owned(),
        });
    }

    let mut certificate_sha256 = None;
    if let Some(der) = &cert_der {
        let path = dir.join("root.crt.pem");
        create_file(&path, x509::pem("CERTIFICATE", der).as_bytes(), 0o644)?;
        let digest = Sha256Hex::of(der);
        certificate_sha256 = Some(digest.as_str().to_owned());
        files.push(("certificate", path, digest));
    }
    if let Some(der) = &csr_der {
        let path = dir.join("ca.csr.pem");
        create_file(
            &path,
            x509::pem("CERTIFICATE REQUEST", der).as_bytes(),
            0o644,
        )?;
        files.push(("csr", path, Sha256Hex::of(der)));
    }

    let public_key_sha256 = Sha256Hex::of(key.public_point());
    let record = CaRecordFile {
        ca: label.to_owned(),
        env: env_name(args.session.env),
        set_id: hex::encode(set_id),
        curve: "P-384".into(),
        public_key_sha256: public_key_sha256.as_str().to_owned(),
        threshold: rec.threshold,
        holders: record_holders,
        certificate_sha256,
    };
    let json = record.to_json()?;
    let path = dir.join("ca-record.json");
    create_file(&path, json.as_bytes(), 0o644)?;
    files.push(("ca-record", path, Sha256Hex::of(json.as_bytes())));

    for (role, path, digest) in &files {
        let detail = Detail::new()
            .text("role", role)
            .and_then(|d| d.sha256("sha256", digest))
            .map_err(|e| e.to_string())?;
        session.record(
            Action::FileTransfer,
            &path.display().to_string(),
            Outcome::Ok,
            detail,
        )?;
    }
    let detail = Detail::new()
        .text("ca", label)
        .and_then(|d| d.text("set", &record.set_id[..8]))
        .and_then(|d| d.sha256("public_key_sha256", &public_key_sha256))
        .and_then(|d| d.number("threshold", u64::from(rec.threshold)))
        .and_then(|d| d.number("holders", holders.len() as u64))
        .map_err(|e| e.to_string())?;
    session.record(Action::CaInit, label, Outcome::Ok, detail)?;

    println!(
        "{label}: {} shares staged (threshold {}), public key sha256 {}",
        holders.len(),
        rec.threshold,
        public_key_sha256.as_str()
    );
    println!("record: {}", dir.join("ca-record.json").display());
    if let Some((_, p)) = &session.log {
        eprintln!("audit log: {}", p.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::card::testing::MemCards;
    use crate::ca::gpg::testing::{TestKey, make_key};
    use crate::hostcheck::testing::Fake;
    use serde_json::json;
    use trust_ops_core::roster::Env;

    fn keys() -> Vec<TestKey> {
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

    struct Setup {
        dir: tempfile::TempDir,
        args: Args,
    }

    fn setup(keys: &[TestKey]) -> Setup {
        let doc = json!({
            "root_of_trust": "example",
            "custodians": keys.iter().enumerate().map(|(i, k)| json!({
                "name": format!("t0-{}", i + 1), "fingerprint": k.fingerprint,
                "public_key_armor": k.public_armor, "card_serial": format!("T0-{}", i + 1)
            })).collect::<Vec<_>>(),
            "root": {"threshold": 3, "holders": holders(),
                     "card_policy": {"touch": "on", "min_pin_retries": 3}},
            "envs": {"dev": {"transport": {"threshold": 3, "holders": holders()}}}
        });
        let dir = tempfile::tempdir().unwrap();
        let m = dir.path().join("tier0.json");
        let text = serde_json::to_string(&doc).unwrap();
        std::fs::write(&m, &text).unwrap();
        let e = dir.path().join("export.json");
        std::fs::write(
            &e,
            r#"{"version":1,"env":"dev","site":"loc","operators":[
                {"name":"op1","fingerprint":"0000000000000000000000000000000000002001","card_serial":"T1-1"}]}"#,
        )
        .unwrap();
        let args = Args {
            session: SessionArgs {
                manifest: m,
                env: Env::Dev,
                tier1_operators: vec![e],
                manifest_sha256: Some(Sha256Hex::of(text.as_bytes()).as_str().to_owned()),
                degraded: true,
                audit_dir: Some(dir.path().join("audit")),
                actor: Some("tester".into()),
            },
            ca: Which::Root,
            out: dir.path().join("out"),
            gpg: "gpg".into(),
            replace: ReplaceArgs::default(),
            wait: WaitArgs::default(),
            #[cfg(feature = "simulate")]
            cards: Some(dir.path().join("cards")),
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
        let dir = s.args.out.join("root");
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
            assert!(cards.store.borrow()[&format!("T0-{i}")].contains_key("5f0100"));
        }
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
        assert!(!s.args.out.exists());
    }

    #[test]
    fn the_cards_hold_what_the_files_hold_and_the_record_is_last() {
        let s = setup(&keys());
        let mut cards = MemCards::with(&serials());
        execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap();
        let dir = s.args.out.join("root");
        for i in 1..=4 {
            let file = std::fs::read(dir.join(format!("t0-{i}.share.pgp"))).unwrap();
            // the root's share is in the root's derived object, behind a tag
            let on_card = cards.store.borrow()[&format!("T0-{i}")]["5f0100"].clone();
            let (tag, share) = object::parse(&on_card).expect("a tagged share");
            assert_eq!(share, file, "the file holds the share alone");
            assert_eq!(tag.ca, "root");
            assert_eq!(tag.set.len(), SET_ID_LEN * 2);
        }
        let record =
            CaRecordFile::parse(&std::fs::read_to_string(dir.join("ca-record.json")).unwrap())
                .unwrap();
        let on_card = cards.store.borrow()["T0-1"]["5f0100"].clone();
        assert_eq!(record.holders[0].piv_object, "5f0100");
        assert_eq!(
            record.holders[0].artifact_sha256,
            Sha256Hex::of(&on_card).as_str(),
            "the record names the object on the card"
        );
    }

    /// With no card in any reader the hardware backend refuses before a key
    /// exists, and nothing is written.
    #[test]
    fn with_no_card_inserted_nothing_is_made() {
        use crate::ca::hw::{HwCards, TtyPrompt};
        let s = setup(&keys());
        let finder: crate::ca::hw::Finder =
            std::rc::Rc::new(|serial| Err(trust_ops_card::Error::NoSuchCard(serial.to_owned())));
        let mut cards = HwCards::with_finder(
            Gpg::new("gpg"),
            std::collections::HashMap::new(),
            std::rc::Rc::new(TtyPrompt),
            finder,
        );
        let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
        assert!(err.contains("not present"), "{err}");
        assert!(!s.args.out.exists(), "nothing written");
    }
}
