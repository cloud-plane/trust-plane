// SPDX-License-Identifier: Apache-2.0
//! `ca init` against cards in memory.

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
        "envs": {"dev": {"sites": {"site-a": {
            "trust_domain": "site-a.dev.test", "piv_object": "5fc10e",
            "transport": {"threshold": 3, "holders": holders()}}}}}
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
            manifest_sha256: Sha256Hex::of(text.as_bytes()).as_str().to_owned(),
            degraded: true,
            actor: "tester".into(),
            no_tier1_exports: false,
            accept_clock_step: false,
            simulated_root: false,
        },
        ca: Which::Root,
        site: None,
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
    // a failed run leaves nothing in the way of the next one
    assert!(!dir.exists());
    let mut fresh = MemCards::with(&serials());
    execute(&s.args, &Fake::good(), &mut fresh, 1_800_000_000).unwrap();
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
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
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
fn the_cards_hold_what_the_record_names_and_no_share_is_a_file() {
    let s = setup(&keys());
    let mut cards = MemCards::with(&serials());
    execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap();
    let dir = s.args.session.ceremony_dir.join("ca/root");
    let mut tree: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    tree.sort();
    assert_eq!(tree, ["ca-record.json", "ca.crt.pem"]);
    let record =
        CaRecordFile::parse(&std::fs::read_to_string(dir.join("ca-record.json")).unwrap()).unwrap();
    for i in 1..=4 {
        // the root's share is in the root's derived object, behind a tag
        let on_card = cards.store.borrow()[&format!("T0-{i}")]["5fc10d"].clone();
        let (tag, _) = object::parse(&on_card).expect("a tagged share");
        assert_eq!(tag.ca, "root");
        assert_eq!(tag.set.len(), SET_ID_LEN * 2);
        assert_eq!(record.holders[i - 1].piv_object, "5fc10d");
        assert_eq!(
            record.holders[i - 1].artifact_sha256,
            Sha256Hex::of(&on_card).as_str(),
            "the record names the object on the card"
        );
    }
}

/// A card that could not decrypt its share is found before a key exists.
#[test]
fn a_card_with_another_decryption_key_stops_the_first_round() {
    let s = setup(&keys());
    let mut cards = MemCards::with(&serials());
    cards.wrong_keys = vec!["T0-4".into()];
    let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
    assert!(
        err.contains("t0-4") && err.contains("decryption key"),
        "{err}"
    );
    assert!(cards.store.borrow().values().all(|o| o.is_empty()));
    assert!(!s.args.session.ceremony_dir.join("ca").exists());
}

/// Replacing a set of shares and failing midway leaves the old set whole.
#[test]
fn a_failed_replacement_puts_the_old_shares_back() {
    let mut s = setup(&keys());
    s.args.replace.replace_foreign = true;
    let mut cards = MemCards::with(&serials());
    cards.one_reader = true;
    for serial in serials() {
        cards
            .store
            .borrow_mut()
            .get_mut(&serial)
            .unwrap()
            .insert("5fc10d".into(), format!("old {serial}").into_bytes());
    }
    let before = cards.store.borrow().clone();
    cards.fail_writes_on = Some("T0-3".into());
    let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
    assert!(
        err.contains("t0-3") && !err.contains("NOT restored"),
        "{err}"
    );
    assert_eq!(*cards.store.borrow(), before);
}

/// The record is written after every card: failing there must not cost the
/// old set either.
#[test]
fn a_replacement_that_fails_after_the_cards_puts_the_old_shares_back() {
    let mut s = setup(&keys());
    s.args.replace.replace_foreign = true;
    let mut cards = MemCards::with(&serials());
    cards.one_reader = true;
    for serial in serials() {
        cards
            .store
            .borrow_mut()
            .get_mut(&serial)
            .unwrap()
            .insert("5fc10d".into(), format!("old {serial}").into_bytes());
    }
    let before = cards.store.borrow().clone();
    let dir = s.args.session.ceremony_dir.join("ca/root");
    cards.plant_on_write = Some(("T0-4".into(), dir.join("ca-record.json")));
    let err = execute(&s.args, &Fake::good(), &mut cards, 1_800_000_000).unwrap_err();
    assert!(
        err.contains("ca-record.json") && !err.contains("NOT restored"),
        "{err}"
    );
    assert_eq!(*cards.store.borrow(), before);
    assert!(!dir.exists());
}

#[test]
fn every_share_is_in_a_trial_quorum() {
    let key = CaKey::generate().unwrap();
    let mut shares = shamir::split(&key.scalar().unwrap(), 5, 3).unwrap();
    trial_reconstruction(&shares, 3, &key).unwrap();
    let other = CaKey::generate().unwrap();
    let mut odd = shamir::split(&other.scalar().unwrap(), 5, 3).unwrap();
    for i in 0..5 {
        std::mem::swap(&mut shares[i], &mut odd[i]);
        assert!(trial_reconstruction(&shares, 3, &key).is_err(), "share {i}");
        std::mem::swap(&mut shares[i], &mut odd[i]);
    }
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
