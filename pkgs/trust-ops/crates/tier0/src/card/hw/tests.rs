// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use trust_ops_card::fake::FakePiv;

use super::*;

const KEY: &str = "010203040506070801020304050607080102030405060708";

/// One in-memory card that outlives each connection, as a real one does.
struct Shared(Arc<Mutex<FakePiv>>);
impl Transport for Shared {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, PivError> {
        self.0.lock().unwrap().transmit(apdu)
    }
}

struct Fixed {
    key: String,
    pin: String,
    asked: Cell<u32>,
    traced: RefCell<Vec<String>>,
}
impl Prompt for Fixed {
    fn management_key(&self, _: &str, _: &str) -> Result<ManagementKey, String> {
        self.asked.set(self.asked.get() + 1);
        ManagementKey::from_hex(&self.key).map_err(|e| e.to_string())
    }
    fn pin(&self, _: &str, _: &str) -> Result<Secret, String> {
        Ok(Secret::new(self.pin.clone().into_bytes()))
    }
    fn notice(&self, _: &str) {}
    fn trace(&self, line: &str) {
        self.traced.borrow_mut().push(line.to_owned());
    }
}

fn cards(key: &str) -> (HwCards, Rc<Fixed>, Arc<Mutex<FakePiv>>) {
    let card = Arc::new(Mutex::new(FakePiv::new(
        40_121_570,
        &hex::decode(KEY).unwrap(),
    )));
    let handle = Arc::clone(&card);
    let finder: Finder = Rc::new(move |serial| {
        if serial != "40121570" {
            return Err(PivError::NoSuchCard(serial.to_owned()));
        }
        let t: Box<dyn Transport> = Box::new(Shared(Arc::clone(&handle)));
        Ok(("reader 0".to_owned(), Piv::select(t)?))
    });
    let prompt = Rc::new(Fixed {
        key: key.to_owned(),
        pin: "123456".to_owned(),
        asked: Cell::new(0),
        traced: RefCell::default(),
    });
    let hw = HwCards::with_finder(
        Gpg::new("gpg"),
        Rc::clone(&prompt) as Rc<dyn Prompt>,
        finder,
    );
    (hw, prompt, card)
}

#[test]
fn each_card_operation_is_traced_with_its_ykman_twin_and_no_secret() {
    let (mut hw, prompt, _) = cards(KEY);
    let mut card = hw.open("40121570").unwrap();
    card.write_object("5f0001", b"first").unwrap();
    card.read_object("5f0001").unwrap();
    let _ = card.state();
    let lines = prompt.traced.borrow().join("\n");
    for want in [
        "[card 40121570] authenticate with the management key",
        "write PIV object 5f0001 (5 bytes, sha256 ",
        "ykman -d 40121570 piv objects import 5f0001",
        "ykman -d 40121570 piv objects export 5f0001 -",
        "ykman -d 40121570 openpgp info",
    ] {
        assert!(lines.contains(want), "{want:?} not in:\n{lines}");
    }
    // the management key and the PIN are typed at a prompt, never traced
    assert!(!lines.contains(KEY) && !lines.contains("123456"), "{lines}");
}

#[test]
fn an_absent_card_is_not_present() {
    let (mut hw, _, _) = cards(KEY);
    assert!(matches!(
        hw.open("999"),
        Err(CardError::NotPresent(s)) if s == "999"
    ));
}

#[test]
fn objects_round_trip_and_the_management_key_is_asked_once() {
    let (mut hw, prompt, fake) = cards(KEY);
    let mut card = hw.open("40121570").unwrap();
    assert_eq!(card.serial(), "40121570");
    card.write_object("5f0001", b"first").unwrap();
    card.write_object("5f0002", &[7u8; 700]).unwrap();
    assert_eq!(card.read_object("5f0001").unwrap(), b"first");
    assert_eq!(card.read_object("5f0002").unwrap(), vec![7u8; 700]);
    assert_eq!(prompt.asked.get(), 1, "once per card, not per write");
    assert_eq!(
        fake.lock().unwrap().object([0x5F, 0, 1]),
        Some(&b"first"[..])
    );
}

#[test]
fn a_wrong_management_key_writes_nothing() {
    let (mut hw, _, fake) = cards(&"11".repeat(24));
    let mut card = hw.open("40121570").unwrap();
    let err = card.write_object("5f0001", b"x").unwrap_err();
    assert!(
        matches!(&err, CardError::Io { message, .. } if message.contains("authentication")),
        "{err}"
    );
    assert_eq!(fake.lock().unwrap().object([0x5F, 0, 1]), None);
}

#[test]
fn reading_an_empty_object_and_a_bad_object_name_fail_cleanly() {
    let (mut hw, _, _) = cards(KEY);
    let card = hw.open("40121570").unwrap();
    let err = card.read_object("5f0009").unwrap_err();
    assert!(
        matches!(&err, CardError::NoObject { object, .. } if object == "5f0009"),
        "{err}"
    );
    for bad in ["", "../x", "7e0001", "5f00"] {
        assert!(card.read_object(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn decrypting_without_the_holders_key_is_refused_before_a_pin_is_read() {
    let (mut hw, prompt, _) = cards(KEY);
    let card = hw.open("40121570").unwrap();
    let err = card.decrypt(b"x").unwrap_err();
    assert!(
        matches!(&err, CardError::Decrypt { message, .. } if message.contains("public key")),
        "{err}"
    );
    assert_eq!(prompt.asked.get(), 0);
}

/// The whole backend on a real YubiKey: found by serial among the readers,
/// an object written and read back, and a share wrapped to the holder
/// decrypted on the card. Needs `TRUST_OPS_HW_SERIAL`, `_GPG` (a gpg with
/// scdaemon), `_PUBKEY` (armored file), `_FPR`, `_PIN` (OpenPGP user PIN)
/// and `_MGMT_KEY` (hex); it writes `TRUST_OPS_HW_OBJECT` (`5f00fe`).
#[test]
#[ignore = "needs a YubiKey with the holder key on it"]
fn the_real_card_writes_reads_and_decrypts() {
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
    let serial = var("TRUST_OPS_HW_SERIAL");
    let object = std::env::var("TRUST_OPS_HW_OBJECT").unwrap_or_else(|_| "5f00fe".into());
    let gpg = Gpg::new(var("TRUST_OPS_HW_GPG"));
    let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
    let fingerprint = var("TRUST_OPS_HW_FPR");
    let prompt = Rc::new(Fixed {
        key: var("TRUST_OPS_HW_MGMT_KEY"),
        pin: var("TRUST_OPS_HW_PIN"),
        asked: Cell::new(0),
        traced: RefCell::default(),
    });
    let mut hw = HwCards::new(gpg.clone(), Rc::clone(&prompt) as Rc<dyn Prompt>);
    assert!(matches!(hw.open("1"), Err(CardError::NotPresent(_))));
    let key = HolderKey {
        fingerprint: &fingerprint,
        armor: &armor,
    };
    let (_, mut card) = hw
        .fetch(&[Wanted {
            holder: "holder",
            serial: &serial,
            key: Some(key),
        }])
        .unwrap();

    // the policy check reads touch and PIN tries without a PIN
    let state = card.state().unwrap();
    eprintln!("card state: {state:?}");
    assert!(state.pin_retries >= 1, "{state:?}");

    let before = card.read_object(&object).ok();
    card.write_object(&object, b"hardware object").unwrap();
    assert_eq!(card.read_object(&object).unwrap(), b"hardware object");
    card.write_object(&object, before.as_deref().unwrap_or(&[]))
        .unwrap();
    assert_eq!(prompt.asked.get(), 1, "the management key is asked once");

    let ct = gpg
        .wrap(&armor, &fingerprint, b"TPS1 backend share")
        .unwrap();
    assert_eq!(card.decrypt(&ct).unwrap().expose(), b"TPS1 backend share");
}

/// What the card reports, without any PIN: that it holds the decryption key of
/// `TRUST_OPS_HW_PUBKEY` and `_FPR`, and its state, which is printed; with
/// `TRUST_OPS_HW_EXPECT_TOUCH` (`off`, `on`, ...) the touch setting is checked
/// too.
#[test]
#[ignore = "needs a YubiKey: set TRUST_OPS_HW_SERIAL"]
fn the_real_card_reports_its_touch_setting_and_pin_tries() {
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
    let serial = var("TRUST_OPS_HW_SERIAL");
    let prompt = Rc::new(Fixed {
        key: String::new(),
        pin: String::new(),
        asked: Cell::new(0),
        traced: RefCell::default(),
    });
    let mut hw = HwCards::new(Gpg::new(var("TRUST_OPS_HW_GPG")), prompt);
    let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
    let fingerprint = var("TRUST_OPS_HW_FPR");
    let card = hw.open(&serial).unwrap();
    card.check_key(HolderKey {
        armor: &armor,
        fingerprint: &fingerprint,
    })
    .unwrap();
    let state = card.state().unwrap();
    eprintln!("card state: {state:?}");
    if let Ok(want) = std::env::var("TRUST_OPS_HW_EXPECT_TOUCH") {
        assert_eq!(state.touch.name(), want);
    }
    assert!(state.pin_retries >= 1);
}
