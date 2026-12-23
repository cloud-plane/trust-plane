// SPDX-License-Identifier: Apache-2.0
//! The hardware card backend (design 12.1, 12.7): YubiKeys over PC/SC.
//!
//! PIV data objects are read and written in-process by `trust-ops-card`. The
//! share itself is an OpenPGP message to the holder's key, decrypted **on the
//! card** through `gpg` and `scdaemon` ([`Gpg::decrypt_on_card`]). Two secrets
//! come from the operator at the keyboard, never from an argument, a file or
//! the environment: the card's PIV management key (to write an object) and the
//! OpenPGP PIN (to decrypt).
//!
//! A card is found by its YubiKey serial among all readers. No connection is
//! kept between operations: PC/SC access is exclusive, and `scdaemon` needs the
//! reader free when `gpg` runs.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use trust_ops_card::{Error as PivError, ManagementKey, ObjectId, OpenPgp, Piv, Transport};
use trust_ops_core::secret::Secret;
use zeroize::Zeroizing;

use crate::card::{Card, trace};
use crate::card::{
    CardError, CardInfo, CardSet, CardState, CardTouch, HolderKey, ObjectStore, ShareDecryptor,
    Wanted,
};
use crate::gpg::{CardTarget, Gpg};

/// What the operator is asked for.
pub trait Prompt {
    /// The card's PIV management key.
    fn management_key(&self, holder: &str, serial: &str) -> Result<ManagementKey, String>;
    /// The card's OpenPGP user PIN.
    fn pin(&self, holder: &str, serial: &str) -> Result<Secret, String>;
    /// A line for the operator (touch the card, wait).
    fn notice(&self, message: &str);
    /// One line per card operation, with the `ykman` command that does the
    /// same ([`super::trace`]). Never a secret. Dropped unless overridden.
    fn trace(&self, _line: &str) {}
}

/// Prompts on the controlling terminal with echo off.
pub struct TtyPrompt;

impl Prompt for TtyPrompt {
    fn management_key(&self, holder: &str, serial: &str) -> Result<ManagementKey, String> {
        let text = Zeroizing::new(
            rpassword::prompt_password(named(
                holder,
                &format!("PIV management key of card {serial} (hex, 48 digits for AES-192): "),
            ))
            .map_err(|e| format!("cannot read the management key: {e}"))?,
        );
        ManagementKey::from_hex(&text).map_err(|e| e.to_string())
    }

    fn pin(&self, holder: &str, serial: &str) -> Result<Secret, String> {
        let text = Zeroizing::new(
            rpassword::prompt_password(named(holder, &format!("OpenPGP PIN of card {serial}: ")))
                .map_err(|e| format!("cannot read the PIN: {e}"))?,
        );
        if text.is_empty() {
            return Err("an empty PIN".into());
        }
        Ok(Secret::new(text.as_bytes().to_vec()))
    }

    fn notice(&self, message: &str) {
        info!("{message}");
    }

    fn trace(&self, line: &str) {
        info!("{line}");
    }
}

/// `message`, led by whose card it is about, when that is known.
fn named(holder: &str, message: &str) -> String {
    if holder.is_empty() {
        message.to_owned()
    } else {
        format!("{holder}: {message}")
    }
}

/// What the operator is told when no wanted card is in a reader.
fn insert_notice(wanted: &[Wanted<'_>]) -> String {
    const ONE_READER: &str = "(with one reader, remove any other card first)";
    match wanted {
        [w] => format!(
            "{}: insert your YubiKey, card {} {ONE_READER}",
            w.holder, w.serial
        ),
        _ => {
            let who: Vec<String> = wanted
                .iter()
                .map(|w| format!("{} (card {})", w.holder, w.serial))
                .collect();
            format!(
                "insert the YubiKey of any one of: {} {ONE_READER}",
                who.join(", ")
            )
        }
    }
}

/// A connected, selected PIV applet, as found by serial.
pub type Link = (String, Piv<Box<dyn Transport>>);

/// Finds the card with a serial; the reader's name comes back with it.
pub type Finder = Rc<dyn Fn(&str) -> Result<Link, PivError>>;

/// YubiKeys over PC/SC.
pub struct HwCards {
    /// The `gpg` used to decrypt on the card.
    gpg: Gpg,
    /// Asks the operator for the PIN and the management key, and tells them what to do.
    prompt: Rc<dyn Prompt>,
    /// Finds a card by serial; replaced in tests.
    finder: Finder,
    /// How long to wait for the operator to insert a card; `None` fails at
    /// once when the card is absent.
    wait: Option<Duration>,
    /// How often to look for a card while waiting.
    poll: Duration,
    /// Cards the operator was asked to insert, to be asked to remove again.
    prompted: HashMap<String, String>,
}

impl HwCards {
    /// The real readers.
    #[must_use]
    pub fn new(gpg: Gpg, prompt: Rc<dyn Prompt>) -> Self {
        Self::with_finder(
            gpg,
            prompt,
            Rc::new(|serial| {
                trust_ops_card::find_by_serial(serial).map(|(r, piv)| (r.name(), piv))
            }),
        )
    }

    /// Cards found some other way (tests).
    #[must_use]
    pub fn with_finder(gpg: Gpg, prompt: Rc<dyn Prompt>, finder: Finder) -> Self {
        Self {
            gpg,
            prompt,
            finder,
            wait: None,
            poll: Duration::from_millis(500),
            prompted: HashMap::new(),
        }
    }

    /// Ask the operator to insert a card that is not there, and wait up to
    /// `wait` for it.
    #[must_use]
    pub fn waiting(mut self, wait: Duration) -> Self {
        self.wait = Some(wait);
        self
    }

    /// How often to look for a card while waiting (tests).
    #[cfg(test)]
    #[must_use]
    pub fn polling(mut self, poll: Duration) -> Self {
        self.poll = poll;
        self
    }

    /// Whether the card is in a reader now. A card another program holds is
    /// there; any other failure is the reader's, not the operator's.
    fn present(&self, serial: &str) -> Result<bool, CardError> {
        match (self.finder)(serial) {
            Ok(_released) => Ok(true),
            Err(PivError::NoSuchCard(_)) => Ok(false),
            Err(PivError::Busy) => Ok(true),
            Err(other) => Err(CardError::Io {
                serial: serial.to_owned(),
                message: other.to_string(),
            }),
        }
    }

    /// The first of `wanted` that is in a reader.
    fn first_present(&self, wanted: &[Wanted<'_>]) -> Result<Option<usize>, CardError> {
        for (i, w) in wanted.iter().enumerate() {
            if self.present(w.serial)? {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    /// Poll until `done` or the wait runs out.
    fn until(
        &self,
        what: &str,
        mut done: impl FnMut() -> Result<bool, CardError>,
    ) -> Result<(), CardError> {
        let Some(wait) = self.wait else {
            return Ok(());
        };
        let start = Instant::now();
        while !done()? {
            if start.elapsed() >= wait {
                return Err(CardError::Timeout(what.to_owned()));
            }
            std::thread::sleep(self.poll);
        }
        Ok(())
    }
    /// Look for the card and let go again, so nothing holds the reader between
    /// steps. `key` is the holder's key, for a card that will decrypt.
    fn open_with(
        &self,
        serial: &str,
        name: &str,
        key: Option<HolderKey<'_>>,
    ) -> Result<Box<dyn Card>, CardError> {
        // look, and let go again: nothing may hold the reader between steps
        let (reader, _released) = (self.finder)(serial).map_err(|e| match e {
            PivError::NoSuchCard(_) => CardError::NotPresent(serial.to_owned()),
            other => CardError::Io {
                serial: serial.to_owned(),
                message: other.to_string(),
            },
        })?;
        Ok(Box::new(HwCard {
            serial: serial.to_owned(),
            name: name.to_owned(),
            reader,
            holder: key.map(|k| (k.fingerprint.to_owned(), k.armor.to_owned())),
            gpg: self.gpg.clone(),
            prompt: Rc::clone(&self.prompt),
            finder: Rc::clone(&self.finder),
            key: RefCell::new(None),
        }))
    }
}

impl CardSet for HwCards {
    fn open(&mut self, serial: &str) -> Result<Box<dyn Card>, CardError> {
        self.open_with(serial, "", None)
    }
    fn fetch(&mut self, wanted: &[Wanted<'_>]) -> Result<(usize, Box<dyn Card>), CardError> {
        let absent = || {
            CardError::NotPresent(
                wanted
                    .first()
                    .map_or_else(String::new, |w| w.serial.to_owned()),
            )
        };
        let mut told = false;
        let mut hit = self.first_present(wanted)?;
        if hit.is_none() && self.wait.is_some() {
            told = true;
            self.prompt.notice(&insert_notice(wanted));
            let who: Vec<&str> = wanted.iter().map(|w| w.holder).collect();
            self.until(&format!("the card of {}", who.join(" or ")), || {
                hit = self.first_present(wanted)?;
                Ok(hit.is_some())
            })?;
        }
        let i = hit.ok_or_else(absent)?;
        if told {
            self.prompted
                .insert(wanted[i].serial.to_owned(), wanted[i].holder.to_owned());
        }
        let card = self.open_with(wanted[i].serial, wanted[i].holder, wanted[i].key)?;
        Ok((i, card))
    }

    fn release(&mut self, card: Box<dyn Card>) -> Result<(), CardError> {
        let serial = card.serial().to_owned();
        drop(card);
        let Some(name) = self.prompted.remove(&serial) else {
            return Ok(());
        };
        self.prompt.notice(&named(
            &name,
            &format!("remove card {serial} from the reader"),
        ));
        self.until(&format!("the removal of card {serial}"), || {
            self.present(&serial).map(|p| !p)
        })
    }
}

/// One YubiKey found by serial; no connection is kept between calls.
struct HwCard {
    /// The YubiKey serial.
    serial: String,
    /// The holder's name; empty when the card was opened by serial alone.
    name: String,
    /// Name of the PC/SC reader the card was found in, for `scdaemon`.
    reader: String,
    /// Fingerprint and armored public key of the holder, if known.
    holder: Option<(String, String)>,
    /// The `gpg` used to decrypt on the card.
    gpg: Gpg,
    /// Asks the operator for the PIN and the management key.
    prompt: Rc<dyn Prompt>,
    /// Reconnects to the card for each call.
    finder: Finder,
    /// Asked once per card per run.
    key: RefCell<Option<Rc<ManagementKey>>>,
}

impl HwCard {
    /// An I/O error naming this card.
    fn io(&self, message: impl ToString) -> CardError {
        CardError::Io {
            serial: self.serial.clone(),
            message: message.to_string(),
        }
    }

    /// Connect now, run `f`, release the card.
    fn with_piv<R>(
        &self,
        f: impl FnOnce(&mut Piv<Box<dyn Transport>>) -> Result<R, PivError>,
    ) -> Result<R, CardError> {
        let (_, mut piv) = (self.finder)(&self.serial).map_err(|e| self.io(e))?;
        f(&mut piv).map_err(|e| self.io(e))
    }

    /// The PIV management key, asked for once and kept for this run.
    fn management_key(&self) -> Result<Rc<ManagementKey>, CardError> {
        if let Some(k) = &*self.key.borrow() {
            return Ok(Rc::clone(k));
        }
        let key = Rc::new(
            self.prompt
                .management_key(&self.name, &self.serial)
                .map_err(|e| self.io(e))?,
        );
        *self.key.borrow_mut() = Some(Rc::clone(&key));
        Ok(key)
    }
}

/// Parse a PIV object id such as `5f0111`.
fn object_id(text: &str) -> Result<ObjectId, PivError> {
    ObjectId::parse(text)
}

impl CardInfo for HwCard {
    fn serial(&self) -> &str {
        &self.serial
    }

    fn state(&self) -> Result<CardState, CardError> {
        // From the OpenPGP applet itself: `gpg --card-status` shows only
        // whether a touch is set, not whether it is `cached`, which is weaker
        // than the manifest's `on`.
        self.prompt.trace(&trace::state(&self.serial));
        let (_, piv) = (self.finder)(&self.serial).map_err(|e| self.io(e))?;
        let mut pgp = OpenPgp::select(piv.into_inner()).map_err(|e| self.io(e))?;
        let mode = pgp.decryption_touch_mode().map_err(|e| self.io(e))?;
        let touch = CardTouch::from_uif(mode)
            .ok_or_else(|| self.io(format!("the card reports an unknown touch mode {mode}")))?;
        let pin_retries = pgp.pin_retries().map_err(|e| self.io(e))?;
        Ok(CardState { touch, pin_retries })
    }
}

impl ObjectStore for HwCard {
    fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError> {
        let id = object_id(piv_object).map_err(|e| self.io(e))?;
        let key = self.management_key()?;
        self.prompt.trace(&trace::authenticate(&self.serial));
        self.prompt
            .trace(&trace::put_object(&self.serial, piv_object, bytes));
        self.with_piv(|piv| {
            piv.authenticate(&key)?;
            piv.put_object(&id, bytes)
        })
    }

    fn read_object(&self, piv_object: &str) -> Result<Vec<u8>, CardError> {
        let id = object_id(piv_object).map_err(|e| self.io(e))?;
        self.prompt
            .trace(&trace::get_object(&self.serial, piv_object));
        let (_, mut piv) = (self.finder)(&self.serial).map_err(|e| self.io(e))?;
        piv.get_object(&id).map_err(|e| match e {
            PivError::ObjectNotFound => CardError::NoObject {
                serial: self.serial.clone(),
                object: piv_object.to_owned(),
            },
            other => self.io(other),
        })
    }
}

impl ShareDecryptor for HwCard {
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Secret, CardError> {
        let decrypt_err = |message: String| CardError::Decrypt {
            serial: self.serial.clone(),
            message,
        };
        let (fingerprint, armor) = self.holder.as_ref().ok_or_else(|| {
            decrypt_err("the roster has no public key for the holder of this card".into())
        })?;
        let pin = self
            .prompt
            .pin(&self.name, &self.serial)
            .map_err(decrypt_err)?;
        self.prompt.trace(&trace::decrypt(&self.serial));
        self.prompt
            .notice("decrypting on the card: touch it if it blinks");
        let target = CardTarget {
            reader: &self.reader,
            serial: &self.serial,
        };
        self.gpg
            .decrypt_on_card(armor, fingerprint, &target, &pin, ciphertext)
            .map_err(|e| decrypt_err(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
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

    /// What the card reports, without any PIN. Prints it; with
    /// `TRUST_OPS_HW_EXPECT_TOUCH` (`off`, `on`, ...) it also checks it.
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
        let state = hw.open(&serial).unwrap().state().unwrap();
        eprintln!("card state: {state:?}");
        if let Ok(want) = std::env::var("TRUST_OPS_HW_EXPECT_TOUCH") {
            assert_eq!(state.touch.name(), want);
        }
        assert!(state.pin_retries >= 1);
    }
}

#[cfg(test)]
mod wait_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::cell::Cell;
    use std::sync::{Arc, Mutex};

    use trust_ops_card::fake::FakePiv;

    use super::*;
    use std::collections::HashSet;

    struct Shared(Arc<Mutex<FakePiv>>);
    impl Transport for Shared {
        fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, PivError> {
            self.0.lock().unwrap().transmit(apdu)
        }
    }

    /// The readers: which serials are plugged in right now.
    type Plugged = Rc<RefCell<HashSet<String>>>;

    /// An operator who does what the notices ask, or nothing.
    struct Operator {
        plugged: Plugged,
        obeys: bool,
        told: RefCell<Vec<String>>,
        insert: RefCell<Vec<String>>,
    }

    impl Prompt for Operator {
        fn management_key(&self, _: &str, _: &str) -> Result<ManagementKey, String> {
            Err("unused".into())
        }
        fn pin(&self, _: &str, _: &str) -> Result<Secret, String> {
            Err("unused".into())
        }
        fn notice(&self, message: &str) {
            self.told.borrow_mut().push(message.to_owned());
            if !self.obeys {
                return;
            }
            if let Some((_, serial)) = message.split_once("remove card ") {
                let serial = serial.split(' ').next().unwrap();
                self.plugged.borrow_mut().remove(serial);
            } else if message.contains("insert") {
                let next = self.insert.borrow_mut().remove(0);
                self.plugged.borrow_mut().insert(next);
            }
        }
    }

    fn setup(
        present: &[&str],
        obeys: bool,
        will_insert: &[&str],
    ) -> (HwCards, Rc<Operator>, Plugged) {
        let card = Arc::new(Mutex::new(FakePiv::new(1, &[1; 24])));
        let plugged: Plugged = Rc::new(RefCell::new(present.iter().map(|s| (*s).into()).collect()));
        let seen = Rc::clone(&plugged);
        let finder: Finder = Rc::new(move |serial| {
            if !seen.borrow().contains(serial) {
                return Err(PivError::NoSuchCard(serial.to_owned()));
            }
            let t: Box<dyn Transport> = Box::new(Shared(Arc::clone(&card)));
            Ok(("reader 0".to_owned(), Piv::select(t)?))
        });
        let operator = Rc::new(Operator {
            plugged: Rc::clone(&plugged),
            obeys,
            told: RefCell::default(),
            insert: RefCell::new(will_insert.iter().map(|s| (*s).into()).collect()),
        });
        let hw = HwCards::with_finder(
            Gpg::new("gpg"),
            Rc::clone(&operator) as Rc<dyn Prompt>,
            finder,
        )
        .polling(Duration::from_millis(1));
        (hw, operator, plugged)
    }

    fn want<'a>(holder: &'a str, serial: &'a str) -> Wanted<'a> {
        Wanted {
            holder,
            serial,
            key: None,
        }
    }

    #[test]
    fn an_absent_card_fails_at_once_unless_waiting_is_on() {
        let (mut hw, operator, _) = setup(&[], true, &["A"]);
        let err = hw.fetch(&[want("alice", "A")]).err().unwrap();
        assert_eq!(err, CardError::NotPresent("A".into()));
        assert!(operator.told.borrow().is_empty(), "nobody is asked");
    }

    #[test]
    fn the_operator_is_asked_to_insert_the_card_and_then_to_remove_it() {
        let (hw, operator, plugged) = setup(&[], true, &["A", "B"]);
        let mut hw = hw.waiting(Duration::from_secs(5));
        let (i, card) = hw.fetch(&[want("alice", "A")]).unwrap();
        assert_eq!((i, card.serial()), (0, "A"));
        assert!(
            operator.told.borrow()[0].contains("alice") && operator.told.borrow()[0].contains('A')
        );
        assert!(plugged.borrow().contains("A"));
        hw.release(card).unwrap();
        assert!(!plugged.borrow().contains("A"), "asked to take it out");
        assert_eq!(
            operator.told.borrow()[1],
            "alice: remove card A from the reader"
        );
        // the next holder, with the reader free again
        let (_, card) = hw.fetch(&[want("bob", "B")]).unwrap();
        assert_eq!(card.serial(), "B");
        assert_eq!(operator.told.borrow().len(), 3);
    }

    #[test]
    fn a_card_already_in_a_reader_is_used_without_asking_and_left_alone() {
        let (hw, operator, plugged) = setup(&["A"], true, &[]);
        let mut hw = hw.waiting(Duration::from_secs(5));
        let (_, card) = hw.fetch(&[want("alice", "A")]).unwrap();
        hw.release(card).unwrap();
        assert!(operator.told.borrow().is_empty());
        assert!(plugged.borrow().contains("A"), "never asked to remove it");
    }

    #[test]
    fn any_one_of_several_cards_will_do_and_the_index_says_which() {
        let (hw, operator, _) = setup(&[], true, &["C"]);
        let mut hw = hw.waiting(Duration::from_secs(5));
        let (i, card) = hw
            .fetch(&[want("alice", "A"), want("bob", "B"), want("carol", "C")])
            .unwrap();
        assert_eq!((i, card.serial()), (2, "C"));
        let told = operator.told.borrow();
        assert!(
            told[0].contains("alice") && told[0].contains("bob") && told[0].contains("carol"),
            "{told:?}"
        );
        drop(told);
        // present cards win over waiting, in the order given
        let (hw, operator, _) = setup(&["B", "C"], true, &[]);
        let mut hw = hw.waiting(Duration::from_secs(5));
        let (i, _) = hw
            .fetch(&[want("alice", "A"), want("bob", "B"), want("carol", "C")])
            .unwrap();
        assert_eq!(i, 1);
        assert!(operator.told.borrow().is_empty());
    }

    #[test]
    fn nobody_inserting_the_card_ends_in_a_timeout_not_a_hang() {
        let (hw, operator, _) = setup(&[], false, &[]);
        let mut hw = hw.waiting(Duration::from_millis(30));
        let err = hw.fetch(&[want("alice", "A")]).err().unwrap();
        assert!(
            matches!(&err, CardError::Timeout(w) if w.contains("alice")),
            "{err}"
        );
        assert_eq!(operator.told.borrow().len(), 1);
    }

    #[test]
    fn a_card_left_in_the_reader_ends_in_a_timeout_on_release() {
        let (hw, operator, _) = setup(&[], false, &[]);
        let mut hw = hw.waiting(Duration::from_millis(30));
        // the operator plugs it in by hand, and then ignores the removal
        operator.plugged.borrow_mut().insert("A".into());
        let seen = Cell::new(false);
        let (_, card) = {
            // pretend it was asked for: a card found later counts as prompted
            hw.prompted.insert("A".into(), "alice".into());
            seen.set(true);
            hw.fetch(&[want("alice", "A")]).unwrap()
        };
        assert!(seen.get());
        let err = hw.release(card).err().unwrap();
        assert!(matches!(err, CardError::Timeout(_)), "{err}");
    }
}
