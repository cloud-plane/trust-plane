// SPDX-License-Identifier: Apache-2.0
//! Cards as the ceremony sees them (design 4.1, 12.7).
//!
//! The ceremony code talks to a [`Card`] and never to a device. The hardware
//! backend is [`crate::ca::hw::HwCards`] (YubiKeys over PC/SC). The
//! directory-backed simulator (`--features simulate`) stands in for a card so
//! the protocol, the policy and the failure paths are testable. It gives none
//! of a real card's non-exportability.

use trust_ops_core::roster::tier0::{CardPolicy, Touch};
use trust_ops_core::secret::Secret;

/// Errors from a card.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CardError {
    /// The card with this serial is not inserted.
    #[error("card {0} is not present")]
    NotPresent(String),
    /// Nobody inserted the card in time.
    #[error("timed out waiting for {0}")]
    Timeout(String),
    /// Decrypting on the card failed (the PIN, the key or the message).
    #[error("card {serial}: decryption failed: {message}")]
    Decrypt {
        /// Card serial.
        serial: String,
        /// What gpg or the card said.
        message: String,
    },
    /// The card holds no such object (never written, or empty).
    #[error("card {serial}: no object {object}")]
    NoObject {
        /// Card serial.
        serial: String,
        /// The PIV object.
        object: String,
    },
    /// Reading or writing an object failed.
    #[error("card {serial}: {message}")]
    Io {
        /// Card serial.
        serial: String,
        /// What failed.
        message: String,
    },
}

/// The user-interaction flag of the OpenPGP decryption key, as the applet
/// reports it (`uif`: 0 off, 1 on, 2 fixed, 3 cached, 4 cached-fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardTouch {
    /// No touch.
    Off,
    /// A touch per decryption.
    On,
    /// A touch per decryption, and the setting is locked.
    Fixed,
    /// One touch covers the next few seconds: weaker than `On`.
    Cached,
    /// Like `Cached`, locked.
    CachedFixed,
}

impl CardTouch {
    /// From the applet's `uif` value.
    #[must_use]
    pub fn from_uif(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::On),
            2 => Some(Self::Fixed),
            3 => Some(Self::Cached),
            4 => Some(Self::CachedFixed),
            _ => None,
        }
    }

    /// The name the manifest and the audit log use.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Fixed => "fixed",
            Self::Cached => "cached",
            Self::CachedFixed => "cached-fixed",
        }
    }

    /// Whether this setting meets a required touch level. A cached touch is
    /// weaker than `on`, so the cached modes only meet `off`.
    #[must_use]
    pub fn satisfies(self, required: Touch) -> bool {
        match required {
            Touch::Off => true,
            Touch::On => matches!(self, Self::On | Self::Fixed),
            Touch::Fixed => self == Self::Fixed,
        }
    }
}

/// What a card reports about its decryption key and PIN, without any secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardState {
    /// Touch setting of the decryption key.
    pub touch: CardTouch,
    /// PIN tries left (0: the PIN is blocked).
    pub pin_retries: u8,
}

/// Refuse a card weaker than the manifest's policy.
///
/// # Errors
/// What the card has and what the manifest requires.
pub fn enforce(serial: &str, state: &CardState, policy: &CardPolicy) -> Result<(), String> {
    if !state.touch.satisfies(policy.touch) {
        return Err(format!(
            "card {serial}: touch policy is {}, the manifest requires {}",
            state.touch.name(),
            match policy.touch {
                Touch::Off => "off",
                Touch::On => "on or fixed",
                Touch::Fixed => "fixed",
            }
        ));
    }
    if state.pin_retries == 0 {
        return Err(format!("card {serial}: the PIN is blocked (0 tries left)"));
    }
    if state.pin_retries < policy.min_pin_retries {
        return Err(format!(
            "card {serial}: {} PIN tries left, the manifest requires at least {}",
            state.pin_retries, policy.min_pin_retries
        ));
    }
    Ok(())
}

/// One inserted card.
pub trait Card {
    /// The card's serial number.
    fn serial(&self) -> &str;
    /// Write a PIV data object.
    fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError>;
    /// Read a PIV data object back.
    fn read_object(&self, piv_object: &str) -> Result<Vec<u8>, CardError>;
    /// The touch setting and PIN tries, which need no PIN to read.
    fn state(&self) -> Result<CardState, CardError>;
    /// Decrypt an OpenPGP message with the card's on-card key. The PIN is the
    /// card backend's business: the simulator reads it from its directory, the
    /// hardware backend asks for it.
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Secret, CardError>;
}

/// The OpenPGP key a holder's share is wrapped to.
#[derive(Debug, Clone)]
pub struct HolderKey {
    /// Primary-key fingerprint, as pinned in the roster.
    pub fingerprint: String,
    /// The armored public key.
    pub armor: String,
}

/// A card a step needs, and whose it is (for the operator's prompt).
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    /// The holder's name.
    pub holder: &'a str,
    /// The card's serial.
    pub serial: &'a str,
}

/// The cards available to this run, found by serial.
pub trait CardSet {
    /// The inserted card with `serial`; never waits.
    fn open(&mut self, serial: &str) -> Result<Box<dyn Card>, CardError>;

    /// One of the `wanted` cards, and its index. Cards already inserted come
    /// first, in the order given. The hardware backend can instead ask the
    /// operator to insert one and wait (a fleet of cards is not plugged in at
    /// once); the default never waits.
    fn fetch(&mut self, wanted: &[Wanted<'_>]) -> Result<(usize, Box<dyn Card>), CardError> {
        for (i, w) in wanted.iter().enumerate() {
            match self.open(w.serial) {
                Ok(card) => return Ok((i, card)),
                Err(CardError::NotPresent(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(CardError::NotPresent(
            wanted
                .first()
                .map_or_else(String::new, |w| w.serial.to_owned()),
        ))
    }

    /// Done with `card`. The hardware backend asks the operator to remove one
    /// it asked them to insert, so two cards are never in readers by the time
    /// the next is asked for.
    fn release(&mut self, card: Box<dyn Card>) -> Result<(), CardError> {
        drop(card);
        Ok(())
    }

    /// The holder key for each card serial, from the roster. A card that
    /// decrypts on the card needs it to find the key; the simulator does not.
    fn provide_holder_keys(&mut self, _keys: std::collections::HashMap<String, HolderKey>) {}
}

#[cfg(feature = "simulate")]
pub use sim::SimCards;

#[cfg(feature = "simulate")]
mod sim {
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::PathBuf;

    use trust_ops_core::secret::Secret;

    use super::{Card, CardError, CardSet, CardState, CardTouch};
    use crate::ca::gpg::Gpg;

    /// A directory with one subdirectory per card serial:
    /// `<dir>/<serial>/{objects/<piv_object>, openpgp.key, pin}`. The armored
    /// secret key and the PIN are files; a real card keeps the first inside it
    /// and asks for the second.
    pub struct SimCards {
        dir: PathBuf,
        gpg: Gpg,
    }

    impl SimCards {
        /// Cards live under `dir`; decryption runs through `gpg`.
        #[must_use]
        pub fn new(dir: impl Into<PathBuf>, gpg: Gpg) -> Self {
            Self {
                dir: dir.into(),
                gpg,
            }
        }
    }

    struct SimCard {
        serial: String,
        root: PathBuf,
        objects: PathBuf,
        gpg: Gpg,
    }

    fn safe(component: &str) -> bool {
        !component.is_empty()
            && component != "."
            && component != ".."
            && !component.contains(['/', '\\'])
    }

    impl CardSet for SimCards {
        fn open(&mut self, serial: &str) -> Result<Box<dyn Card>, CardError> {
            let root = self.dir.join(serial);
            if !safe(serial) || !root.is_dir() {
                return Err(CardError::NotPresent(serial.to_owned()));
            }
            let objects = root.join("objects");
            std::fs::create_dir_all(&objects).map_err(|e| CardError::Io {
                serial: serial.to_owned(),
                message: e.to_string(),
            })?;
            Ok(Box::new(SimCard {
                serial: serial.to_owned(),
                root,
                objects,
                gpg: self.gpg.clone(),
            }))
        }
    }

    impl SimCard {
        fn path(&self, object: &str) -> Result<PathBuf, CardError> {
            if !safe(object) {
                return Err(self.io(format!("bad object name {object:?}")));
            }
            Ok(self.objects.join(object))
        }

        fn io(&self, message: String) -> CardError {
            CardError::Io {
                serial: self.serial.clone(),
                message,
            }
        }
    }

    impl Card for SimCard {
        fn serial(&self) -> &str {
            &self.serial
        }

        fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError> {
            use std::io::Write;
            let path = self.path(piv_object)?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| self.io(e.to_string()))?;
            f.write_all(bytes).map_err(|e| self.io(e.to_string()))
        }

        fn read_object(&self, piv_object: &str) -> Result<Vec<u8>, CardError> {
            std::fs::read(self.path(piv_object)?).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    CardError::NoObject {
                        serial: self.serial.clone(),
                        object: piv_object.to_owned(),
                    }
                } else {
                    self.io(e.to_string())
                }
            })
        }

        fn state(&self) -> Result<CardState, CardError> {
            // `touch` (off|on|fixed|cached|cached-fixed) and `pinretry`; a
            // missing file is a card that has not been set up
            let read = |name: &str, default: &str| {
                std::fs::read_to_string(self.root.join(name))
                    .map_or_else(|_| default.to_owned(), |t| t.trim().to_owned())
            };
            let touch = match read("touch", "off").as_str() {
                "off" => CardTouch::Off,
                "on" => CardTouch::On,
                "fixed" => CardTouch::Fixed,
                "cached" => CardTouch::Cached,
                "cached-fixed" => CardTouch::CachedFixed,
                other => return Err(self.io(format!("touch file: {other:?} is not a setting"))),
            };
            let pin_retries = read("pinretry", "3")
                .parse()
                .map_err(|_| self.io("pinretry file is not a number".into()))?;
            Ok(CardState { touch, pin_retries })
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Secret, CardError> {
            let fail = |message: String| CardError::Decrypt {
                serial: self.serial.clone(),
                message,
            };
            let key = std::fs::read_to_string(self.root.join("openpgp.key"))
                .map_err(|e| fail(format!("openpgp.key: {e}")))?;
            let pin = std::fs::read_to_string(self.root.join("pin"))
                .map_err(|e| fail(format!("pin: {e}")))?;
            self.gpg
                .decrypt(&key, pin.trim_end_matches('\n'), ciphertext)
                .map_err(|e| fail(e.to_string()))
        }
    }
}

#[cfg(test)]
pub mod testing {
    //! An in-memory card set for unit tests.

    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::{Card, CardError, CardSet, CardState, CardTouch, Wanted};

    /// `serial -> object -> bytes`, shared so a test can inspect it.
    pub type Store = Rc<RefCell<BTreeMap<String, BTreeMap<String, Vec<u8>>>>>;

    /// Cards that exist from the start; `fail_writes_on` makes one refuse writes.
    pub struct MemCards {
        pub store: Store,
        pub fail_writes_on: Option<String>,
        /// What every card reports; compliant with a `touch: on` policy.
        pub state: CardState,
        /// One reader: a card must be released before the next is fetched.
        pub one_reader: bool,
        held: Option<String>,
        /// Serials in the order they were fetched.
        pub fetched: Vec<String>,
    }

    impl MemCards {
        pub fn with(serials: &[String]) -> Self {
            let store: Store = Rc::default();
            for s in serials {
                store.borrow_mut().insert(s.clone(), BTreeMap::new());
            }
            Self {
                store,
                fail_writes_on: None,
                state: CardState {
                    touch: CardTouch::On,
                    pin_retries: 3,
                },
                one_reader: false,
                held: None,
                fetched: Vec::new(),
            }
        }
    }

    struct MemCard {
        serial: String,
        store: Store,
        fail: bool,
        state: CardState,
    }

    impl CardSet for MemCards {
        fn open(&mut self, serial: &str) -> Result<Box<dyn Card>, CardError> {
            if !self.store.borrow().contains_key(serial) {
                return Err(CardError::NotPresent(serial.to_owned()));
            }
            Ok(Box::new(MemCard {
                serial: serial.to_owned(),
                store: self.store.clone(),
                fail: self.fail_writes_on.as_deref() == Some(serial),
                state: self.state,
            }))
        }

        fn fetch(&mut self, wanted: &[Wanted<'_>]) -> Result<(usize, Box<dyn Card>), CardError> {
            if let (true, Some(held)) = (self.one_reader, &self.held) {
                return Err(CardError::Io {
                    serial: held.clone(),
                    message: "the reader still holds this card".into(),
                });
            }
            for (i, w) in wanted.iter().enumerate() {
                if let Ok(card) = self.open(w.serial) {
                    self.held = Some(w.serial.to_owned());
                    self.fetched.push(w.serial.to_owned());
                    return Ok((i, card));
                }
            }
            Err(CardError::NotPresent(
                wanted
                    .first()
                    .map_or_else(String::new, |w| w.serial.to_owned()),
            ))
        }

        fn release(&mut self, card: Box<dyn Card>) -> Result<(), CardError> {
            assert_eq!(self.held.as_deref(), Some(card.serial()));
            self.held = None;
            Ok(())
        }
    }

    impl Card for MemCard {
        fn serial(&self) -> &str {
            &self.serial
        }

        fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError> {
            if self.fail {
                return Err(CardError::Io {
                    serial: self.serial.clone(),
                    message: "write refused".into(),
                });
            }
            self.store
                .borrow_mut()
                .entry(self.serial.clone())
                .or_default()
                .insert(piv_object.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn read_object(&self, piv_object: &str) -> Result<Vec<u8>, CardError> {
            self.store
                .borrow()
                .get(&self.serial)
                .and_then(|o| o.get(piv_object))
                .cloned()
                .ok_or_else(|| CardError::NoObject {
                    serial: self.serial.clone(),
                    object: piv_object.to_owned(),
                })
        }

        fn state(&self) -> Result<CardState, CardError> {
            Ok(self.state)
        }

        fn decrypt(&self, _ciphertext: &[u8]) -> Result<super::Secret, CardError> {
            Err(CardError::Decrypt {
                serial: self.serial.clone(),
                message: "the in-memory card has no key".into(),
            })
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    const ALL: [CardTouch; 5] = [
        CardTouch::Off,
        CardTouch::On,
        CardTouch::Fixed,
        CardTouch::Cached,
        CardTouch::CachedFixed,
    ];

    fn policy(touch: Touch, min: u8) -> CardPolicy {
        CardPolicy {
            touch,
            min_pin_retries: min,
        }
    }

    #[test]
    fn touch_levels_meet_only_what_they_are_at_least_as_strong_as() {
        // required -> the settings that satisfy it
        let table = [
            (Touch::Off, ALL.to_vec()),
            (Touch::On, vec![CardTouch::On, CardTouch::Fixed]),
            (Touch::Fixed, vec![CardTouch::Fixed]),
        ];
        for (required, meeting) in table {
            for have in ALL {
                assert_eq!(
                    have.satisfies(required),
                    meeting.contains(&have),
                    "{} against {required:?}",
                    have.name()
                );
            }
        }
    }

    #[test]
    fn uif_values_map_and_unknown_ones_do_not() {
        for (n, want) in ALL.iter().enumerate() {
            assert_eq!(CardTouch::from_uif(n as u8), Some(*want));
        }
        assert_eq!(CardTouch::from_uif(5), None);
        assert_eq!(CardTouch::from_uif(255), None);
    }

    #[test]
    fn a_weak_touch_or_a_low_pin_counter_is_refused_with_both_sides_named() {
        let ok = CardState {
            touch: CardTouch::Fixed,
            pin_retries: 3,
        };
        assert!(enforce("S", &ok, &policy(Touch::Fixed, 3)).is_ok());
        let weak = CardState {
            touch: CardTouch::Cached,
            ..ok
        };
        let e = enforce("S", &weak, &policy(Touch::On, 1)).unwrap_err();
        assert!(
            e.contains("cached") && e.contains("on or fixed") && e.contains("card S"),
            "{e}"
        );
        let low = CardState {
            pin_retries: 1,
            ..ok
        };
        let e = enforce("S", &low, &policy(Touch::On, 2)).unwrap_err();
        assert!(
            e.contains("1 PIN tries left") && e.contains("at least 2"),
            "{e}"
        );
        let blocked = CardState {
            pin_retries: 0,
            ..ok
        };
        let e = enforce("S", &blocked, &policy(Touch::Off, 1)).unwrap_err();
        assert!(e.contains("blocked"), "{e}");
        // a stronger card than required passes
        assert!(enforce("S", &ok, &policy(Touch::Off, 1)).is_ok());
    }
}
