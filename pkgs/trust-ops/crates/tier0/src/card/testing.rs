// SPDX-License-Identifier: Apache-2.0
//! An in-memory card set for unit tests.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;

use trust_ops_core::secret::Secret;

use crate::gpg::Gpg;

use super::{
    Card, CardError, CardInfo, CardSet, CardState, CardTouch, HolderKey, ObjectStore,
    ShareDecryptor, Wanted,
};

/// `serial -> object -> bytes`, shared so a test can inspect it.
pub type Store = Rc<RefCell<BTreeMap<String, BTreeMap<String, Vec<u8>>>>>;

/// Cards that exist from the start; `fail_writes_on` makes one refuse writes.
pub struct MemCards {
    pub store: Store,
    pub fail_writes_on: Option<String>,
    /// `(serial, path)`: writing that card also creates a file at `path`, to
    /// make a later step of the run find its output taken.
    pub plant_on_write: Option<(String, PathBuf)>,
    /// What every card reports; compliant with a `touch: on` policy.
    pub state: CardState,
    /// One reader: a card must be released before the next is fetched.
    pub one_reader: bool,
    held: Option<String>,
    /// Serials in the order they were fetched.
    pub fetched: Vec<String>,
    /// The order the holders bring their cards; empty takes the order asked.
    pub brought: Vec<String>,
    /// `serial -> armored secret key` (passphrase `pw`) of the cards that can
    /// decrypt.
    pub secrets: BTreeMap<String, String>,
    /// Serials whose decryption key is not the roster's.
    pub wrong_keys: Vec<String>,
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
            plant_on_write: None,
            state: CardState {
                touch: CardTouch::On,
                pin_retries: 3,
            },
            one_reader: false,
            held: None,
            fetched: Vec::new(),
            brought: Vec::new(),
            secrets: BTreeMap::new(),
            wrong_keys: Vec::new(),
        }
    }
}

struct MemCard {
    serial: String,
    store: Store,
    fail: bool,
    plant: Option<PathBuf>,
    state: CardState,
    secret: Option<String>,
    wrong_key: bool,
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
            plant: self
                .plant_on_write
                .as_ref()
                .filter(|(s, _)| s == serial)
                .map(|(_, p)| p.clone()),
            state: self.state,
            secret: self.secrets.get(serial).cloned(),
            wrong_key: self.wrong_keys.iter().any(|s| s == serial),
        }))
    }

    fn fetch(&mut self, wanted: &[Wanted<'_>]) -> Result<(usize, Box<dyn Card>), CardError> {
        if let (true, Some(held)) = (self.one_reader, &self.held) {
            return Err(CardError::Io {
                serial: held.clone(),
                message: "the reader still holds this card".into(),
            });
        }
        let mut order: Vec<usize> = (0..wanted.len()).collect();
        order.sort_by_key(|&i| {
            let at = self.brought.iter().position(|s| s == wanted[i].serial);
            at.unwrap_or(usize::MAX)
        });
        for i in order {
            let w = &wanted[i];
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

impl CardInfo for MemCard {
    fn serial(&self) -> &str {
        &self.serial
    }

    fn state(&self) -> Result<CardState, CardError> {
        Ok(self.state)
    }
}

impl ObjectStore for MemCard {
    fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError> {
        if self.fail {
            return Err(CardError::Io {
                serial: self.serial.clone(),
                message: "write refused".into(),
            });
        }
        if let Some(path) = &self.plant {
            // fails on the second write, when the file is there already
            let _ = std::fs::write(path, b"planted");
        }
        let mut store = self.store.borrow_mut();
        let objects = store.entry(self.serial.clone()).or_default();
        // a real card reports an emptied object as absent
        if bytes.is_empty() {
            objects.remove(piv_object);
        } else {
            objects.insert(piv_object.to_owned(), bytes.to_vec());
        }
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
}

impl ShareDecryptor for MemCard {
    fn check_key(&self, _: HolderKey<'_>) -> Result<(), CardError> {
        if self.wrong_key {
            return Err(CardError::Decrypt {
                serial: self.serial.clone(),
                message: "the card holds another decryption key".into(),
            });
        }
        Ok(())
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Secret, CardError> {
        let failed = |message: String| CardError::Decrypt {
            serial: self.serial.clone(),
            message,
        };
        let key = self
            .secret
            .as_ref()
            .ok_or_else(|| failed("the in-memory card has no key".into()))?;
        Gpg::new("gpg")
            .decrypt(key, "pw", ciphertext)
            .map_err(|e| failed(e.to_string()))
    }
}
