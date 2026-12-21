// SPDX-License-Identifier: Apache-2.0
//! The directory-backed software card (`--features dev`).

use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use trust_ops_core::secret::Secret;

use super::{
    Card, CardError, CardInfo, CardSet, CardState, CardTouch, ObjectStore, ShareDecryptor,
};
use crate::gpg::Gpg;

/// A directory with one subdirectory per card serial:
/// `<dir>/<serial>/{objects/<piv_object>, openpgp.key, pin}`. The armored
/// secret key and the PIN are files; a real card keeps the first inside it
/// and asks for the second.
pub struct SimCards {
    /// Directory holding one subdirectory per card.
    dir: PathBuf,
    /// The `gpg` used to decrypt the share with the card's key file.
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

/// One simulated card: a directory.
struct SimCard {
    /// The card's serial, also its directory name.
    serial: String,
    /// The card's directory.
    root: PathBuf,
    /// Where the PIV objects are kept (`<root>/objects`).
    objects: PathBuf,
    /// The `gpg` used to decrypt.
    gpg: Gpg,
}

/// Whether `component` is a plain name: no separator, not `.` or `..`.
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
    /// The file of a PIV object, refusing a name that would leave the card directory.
    fn path(&self, object: &str) -> Result<PathBuf, CardError> {
        if !safe(object) {
            return Err(self.io(format!("bad object name {object:?}")));
        }
        Ok(self.objects.join(object))
    }

    /// An I/O error naming this card.
    fn io(&self, message: String) -> CardError {
        CardError::Io {
            serial: self.serial.clone(),
            message,
        }
    }
}

impl CardInfo for SimCard {
    fn serial(&self) -> &str {
        &self.serial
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
}

impl ObjectStore for SimCard {
    fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError> {
        use std::io::Write;
        let path = self.path(piv_object)?;
        // a real card reports an emptied object as absent
        if bytes.is_empty() {
            return match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(self.io(e.to_string())),
            };
        }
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
}

impl ShareDecryptor for SimCard {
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
