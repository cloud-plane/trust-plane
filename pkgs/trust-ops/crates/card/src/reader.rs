// SPDX-License-Identifier: Apache-2.0
//! The PC/SC transport and finding a card by its serial number.

use std::ffi::CString;

use crate::{Error, Piv, Transport};

fn pcsc(e: &pcsc::Error) -> Error {
    match e {
        // matched on the type: the message text differs between pcsc versions
        pcsc::Error::SharingViolation => Error::Busy,
        other => Error::Pcsc(other.to_string()),
    }
}

/// A connected card, held exclusively: another PC/SC client (`scdaemon`, a
/// second tool) could otherwise select its own applet or reset the card
/// between two of our commands. Dropping it releases the card, so `gpg` and
/// `scdaemon` can use the reader afterwards.
pub struct PcscTransport {
    card: pcsc::Card,
}

impl Transport for PcscTransport {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buf = [0u8; 512];
        self.card
            .transmit(apdu, &mut buf)
            .map(<[u8]>::to_vec)
            .map_err(|e| pcsc(&e))
    }
}

/// A reader PC/SC knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    name: CString,
}

impl Reader {
    /// The reader's name as the PC/SC service reports it.
    #[must_use]
    pub fn name(&self) -> String {
        self.name.to_string_lossy().into_owned()
    }

    /// Connect to the card in this reader, exclusively.
    ///
    /// # Errors
    /// [`Error::Pcsc`] when no card is inserted, it cannot be opened, or
    /// another program holds it.
    pub fn connect(&self) -> Result<PcscTransport, Error> {
        let ctx = pcsc::Context::establish(pcsc::Scope::System).map_err(|e| pcsc(&e))?;
        let card = ctx
            .connect(&self.name, pcsc::ShareMode::Exclusive, pcsc::Protocols::ANY)
            .map_err(|e| pcsc(&e))?;
        Ok(PcscTransport { card })
    }
}

/// All readers the PC/SC service lists.
///
/// # Errors
/// [`Error::Pcsc`] when the service is not running.
pub fn list_readers() -> Result<Vec<Reader>, Error> {
    let ctx = pcsc::Context::establish(pcsc::Scope::System).map_err(|e| pcsc(&e))?;
    let names = ctx.list_readers_owned().map_err(|e| pcsc(&e))?;
    Ok(names.into_iter().map(|name| Reader { name }).collect())
}

/// The inserted card whose YubiKey serial is `serial`, with its PIV applet
/// selected. A reader with no card, or a card without PIV, is skipped.
///
/// # Errors
/// [`Error::NoSuchCard`] when no inserted card has that serial.
pub fn find_by_serial(serial: &str) -> Result<(Reader, Piv<Box<dyn Transport>>), Error> {
    let mut busy = Vec::new();
    for reader in list_readers()? {
        let transport = match reader.connect() {
            Ok(t) => t,
            Err(Error::Busy) => {
                busy.push(reader.name());
                continue;
            }
            Err(_) => continue,
        };
        let Ok(mut piv) = Piv::select(Box::new(transport) as Box<dyn Transport>) else {
            continue;
        };
        if piv.serial().is_ok_and(|s| s == serial) {
            return Ok((reader, piv));
        }
    }
    if busy.is_empty() {
        Err(Error::NoSuchCard(serial.to_owned()))
    } else {
        Err(Error::Pcsc(format!(
            "card {serial} not found, and another program holds {} (stop gpg-agent/scdaemon \
             or any other card user, then retry)",
            busy.join(", ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_held_by_another_program_is_busy_not_absent() {
        assert_eq!(pcsc(&pcsc::Error::SharingViolation), Error::Busy);
        assert!(matches!(pcsc(&pcsc::Error::NoSmartcard), Error::Pcsc(_)));
    }
}
