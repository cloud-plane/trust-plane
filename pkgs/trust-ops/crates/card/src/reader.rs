// SPDX-License-Identifier: Apache-2.0
//! The PC/SC transport and finding a card by its serial number.

use std::ffi::CString;
use std::time::{Duration, Instant};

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

/// How long to wait for another program to let a card go: `scdaemon` is still
/// exiting for a moment after the `gpg` run that started it.
const BUSY_WAIT: Duration = Duration::from_secs(5);

/// Run `look` again for as long as it says `Busy`, up to `wait`.
fn while_busy<T>(
    wait: Duration,
    mut look: impl FnMut() -> Result<T, Error>,
    busy: impl Fn(&Error) -> bool,
) -> Result<T, Error> {
    let start = Instant::now();
    loop {
        match look() {
            Err(e) if busy(&e) && start.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(100));
            }
            other => return other,
        }
    }
}

/// The inserted card whose serial is `serial`, with its PIV applet selected. A
/// reader with no card, or a card without PIV, is skipped; a card another
/// program holds is waited for briefly.
///
/// # Errors
/// [`Error::NoSuchCard`] when no inserted card has that serial.
pub fn find_by_serial(serial: &str) -> Result<(Reader, Piv<Box<dyn Transport>>), Error> {
    // `look` reports a held reader as `Pcsc`, naming it
    while_busy(
        BUSY_WAIT,
        || look_for(serial),
        |e| matches!(e, Error::Pcsc(m) if m.contains(HELD)),
    )
}

/// Part of the message for a reader another program holds.
const HELD: &str = "another program holds";

fn look_for(serial: &str) -> Result<(Reader, Piv<Box<dyn Transport>>), Error> {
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
            "card {serial} not found, and {HELD} {} (stop gpg-agent/scdaemon \
             or any other card user, then retry)",
            busy.join(", ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_card_is_waited_for_and_an_absent_one_is_not() {
        let mut left = 2;
        let found = while_busy(
            Duration::from_secs(5),
            || match left {
                0 => Ok(7),
                _ => {
                    left -= 1;
                    Err(Error::Busy)
                }
            },
            |e| *e == Error::Busy,
        );
        assert_eq!(found, Ok(7));

        let mut looks = 0;
        let absent: Result<(), _> = while_busy(
            Duration::from_secs(5),
            || {
                looks += 1;
                Err(Error::NoSuchCard("1".into()))
            },
            |e| *e == Error::Busy,
        );
        assert!(absent.is_err());
        assert_eq!(looks, 1);

        let held: Result<(), _> =
            while_busy(Duration::ZERO, || Err(Error::Busy), |e| *e == Error::Busy);
        assert_eq!(held, Err(Error::Busy), "not for ever");
    }

    #[test]
    fn a_card_held_by_another_program_is_busy_not_absent() {
        assert_eq!(pcsc(&pcsc::Error::SharingViolation), Error::Busy);
        assert!(matches!(pcsc(&pcsc::Error::NoSmartcard), Error::Pcsc(_)));
    }
}
