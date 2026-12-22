// SPDX-License-Identifier: Apache-2.0
//! Print what `trust-ops-card` reads from the OpenPGP applet of the first
//! reader: the decryption key's touch mode and the user PIN tries left, which
//! the manifest's card policy checks.

use trust_ops_card::{Error, OpenPgp, list_readers};

fn main() -> Result<(), Error> {
    let readers = list_readers()?;
    let reader = readers
        .first()
        .ok_or_else(|| Error::Pcsc("no reader".into()))?;
    let mut applet = OpenPgp::select(reader.connect()?)?;
    println!(
        "touch={} pin_retries={}",
        applet.decryption_touch_mode()?,
        applet.pin_retries()?
    );
    Ok(())
}
