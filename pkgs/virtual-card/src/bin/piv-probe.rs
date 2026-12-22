// SPDX-License-Identifier: Apache-2.0
//! Run the PIV code of `trust-ops-card`, unchanged, against the card: find it
//! by serial, authenticate with the management key, and write to the object id
//! `ca init` uses for the root today.
//!
//!   piv-probe SERIAL MANAGEMENT_KEY_HEX

use trust_ops_card::{Error, ManagementKey, ObjectId, find_by_serial};

fn main() -> Result<(), Error> {
    let mut args = std::env::args().skip(1);
    let serial = args.next().unwrap_or_default();
    let key = ManagementKey::from_hex(&args.next().unwrap_or_default())?;

    let (_, mut piv) = find_by_serial(&serial)?;
    println!("serial={}", piv.serial()?);
    piv.authenticate(&key)?;
    println!("management key accepted");
    match piv.put_object(&ObjectId::parse("5f0100")?, b"probe") {
        Ok(()) => println!("5f0100 written"),
        Err(e) => println!("5f0100 refused: {e}"),
    }
    Ok(())
}
