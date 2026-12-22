// SPDX-License-Identifier: Apache-2.0
//! Nitrokey's OpenPGP applet (`opcard`) as a virtual card: it connects to
//! `vpcd` and appears as a reader in `pcscd`. State lives in RAM. The user
//! presence check of the virtual platform answers itself, so a touch policy
//! can be set and read but proves nothing about a person.
//!
//! Test only.

/// Nitrokey's OpenPGP manufacturer id, as its firmware sets it.
const MANUFACTURER: [u8; 2] = [0x00, 0x0F];

fn main() -> Result<(), String> {
    // Eight hex digits: the serial in the application id.
    let serial = std::env::args().nth(1).unwrap_or_else(|| "c0ffee01".into());
    let serial = u32::from_str_radix(&serial, 16).map_err(|e| format!("serial {serial}: {e}"))?;

    dev_vpicc::virt::with_ram_client("opcard", |client| {
        let mut options = opcard::Options::default();
        options.manufacturer = MANUFACTURER;
        options.serial = serial.to_be_bytes();
        options.button_available = true;
        let card = opcard::Card::new(client, options);
        let mut card = dev_vpicc::vpicc::VpiccCard::new(card);
        vpicc::connect()
            .map_err(|e| format!("cannot reach vpcd: {e}"))?
            .run(&mut card)
            .map_err(|e| format!("virtual card stopped: {e}"))
    })
}
