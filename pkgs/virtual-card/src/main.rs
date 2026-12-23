// SPDX-License-Identifier: Apache-2.0
//! Put the virtual card behind `vpcd`, where `pcscd` sees it as a reader.
//!
//!   virtual-card [SERIAL_HEX]

fn main() -> Result<(), String> {
    // Eight hex digits: the serial both applets report.
    let serial = std::env::args().nth(1).unwrap_or_else(|| "c0ffee01".into());
    let serial = u32::from_str_radix(&serial, 16).map_err(|e| format!("serial {serial}: {e}"))?;
    virtual_card::with_card(serial, |card| {
        vpicc::connect()
            .map_err(|e| format!("cannot reach vpcd: {e}"))?
            .run(card)
            .map_err(|e| format!("virtual card stopped: {e}"))
    })
}
