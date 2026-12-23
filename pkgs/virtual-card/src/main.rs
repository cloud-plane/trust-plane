// SPDX-License-Identifier: Apache-2.0
//! Put the virtual card behind `vpcd`, where `pcscd` sees it as a reader.
//!
//!   virtual-card [SERIAL_HEX [CARD_FILE]]
//!
//! With a card file the card keeps its keys and objects across runs.
//! Test only: the file holds the keys unencrypted.

fn main() -> Result<(), String> {
    // Eight hex digits: the serial both applets report.
    let mut args = std::env::args_os().skip(1);
    let serial = match args.next() {
        Some(s) => s.into_string().map_err(|_| "serial: not text")?,
        None => "c0ffee01".into(),
    };
    let state = args.next().map(std::path::PathBuf::from);
    let serial = u32::from_str_radix(&serial, 16).map_err(|e| format!("serial {serial}: {e}"))?;
    // A PC/SC client of its own: it starts a socket-activated `pcscd`, and keeps
    // one run with `--auto-exit` from leaving while the card is in.
    let _pcscd = pcsc::Context::establish(pcsc::Scope::User)
        .map_err(|e| format!("cannot reach pcscd: {e}"))?;
    virtual_card::with_card(serial, state.as_deref(), |card| {
        vpicc::connect()
            .map_err(|e| format!("cannot reach vpcd: {e}"))?
            .run(card)
            .map_err(|e| format!("virtual card stopped: {e}"))
    })
}
