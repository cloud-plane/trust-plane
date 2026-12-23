// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-card`, unchanged, against Nitrokey's PIV and OpenPGP applets: the
//! same code a ceremony runs, with the PC/SC service replaced by a channel.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};

use des::TdesEde3;
use des::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use trust_ops_card::{Error, ManagementKey, ObjectId, OpenPgp, Piv, Transport};
use vpicc::VSmartCard;

const SERIAL: u32 = 0xC0FF_EE01;
const KEY: [u8; 32] = [0x5a; 32];
/// The retired certificate objects, the only free ones this applet stores.
const FIRST: u32 = 0x5F_C10D;

/// A connection to the card running on the test's main thread.
struct Wire {
    request: Sender<Vec<u8>>,
    reply: Receiver<Vec<u8>>,
}

impl Transport for Wire {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Error> {
        let gone = |_| Error::Pcsc("the card is gone".into());
        self.request.send(apdu.to_vec()).map_err(|_| gone(()))?;
        self.reply.recv().map_err(|_| gone(()))
    }
}

/// Run `test` against a fresh card in RAM.
fn with_wire(test: impl FnOnce(Wire) + Send) {
    with_card_in(None, test);
}

/// Run `test` against the card kept in `state`, or a fresh one in RAM.
fn with_card_in(state: Option<&Path>, test: impl FnOnce(Wire) + Send) {
    let (request, requests) = channel::<Vec<u8>>();
    let (replies, reply) = channel();
    std::thread::scope(|scope| {
        let test = scope.spawn(move || test(Wire { request, reply }));
        virtual_card::with_card(SERIAL, state, |card| {
            for apdu in requests {
                // no APDU is empty: that is the test's card reset
                let reply = if apdu.is_empty() {
                    card.reset();
                    Vec::new()
                } else {
                    card.execute(&apdu)
                };
                if replies.send(reply).is_err() {
                    break;
                }
            }
            Ok(())
        })
        .unwrap();
        if let Err(panic) = test.join() {
            std::panic::resume_unwind(panic);
        }
    });
}

/// Replace the factory 3DES management key by AES-256, as the operator does
/// with `nitropy` before a card takes shares.
fn set_aes_key(wire: &mut Wire) {
    let send = |wire: &mut Wire, apdu: &[u8]| {
        let mut reply = wire.transmit(apdu).unwrap();
        let mut data = Vec::new();
        loop {
            let status = reply.split_off(reply.len() - 2);
            data.append(&mut reply);
            match status[..] {
                [0x90, 0x00] => return data,
                [0x61, rest] => reply = wire.transmit(&[0x00, 0xC0, 0x00, 0x00, rest]).unwrap(),
                _ => panic!("{apdu:02x?} answered {status:02x?}"),
            }
        }
    };
    let cipher = TdesEde3::new_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8].repeat(3)).unwrap();
    let witness = send(
        wire,
        &[0x00, 0x87, 0x03, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00],
    );
    let mut opened = *des::cipher::Block::<TdesEde3>::from_slice(&witness[4..12]);
    cipher.decrypt_block(&mut opened);
    let challenge = [0x11; 8];
    let mut apdu = vec![0x00, 0x87, 0x03, 0x9B, 0x16, 0x7C, 0x14, 0x80, 0x08];
    apdu.extend(opened);
    apdu.extend([0x81, 0x08]);
    apdu.extend(challenge);
    let proof = send(wire, &apdu);
    let mut expected = *des::cipher::Block::<TdesEde3>::from_slice(&challenge);
    cipher.encrypt_block(&mut expected);
    assert_eq!(proof[4..12], expected[..]);
    let mut apdu = vec![0x00, 0xFF, 0xFF, 0xFF, 0x23, 0x0C, 0x9B, 0x20];
    apdu.extend(KEY);
    send(wire, &apdu);
}

/// Reset the card, as closing a PC/SC connection does: every PIN and key
/// verification is forgotten.
fn reset(piv: Piv<Wire>) -> Piv<Wire> {
    let mut wire = piv.into_inner();
    wire.transmit(&[]).unwrap();
    Piv::select(wire).unwrap()
}

fn key() -> ManagementKey {
    ManagementKey::from_hex(&"5a".repeat(32)).unwrap()
}

fn object(n: u32) -> ObjectId {
    ObjectId::parse(&format!("{:06x}", FIRST + n)).unwrap()
}

#[test]
fn piv_is_selected_and_reports_the_serial() {
    with_wire(|wire| {
        let mut piv = Piv::select(wire).expect("select PIV");
        assert_eq!(piv.serial().unwrap(), SERIAL.to_string());
    });
}

#[test]
fn seven_shares_are_written_with_the_key_and_read_without_it() {
    with_wire(|mut wire| {
        // selected by hand: the factory key is set before the tool sees the card
        let select = [
            0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0,
        ];
        wire.transmit(&select).unwrap();
        set_aes_key(&mut wire);
        let mut piv = reset(Piv::select(wire).unwrap());
        // about the size of a share wrapped to an RSA-4096 holder
        let share = |n: u32| vec![n as u8 + 1; 800];
        assert!(piv.put_object(&object(0), &share(0)).is_err(), "no key yet");
        piv.authenticate(&key()).unwrap();
        for n in 0..7 {
            piv.put_object(&object(n), &share(n)).unwrap();
        }
        let mut piv = reset(piv);
        assert!(piv.put_object(&object(0), &share(1)).is_err(), "key kept");
        for n in 0..7 {
            assert_eq!(piv.get_object(&object(n)).unwrap(), share(n), "object {n}");
        }
        assert_eq!(piv.get_object(&object(7)), Err(Error::ObjectNotFound));
    });
}

#[test]
fn the_derived_yubikey_ids_are_not_stored_by_this_applet() {
    with_wire(|mut wire| {
        let select = [
            0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0,
        ];
        wire.transmit(&select).unwrap();
        set_aes_key(&mut wire);
        let mut piv = Piv::select(wire).unwrap();
        piv.authenticate(&key()).unwrap();
        // why the derived objects are retired certificate objects
        let derived = ObjectId::parse("5f0100").unwrap();
        assert!(piv.put_object(&derived, b"share").is_err());
    });
}

#[test]
fn the_openpgp_policy_is_read() {
    with_wire(|wire| {
        let mut pgp = OpenPgp::select(wire).unwrap();
        assert_eq!(pgp.decryption_touch_mode().unwrap(), 0);
        assert_eq!(pgp.pin_retries().unwrap(), 3);
    });
}

/// Random bytes from a fresh card in RAM, as its key generation would draw them.
fn challenge() -> Vec<u8> {
    let mut bytes = Vec::new();
    with_wire(|mut wire| {
        let select = [0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0, 1, 0x24, 1];
        wire.transmit(&select).unwrap();
        bytes = wire.transmit(&[0x00, 0x84, 0x00, 0x00, 0x20]).unwrap();
        assert_eq!(bytes.len(), 34, "32 bytes and the status");
    });
    bytes
}

#[test]
fn two_fresh_cards_draw_different_randomness() {
    // the same bytes would mean every card generates the same keys
    assert_ne!(challenge(), challenge());
}

#[test]
fn the_management_key_and_objects_survive_a_restart() {
    let state = Path::new(env!("CARGO_TARGET_TMPDIR")).join("restart/alice.card");
    let _ = std::fs::remove_dir_all(state.parent().unwrap());
    with_card_in(Some(&state), |mut wire| {
        let select = [
            0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0,
        ];
        wire.transmit(&select).unwrap();
        set_aes_key(&mut wire);
        let mut piv = reset(Piv::select(wire).unwrap());
        piv.authenticate(&key()).unwrap();
        piv.put_object(&object(0), b"share").unwrap();
    });
    // one file is the whole card, and only its owner reads it
    let meta = std::fs::metadata(&state).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    with_card_in(Some(&state), |wire| {
        let mut piv = Piv::select(wire).unwrap();
        assert_eq!(piv.get_object(&object(0)).unwrap(), b"share");
        piv.authenticate(&key()).expect("the AES key is kept");
    });
}
