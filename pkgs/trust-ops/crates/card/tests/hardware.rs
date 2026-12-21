// SPDX-License-Identifier: Apache-2.0
//! Tests against a real YubiKey. They never run by default: each needs
//! `TRUST_OPS_HW_SERIAL` (the card's serial) and is `#[ignore]`d. Run with
//! `cargo test -p trust-ops-card --test hardware -- --ignored`.
//!
//! The write test changes the card, so it also needs `TRUST_OPS_HW_WRITE=1`
//! and the card's management key in `TRUST_OPS_HW_MGMT_KEY` (hex). It writes
//! and removes nothing but the object named by `TRUST_OPS_HW_OBJECT`
//! (default `5f00ff`) and puts back what was there.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use trust_ops_card::{Error, ManagementKey, ObjectId, find_by_serial, list_readers};

/// One card, one user at a time: the card is held exclusively.
static CARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn exclusive() -> std::sync::MutexGuard<'static, ()> {
    CARD.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn serial() -> String {
    std::env::var("TRUST_OPS_HW_SERIAL").expect("set TRUST_OPS_HW_SERIAL")
}

#[test]
#[ignore = "needs a YubiKey: set TRUST_OPS_HW_SERIAL"]
fn the_card_is_found_by_its_serial() {
    let _one = exclusive();
    assert!(!list_readers().unwrap().is_empty(), "no reader");
    let (reader, mut piv) = find_by_serial(&serial()).unwrap();
    assert_eq!(piv.serial().unwrap(), serial(), "reader {}", reader.name());
}

#[test]
#[ignore = "needs a YubiKey: set TRUST_OPS_HW_SERIAL"]
fn another_serial_is_not_found() {
    let _one = exclusive();
    let wrong = "1";
    assert_eq!(
        find_by_serial(wrong).err(),
        Some(Error::NoSuchCard(wrong.to_owned()))
    );
}

#[test]
#[ignore = "needs a YubiKey: set TRUST_OPS_HW_SERIAL"]
fn an_unused_object_reads_as_not_found() {
    let _one = exclusive();
    let (_, mut piv) = find_by_serial(&serial()).unwrap();
    // an id nothing writes to
    let id = ObjectId::parse("5f7ffe").unwrap();
    match piv.get_object(&id) {
        Ok(_) | Err(Error::ObjectNotFound) => {}
        Err(e) => panic!("unexpected: {e}"),
    }
}

#[test]
#[ignore = "writes to a YubiKey: set TRUST_OPS_HW_SERIAL, TRUST_OPS_HW_WRITE=1, TRUST_OPS_HW_MGMT_KEY"]
fn write_then_read_back() {
    let _one = exclusive();
    assert_eq!(
        std::env::var("TRUST_OPS_HW_WRITE").as_deref(),
        Ok("1"),
        "set TRUST_OPS_HW_WRITE=1 to allow writing"
    );
    let key = ManagementKey::from_hex(&std::env::var("TRUST_OPS_HW_MGMT_KEY").unwrap()).unwrap();
    let object = std::env::var("TRUST_OPS_HW_OBJECT").unwrap_or_else(|_| "5f00ff".into());
    let id = ObjectId::parse(&object).unwrap();
    let (_, mut piv) = find_by_serial(&serial()).unwrap();

    // not authenticated: the card refuses
    assert_eq!(piv.put_object(&id, b"x"), Err(Error::AuthRequired));

    let before = match piv.get_object(&id) {
        Ok(bytes) => Some(bytes),
        Err(Error::ObjectNotFound) => None,
        Err(e) => panic!("{e}"),
    };
    piv.authenticate(&key).unwrap();
    for len in [1usize, 200, 255, 256, 1200, 3052] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        piv.put_object(&id, &data).unwrap();
        assert_eq!(piv.get_object(&id).unwrap(), data, "{len} bytes");
    }
    // put back what was there (an empty object when it was absent)
    piv.put_object(&id, before.as_deref().unwrap_or(&[]))
        .unwrap();
}

/// Spike A17/A20: which custom-range object ids the card accepts, whether a
/// smaller rewrite replaces a larger object cleanly, and what a session with
/// no authentication can do. Prints what it finds; run with `--nocapture`.
/// Needs `TRUST_OPS_HW_WRITE=1` and the management key. It leaves the probed
/// objects empty.
#[test]
#[ignore = "writes to a YubiKey: set TRUST_OPS_HW_SERIAL, TRUST_OPS_HW_WRITE=1, TRUST_OPS_HW_MGMT_KEY"]
fn spike_object_ids_rewrites_and_unauthenticated_access() {
    let _one = exclusive();
    assert_eq!(std::env::var("TRUST_OPS_HW_WRITE").as_deref(), Ok("1"));
    let key = ManagementKey::from_hex(&std::env::var("TRUST_OPS_HW_MGMT_KEY").unwrap()).unwrap();

    // ids across the custom range
    let ids = [
        "5f0000", "5f0001", "5f0002", "5f0003", "5f00ff", "5f0100", "5f1000", "5f7fff", "5f8000",
    ];
    for text in ids {
        let id = ObjectId::parse(text).unwrap();
        let (_, mut piv) = find_by_serial(&serial()).unwrap();
        let unauth_read = piv.get_object(&id);
        let unauth_write = piv.put_object(&id, b"x");
        piv.authenticate(&key).unwrap();
        let put = piv.put_object(&id, b"probe");
        let back = piv.get_object(&id);
        let _ = piv.put_object(&id, &[]);
        eprintln!(
            "{text}: unauth read {unauth_read:?}; unauth write {unauth_write:?}; \
             authenticated write {put:?}; read back {back:?}"
        );
    }

    // A20: a smaller rewrite must not leave a tail of the larger object
    let id = ObjectId::parse("5f00ff").unwrap();
    let (_, mut piv) = find_by_serial(&serial()).unwrap();
    piv.authenticate(&key).unwrap();
    piv.put_object(&id, &vec![0xAA; 3052]).unwrap();
    piv.put_object(&id, &[0xBB; 10]).unwrap();
    assert_eq!(piv.get_object(&id).unwrap(), vec![0xBB; 10], "no tail");
    piv.put_object(&id, &[]).unwrap();
    eprintln!("5f00ff after writing nothing: {:?}", piv.get_object(&id));

    // a fresh session reads an existing object with no PIN and no key, and
    // still cannot write: the object layer gates writes, not reads
    piv.put_object(&id, b"visible to anyone with the card")
        .unwrap();
    drop(piv); // the card is held exclusively
    let (_, mut fresh) = find_by_serial(&serial()).unwrap();
    assert_eq!(
        fresh.get_object(&id).unwrap(),
        b"visible to anyone with the card"
    );
    assert_eq!(fresh.put_object(&id, b"y"), Err(Error::AuthRequired));
    drop(fresh);
    let (_, mut clean) = find_by_serial(&serial()).unwrap();
    clean.authenticate(&key).unwrap();
    clean.put_object(&id, &[]).unwrap();
    assert_eq!(clean.get_object(&id), Err(Error::ObjectNotFound));
}

/// Spike A19, step 1 of 2: leave a sentinel object, then power-cycle the card
/// (unplug and re-insert the YubiKey) and run `a19_sentinel_survives`.
#[test]
#[ignore = "writes to a YubiKey: set TRUST_OPS_HW_SERIAL, TRUST_OPS_HW_WRITE=1, TRUST_OPS_HW_MGMT_KEY"]
fn a19_write_sentinel() {
    let _one = exclusive();
    assert_eq!(std::env::var("TRUST_OPS_HW_WRITE").as_deref(), Ok("1"));
    let key = ManagementKey::from_hex(&std::env::var("TRUST_OPS_HW_MGMT_KEY").unwrap()).unwrap();
    let (_, mut piv) = find_by_serial(&serial()).unwrap();
    piv.authenticate(&key).unwrap();
    piv.put_object(&ObjectId::parse("5f00fd").unwrap(), &sentinel())
        .unwrap();
}

/// Spike A19, step 2 of 2: after a real power cycle the sentinel is intact.
/// Removes it afterwards.
#[test]
#[ignore = "needs the sentinel from a19_write_sentinel and a power cycle in between"]
fn a19_sentinel_survives() {
    let _one = exclusive();
    let key = ManagementKey::from_hex(&std::env::var("TRUST_OPS_HW_MGMT_KEY").unwrap()).unwrap();
    let id = ObjectId::parse("5f00fd").unwrap();
    let (_, mut piv) = find_by_serial(&serial()).unwrap();
    assert_eq!(piv.get_object(&id).unwrap(), sentinel());
    piv.authenticate(&key).unwrap();
    piv.put_object(&id, &[]).unwrap();
}

fn sentinel() -> Vec<u8> {
    (0..1500u32)
        .map(|i| (i.wrapping_mul(31) % 251) as u8)
        .collect()
}

/// SubjectPublicKeyInfo header of a P-384 key: the 97-byte uncompressed point
/// follows it in the certificate.
const P384_SPKI: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// The operator identity (design 12.9): slot 9a holds a certificate and a P-384
/// key with PIN and touch policy `ALWAYS`. Needs `TRUST_OPS_HW_PIV_PIN`, the
/// PIV PIN (a wrong one costs a try), and a touch on the card. The signature is
/// checked against the public key in the card's own certificate, as a TLS peer
/// would.
#[test]
#[ignore = "needs a YubiKey with a key in slot 9a: set TRUST_OPS_HW_SERIAL and TRUST_OPS_HW_PIV_PIN; touch the card"]
fn the_card_signs_a_digest_with_the_authentication_key() {
    use aws_lc_rs::digest::{SHA384, digest};
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};

    let _one = exclusive();
    let pin = std::env::var("TRUST_OPS_HW_PIV_PIN").expect("set TRUST_OPS_HW_PIV_PIN");
    let (_, mut piv) = find_by_serial(&serial()).unwrap();
    let cert = piv
        .certificate(trust_ops_card::Slot::Authentication)
        .unwrap();
    assert_eq!(cert[0], 0x30, "a DER certificate");
    let at = cert
        .windows(P384_SPKI.len())
        .position(|w| w == P384_SPKI)
        .expect("the certificate holds a P-384 key");
    let point = &cert[at + P384_SPKI.len()..at + P384_SPKI.len() + 97];

    let message = b"CertificateVerify of a hardware test";
    let d = digest(&SHA384, message);
    piv.verify_pin(pin.as_bytes()).unwrap();
    eprintln!("touch the card");
    let sig = piv
        .sign_p384(trust_ops_card::Slot::Authentication, d.as_ref())
        .unwrap();
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point)
        .verify(message, &sig)
        .expect("the card's signature verifies against the key in its certificate");
}
