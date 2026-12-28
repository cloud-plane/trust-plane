// SPDX-License-Identifier: Apache-2.0
//! What a quorum of shares may and may not rebuild.

use super::*;
use crate::ca::record::RecordHolder;
use crate::ca::share::{Header, SET_ID_LEN};
use crate::card::{CardInfo, CardState, CardTouch, HolderKey, ObjectStore, ShareDecryptor};
use crate::commands::ca::common::{Which, policy_for};
use crate::commands::ca::init::tests::{keys, setup};
use crate::hostcheck::testing::Fake;
use trust_ops_core::roster::tier0::CaKind;
use trust_ops_core::secret::Secret;

/// A card whose decryption yields a fixed plaintext.
struct Stub(Vec<u8>);

impl CardInfo for Stub {
    fn serial(&self) -> &str {
        "STUB"
    }
    fn state(&self) -> Result<CardState, CardError> {
        Ok(CardState {
            touch: CardTouch::On,
            pin_retries: 3,
        })
    }
}

impl ObjectStore for Stub {
    fn write_object(&mut self, _: &str, _: &[u8]) -> Result<(), CardError> {
        unreachable!()
    }
    fn read_object(&self, _: &str) -> Result<Vec<u8>, CardError> {
        Ok(tag_line())
    }
}

impl ShareDecryptor for Stub {
    fn check_key(&self, _: HolderKey<'_>) -> Result<(), CardError> {
        Ok(())
    }

    fn decrypt(&self, _: &[u8]) -> Result<Secret, CardError> {
        Ok(Secret::new(self.0.clone()))
    }
}

const SET: [u8; SET_ID_LEN] = [7; SET_ID_LEN];

/// What a `Stub`'s object holds: the tag of the root's generation `SET`.
fn tag_line() -> Vec<u8> {
    format!("trust-ops share v1 ca=root set={}\n", hex::encode(SET)).into_bytes()
}

/// A card of the quorum, as the tests hand it over.
struct Present {
    holder: usize,
    card: Box<dyn Card>,
    artifact: Vec<u8>,
}

/// What `sign` does per card and then once: every share, then the key.
fn reconstruct(
    record: &CaRecordFile,
    label: &str,
    set_id: &[u8],
    present: &[Present],
) -> Result<CaKey, String> {
    let generation = Generation {
        record,
        label,
        set_id,
    };
    let mut shares = Vec::new();
    for p in present {
        let share = generation.take_share(p.holder, p.card.as_ref(), &p.artifact, &shares)?;
        shares.push(share);
    }
    generation.combine(shares)
}

/// A 3-of-4 split of a fresh key, as the cards would hold it after
/// decryption; `tweak` can alter one share's header.
fn quorum(tweak: impl Fn(usize, &mut Header)) -> (CaKey, CaRecordFile, Vec<Present>) {
    let key = CaKey::generate().unwrap();
    let shares = shamir::split(&key.scalar().unwrap(), 4, 3).expect("split");
    let record = CaRecordFile {
        ca: "root".into(),
        env: "dev".into(),
        build: crate::ca::record::BUILD.into(),
        set_id: hex::encode(SET),
        curve: "P-384".into(),
        public_key_sha256: Sha256Hex::of(key.public_point()).as_str().to_owned(),
        threshold: 3,
        holders: (1..=4)
            .map(|i| RecordHolder {
                name: format!("t0-{i}"),
                fingerprint: "A".repeat(40),
                piv_object: "5f0001".into(),
                artifact_sha256: "0".repeat(64),
            })
            .collect(),
        certificate_sha256: None,
    };
    let present = shares
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, s)| {
            let mut h = Header {
                set_id: SET,
                ca: "root".into(),
                threshold: 3,
                x: s.x,
            };
            tweak(i, &mut h);
            let plain = share::encode(&h, s).unwrap();
            Present {
                holder: i,
                card: Box::new(Stub(plain.expose().to_vec())),
                artifact: Vec::new(),
            }
        })
        .collect();
    (key, record, present)
}

#[test]
fn a_quorum_of_one_generation_rebuilds_the_recorded_key() {
    let (key, record, present) = quorum(|_, _| {});
    let rebuilt = reconstruct(&record, "root", &SET, &present).unwrap();
    assert_eq!(rebuilt.public_point(), key.public_point());
}

#[test]
fn a_share_of_another_generation_is_refused_before_combining() {
    let (_, record, present) = quorum(|i, h| {
        if i == 1 {
            h.set_id = [8; SET_ID_LEN];
        }
    });
    let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
    assert!(
        err.contains("t0-2") && err.contains("another generation"),
        "{err}"
    );
}

#[test]
fn a_header_for_another_ca_or_threshold_is_refused() {
    let (_, record, present) = quorum(|i, h| {
        if i == 0 {
            h.ca = "dev-transport".into();
        }
    });
    let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
    assert!(err.contains("header does not match"), "{err}");
    let (_, record, present) = quorum(|i, h| {
        if i == 2 {
            h.threshold = 2;
        }
    });
    let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
    assert!(err.contains("header does not match"), "{err}");
}

#[test]
fn a_share_presented_twice_is_refused() {
    let (_, record, mut present) = quorum(|_, _| {});
    // card 2 hands over card 1's share
    let first = present[0].card.decrypt(&[]).unwrap();
    present[1].card = Box::new(Stub(first.expose().to_vec()));
    let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
    assert!(err.contains("twice"), "{err}");
}

#[test]
fn a_key_that_is_not_the_recorded_one_is_never_returned() {
    let (_, mut record, present) = quorum(|_, _| {});
    record.public_key_sha256 = Sha256Hex::of(b"another key").as_str().to_owned();
    let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
    assert!(
        err.contains("does not match the recorded public key"),
        "{err}"
    );
}

/// Hands over the cards it was given, one per request, then has no more.
struct Arriving(Vec<Box<dyn Card>>);

impl CardSet for Arriving {
    fn open(&mut self, _: &str) -> Result<Box<dyn Card>, CardError> {
        unreachable!()
    }
    fn fetch(&mut self, wanted: &[Wanted<'_>]) -> Result<(usize, Box<dyn Card>), CardError> {
        match self.0.pop() {
            Some(card) => Ok((0, card)),
            None => Err(CardError::NotPresent(wanted[0].serial.to_owned())),
        }
    }
    fn release(&mut self, _: Box<dyn Card>) -> Result<(), CardError> {
        Ok(())
    }
}

#[test]
fn fewer_cards_than_the_quorum_is_refused_with_the_count() {
    let (_, mut record, present) = quorum(|_, _| {});
    for holder in &mut record.holders {
        holder.artifact_sha256 = Sha256Hex::of(&tag_line()).as_str().to_owned();
    }
    let ceremony = setup(&keys());
    let mut session = ceremony
        .args
        .session
        .open_scoped("tier0-ca-sign", &Fake::good(), Which::Root.scope())
        .unwrap();
    let t0 = session.t0.clone();
    let policy = policy_for(&t0, CaKind::Root).unwrap();
    let holders: Vec<Holder<'_>> = record
        .holders
        .iter()
        .map(|h| Holder {
            name: &h.name,
            fingerprint: &h.fingerprint,
            armor: "",
            serial: &h.name,
            piv_object: &h.piv_object,
        })
        .collect();
    let generation = Generation {
        record: &record,
        label: "root",
        set_id: &SET,
    };
    // two of the three the quorum needs
    let mut cards = Arriving(present.into_iter().take(2).rev().map(|p| p.card).collect());
    let err = gather(
        &mut cards,
        &mut session,
        &generation,
        &holders,
        &policy,
        &[],
    )
    .err()
    .unwrap();
    assert_eq!(err, "2 of 4 cards present, the quorum is 3");
}

#[test]
fn a_garbled_plaintext_is_refused() {
    let (_, record, mut present) = quorum(|_, _| {});
    present[0].card = Box::new(Stub(vec![1, 2, 3]));
    let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
    assert!(err.contains("t0-1"), "{err}");
}
