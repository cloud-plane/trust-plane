// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

use super::*;

#[test]
fn a_share_object_round_trips_and_the_share_stays_byte_exact() {
    let share = [0u8, 1, 2, b'\n', 255, 7];
    let object = wrap("prod-transport", &[0xAB, 0xCD], &share);
    assert!(object.starts_with(b"trust-ops share v1 ca=prod-transport set=abcd\n"));
    let (tag, rest) = parse(&object).unwrap();
    assert_eq!(
        tag,
        Tag {
            ca: "prod-transport".into(),
            set: "abcd".into()
        }
    );
    assert_eq!(
        rest, share,
        "a newline inside the share is not a second line"
    );
}

#[test]
fn anything_else_is_not_ours() {
    let line = |s: &str| format!("{s}\nrest").into_bytes();
    for bad in [
        Vec::new(),
        b"just some data".to_vec(),
        b"-----BEGIN PGP MESSAGE-----\n".to_vec(),
        line("trust-ops share v2 ca=root set=00"),
        line("trust-ops share v1 ca= set=00"),
        line("trust-ops share v1 ca=root set="),
        line("trust-ops share v1 ca=root set=zz"),
        line("trust-ops share v1 ca=a b set=00"),
        line("trust-ops share v1 ca=../x set=00"),
        line("trust-ops share v1 root"),
        [vec![0xFF; 20], b"\nrest".to_vec()].concat(),
        // no end of line within reach
        [
            b"trust-ops share v1 ca=root set=00 ".to_vec(),
            vec![b'a'; 400],
        ]
        .concat(),
    ] {
        assert!(parse(&bad).is_none(), "{:?}", String::from_utf8_lossy(&bad));
    }
}

#[test]
fn held_says_what_the_object_is() {
    let ours = Held::of(&wrap("root", &[1], b"x"));
    assert!(ours.describe().contains("share of root"));
    let theirs = Held::of(b"someone else's data");
    assert!(theirs.tag.is_none());
    assert!(theirs.describe().contains("not a trust-ops share"));
    assert_ne!(ours.digest, theirs.digest);
}

/// The roster's rule for a PIV object lives beside the manifest, the card
/// crate's beside the card: whatever the roster accepts, the card takes.
#[test]
fn every_object_the_roster_accepts_the_card_takes() {
    for n in 0..=0xFFFF_u32 {
        let id = format!("5f{n:04x}");
        if trust_ops_core::roster::valid_piv_object(&id) {
            assert!(trust_ops_card::ObjectId::parse(&id).is_ok(), "{id}");
        }
    }
}
