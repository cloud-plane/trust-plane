// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

use super::*;

fn share(x: u8) -> Share {
    Share {
        x,
        y: Zeroizing::new(vec![7; SCALAR_LEN]),
    }
}

fn header(x: u8) -> Header {
    Header {
        set_id: [9; SET_ID_LEN],
        ca: "prod/transport".into(),
        threshold: 3,
        x,
    }
}

#[test]
fn a_share_round_trips() {
    let enc = encode(&header(4), &share(4)).unwrap();
    let (h, s) = decode(enc.expose()).unwrap();
    assert_eq!(h, header(4));
    assert_eq!((s.x, s.y.as_slice()), (4, &[7u8; SCALAR_LEN][..]));
}

#[test]
fn malformed_input_is_refused() {
    let enc = encode(&header(4), &share(4)).unwrap();
    let good = enc.expose().to_vec();
    for cut in [0, 3, 10, good.len() - 1] {
        assert!(decode(&good[..cut]).is_err(), "cut {cut}");
    }
    let mut bad = good.clone();
    bad[0] = b'X';
    assert!(decode(&bad).is_err(), "magic");
    let mut zero = good;
    zero[4 + SET_ID_LEN + 1] = 0;
    assert!(decode(&zero).is_err(), "x zero");
}

#[test]
fn a_header_that_disagrees_with_the_share_is_not_encoded() {
    assert!(encode(&header(5), &share(4)).is_err());
    let short = Share {
        x: 4,
        y: Zeroizing::new(vec![0; 10]),
    };
    assert!(encode(&header(4), &short).is_err());
}
