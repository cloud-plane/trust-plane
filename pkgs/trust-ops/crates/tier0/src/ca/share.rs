// SPDX-License-Identifier: Apache-2.0
//! The plaintext a card holds, before it is wrapped to the holder (design 4.1).
//!
//! `header || share`, where the header names the generation (`set_id`), the CA
//! and the threshold. Shamir alone cannot tell shares of two generations
//! apart: it would combine them into an unrelated key. The header lets the
//! signer refuse a stale card before combining.

use trust_ops_core::secret::Secret;
use trust_ops_core::shamir::Share;
use zeroize::Zeroizing;

use super::key::SCALAR_LEN;

/// Magic bytes that open a serialized share, so a wrong blob is refused early.
const MAGIC: &[u8; 4] = b"TPS1";

/// Length of the per-generation set identifier.
pub const SET_ID_LEN: usize = 16;

/// Errors decoding a share.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShareError {
    /// Truncated, wrong magic or an unsupported length.
    #[error("malformed share: {0}")]
    Malformed(&'static str),
}

/// What identifies a share's generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Random per generation.
    pub set_id: [u8; SET_ID_LEN],
    /// CA label, for example `root` or `prod/transport`.
    pub ca: String,
    /// Shares needed to reconstruct.
    pub threshold: u8,
    /// Evaluation point of this share.
    pub x: u8,
}

/// Encode `header || share`.
pub fn encode(header: &Header, share: &Share) -> Result<Secret, ShareError> {
    if share.y.len() != SCALAR_LEN {
        return Err(ShareError::Malformed("share is not a P-384 scalar length"));
    }
    if share.x != header.x {
        return Err(ShareError::Malformed("header x differs from the share"));
    }
    let label = header.ca.as_bytes();
    let label_len = u8::try_from(label.len())
        .map_err(|_| ShareError::Malformed("CA label longer than 255 bytes"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(32 + label.len() + SCALAR_LEN));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&header.set_id);
    out.push(header.threshold);
    out.push(header.x);
    out.push(label_len);
    out.extend_from_slice(label);
    out.extend_from_slice(&share.y);
    Ok(Secret::new(out.to_vec()))
}

/// Decode `header || share`.
pub fn decode(bytes: &[u8]) -> Result<(Header, Share), ShareError> {
    let fixed = MAGIC.len() + SET_ID_LEN + 3;
    if bytes.len() < fixed || &bytes[..4] != MAGIC {
        return Err(ShareError::Malformed("bad magic or too short"));
    }
    let mut set_id = [0u8; SET_ID_LEN];
    set_id.copy_from_slice(&bytes[4..4 + SET_ID_LEN]);
    let (threshold, x, label_len) = (
        bytes[4 + SET_ID_LEN],
        bytes[5 + SET_ID_LEN],
        usize::from(bytes[6 + SET_ID_LEN]),
    );
    let rest = &bytes[fixed..];
    if rest.len() != label_len + SCALAR_LEN {
        return Err(ShareError::Malformed("length does not match the header"));
    }
    if x == 0 {
        return Err(ShareError::Malformed("x is zero"));
    }
    let ca = std::str::from_utf8(&rest[..label_len])
        .map_err(|_| ShareError::Malformed("CA label is not UTF-8"))?
        .to_owned();
    let y = Zeroizing::new(rest[label_len..].to_vec());
    Ok((
        Header {
            set_id,
            ca,
            threshold,
            x,
        },
        Share { x, y },
    ))
}

#[cfg(test)]
mod tests {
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
}
