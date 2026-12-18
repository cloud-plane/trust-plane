// SPDX-License-Identifier: Apache-2.0
//! ASCII-armor decoding for OpenPGP public keys (design 12.5, 12.7).
//!
//! The OpenBao `init` API takes recipient keys as base64 of the **binary**
//! key, while the roster carries armored keys, so the tools convert. The CRC-24
//! line is verified when present: it catches a corrupted roster entry before it
//! becomes a ceremony artifact addressed to nobody.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

/// Armor decoding errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArmorError {
    /// No `BEGIN PGP PUBLIC KEY BLOCK` line.
    #[error("not an armored OpenPGP public key block")]
    NotArmor,
    /// No `END` line.
    #[error("armor block is not terminated")]
    Unterminated,
    /// The body is not valid base64.
    #[error("armor body is not valid base64")]
    Base64,
    /// The body is empty.
    #[error("armor body is empty")]
    Empty,
    /// The CRC-24 line does not match the body.
    #[error("armor checksum mismatch")]
    Checksum,
}

fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Decode an armored public key block to its binary packets.
///
/// # Errors
/// If the text is not a well-formed armor block or its checksum fails.
pub fn dearmor_public_key(armored: &str) -> Result<Vec<u8>, ArmorError> {
    let mut lines = armored.lines().map(str::trim_end);
    if !lines.by_ref().any(|l| l.trim_start() == BEGIN) {
        return Err(ArmorError::NotArmor);
    }
    // Armor headers (Version:, Comment:) end at the first blank line.
    let mut body = String::new();
    let mut crc_line: Option<String> = None;
    let mut terminated = false;
    let mut in_headers = true;
    for line in lines {
        let l = line.trim();
        if l == END {
            terminated = true;
            break;
        }
        if in_headers {
            if l.is_empty() {
                in_headers = false;
            } else if !l.contains(':') {
                // No blank separator: the body starts right away.
                in_headers = false;
                body.push_str(l);
            }
            continue;
        }
        if let Some(rest) = l.strip_prefix('=') {
            crc_line = Some(rest.to_owned());
        } else {
            body.push_str(l);
        }
    }
    if !terminated {
        return Err(ArmorError::Unterminated);
    }
    let bytes = STANDARD.decode(body).map_err(|_| ArmorError::Base64)?;
    if bytes.is_empty() {
        return Err(ArmorError::Empty);
    }
    if let Some(crc) = crc_line {
        let want = STANDARD.decode(crc).map_err(|_| ArmorError::Base64)?;
        let got = crc24(&bytes).to_be_bytes();
        if want.as_slice() != &got[1..] {
            return Err(ArmorError::Checksum);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armor(bytes: &[u8], with_crc: bool, crc_override: Option<[u8; 3]>) -> String {
        let mut s = format!("{BEGIN}\nVersion: test\n\n");
        let b64 = STANDARD.encode(bytes);
        for chunk in b64.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(chunk).unwrap());
            s.push('\n');
        }
        if with_crc {
            let crc = crc_override.unwrap_or_else(|| {
                let c = crc24(bytes).to_be_bytes();
                [c[1], c[2], c[3]]
            });
            s.push('=');
            s.push_str(&STANDARD.encode(crc));
            s.push('\n');
        }
        s.push_str(END);
        s.push('\n');
        s
    }

    #[test]
    fn crc24_known_answer() {
        // RFC 4880 section 6.1 initial value and polynomial; the empty input
        // yields the initial value, and "123456789" the well-known OpenPGP check.
        assert_eq!(crc24(b""), 0x00B7_04CE);
        assert_eq!(crc24(b"123456789"), 0x0021_CF02);
    }

    #[test]
    fn round_trip_with_and_without_crc() {
        let data: Vec<u8> = (0..200u8).collect();
        assert_eq!(dearmor_public_key(&armor(&data, true, None)).unwrap(), data);
        assert_eq!(
            dearmor_public_key(&armor(&data, false, None)).unwrap(),
            data
        );
    }

    #[test]
    fn corruption_is_detected() {
        let data: Vec<u8> = (0..50u8).collect();
        assert_eq!(
            dearmor_public_key(&armor(&data, true, Some([1, 2, 3]))),
            Err(ArmorError::Checksum)
        );
        assert_eq!(dearmor_public_key("hello"), Err(ArmorError::NotArmor));
        let cut = armor(&data, true, None).replace(END, "");
        assert_eq!(dearmor_public_key(&cut), Err(ArmorError::Unterminated));
        let bad = format!("{BEGIN}\n\n!!!!\n{END}\n");
        assert_eq!(dearmor_public_key(&bad), Err(ArmorError::Base64));
        let empty = format!("{BEGIN}\n\n{END}\n");
        assert_eq!(dearmor_public_key(&empty), Err(ArmorError::Empty));
    }
}
