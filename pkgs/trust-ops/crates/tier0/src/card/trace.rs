// SPDX-License-Identifier: Apache-2.0
//! One line per card operation, naming the `ykman` command that does the same
//! (design 12.7).
//!
//! The ceremony talks to the card in-process, so an observer sees nothing of
//! it. These lines tell the operator, and anyone watching the screen or
//! reading the transcript, what is being done to which card, in terms they can
//! repeat with the vendor's own tool on another machine and compare.
//!
//! A line never carries a secret: it has the card serial, the object, a length
//! and a hash of the (public) object bytes. The PIN and the management key are
//! typed at a prompt and appear in no line; the tests pin that.

use trust_ops_core::audit::Sha256Hex;

/// `[card <serial>] <what>`, then the equivalent command.
fn line(serial: &str, what: &str, analog: &str) -> String {
    format!("[card {serial}] {what:<44} ≈ {analog}")
}

/// Reading the OpenPGP touch setting and the PIN counter.
#[must_use]
pub fn state(serial: &str) -> String {
    line(
        serial,
        "read OpenPGP touch policy and PIN tries",
        &format!("ykman -d {serial} openpgp info"),
    )
}

/// Reading a PIV data object.
#[must_use]
pub fn get_object(serial: &str, object: &str) -> String {
    line(
        serial,
        &format!("read PIV object {object}"),
        &format!("ykman -d {serial} piv objects export {object} -"),
    )
}

/// Authenticating with the management key (the key is prompted for, never
/// printed). `ykman` has no separate command: a write does it.
#[must_use]
pub fn authenticate(serial: &str) -> String {
    line(
        serial,
        "authenticate with the management key (9B)",
        "(`ykman piv objects import` does it itself)",
    )
}

/// Writing a PIV data object.
#[must_use]
pub fn put_object(serial: &str, object: &str, bytes: &[u8]) -> String {
    if bytes.is_empty() {
        // PIV has no delete: a clear is a write of nothing (`ykman` offers no
        // delete either)
        return line(
            serial,
            &format!("clear PIV object {object} (write an empty object)"),
            &format!("ykman -d {serial} piv objects import {object} <empty file>"),
        );
    }
    line(
        serial,
        &format!(
            "write PIV object {object} ({} bytes, sha256 {})",
            bytes.len(),
            &Sha256Hex::of(bytes).as_str()[..16]
        ),
        &format!("ykman -d {serial} piv objects import {object} <file>"),
    )
}

/// Decrypting the share on the card through `gpg`.
#[must_use]
pub fn decrypt(serial: &str) -> String {
    line(
        serial,
        "decrypt the share on the card (PIN, maybe touch)",
        "gpg --card-status; gpg --pinentry-mode loopback --decrypt",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_names_the_card_and_its_ykman_twin() {
        for l in [
            state("40121570"),
            get_object("40121570", "5f0112"),
            put_object("40121570", "5f0112", b"wrapped"),
            decrypt("40121570"),
        ] {
            assert!(l.starts_with("[card 40121570] "), "{l}");
            assert!(l.contains(" ≈ "), "{l}");
        }
        assert!(get_object("1", "5f0100").contains("ykman -d 1 piv objects export 5f0100 -"));
    }

    #[test]
    fn writing_nothing_is_traced_as_a_clear() {
        let l = put_object("1", "5f0112", b"");
        assert!(l.contains("clear PIV object 5f0112"), "{l}");
        assert!(l.contains("piv objects import 5f0112 <empty file>"), "{l}");
    }

    #[test]
    fn a_write_shows_the_length_and_a_hash_prefix_of_the_object_only() {
        let l = put_object("1", "5f0100", b"abc");
        assert!(l.contains("3 bytes"), "{l}");
        // sha256("abc") contains 7816bf8f01cfea
        assert!(l.contains("7816bf8f01cfea"), "{l}");
        assert!(!l.contains("abc"), "{l}");
    }
}
