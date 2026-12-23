// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

use super::testing::make_key;
use super::*;

fn gpg() -> Gpg {
    Gpg::new("gpg")
}

#[test]
fn a_wrapped_share_decrypts_with_the_holder_key_only() {
    let g = gpg();
    let k = make_key(&g, "holder", "cv25519");
    let ct = g
        .wrap(&k.public_armor, &k.fingerprint, b"share bytes")
        .unwrap();
    let pt = g.decrypt(&k.secret_armor, "pw", &ct).unwrap();
    assert_eq!(pt.expose(), b"share bytes");
    let other = make_key(&g, "other", "cv25519");
    assert!(g.decrypt(&other.secret_armor, "pw", &ct).is_err());
}

#[test]
fn p384_holders_are_accepted() {
    let g = gpg();
    let k = make_key(&g, "p384", "nistp384");
    let ct = g.wrap(&k.public_armor, &k.fingerprint, b"x").unwrap();
    assert_eq!(
        g.decrypt(&k.secret_armor, "pw", &ct).unwrap().expose(),
        b"x"
    );
}

#[test]
fn the_artifact_has_exactly_one_recipient_the_pinned_subkey() {
    let g = gpg();
    let k = make_key(&g, "holder", "cv25519");
    let ct = g.wrap(&k.public_armor, &k.fingerprint, b"s").unwrap();
    let home = Gpg::home().unwrap();
    let out = Command::new(&g.path)
        .env_clear()
        .env("GNUPGHOME", home.path())
        .args(["--list-packets", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(&ct)?;
            c.wait_with_output()
        })
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert_eq!(text.matches(":pubkey enc packet:").count(), 1, "{text}");
    let keyid = &k.subkey_fingerprint[k.subkey_fingerprint.len() - 16..];
    assert!(text.to_uppercase().contains(keyid), "{text}");
}

#[test]
fn a_wrong_fingerprint_is_refused() {
    let g = gpg();
    let k = make_key(&g, "holder", "cv25519");
    let err = g.wrap(&k.public_armor, &"A".repeat(40), b"x").unwrap_err();
    assert!(matches!(err, GpgError::Key(_)), "{err}");
}

#[test]
fn an_rsa_subkey_is_refused() {
    let g = gpg();
    let k = make_key(&g, "rsa", "rsa3072");
    let err = g.wrap(&k.public_armor, &k.fingerprint, b"x").unwrap_err();
    assert!(
        matches!(&err, GpgError::Key(m) if m.contains("Curve25519")),
        "{err}"
    );
}

#[test]
fn garbage_armor_and_a_missing_binary_fail_cleanly() {
    let g = gpg();
    assert!(g.wrap("not a key", &"A".repeat(40), b"x").is_err());
    let missing = Gpg::new("/nonexistent/gpg");
    assert!(matches!(
        missing.wrap("x", "y", b"z").unwrap_err(),
        GpgError::Spawn(_)
    ));
}

#[test]
fn the_listing_policy_rejects_revoked_and_multi_key_input() {
    let revoked = "pub:r:255:22:AAAA:1:::::::ed25519:::::\nfpr:::::::::AAAA:\n";
    assert!(key_facts(revoked).is_err());
    let two = "pub:u:255:22:A:1::::::cESCA:::::ed25519:\nfpr:::::::::AA:\n\
               sub:u:255:18:B:1::::::e::::cv25519:\nfpr:::::::::BB:\n\
               pub:u:255:22:C:1::::::cESCA:::::ed25519:\nfpr:::::::::CC:\n";
    assert!(key_facts(two).is_err());
}

#[test]
fn card_status_is_read_for_serial_and_decryption_key() {
    let status = "Reader:Yubico YubiKey 00 00:AID:D2760001240103040006401215700000:openpgp-card:\n\
                  version:0304:\nvendor:0006:Yubico:\nserial:40121570:\n\
                  fpr:AAAA:BBBB:CCCC:\n";
    assert_eq!(
        card_facts(status).unwrap(),
        CardFacts {
            vendor: "0006".into(),
            serial: "40121570".into(),
            decryption_fpr: "BBBB".into()
        }
    );
    // an empty decryption slot is a refusal, not a decrypt attempt
    let empty = "serial:40121570:\nfpr:AAAA:0000000000000000000000000000000000000000:CCCC:\n";
    assert!(card_facts(empty).is_err());
    assert!(card_facts("serial:40121570:\nfpr:AAAA::CCCC:\n").is_err());
    assert!(card_facts("").is_err());
}

#[test]
fn a_yubikey_applet_serial_is_the_decimal_serial() {
    assert!(serial_matches(YUBICO, "00123456", "123456"));
    assert!(serial_matches(YUBICO, "40121570", "40121570"));
    assert!(!serial_matches(YUBICO, "40121570", "40121571"));
    assert!(!serial_matches(YUBICO, "00000000", "0"));
    assert!(!serial_matches(YUBICO, "00000000", ""));
}

#[test]
fn another_makers_applet_serial_is_the_same_number_in_hex() {
    // PIV gives 0xC0FFEE01 in decimal, gpg prints the four bytes in hex
    assert!(serial_matches("000f", "C0FFEE01", "3237998081"));
    assert!(serial_matches("000F", "0000002a", "42"));
    assert!(!serial_matches("000f", "C0FFEE01", "3237998082"));
    assert!(
        !serial_matches("000f", "00000042", "42"),
        "hex, not decimal"
    );
    assert!(!serial_matches("000f", "00000000", "0"));
    assert!(!serial_matches("000f", "nonsense", "42"));
}

#[test]
fn scdaemon_uses_pcsc_and_the_named_reader() {
    let c = scdaemon_conf("Yubico YubiKey OTP+FIDO+CCID 00 00").unwrap();
    assert_eq!(
        c,
        "disable-ccid\nreader-port Yubico YubiKey OTP+FIDO+CCID 00 00\n"
    );
    assert!(
        scdaemon_conf("a\nlog-file /tmp/x").is_err(),
        "no option injection"
    );
    assert!(scdaemon_conf("").is_err());
}

/// Needs a YubiKey whose decryption slot holds the holder key. Set
/// `TRUST_OPS_HW_SERIAL`, `_READER`, `_PUBKEY` (armored file), `_FPR`,
/// `_PIN` (OpenPGP user PIN) and `_GPG` (a gpg with scdaemon).
#[test]
#[ignore = "needs a YubiKey with the holder key on it"]
fn a_share_wrapped_to_the_holder_decrypts_on_the_card() {
    use trust_ops_core::secret::Secret;
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
    let g = Gpg::new(var("TRUST_OPS_HW_GPG"));
    let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
    let fpr = var("TRUST_OPS_HW_FPR");
    let serial = var("TRUST_OPS_HW_SERIAL");
    let reader = var("TRUST_OPS_HW_READER");
    let target = CardTarget {
        reader: &reader,
        serial: &serial,
    };
    let ct = g.wrap(&armor, &fpr, b"TPS1 hardware share").unwrap();

    let pin = Secret::new(var("TRUST_OPS_HW_PIN").into_bytes());
    let pt = g.decrypt_on_card(&armor, &fpr, &target, &pin, &ct).unwrap();
    assert_eq!(pt.expose(), b"TPS1 hardware share");

    // a card that is not the expected one is refused before any PIN is sent
    let other = CardTarget {
        reader: &reader,
        serial: "1",
    };
    let err = g
        .decrypt_on_card(&armor, &fpr, &other, &pin, &ct)
        .unwrap_err();
    assert!(
        matches!(&err, GpgError::Key(m) if m.contains("serial")),
        "{err}"
    );

    // another holder's key is not the one on the card
    let k = make_key(&g, "other", "cv25519");
    let ct2 = g.wrap(&k.public_armor, &k.fingerprint, b"x").unwrap();
    let err = g
        .decrypt_on_card(&k.public_armor, &k.fingerprint, &target, &pin, &ct2)
        .unwrap_err();
    assert!(
        matches!(&err, GpgError::Key(m) if m.contains("decryption key")),
        "{err}"
    );

    // a wrong PIN fails and leaks nothing; it costs one of three tries
    if std::env::var("TRUST_OPS_HW_WRONG_PIN").as_deref() == Ok("1") {
        let wrong = Secret::new(b"000000".to_vec());
        let err = g
            .decrypt_on_card(&armor, &fpr, &target, &wrong, &ct)
            .unwrap_err();
        assert!(matches!(err, GpgError::Failed(_)), "{err}");
        // the right PIN still works and resets the counter
        let pt = g.decrypt_on_card(&armor, &fpr, &target, &pin, &ct).unwrap();
        assert_eq!(pt.expose(), b"TPS1 hardware share");
    }
}

/// Spike A18: with the decryption key's touch policy on, a decrypt waits
/// for a touch. Prints the outcome and how long it took; retries up to
/// `TRUST_OPS_HW_ATTEMPTS` times (default 1) so the operator has time to
/// touch the card. Same environment as the decrypt test above.
#[test]
#[ignore = "needs a YubiKey with touch policy on and a person to touch it"]
fn spike_a18_decrypt_waits_for_touch() {
    use trust_ops_core::secret::Secret;
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
    let g = Gpg::new(var("TRUST_OPS_HW_GPG"));
    let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
    let fpr = var("TRUST_OPS_HW_FPR");
    let serial = var("TRUST_OPS_HW_SERIAL");
    let reader = var("TRUST_OPS_HW_READER");
    let target = CardTarget {
        reader: &reader,
        serial: &serial,
    };
    let attempts: u32 = std::env::var("TRUST_OPS_HW_ATTEMPTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let ct = g.wrap(&armor, &fpr, b"TPS1 touch").unwrap();
    let pin = Secret::new(var("TRUST_OPS_HW_PIN").into_bytes());
    for n in 1..=attempts {
        let started = std::time::Instant::now();
        let result = g.decrypt_on_card(&armor, &fpr, &target, &pin, &ct);
        eprintln!(
            "attempt {n}: {:?} after {:?}",
            result.as_ref().map(|_| "decrypted"),
            started.elapsed()
        );
        if result.is_ok() {
            return;
        }
    }
    panic!("not decrypted");
}

#[test]
fn a_bare_name_is_resolved_on_the_given_search_path() {
    let dir = tempfile::tempdir().unwrap();
    let prog = dir.path().join("gpg-test-prog");
    std::fs::write(&prog, "").unwrap();
    let search = std::env::join_paths([Path::new("/nonexistent-dir"), dir.path()]).unwrap();
    assert_eq!(
        resolve_program("gpg-test-prog".into(), Some(search.clone())),
        prog
    );
    assert_eq!(
        resolve_program("/abs/gpg".into(), Some(search.clone())),
        PathBuf::from("/abs/gpg"),
        "a path with a directory is used as given"
    );
    assert_eq!(
        resolve_program("no-such-prog".into(), Some(search)),
        PathBuf::from("no-such-prog"),
        "an unknown name is left for spawn to report"
    );
    assert_eq!(
        resolve_program("gpg-test-prog".into(), None),
        PathBuf::from("gpg-test-prog")
    );
}
