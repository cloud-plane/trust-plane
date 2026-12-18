// SPDX-License-Identifier: Apache-2.0
//! Functional tests of `trust-ops-tier0 ca init` over the software card
//! simulator (design 4.1, 12.7). They run the built binary with real `gpg`
//! holder keys, and check the artifacts from the outside: the shares on the
//! cards decrypt with the holders' keys, a quorum of them reconstructs exactly
//! the key of the certificate, and every refusal leaves nothing behind.
//! Hosts are not ceremony hosts, so runs pass `--degraded`.
#![cfg(feature = "dev")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

use std::fs;
use std::process::Command;

use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, EcdsaKeyPair, KeyPair, UnparsedPublicKey};
use der::{Decode, Encode};
use serde_json::{Value, json};
use trust_ops_core::audit::{self, Sha256Hex};
use trust_ops_core::shamir;
use x509_cert::Certificate;
use x509_cert::request::CertReq;

/// Combine the shares on cards `which` and return the reconstructed public point.
fn reconstructed_public_point(b: &Bench, ca: &str, which: &[usize]) -> Vec<u8> {
    let keys = holder_keys();
    let mut shares = Vec::new();
    for &i in which {
        let obj = b.cards().join(format!("T0-{i}/objects/{}", object_of(ca)));
        let (_, label, share) = parse_share(&decrypt_share(&obj, &keys[i - 1]));
        assert_eq!(label, ca);
        shares.push(share);
    }
    let scalar = shamir::combine(&shares).unwrap();
    let pair = EcdsaKeyPair::from_private_key_der(
        ECDSA_P384_SHA384_ASN1_SIGNING_ALG,
        &ec_private_key(scalar.expose()),
    )
    .unwrap();
    pair.public_key().as_ref().to_vec()
}

const ECDSA_P384_SHA384_ASN1_SIGNING_ALG: &aws_lc_rs::signature::EcdsaSigningAlgorithm =
    &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING;

#[test]
fn init_root_stages_shares_that_reconstruct_the_certificate_key() {
    let b = Bench::new();
    let o = b.init("root", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));

    let dir = b.out().join("root");
    for i in 1..=HOLDERS {
        let share = b.shares.path().join(format!("root/t0-{i}.share.pgp"));
        assert_eq!(mode(&share), 0o600, "custody material is private");
        let on_card = b.cards().join(format!("T0-{i}/objects/5f0100"));
        // the card holds a tag line, then the file's share
        let object = fs::read(on_card).unwrap();
        let (tag, wrapped) = split_tag(&object);
        assert_eq!(wrapped, fs::read(&share).unwrap());
        assert!(tag.contains("ca=root set="), "{tag}");
    }
    let cert = Certificate::from_der(&pem_der(
        &fs::read_to_string(dir.join("ca.crt.pem")).unwrap(),
    ))
    .unwrap();
    let spki_point = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap()
        .to_vec();

    // Any threshold-sized quorum reconstructs the certificate's key.
    for quorum in [[1, 2, 3], [3, 4, 5], [1, 3, 5]] {
        assert_eq!(reconstructed_public_point(&b, "root", &quorum), spki_point);
    }
    // The certificate is self-signed by that key.
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &spki_point)
        .verify(
            &cert.tbs_certificate().to_der().unwrap(),
            cert.signature().as_bytes().unwrap(),
        )
        .unwrap();
    assert_eq!(
        cert.tbs_certificate().subject().to_string(),
        "CN=example Root CA (DEV)"
    );

    // The record is public and consistent with the files.
    let record: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("ca-record.json")).unwrap()).unwrap();
    assert_eq!(record["ca"], "root");
    assert_eq!(record["curve"], "P-384");
    assert_eq!(record["threshold"], 3);
    assert_eq!(
        record["public_key_sha256"],
        Sha256Hex::of(&spki_point).as_str()
    );
    for (i, h) in record["holders"].as_array().unwrap().iter().enumerate() {
        let share = fs::read(b.shares.path().join(format!("root/t0-{}.share.pgp", i + 1))).unwrap();
        // the record names the object on the card: the tag line and the share
        let object = fs::read(b.cards().join(format!("T0-{}/objects/5f0100", i + 1))).unwrap();
        assert_eq!(h["piv_object"], "5f0100");
        assert_eq!(h["artifact_sha256"], Sha256Hex::of(&object).as_str());
        assert!(object.ends_with(&share));
    }
    let text = fs::read_to_string(dir.join("ca-record.json")).unwrap();
    assert!(!text.contains("PGP MESSAGE"), "no ciphertext in the record");
}

#[test]
fn every_share_carries_the_same_generation_and_a_second_run_gets_a_new_one() {
    let b = Bench::new();
    assert!(b.init("root", "dev", &[]).status.success());
    let ids: Vec<[u8; 16]> = (1..=HOLDERS)
        .map(|i| {
            let obj = b.cards().join(format!("T0-{i}/objects/5f0100"));
            parse_share(&decrypt_share(&obj, &holder_keys()[i - 1])).0
        })
        .collect();
    assert!(ids.windows(2).all(|w| w[0] == w[1]), "one set_id per run");
    let other = Bench::new();
    assert!(other.init("root", "dev", &[]).status.success());
    let obj = other.cards().join("T0-1/objects/5f0100");
    let other_id = parse_share(&decrypt_share(&obj, &holder_keys()[0])).0;
    assert_ne!(ids[0], other_id, "a re-generation is distinguishable");
}

#[test]
fn init_transport_emits_a_csr_for_the_root_to_sign() {
    let b = Bench::new();
    let o = b.init("transport", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let dir = b.out().join("dev-transport");
    assert!(
        !dir.join("ca.crt.pem").exists(),
        "a sub-CA self-signs nothing"
    );
    let req = CertReq::from_der(&pem_der(
        &fs::read_to_string(dir.join("ca.csr.pem")).unwrap(),
    ))
    .unwrap();
    let point = req
        .info
        .public_key
        .subject_public_key
        .as_bytes()
        .unwrap()
        .to_vec();
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &point)
        .verify(
            &req.info.to_der().unwrap(),
            req.signature.as_bytes().unwrap(),
        )
        .unwrap();
    assert_eq!(req.info.subject.to_string(), "CN=example dev-transport CA");
    assert_eq!(
        reconstructed_public_point(&b, "dev-transport", &[2, 3, 4]),
        point
    );
    assert!(dir.join("ca-record.json").exists());
}

#[test]
fn the_admin_ca_is_created_only_when_the_roster_has_one() {
    let b = Bench::new();
    assert!(b.init("admin", "dev", &[]).status.success());
    assert!(b.out().join("dev-admin/ca.csr.pem").exists());
    let b = Bench::new();
    let o = b.init("admin", "stage", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no admin CA"), "{}", stderr(&o));
    assert_nothing_written(&b);
}

#[test]
fn the_audit_log_records_the_ceremony_without_any_share() {
    let b = Bench::new();
    assert!(b.init("root", "dev", &[]).status.success());
    let log = only_log(&b.audit());
    audit::verify(&log, None).unwrap();
    let text = fs::read_to_string(&log).unwrap();
    assert!(text.contains(r#""dev_build":true"#), "{text}");
    assert!(text.contains(r#""action":"ca_init""#));
    assert_eq!(text.matches(r#""action":"card_write""#).count(), HOLDERS);
    assert!(text.contains("artifact_sha256"));
    assert!(text.contains("public_key_sha256"));
    for needle in ["PGP", "TPS1", "BEGIN"] {
        assert!(!text.contains(needle), "{needle} must not be logged");
    }
}

#[test]
fn a_second_init_of_the_same_ca_is_refused_and_changes_nothing() {
    let b = Bench::new();
    assert!(b.init("root", "dev", &[]).status.success());
    let card = b.cards().join("T0-1/objects/5f0100");
    let before = fs::read(&card).unwrap();
    let o = b.init("root", "dev", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("already exists"), "{}", stderr(&o));
    assert_eq!(fs::read(&card).unwrap(), before, "the card keeps its share");
}

#[test]
fn a_ca_with_a_passphrase_layer_is_refused_not_created_without_it() {
    let b = Bench::with(&document(true));
    let o = b.init("transport", "dev", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("passphrase_layer"), "{}", stderr(&o));
    assert_nothing_written(&b);
}

#[test]
fn a_missing_card_is_refused_before_any_key_is_made() {
    let b = Bench::new();
    fs::remove_dir_all(b.cards().join("T0-3")).unwrap();
    let o = b.init("root", "dev", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("T0-3"), "{}", stderr(&o));
    assert_nothing_written(&b);
}

#[test]
fn an_rsa_holder_key_is_refused_and_nothing_is_staged() {
    let rsa = make_key("rsa-holder", "rsa3072");
    let mut keys: Vec<&HolderKey> = holder_keys().iter().collect();
    keys[2] = &rsa;
    let mut doc = document(false);
    doc["custodians"] = custodians(&keys);
    let b = Bench::with(&doc);
    let o = b.init("root", "dev", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("t0-3"), "{}", stderr(&o));
    assert_nothing_written(&b);
}

#[test]
fn a_wrong_pin_or_an_overlap_stops_before_the_cards_are_touched() {
    let b = Bench::new();
    let o = b.init("root", "dev", &["--manifest-sha256", &"0".repeat(64)]);
    assert!(!o.status.success());
    assert!(
        !b.audit().exists(),
        "nothing audited for an unpinned document"
    );
    assert_nothing_written(&b);

    // A Tier 1 operator that is also a Tier 0 custodian fails the roster.
    let b = Bench::new();
    let mut ex = export();
    ex.operators[0].fingerprint = holder_keys()[0].fingerprint.clone();
    fs::write(&b.export, serde_json::to_string(&ex).unwrap()).unwrap();
    let o = b.init("root", "dev", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("E_OVERLAP"), "{}", stderr(&o));
    assert_nothing_written(&b);
}

#[test]
fn the_audit_options_are_required_and_prod_is_refused_in_a_dev_build() {
    let b = Bench::new();
    let o = Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"))
        .env(ROOT_HOOK, "1")
        .args([
            "ca",
            "init",
            "--ca",
            "root",
            "--env",
            "dev",
            "--ceremony-dir",
        ])
        .arg(b.dir.path())
        .arg("--degraded")
        .arg("--cards")
        .arg(b.cards())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--actor is required"), "{}", stderr(&o));
    assert_nothing_written(&b);

    let o = b.init("root", "prod", &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("a dev build refuses prod"),
        "{}",
        stderr(&o)
    );
    assert_nothing_written(&b);
}

#[test]
fn a_failed_gpg_leaves_no_card_written() {
    let b = Bench::new();
    // the `gpg` on the search path is one that fails
    let bin = tempfile::tempdir().unwrap();
    let fake = bin.path().join("gpg");
    fs::write(&fake, "#!/bin/sh\necho 'gpg: broken' >&2\nexit 2\n").unwrap();
    fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let o = b
        .init_command("root", "dev", &[])
        .env("PATH", bin.path())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert_nothing_written(&b);
    let log = fs::read_to_string(only_log(&b.audit())).unwrap();
    assert!(
        log.contains(r#""action":"ca_init""#),
        "the failure is audited"
    );
    assert!(log.contains(r#""outcome":"failed""#), "{log}");
}

#[test]
fn a_card_weaker_than_the_policy_stops_the_ceremony_before_a_key_exists() {
    // the root's policy is touch `on` and three PIN tries
    for (file, value, expect) in [
        ("touch", "off", "touch policy is off"),
        ("touch", "cached", "touch policy is cached"),
        ("pinretry", "2", "2 PIN tries left"),
        ("pinretry", "0", "blocked"),
        ("touch", "sometimes", "not a setting"),
    ] {
        let b = Bench::new();
        fs::write(b.cards().join("T0-3").join(file), format!("{value}\n")).unwrap();
        let o = b.init("root", "dev", &[]);
        assert!(!o.status.success(), "{file}={value}");
        let err = stderr(&o);
        assert!(
            err.contains("T0-3") && err.contains(expect),
            "{file}={value}: {err}"
        );
        assert_nothing_written(&b);
    }
}

#[test]
fn a_stronger_card_passes_and_the_audit_log_shows_what_each_card_reported() {
    let b = Bench::new();
    fs::write(b.cards().join("T0-2/touch"), "fixed\n").unwrap();
    let o = b.init("root", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let log = fs::read_to_string(only_log(&b.audit())).unwrap();
    assert!(log.contains(r#""card_touch":"fixed""#), "{log}");
    assert!(log.contains(r#""card_touch":"on""#), "{log}");
    assert!(log.contains(r#""card_pin_retries":3"#), "{log}");
}

#[test]
fn dev_cas_take_the_default_policy_so_a_card_without_touch_is_fine_there() {
    let b = Bench::new();
    for i in 1..=5 {
        fs::write(b.cards().join(format!("T0-{i}/touch")), "off\n").unwrap();
        fs::write(b.cards().join(format!("T0-{i}/pinretry")), "1\n").unwrap();
    }
    let o = b.init("transport", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    // while the root of the same run still wants touch
    let o = b.init("root", "dev", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("touch policy is off"), "{}", stderr(&o));
}

/// A second `ca init` on cards that already hold a CA's shares would make the
/// first CA unrecoverable. It stops before a key exists unless `--replace` says
/// the shares are meant to go, and the log then names what was replaced.
#[test]
fn a_card_that_already_holds_a_share_stops_the_ceremony_unless_replace_is_given() {
    let b = Bench::new();
    let o = b.init("root", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let card = b.cards().join("T0-3/objects/5f0100");
    let first = fs::read(&card).unwrap();
    // a fresh --out, as an operator rerunning the ceremony would use
    fs::remove_dir_all(b.out()).unwrap();
    fs::remove_dir_all(b.shares.path().join("root")).unwrap();

    let o = b.init("root", "dev", &[]);
    assert!(!o.status.success());
    let err = stderr(&o);
    assert!(
        err.contains("already holds a trust-ops share of root") && err.contains("--replace"),
        "{err}"
    );
    assert_eq!(fs::read(&card).unwrap(), first, "the share is untouched");
    assert!(!b.out().exists(), "nothing written");

    let o = b.init("root", "dev", &["--replace"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let now = fs::read(&card).unwrap();
    assert_ne!(now, first, "a new generation");
    let log: String = fs::read_dir(b.audit())
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert!(
        log.contains(&format!(
            r#""replaced_sha256":"{}""#,
            Sha256Hex::of(&first).as_str()
        )),
        "{log}"
    );
}

/// Another program's data in the object is not a share: `--replace` is for
/// shares, `--replace-foreign` for the rest, and the refusal says what it found.
#[test]
fn foreign_data_in_the_object_needs_its_own_flag_to_be_replaced() {
    let b = Bench::new();
    let card = b.cards().join("T0-2/objects/5f0100");
    fs::create_dir_all(card.parent().unwrap()).unwrap();
    fs::write(&card, b"someone else's certificate").unwrap();

    let o = b.init("root", "dev", &[]);
    assert!(!o.status.success());
    let err = stderr(&o);
    assert!(
        err.contains("t0-2")
            && err.contains("not a trust-ops share")
            && err.contains("--replace-foreign"),
        "{err}"
    );
    // the flag for shares does not cover it
    let o = b.init("root", "dev", &["--replace"]);
    assert!(!o.status.success(), "{}", stderr(&o));
    assert_eq!(fs::read(&card).unwrap(), b"someone else's certificate");
    assert!(!b.out().exists(), "nothing written");

    let o = b.init("root", "dev", &["--replace-foreign"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let object = fs::read(&card).unwrap();
    assert!(split_tag(&object).0.contains("ca=root"));
}

/// The roster may move one holder's share to another object, for a card that
/// already uses the derived one; the record says where it went.
#[test]
fn a_holder_with_an_override_gets_the_share_there() {
    let mut doc = document(false);
    doc["root"]["holders"][0]["piv_object"] = "5f0042".into();
    let b = Bench::with(&doc);
    let o = b.init("root", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(b.cards().join("T0-1/objects/5f0042").exists());
    assert!(!b.cards().join("T0-1/objects/5f0100").exists());
    assert!(
        b.cards().join("T0-2/objects/5f0100").exists(),
        "the others use the derived one"
    );
    let record: Value =
        serde_json::from_str(&fs::read_to_string(b.out().join("root/ca-record.json")).unwrap())
            .unwrap();
    assert_eq!(record["holders"][0]["piv_object"], "5f0042");
    assert_eq!(record["holders"][1]["piv_object"], "5f0100");
}

/// One card holds a share per CA its holder serves, each in its own object.
#[test]
fn every_ca_of_a_holder_has_its_own_object_on_the_card() {
    let b = Bench::new();
    for ca in ["root", "dev-transport", "dev-admin", "stage-transport"] {
        let (which, env) = match ca {
            "root" => ("root", "dev"),
            "dev-transport" => ("transport", "dev"),
            "dev-admin" => ("admin", "dev"),
            _ => ("transport", "stage"),
        };
        let o = b.init(which, env, &[]);
        assert!(o.status.success(), "{ca}: {}", stderr(&o));
    }
    let objects = b.cards().join("T0-1/objects");
    let mut names: Vec<String> = fs::read_dir(objects)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["5f0100", "5f0111", "5f0112", "5f0121"]);
    for (ca, obj) in [("dev-admin", "5f0121"), ("stage-transport", "5f0112")] {
        let object = fs::read(b.cards().join(format!("T0-1/objects/{obj}"))).unwrap();
        assert!(split_tag(&object).0.contains(&format!("ca={ca} ")), "{ca}");
    }
}

/// `--env` selects the CAs of a run, but the root signs every env's transport CA,
/// so it counts as prod. A dev build refuses prod, yet may run the root's own
/// ceremonies: the certificate carries a "(DEV)" mark, which the shipped
/// `ca sign` refuses, so it cannot pass as a prod root. The root's cards stay
/// behind the prod gate (the next test).
#[test]
fn a_dev_build_makes_a_marked_root_and_the_shipped_build_would_refuse_it() {
    let mut b = Bench::new();
    b.hook = false;
    let o = b.init("root", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let dir = b.out().join("root");
    let cert = Certificate::from_der(&pem_der(
        &fs::read_to_string(dir.join("ca.crt.pem")).unwrap(),
    ))
    .unwrap();
    assert_eq!(
        cert.tbs_certificate().subject().to_string(),
        "CN=example Root CA (DEV)"
    );
}

/// The root belongs to no env, so its ceremony needs no `--env`; every other
/// command does.
#[test]
fn only_the_root_ceremony_runs_without_an_env() {
    let b = Bench::new();
    let o = b.init("transport", "", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--env is required"), "{}", stderr(&o));
    assert_nothing_written(&b);
    let o = b.init("root", "", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
}

/// The root belongs to no env, so a manifest that defines no dev env still
/// has a root to make and to verify.
#[test]
fn the_root_needs_no_dev_env_in_the_manifest() {
    let mut doc = document(false);
    doc["envs"] = json!({"stage": {"transport": {"threshold": 3, "holders": holders()}}});
    let b = Bench::with(&doc);
    let mut e = serde_json::to_value(export()).unwrap();
    e["env"] = "stage".into();
    fs::write(&b.export, e.to_string()).unwrap();
    let o = b.init("root", "", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = b.verify(&[]);
    assert!(o.status.success(), "{}", stderr(&o));
}

/// The card commands cannot know a share is the root's, so the object says:
/// the one the roster gives a root holder on that card.
#[test]
fn a_card_command_on_the_roots_object_is_gated_as_prod() {
    let mut b = Bench::new();
    b.hook = false;
    let o = b.card("read", "T0-1", "5f0100", &["--out", "/dev/null"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("root CA"), "{}", stderr(&o));
    // another object of the same card is not the root's
    let o = b.card("read", "T0-1", "5f0111", &["--out", "/dev/null"]);
    assert!(!stderr(&o).contains("root CA"), "{}", stderr(&o));
}
