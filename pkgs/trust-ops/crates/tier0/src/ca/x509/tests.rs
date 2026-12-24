// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

use super::*;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
use der::Decode;
use trust_ops_core::roster::tier0::NO_CA_NAMES;
use x509_cert::Certificate;

fn params() -> CaCertParams<'static> {
    CaCertParams {
        names: &NO_CA_NAMES,
        cn: "example Root CA",
        serial: [0x11; 20],
        not_before: 1_800_000_000,
        days: 3650,
        path_len: 1,
    }
}

#[test]
fn the_root_parses_and_its_signature_verifies() {
    let key = CaKey::generate().unwrap();
    let der = self_signed_root(&key, &params()).unwrap();
    let cert = Certificate::from_der(&der).unwrap();
    let tbs = cert.tbs_certificate();
    assert_eq!(tbs.subject(), tbs.issuer());
    assert_eq!(tbs.subject().to_string(), "CN=example Root CA");
    let sig = cert.signature().as_bytes().unwrap();
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key.public_point())
        .verify(&tbs.to_der().unwrap(), sig)
        .unwrap();
}

fn full_names() -> CaNames {
    CaNames {
        organization: Some("Example Corp".into()),
        unit: Some("Platform Security".into()),
        country: Some("DE".into()),
    }
}

#[test]
fn the_name_parts_go_into_the_subject_in_der_order_c_o_ou_cn() {
    let name = ca_subject(&full_names(), "example Root CA").unwrap();
    assert_eq!(
        name.to_string(),
        "CN=example Root CA,OU=Platform Security,O=Example Corp,C=DE"
    );
    let rdns: Vec<String> = name
        .iter_rdn()
        .map(|rdn| rdn.iter().next().unwrap().oid.to_string())
        .collect();
    assert_eq!(
        rdns,
        ["2.5.4.6", "2.5.4.10", "2.5.4.11", "2.5.4.3"],
        "C, O, OU, CN"
    );
    // no parts: the common name alone, as before
    assert_eq!(
        ca_subject(&NO_CA_NAMES, "x").unwrap(),
        common_name("x").unwrap()
    );
}

#[test]
fn the_country_is_a_printable_string_and_the_root_names_itself_with_the_parts() {
    let key = CaKey::generate().unwrap();
    let names = full_names();
    let mut p = params();
    p.names = &names;
    let der = self_signed_root(&key, &p).unwrap();
    let cert = Certificate::from_der(&der).unwrap();
    let tbs = cert.tbs_certificate();
    assert_eq!(tbs.subject(), tbs.issuer());
    let country = &tbs
        .subject()
        .iter_rdn()
        .next()
        .unwrap()
        .iter()
        .next()
        .unwrap()
        .value;
    assert!(
        der::asn1::PrintableStringRef::try_from(country).is_ok(),
        "RFC 5280: C is a PrintableString"
    );
}

#[test]
fn a_bad_name_part_is_refused_here_too() {
    for bad in [
        CaNames {
            organization: Some("a,b".into()),
            ..CaNames::default()
        },
        CaNames {
            organization: Some("a".into()),
            country: Some("de".into()),
            ..CaNames::default()
        },
        CaNames {
            unit: Some("u".into()),
            ..CaNames::default()
        },
        CaNames {
            organization: Some(String::new()),
            ..CaNames::default()
        },
    ] {
        assert!(ca_subject(&bad, "x").is_err(), "{bad:?}");
    }
}

#[test]
fn a_sub_ca_carries_the_parts_and_a_node_does_not() {
    let names = full_names();
    let key = CaKey::generate().unwrap();
    let issue_with = |profile| {
        let (signer, issuer, _) = root();
        let der = issue(
            &signer,
            &issuer,
            &IssueParams {
                names: &names,
                spec: &spec_of(profile, &["n.example.test".to_owned()]),
                subject_cn: "example dev-transport CA",
                subject_point: key.public_point(),
                serial: [0x23; 20],
                not_before: NOW,
                days: 30,
            },
        )
        .unwrap();
        Certificate::from_der(&der)
            .unwrap()
            .tbs_certificate()
            .subject()
            .to_string()
    };
    assert_eq!(
        issue_with(Profile::SubCa),
        "CN=example dev-transport CA,OU=Platform Security,O=Example Corp,C=DE"
    );
    assert_eq!(
        issue_with(Profile::Node),
        "CN=example dev-transport CA",
        "only CA subjects carry the parts"
    );
    // and the request for it says the same
    let req = parse_csr(&csr(&key, &names, "example dev-transport CA").unwrap()).unwrap();
    assert_eq!(
        req.subject,
        subject_for(Profile::SubCa, &names, "example dev-transport CA")
            .unwrap()
            .to_string()
    );
}

#[test]
fn the_root_carries_exactly_the_ca_extensions() {
    let key = CaKey::generate().unwrap();
    let cert = Certificate::from_der(&self_signed_root(&key, &params()).unwrap()).unwrap();
    let exts = cert.tbs_certificate().extensions().unwrap();
    let ids: Vec<String> = exts.iter().map(|e| e.extn_id.to_string()).collect();
    assert_eq!(ids, ["2.5.29.19", "2.5.29.15", "2.5.29.14"]);
    let bc = &exts[0];
    assert!(bc.critical);
    let parsed = BasicConstraints::from_der(bc.extn_value.as_bytes()).unwrap();
    assert!(parsed.ca);
    assert_eq!(parsed.path_len_constraint, Some(1));
    let ku = KeyUsage::from_der(exts[1].extn_value.as_bytes()).unwrap();
    assert_eq!(ku.0, KeyUsages::KeyCertSign | KeyUsages::CRLSign);
}

#[test]
fn validity_is_ten_years_from_the_given_start() {
    let key = CaKey::generate().unwrap();
    let cert = Certificate::from_der(&self_signed_root(&key, &params()).unwrap()).unwrap();
    let v = cert.tbs_certificate().validity();
    let span = v.not_after.to_unix_duration() - v.not_before.to_unix_duration();
    assert_eq!(v.not_before.to_unix_duration().as_secs(), 1_800_000_000);
    assert_eq!(span.as_secs(), 3650 * 86_400);
}

#[test]
fn a_csr_proves_possession_of_its_key() {
    let key = CaKey::generate().unwrap();
    let der = csr(&key, &NO_CA_NAMES, "prod transport CA").unwrap();
    let req = CertReq::from_der(&der).unwrap();
    let sig = req.signature.as_bytes().unwrap();
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key.public_point())
        .verify(&req.info.to_der().unwrap(), sig)
        .unwrap();
    assert_eq!(req.info.subject.to_string(), "CN=prod transport CA");
}

#[test]
fn names_needing_escaping_are_refused() {
    for bad in ["", "a,b", "a=b", "a\"b", "a\nb", "a+b", "a;b"] {
        assert!(common_name(bad).is_err(), "{bad:?}");
    }
    assert!(common_name("example Root CA").is_ok());
}

// ---- issuing ----

const NOW: u64 = 1_800_000_000;

fn root() -> (CaKey, IssuerCert, Vec<u8>) {
    let key = CaKey::generate().unwrap();
    let der = self_signed_root(&key, &params()).unwrap();
    let issuer = parse_issuer_cert(&der).unwrap();
    (key, issuer, der)
}

/// What a test asks of a certificate of `profile`: a sub-CA's limits are
/// the admin CA's.
fn spec_of(profile: Profile, sans: &[String]) -> Spec {
    match profile {
        Profile::SubCa => Spec::SubCa(Constraints::Admin),
        Profile::BaoIntermediate => Spec::BaoIntermediate(Constraints::Admin),
        Profile::Node => Spec::Node(sans.to_vec()),
        Profile::Operator => Spec::Operator,
    }
}

fn issue_for(
    profile: Profile,
    sans: &[&str],
    csr_key: &CaKey,
) -> (Certificate, Vec<u8>, CaKey, IssuerCert) {
    let (key, issuer, _) = root();
    let sans: Vec<String> = sans.iter().map(|s| (*s).to_owned()).collect();
    let der = issue(
        &key,
        &issuer,
        &IssueParams {
            names: &NO_CA_NAMES,
            spec: &spec_of(profile, &sans),
            subject_cn: "subject",
            subject_point: csr_key.public_point(),
            serial: [0x22; 20],
            not_before: NOW,
            days: 30,
        },
    )
    .unwrap();
    (Certificate::from_der(&der).unwrap(), der, key, issuer)
}

fn ext_ids(c: &Certificate) -> Vec<String> {
    c.tbs_certificate()
        .extensions()
        .unwrap()
        .iter()
        .map(|e| e.extn_id.to_string())
        .collect()
}

fn ext<'a>(c: &'a Certificate, oid: &str) -> &'a Extension {
    c.tbs_certificate()
        .extensions()
        .unwrap()
        .iter()
        .find(|e| e.extn_id.to_string() == oid)
        .unwrap()
}

#[test]
fn a_sub_ca_is_a_ca_that_cannot_issue_further_cas() {
    let sub = CaKey::generate().unwrap();
    let (cert, _, root_key, issuer) = issue_for(Profile::SubCa, &[], &sub);
    let bc = BasicConstraints::from_der(ext(&cert, "2.5.29.19").extn_value.as_bytes()).unwrap();
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(0));
    let ku = KeyUsage::from_der(ext(&cert, "2.5.29.15").extn_value.as_bytes()).unwrap();
    assert_eq!(ku.0, KeyUsages::KeyCertSign | KeyUsages::CRLSign);
    assert_eq!(
        ext_ids(&cert),
        [
            "2.5.29.19",
            "2.5.29.15",
            "2.5.29.30",
            "2.5.29.14",
            "2.5.29.35"
        ]
    );
    assert_eq!(cert.tbs_certificate().issuer(), &issuer.subject);
    verify(
        root_key.public_point(),
        &cert.tbs_certificate().to_der().unwrap(),
        cert.signature().as_bytes().unwrap(),
    )
    .unwrap();
    // the authority key id is the issuer's subject key id
    let akid =
        AuthorityKeyIdentifier::from_der(ext(&cert, "2.5.29.35").extn_value.as_bytes()).unwrap();
    assert_eq!(akid.key_identifier.unwrap().as_bytes(), issuer.key_id);
}

#[test]
fn a_node_certificate_is_a_leaf_for_server_and_client_auth_with_its_names() {
    let node = CaKey::generate().unwrap();
    let (cert, ..) = issue_for(Profile::Node, &["bao-1.example.test", "10.0.0.7"], &node);
    let bc = BasicConstraints::from_der(ext(&cert, "2.5.29.19").extn_value.as_bytes()).unwrap();
    assert!(!bc.ca);
    let eku = ExtendedKeyUsage::from_der(ext(&cert, "2.5.29.37").extn_value.as_bytes()).unwrap();
    assert_eq!(eku.0, [SERVER_AUTH, CLIENT_AUTH]);
    let san = SubjectAltName::from_der(ext(&cert, "2.5.29.17").extn_value.as_bytes()).unwrap();
    assert_eq!(san.0.len(), 2);
    assert!(matches!(&san.0[0], GeneralName::DnsName(n) if n.as_str() == "bao-1.example.test"));
    assert!(matches!(&san.0[1], GeneralName::IpAddress(_)));
    let ku = KeyUsage::from_der(ext(&cert, "2.5.29.15").extn_value.as_bytes()).unwrap();
    assert_eq!(
        ku.0,
        der::flagset::FlagSet::from(KeyUsages::DigitalSignature)
    );
}

#[test]
fn an_operator_certificate_is_client_auth_only_with_no_names() {
    let op = CaKey::generate().unwrap();
    let (cert, ..) = issue_for(Profile::Operator, &["ignored.example.test"], &op);
    let eku = ExtendedKeyUsage::from_der(ext(&cert, "2.5.29.37").extn_value.as_bytes()).unwrap();
    assert_eq!(eku.0, [CLIENT_AUTH]);
    assert!(
        !ext_ids(&cert).contains(&"2.5.29.17".to_owned()),
        "no SAN on this profile"
    );
}

#[test]
fn what_a_request_asks_for_does_not_reach_the_certificate() {
    // A request that asks for CA:TRUE through an extensionRequest attribute.
    use x509_cert::attr::{Attribute, Attributes};
    let key = CaKey::generate().unwrap();
    let ask = extension(
        BASIC_CONSTRAINTS,
        true,
        &BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
    )
    .unwrap();
    let attr = Attribute {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.14"),
        values: der::asn1::SetOfVec::try_from(vec![Any::encode_from(&vec![ask]).unwrap()]).unwrap(),
    };
    let mut attributes = Attributes::new();
    attributes.insert(attr).unwrap();
    let info = CertReqInfo {
        version: ReqVersion::V1,
        subject: common_name("subject").unwrap(),
        public_key: spki(key.public_point()).unwrap(),
        attributes,
    };
    let sig = key.sign(&info.to_der().unwrap()).unwrap();
    let der = CertReq {
        info,
        algorithm: ecdsa_sha384(),
        signature: BitString::from_bytes(&sig).unwrap(),
    }
    .to_der()
    .unwrap();
    let parsed = parse_csr(&der).unwrap();
    assert_eq!(parsed.subject, "CN=subject");

    let (cert, ..) = issue_for_point(Profile::Node, &parsed.point);
    let bc = BasicConstraints::from_der(ext(&cert, "2.5.29.19").extn_value.as_bytes()).unwrap();
    assert!(!bc.ca, "the request's CA:TRUE is ignored");
}

fn issue_for_point(profile: Profile, point: &[u8]) -> (Certificate, Vec<u8>) {
    let (key, issuer, _) = root();
    let der = issue(
        &key,
        &issuer,
        &IssueParams {
            names: &NO_CA_NAMES,
            spec: &spec_of(profile, &["n.example.test".to_owned()]),
            subject_cn: "subject",
            subject_point: point,
            serial: [0x22; 20],
            not_before: NOW,
            days: 30,
        },
    )
    .unwrap();
    (Certificate::from_der(&der).unwrap(), der)
}

#[test]
fn a_request_with_a_bad_signature_is_refused() {
    let key = CaKey::generate().unwrap();
    let mut der = csr(&key, &NO_CA_NAMES, "subject").unwrap();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    assert!(parse_csr(&der).is_err());
    assert!(parse_csr(b"not der").is_err());
}

#[test]
fn issuing_outside_the_issuers_validity_or_with_the_wrong_key_is_refused() {
    let (key, issuer, _) = root();
    let subject = CaKey::generate().unwrap();
    let mut p = IssueParams {
        names: &NO_CA_NAMES,
        spec: &Spec::Operator,
        subject_cn: "subject",
        subject_point: subject.public_point(),
        serial: [1; 20],
        not_before: params().not_before + 3650 * 86_400,
        days: 30,
    };
    assert!(issue(&key, &issuer, &p).is_err(), "outlives the root");
    p.not_before = params().not_before - 1;
    assert!(issue(&key, &issuer, &p).is_err(), "predates the root");
    p.not_before = NOW;
    let other = CaKey::generate().unwrap();
    assert!(issue(&other, &issuer, &p).is_err(), "not the issuer's key");
    assert!(issue(&key, &issuer, &p).is_ok());
}

#[test]
fn only_a_signing_ca_is_accepted_as_an_issuer() {
    let leaf = CaKey::generate().unwrap();
    let (_, der) = issue_for_point(Profile::Operator, leaf.public_point());
    assert!(parse_issuer_cert(&der).is_err(), "a leaf cannot issue");
    let (_, _, root_der) = root();
    assert!(parse_issuer_cert(&root_der).is_ok());
}

#[test]
fn sans_are_ip_addresses_or_plain_lower_case_dns_names() {
    for good in ["bao-1.example.test", "10.0.0.7", "::1", "a"] {
        assert!(general_name(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "*.example.test",
        "Bao.example.test",
        "a..b",
        "-a.test",
        "a_b.test",
        "a b",
    ] {
        assert!(general_name(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn pem_round_trips_and_the_label_is_checked() {
    let der: Vec<u8> = (0..=200u8).collect();
    let text = pem("CERTIFICATE", &der);
    assert_eq!(pem_decode("CERTIFICATE", &text).unwrap(), der);
    assert!(pem_decode("CERTIFICATE REQUEST", &text).is_err());
    assert!(pem_decode("CERTIFICATE", "garbage").is_err());
}

/// A request whose signature (SHA-384) carries the algorithm identifier `oid`.
fn csr_labelled(oid: &str) -> Vec<u8> {
    let key = CaKey::generate().unwrap();
    let info = CertReqInfo {
        version: ReqVersion::V1,
        subject: common_name("subject").unwrap(),
        public_key: spki(key.public_point()).unwrap(),
        attributes: Default::default(),
    };
    let sig = key.sign(&info.to_der().unwrap()).unwrap();
    CertReq {
        info,
        algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap(oid),
            parameters: None,
        },
        signature: BitString::from_bytes(&sig).unwrap(),
    }
    .to_der()
    .unwrap()
}

/// AWS-LC signs P-384 only with SHA-384, so a SHA-256 or SHA-512 request
/// cannot be produced here; the Nix interop check feeds one from
/// `openssl req`. What is tested here is that the label must be true and
/// that other algorithms are not offered.
#[test]
fn the_signature_algorithm_must_match_the_signature_and_be_offered() {
    assert!(parse_csr(&csr_labelled("1.2.840.10045.4.3.3")).is_ok());
    for mislabelled in ["1.2.840.10045.4.3.2", "1.2.840.10045.4.3.4"] {
        assert!(
            parse_csr(&csr_labelled(mislabelled)).is_err(),
            "{mislabelled}"
        );
    }
    let err = parse_csr(&csr_labelled("1.2.840.10045.4.1")) // ecdsa-with-SHA1
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("not ECDSA with SHA-256"), "{err}");
}

/// `rustls-webpki` refuses every SVID under a URI name constraint, so
/// `pki-spire` carries only the DNS one (design 13.2).
#[test]
fn pki_spire_is_limited_by_dns_name_and_by_no_uri() {
    let c = Constraints::Spire("site-a.dev.test".into())
        .name_constraints()
        .unwrap();
    let permitted = c.permitted_subtrees.unwrap();
    assert!(
        permitted
            .iter()
            .any(|t| matches!(&t.base, GeneralName::DnsName(n) if n.as_str() == "site-a.dev.test"))
    );
    assert!(
        !permitted
            .iter()
            .any(|t| matches!(t.base, GeneralName::UniformResourceIdentifier(_)))
    );
}
