// SPDX-License-Identifier: Apache-2.0
//! X.509 and PKCS#10 for the CA ceremony (design 4.1, 12.7).
//!
//! DER structures come from `x509-cert` and `der` types; the signing is done
//! by AWS-LC over the encoded `TBSCertificate`, so no curve arithmetic lives
//! here. Certificates are built from explicit parameters, never from what a
//! CSR asks for: the extensions are exactly the ones the profile sets.

use std::str::FromStr;
use std::time::{Duration, UNIX_EPOCH};

use der::asn1::{BitString, Ia5String, OctetString};
use der::{Any, Decode, Encode, Sequence};
use sha2::{Digest, Sha256};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, Version as ReqVersion};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

use super::key::CaKey;

const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
const CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

/// Errors building X.509 structures.
#[derive(Debug, thiserror::Error)]
pub enum X509Error {
    /// A name, time or encoding problem.
    #[error("x509: {0}")]
    Encode(String),
    /// Signing failed.
    #[error("x509: signing failed")]
    Sign,
}

impl From<der::Error> for X509Error {
    fn from(e: der::Error) -> Self {
        Self::Encode(e.to_string())
    }
}

/// `TBSCertificate`, local so its fields can be set from outside `x509-cert`.
#[derive(Sequence)]
struct Tbs {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: u8,
    serial: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    spki: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    extensions: Vec<Extension>,
}

/// `Certificate`.
#[derive(Sequence)]
struct Cert {
    tbs: Tbs,
    algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

fn ecdsa_sha384() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA384,
        parameters: None,
    }
}

/// The key's `SubjectPublicKeyInfo` (id-ecPublicKey, secp384r1).
pub fn spki(point: &[u8]) -> Result<SubjectPublicKeyInfoOwned, X509Error> {
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ID_EC_PUBLIC_KEY,
            parameters: Some(Any::encode_from(&SECP384R1)?),
        },
        subject_public_key: BitString::from_bytes(point)?,
    })
}

/// A distinguished name `CN=<cn>`. Characters that would need escaping are
/// refused rather than escaped.
pub fn common_name(cn: &str) -> Result<Name, X509Error> {
    if cn.is_empty()
        || cn
            .chars()
            .any(|c| c.is_control() || ",+=\"\\<>;#".contains(c))
    {
        return Err(X509Error::Encode(format!(
            "common name {cn:?} is empty or has characters that need escaping"
        )));
    }
    Ok(Name::from_str(&format!("CN={cn}"))?)
}

fn extension<T: Encode>(
    oid: ObjectIdentifier,
    critical: bool,
    value: &T,
) -> Result<Extension, X509Error> {
    Ok(Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value.to_der()?)?,
    })
}

/// RFC 7093 method 1: leftmost 160 bits of the SHA-256 of the key bits.
fn key_id(point: &[u8]) -> Vec<u8> {
    Sha256::digest(point)[..20].to_vec()
}

/// A time `unix` seconds after the epoch.
fn time_at(unix: u64) -> Result<Time, X509Error> {
    Ok(Time::try_from(UNIX_EPOCH + Duration::from_secs(unix))?)
}

/// What a CA certificate needs.
pub struct CaCertParams<'a> {
    /// Subject common name.
    pub cn: &'a str,
    /// 20 random bytes, top bit cleared by the caller.
    pub serial: [u8; 20],
    /// Start of validity, seconds since the epoch.
    pub not_before: u64,
    /// Validity in days.
    pub days: u32,
    /// `pathLenConstraint`.
    pub path_len: u8,
}

fn sign_tbs(key: &CaKey, tbs: Tbs) -> Result<Vec<u8>, X509Error> {
    let signature = key.sign(&tbs.to_der()?).map_err(|_| X509Error::Sign)?;
    Ok(Cert {
        tbs,
        algorithm: ecdsa_sha384(),
        signature: BitString::from_bytes(&signature)?,
    }
    .to_der()?)
}

fn validity(not_before: u64, days: u32) -> Result<Validity, X509Error> {
    Ok(Validity::new(
        time_at(not_before)?,
        time_at(not_before + u64::from(days) * 86_400)?,
    ))
}

/// A self-signed root: CA:TRUE, keyCertSign and cRLSign, both critical.
pub fn self_signed_root(key: &CaKey, p: &CaCertParams<'_>) -> Result<Vec<u8>, X509Error> {
    let name = common_name(p.cn)?;
    let ca = BasicConstraints {
        ca: true,
        path_len_constraint: Some(p.path_len),
    };
    let usage = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);
    let skid = OctetString::new(key_id(key.public_point()))?;
    sign_tbs(
        key,
        Tbs {
            version: 2,
            serial: SerialNumber::new(&p.serial)?,
            signature: ecdsa_sha384(),
            issuer: name.clone(),
            validity: validity(p.not_before, p.days)?,
            subject: name,
            spki: spki(key.public_point())?,
            extensions: vec![
                extension(BASIC_CONSTRAINTS, true, &ca)?,
                extension(KEY_USAGE, true, &usage)?,
                extension(SUBJECT_KEY_ID, false, &skid)?,
            ],
        },
    )
}

/// What a certificate the CA signs is for. The profile, not the request,
/// decides every extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// A subordinate CA (the env transport or admin CA), signed by the root.
    SubCa,
    /// A node's server and client certificate, signed by the transport CA.
    Node,
    /// An operator's client certificate, signed by the admin CA.
    Operator,
}

impl Profile {
    /// The name used in tickets.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SubCa => "sub-ca",
            Self::Node => "node",
            Self::Operator => "operator",
        }
    }

    /// Parse a ticket's profile name.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::SubCa, Self::Node, Self::Operator]
            .into_iter()
            .find(|p| p.name() == name)
    }
}

/// The signer's own certificate, as far as issuing needs it.
pub struct IssuerCert {
    /// The certificate's subject, which becomes the issuer name.
    pub subject: Name,
    /// The signer's uncompressed public point.
    pub point: Vec<u8>,
    /// The signer's subject key identifier.
    pub key_id: Vec<u8>,
    /// Start of validity, seconds since the epoch.
    pub not_before: u64,
    /// End of validity, seconds since the epoch.
    pub not_after: u64,
}

/// Read a CA certificate: it must be P-384 and a CA allowed to sign
/// certificates.
pub fn parse_issuer_cert(der: &[u8]) -> Result<IssuerCert, X509Error> {
    let cert = x509_cert::Certificate::from_der(der)?;
    let tbs = cert.tbs_certificate();
    let point = ec_point(tbs.subject_public_key_info())?;
    let mut is_ca = false;
    let mut can_sign = false;
    let mut key_id_ext = None;
    for e in tbs.extensions().into_iter().flatten() {
        if e.extn_id == BASIC_CONSTRAINTS {
            is_ca = BasicConstraints::from_der(e.extn_value.as_bytes())?.ca;
        } else if e.extn_id == KEY_USAGE {
            can_sign = KeyUsage::from_der(e.extn_value.as_bytes())?
                .0
                .contains(KeyUsages::KeyCertSign);
        } else if e.extn_id == SUBJECT_KEY_ID {
            key_id_ext = Some(OctetString::from_der(e.extn_value.as_bytes())?);
        }
    }
    if !is_ca || !can_sign {
        return Err(X509Error::Encode(
            "the certificate is not a CA allowed to sign certificates".into(),
        ));
    }
    let key_id = key_id_ext.map_or_else(|| key_id(&point), |k| k.as_bytes().to_vec());
    let v = tbs.validity();
    Ok(IssuerCert {
        subject: tbs.subject().clone(),
        point,
        key_id,
        not_before: v.not_before.to_unix_duration().as_secs(),
        not_after: v.not_after.to_unix_duration().as_secs(),
    })
}

/// Check that a certificate is signed by its own key (a root).
pub fn verify_self_signed(der: &[u8]) -> Result<(), X509Error> {
    let cert = x509_cert::Certificate::from_der(der)?;
    let tbs = cert.tbs_certificate();
    let point = ec_point(tbs.subject_public_key_info())?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| X509Error::Encode("signature has unused bits".into()))?;
    verify(&point, &tbs.to_der()?, sig)
        .map_err(|()| X509Error::Encode("the certificate is not signed by its own key".into()))
}

/// A P-384 `SubjectPublicKeyInfo` reduced to its uncompressed point.
fn ec_point(info: &SubjectPublicKeyInfoOwned) -> Result<Vec<u8>, X509Error> {
    let params = info
        .algorithm
        .parameters
        .as_ref()
        .map(|p| p.decode_as::<ObjectIdentifier>())
        .transpose()?;
    if info.algorithm.oid != ID_EC_PUBLIC_KEY || params != Some(SECP384R1) {
        return Err(X509Error::Encode("the key is not ECDSA P-384".into()));
    }
    let point = info
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| X509Error::Encode("public key has unused bits".into()))?;
    if point.len() != 97 || point[0] != 4 {
        return Err(X509Error::Encode("not an uncompressed P-384 point".into()));
    }
    Ok(point.to_vec())
}

/// What a request has to say: its subject and its key. Everything else in it
/// (extensions, attributes) is ignored.
pub struct CsrInfo {
    /// The subject, rendered as `CN=...`.
    pub subject: String,
    /// The requester's uncompressed P-384 point.
    pub point: Vec<u8>,
}

/// Parse a PKCS#10 request and verify its signature (proof of possession).
/// ECDSA with SHA-256, SHA-384 or SHA-512 is accepted, because tools such as
/// `openssl req` default to SHA-256; the signature only proves possession, the
/// certificate is signed with SHA-384 whatever the request used.
pub fn parse_csr(der: &[u8]) -> Result<CsrInfo, X509Error> {
    use aws_lc_rs::signature::{
        ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA512_ASN1, UnparsedPublicKey,
    };
    let req = CertReq::from_der(der)?;
    let alg = match req.algorithm.oid.to_string().as_str() {
        "1.2.840.10045.4.3.2" => &ECDSA_P384_SHA256_ASN1,
        "1.2.840.10045.4.3.3" => &ECDSA_P384_SHA384_ASN1,
        "1.2.840.10045.4.3.4" => &ECDSA_P384_SHA512_ASN1,
        other => {
            return Err(X509Error::Encode(format!(
                "request signature algorithm {other} is not ECDSA with SHA-256, SHA-384 or SHA-512"
            )));
        }
    };
    let point = ec_point(&req.info.public_key)?;
    let sig = req
        .signature
        .as_bytes()
        .ok_or_else(|| X509Error::Encode("signature has unused bits".into()))?;
    UnparsedPublicKey::new(alg, &point)
        .verify(&req.info.to_der()?, sig)
        .map_err(|_| X509Error::Encode("the request's signature does not verify".into()))?;
    Ok(CsrInfo {
        subject: req.info.subject.to_string(),
        point,
    })
}

/// Verify an ECDSA P-384 SHA-384 signature.
pub fn verify(point: &[u8], message: &[u8], signature: &[u8]) -> Result<(), ()> {
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point)
        .verify(message, signature)
        .map_err(|_| ())
}

/// A subject alternative name from a ticket: an IP address or a plain DNS name.
pub fn general_name(entry: &str) -> Result<GeneralName, X509Error> {
    if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
        return Ok(ip.into());
    }
    let labels_ok = !entry.is_empty()
        && entry.len() <= 253
        && entry.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !labels_ok {
        return Err(X509Error::Encode(format!(
            "SAN {entry:?} is neither an IP address nor a lower-case DNS name"
        )));
    }
    Ok(GeneralName::DnsName(Ia5String::new(entry)?))
}

/// The parameters of a certificate the CA signs for someone else.
pub struct IssueParams<'a> {
    /// Which profile's extensions to set.
    pub profile: Profile,
    /// Subject common name.
    pub subject_cn: &'a str,
    /// The subject's uncompressed P-384 point (from the verified request).
    pub subject_point: &'a [u8],
    /// Subject alternative names (the `node` profile only).
    pub sans: &'a [String],
    /// 20 random bytes, top bit cleared by the caller.
    pub serial: [u8; 20],
    /// Start of validity, seconds since the epoch.
    pub not_before: u64,
    /// Validity in days.
    pub days: u32,
}

/// Issue a certificate signed by `signer`, whose own certificate is `issuer`.
/// The extensions are the profile's, whatever the request asked for.
pub fn issue(
    signer: &CaKey,
    issuer: &IssuerCert,
    p: &IssueParams<'_>,
) -> Result<Vec<u8>, X509Error> {
    if signer.public_point() != issuer.point.as_slice() {
        return Err(X509Error::Encode(
            "the signing key is not the key of the issuer certificate".into(),
        ));
    }
    let skid = OctetString::new(key_id(p.subject_point))?;
    let akid = AuthorityKeyIdentifier {
        key_identifier: Some(OctetString::new(issuer.key_id.clone())?),
        authority_cert_issuer: None,
        authority_cert_serial_number: None,
    };
    let mut extensions = Vec::new();
    match p.profile {
        Profile::SubCa => {
            extensions.push(extension(
                BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                },
            )?);
            extensions.push(extension(
                KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            )?);
        }
        Profile::Node | Profile::Operator => {
            extensions.push(extension(
                BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
            )?);
            extensions.push(extension(
                KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            )?);
            let usages = if p.profile == Profile::Node {
                vec![SERVER_AUTH, CLIENT_AUTH]
            } else {
                vec![CLIENT_AUTH]
            };
            extensions.push(extension(EXT_KEY_USAGE, false, &ExtendedKeyUsage(usages))?);
        }
    }
    if p.profile == Profile::Node {
        let names = p
            .sans
            .iter()
            .map(|s| general_name(s))
            .collect::<Result<Vec<_>, _>>()?;
        extensions.push(extension(SUBJECT_ALT_NAME, false, &SubjectAltName(names))?);
    }
    extensions.push(extension(SUBJECT_KEY_ID, false, &skid)?);
    extensions.push(extension(AUTHORITY_KEY_ID, false, &akid)?);

    let not_after = p.not_before + u64::from(p.days) * 86_400;
    if p.not_before < issuer.not_before || not_after > issuer.not_after {
        return Err(X509Error::Encode(
            "the certificate would outlive or predate its issuer".into(),
        ));
    }
    let der = sign_tbs(
        signer,
        Tbs {
            version: 2,
            serial: SerialNumber::new(&p.serial)?,
            signature: ecdsa_sha384(),
            issuer: issuer.subject.clone(),
            validity: validity(p.not_before, p.days)?,
            subject: common_name(p.subject_cn)?,
            spki: spki(p.subject_point)?,
            extensions,
        },
    )?;
    // Check our own output with the verifier before it leaves.
    let cert = x509_cert::Certificate::from_der(&der)?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| X509Error::Encode("signature has unused bits".into()))?;
    verify(&issuer.point, &cert.tbs_certificate().to_der()?, sig).map_err(|()| X509Error::Sign)?;
    Ok(der)
}

/// Decode the DER of a PEM block with `label`.
pub fn pem_decode(label: &str, text: &str) -> Result<Vec<u8>, X509Error> {
    use base64::Engine;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = text
        .trim()
        .strip_prefix(&begin)
        .and_then(|t| t.strip_suffix(&end))
        .ok_or_else(|| X509Error::Encode(format!("not a PEM {label}")))?;
    let joined: String = body.split_whitespace().collect();
    base64::engine::general_purpose::STANDARD
        .decode(joined)
        .map_err(|_| X509Error::Encode(format!("PEM {label} is not valid base64")))
}

/// PEM armor of a DER structure (64-column base64).
#[must_use]
pub fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// A PKCS#10 request signed by `key` (proof of possession).
pub fn csr(key: &CaKey, cn: &str) -> Result<Vec<u8>, X509Error> {
    let info = CertReqInfo {
        version: ReqVersion::V1,
        subject: common_name(cn)?,
        public_key: spki(key.public_point())?,
        attributes: Default::default(),
    };
    let signature = key.sign(&info.to_der()?).map_err(|_| X509Error::Sign)?;
    Ok(CertReq {
        info,
        algorithm: ecdsa_sha384(),
        signature: BitString::from_bytes(&signature)?,
    }
    .to_der()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
    use der::Decode;
    use x509_cert::Certificate;

    fn params() -> CaCertParams<'static> {
        CaCertParams {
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
        let der = csr(&key, "prod transport CA").unwrap();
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
                profile,
                subject_cn: "subject",
                subject_point: csr_key.public_point(),
                sans: &sans,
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
            ["2.5.29.19", "2.5.29.15", "2.5.29.14", "2.5.29.35"]
        );
        assert_eq!(cert.tbs_certificate().issuer(), &issuer.subject);
        verify(
            root_key.public_point(),
            &cert.tbs_certificate().to_der().unwrap(),
            cert.signature().as_bytes().unwrap(),
        )
        .unwrap();
        // the authority key id is the issuer's subject key id
        let akid = AuthorityKeyIdentifier::from_der(ext(&cert, "2.5.29.35").extn_value.as_bytes())
            .unwrap();
        assert_eq!(akid.key_identifier.unwrap().as_bytes(), issuer.key_id);
    }

    #[test]
    fn a_node_certificate_is_a_leaf_for_server_and_client_auth_with_its_names() {
        let node = CaKey::generate().unwrap();
        let (cert, ..) = issue_for(Profile::Node, &["bao-1.example.test", "10.0.0.7"], &node);
        let bc = BasicConstraints::from_der(ext(&cert, "2.5.29.19").extn_value.as_bytes()).unwrap();
        assert!(!bc.ca);
        let eku =
            ExtendedKeyUsage::from_der(ext(&cert, "2.5.29.37").extn_value.as_bytes()).unwrap();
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
        let eku =
            ExtendedKeyUsage::from_der(ext(&cert, "2.5.29.37").extn_value.as_bytes()).unwrap();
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
            values: der::asn1::SetOfVec::try_from(vec![Any::encode_from(&vec![ask]).unwrap()])
                .unwrap(),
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
                profile,
                subject_cn: "subject",
                subject_point: point,
                sans: &["n.example.test".to_owned()],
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
        let mut der = csr(&key, "subject").unwrap();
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
            profile: Profile::Operator,
            subject_cn: "subject",
            subject_point: subject.public_point(),
            sans: &[],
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
}
