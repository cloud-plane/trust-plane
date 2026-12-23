// SPDX-License-Identifier: Apache-2.0
//! X.509 and PKCS#10 for the CA ceremony (design 4.1, 12.7).
//!
//! DER structures come from `x509-cert` and `der` types; the signing is done
//! by AWS-LC over the encoded `TBSCertificate`, so no curve arithmetic lives
//! here. Certificates are built from explicit parameters, never from what a
//! CSR asks for: the extensions are exactly the ones the profile sets.

use rustls_pki_types::pem::{PemObject, SectionKind};
use std::str::FromStr;
use std::time::{Duration, UNIX_EPOCH};

use der::asn1::{BitString, Ia5String, OctetString};
use der::{Any, Decode, Encode, Sequence};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use x509_cert::ext::Extension;

use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    NameConstraints, SubjectAltName,
};
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, Version as ReqVersion};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

use trust_ops_core::roster::tier0::{CaNames, name_part_problem};

use super::key::CaKey;

/// `id-ecPublicKey` (RFC 5480).
const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// The NIST P-384 curve (`secp384r1`).
const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `ecdsa-with-SHA384` signature algorithm.
const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// `basicConstraints` extension (RFC 5280 4.2.1.9).
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// `keyUsage` extension (RFC 5280 4.2.1.3).
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// `subjectKeyIdentifier` extension.
const SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
/// `authorityKeyIdentifier` extension.
const AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
/// `extKeyUsage` extension.
const EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
/// `nameConstraints` extension (RFC 5280 4.2.1.10).
const NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");
/// `subjectAltName` extension.
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
/// `id-kp-serverAuth` extended key usage.
const SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
/// `id-kp-clientAuth` extended key usage.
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
    /// Version, always 2 (v3).
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: u8,
    /// Certificate serial number.
    serial: SerialNumber,
    /// Signature algorithm; the same value is repeated in [`Cert`].
    signature: AlgorithmIdentifierOwned,
    /// Issuer name.
    issuer: Name,
    /// Validity window.
    validity: Validity,
    /// Subject name.
    subject: Name,
    /// Subject public key.
    spki: SubjectPublicKeyInfoOwned,
    /// The extensions.
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    extensions: Vec<Extension>,
}

/// `Certificate`.
#[derive(Sequence)]
struct Cert {
    /// The signed `TBSCertificate`.
    tbs: Tbs,
    /// Signature algorithm (must match `Tbs::signature`).
    algorithm: AlgorithmIdentifierOwned,
    /// The ECDSA signature.
    signature: BitString,
}

/// The only signature algorithm this tool issues with.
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

/// A CA's distinguished name: the manifest's name parts, in the order `C`, `O`,
/// `OU`, `CN` (so it renders `CN=..., OU=..., O=..., C=...`), then the common
/// name. With no name parts it is [`common_name`]. The parts are checked again
/// here, whatever the manifest validation said.
pub fn ca_subject(names: &CaNames, cn: &str) -> Result<Name, X509Error> {
    common_name(cn)?;
    let mut rdns = format!("CN={cn}");
    for (key, value) in [
        ("OU", &names.unit),
        ("O", &names.organization),
        ("C", &names.country),
    ] {
        let Some(v) = value else { continue };
        let bad = if key == "C" {
            (!CaNames::country_is_valid(v)).then_some("is not two upper-case letters")
        } else {
            name_part_problem(v)
        };
        if let Some(why) = bad {
            return Err(X509Error::Encode(format!("name part {key}={v:?} {why}")));
        }
        rdns.push_str(&format!(",{key}={v}"));
    }
    if names.unit.is_some() && names.organization.is_none() {
        return Err(X509Error::Encode("a unit needs an organization".into()));
    }
    Ok(Name::from_str(&rdns)?)
}

/// One X.509 extension with the given criticality and DER value.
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
    /// The subject's other name parts.
    pub names: &'a CaNames,
    /// 20 random bytes, top bit cleared by the caller.
    pub serial: [u8; 20],
    /// Start of validity, seconds since the epoch.
    pub not_before: u64,
    /// Validity in days.
    pub days: u32,
    /// `pathLenConstraint`.
    pub path_len: u8,
}

/// Sign `tbs` with the CA key and wrap it as a DER certificate.
fn sign_tbs(key: &CaKey, tbs: Tbs) -> Result<Vec<u8>, X509Error> {
    let signature = key.sign(&tbs.to_der()?).map_err(|_| X509Error::Sign)?;
    Ok(Cert {
        tbs,
        algorithm: ecdsa_sha384(),
        signature: BitString::from_bytes(&signature)?,
    }
    .to_der()?)
}

/// A validity window of `days` days starting at `not_before` (Unix seconds).
fn validity(not_before: u64, days: u32) -> Result<Validity, X509Error> {
    Ok(Validity::new(
        time_at(not_before)?,
        time_at(not_before + u64::from(days) * 86_400)?,
    ))
}

/// A self-signed root: CA:TRUE, keyCertSign and cRLSign, both critical.
pub fn self_signed_root(key: &CaKey, p: &CaCertParams<'_>) -> Result<Vec<u8>, X509Error> {
    let name = ca_subject(p.names, p.cn)?;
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
    /// An intermediate generated inside the root OpenBao, signed by the root.
    BaoIntermediate,
}

impl Profile {
    /// The name used in tickets.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SubCa => "sub-ca",
            Self::Node => "node",
            Self::Operator => "operator",
            Self::BaoIntermediate => "bao-intermediate",
        }
    }

    /// Parse a ticket's profile name.
    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::SubCa,
            Self::Node,
            Self::Operator,
            Self::BaoIntermediate,
        ]
        .into_iter()
        .find(|p| p.name() == name)
    }
}

/// What a CA certificate the root signs may certify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Constraints {
    /// `pki-infra`: these DNS names.
    Infra(Vec<String>),
    /// `pki-spire`: this SPIFFE trust domain.
    Spire(String),
    /// The transport CA: the Tier 1 nodes' names and address ranges.
    Transport(Vec<String>, Vec<(IpAddr, u8)>),
    /// The admin CA: operator certificates carry no network name.
    Admin,
}

/// The host no URI may have but it: RFC 2606 reserves `.invalid`.
const NO_URI_HOST: &str = "uri.invalid";

/// The one DNS subtree a CA may have that certifies no DNS name.
const NO_DNS_NAME: &str = "invalid";

impl Constraints {
    /// How many CAs may follow below: SPIRE makes its own below `pki-spire`.
    fn path_len(&self) -> u8 {
        match self {
            Self::Spire(_) => 1,
            Self::Infra(_) | Self::Transport(..) | Self::Admin => 0,
        }
    }

    /// The extension. RFC 5280 restricts only the name types listed, so each
    /// CA lists DNS names, URIs and addresses: a type left out would be
    /// unrestricted.
    fn name_constraints(&self) -> Result<NameConstraints, X509Error> {
        let (dns, uri, ranges) = match self {
            Self::Infra(names) => (names.clone(), NO_URI_HOST, [].as_slice()),
            Self::Spire(domain) => (vec![domain.clone()], domain.as_str(), [].as_slice()),
            Self::Transport(names, ranges) => (names.clone(), NO_URI_HOST, ranges.as_slice()),
            Self::Admin => (vec![NO_DNS_NAME.to_owned()], NO_URI_HOST, [].as_slice()),
        };
        let subtree = |base| GeneralSubtree {
            base,
            minimum: 0,
            maximum: None,
        };
        let mut permitted = Vec::new();
        for name in &dns {
            permitted.push(subtree(GeneralName::DnsName(Ia5String::new(name)?)));
        }
        permitted.push(subtree(GeneralName::UniformResourceIdentifier(
            Ia5String::new(uri)?,
        )));
        for (address, prefix) in ranges {
            permitted.push(subtree(GeneralName::IpAddress(OctetString::new(
                address_and_mask(*address, *prefix),
            )?)));
        }
        // a family with no permitted range is excluded whole: address and
        // mask both all zero
        let mut excluded = Vec::new();
        for (len, v4) in [(8, true), (32, false)] {
            if !ranges.iter().any(|(a, _)| a.is_ipv4() == v4) {
                excluded.push(subtree(GeneralName::IpAddress(OctetString::new(vec![
                    0;
                    len
                ])?)));
            }
        }
        Ok(NameConstraints {
            permitted_subtrees: Some(permitted),
            excluded_subtrees: (!excluded.is_empty()).then_some(excluded),
        })
    }
}

/// An address range as a name constraint spells it: address, then mask.
fn address_and_mask(address: IpAddr, prefix: u8) -> Vec<u8> {
    let mut out = match address {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let len = out.len();
    out.extend((0..len).map(|i| {
        let bits = usize::from(prefix).saturating_sub(8 * i).min(8);
        !(0xffu8.checked_shr(bits as u32).unwrap_or(0))
    }));
    out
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

/// A certificate's start and end of validity, seconds since the epoch.
pub fn parse_validity(der: &[u8]) -> Result<(u64, u64), X509Error> {
    let cert = x509_cert::Certificate::from_der(der)?;
    let v = cert.tbs_certificate().validity();
    Ok((
        v.not_before.to_unix_duration().as_secs(),
        v.not_after.to_unix_duration().as_secs(),
    ))
}

/// Check that a certificate is signed by its own key (a root).
pub fn verify_self_signed(der: &[u8]) -> Result<(), X509Error> {
    let point = parse_cert_info(der)?.point;
    verify_signed_by(der, &point)
        .map_err(|_| X509Error::Encode("the certificate is not signed by its own key".into()))
}

/// What a certificate says about itself: names and key. Any certificate, a CA's
/// or a leaf's.
pub struct CertInfo {
    /// The subject.
    pub subject: Name,
    /// The issuer.
    pub issuer: Name,
    /// The subject's uncompressed P-384 point.
    pub point: Vec<u8>,
}

/// Read a certificate's names and key.
pub fn parse_cert_info(der: &[u8]) -> Result<CertInfo, X509Error> {
    let cert = x509_cert::Certificate::from_der(der)?;
    let tbs = cert.tbs_certificate();
    Ok(CertInfo {
        subject: tbs.subject().clone(),
        issuer: tbs.issuer().clone(),
        point: ec_point(tbs.subject_public_key_info())?,
    })
}

/// Check that a certificate carries a valid ECDSA P-384 SHA-384 signature
/// under `issuer_point`.
pub fn verify_signed_by(der: &[u8], issuer_point: &[u8]) -> Result<(), X509Error> {
    let cert = x509_cert::Certificate::from_der(der)?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| X509Error::Encode("signature has unused bits".into()))?;
    verify(issuer_point, &cert.tbs_certificate().to_der()?, sig)
        .map_err(|()| X509Error::Encode("the signature does not verify".into()))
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
    if let Ok(ip) = entry.parse::<IpAddr>() {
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
    /// The CA name parts, which a sub-CA's subject carries (the other profiles'
    /// subjects are the common name alone).
    pub names: &'a CaNames,
    /// The subject's uncompressed P-384 point (from the verified request).
    pub subject_point: &'a [u8],
    /// Subject alternative names (the `node` profile only).
    pub sans: &'a [String],
    /// Name constraints (the `sub-ca` and `bao-intermediate` profiles).
    pub constraints: Option<&'a Constraints>,
    /// 20 random bytes, top bit cleared by the caller.
    pub serial: [u8; 20],
    /// Start of validity, seconds since the epoch.
    pub not_before: u64,
    /// Validity in days.
    pub days: u32,
}

/// The extensions a profile sets, in order, apart from the two key
/// identifiers: the profile and the ticket's names decide them, never the
/// request. `check_issued` compares a certificate against the same list.
fn profile_extensions(
    profile: Profile,
    sans: &[String],
    constraints: Option<&Constraints>,
) -> Result<Vec<Extension>, X509Error> {
    let mut extensions = Vec::new();
    match profile {
        Profile::BaoIntermediate => {
            let c = constraints.ok_or_else(|| {
                X509Error::Encode("an intermediate needs its name constraints".into())
            })?;
            extensions.push(extension(
                BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(c.path_len()),
                },
            )?);
            extensions.push(extension(
                KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            )?);
            extensions.push(extension(NAME_CONSTRAINTS, true, &c.name_constraints()?)?);
        }
        Profile::SubCa => {
            let c = constraints
                .ok_or_else(|| X509Error::Encode("a sub-CA needs its name constraints".into()))?;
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
            extensions.push(extension(NAME_CONSTRAINTS, true, &c.name_constraints()?)?);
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
            let usages = if profile == Profile::Node {
                vec![SERVER_AUTH, CLIENT_AUTH]
            } else {
                vec![CLIENT_AUTH]
            };
            extensions.push(extension(EXT_KEY_USAGE, false, &ExtendedKeyUsage(usages))?);
        }
    }
    if profile == Profile::Node {
        let names = sans
            .iter()
            .map(|s| general_name(s))
            .collect::<Result<Vec<_>, _>>()?;
        extensions.push(extension(SUBJECT_ALT_NAME, false, &SubjectAltName(names))?);
    }
    Ok(extensions)
}

/// Check that a certificate has exactly what `profile` gives a certificate for
/// `sans` valid `ttl_days` days: the profile's extensions (so a CA flag, key
/// usages and extended key usages are the profile's), the subject key
/// identifier of its own key, and a validity of that many days.
pub fn check_issued(
    der: &[u8],
    profile: Profile,
    sans: &[String],
    constraints: Option<&Constraints>,
    ttl_days: u32,
) -> Result<(), X509Error> {
    let cert = x509_cert::Certificate::from_der(der)?;
    let tbs = cert.tbs_certificate();
    let mut want = profile_extensions(profile, sans, constraints)?
        .iter()
        .map(Encode::to_der)
        .collect::<Result<Vec<_>, _>>()?;
    let skid = OctetString::new(key_id(&ec_point(tbs.subject_public_key_info())?))?;
    want.push(extension(SUBJECT_KEY_ID, false, &skid)?.to_der()?);
    let mut have = Vec::new();
    let mut skid_seen = false;
    for e in tbs.extensions().into_iter().flatten() {
        if e.extn_id == AUTHORITY_KEY_ID {
            continue;
        }
        skid_seen |= e.extn_id == SUBJECT_KEY_ID;
        have.push(e.to_der()?);
    }
    let have_all = have.len();
    have.sort();
    want.sort();
    if have != want {
        return Err(X509Error::Encode(format!(
            "its extensions are not the {} profile's for these names ({have_all} found{})",
            profile.name(),
            if skid_seen { "" } else { ", no subject key id" }
        )));
    }
    let v = tbs.validity();
    let span = v.not_after.to_unix_duration() - v.not_before.to_unix_duration();
    if span.as_secs() != u64::from(ttl_days) * 86_400 {
        return Err(X509Error::Encode(format!(
            "it is valid for {} s, the ticket asks for {ttl_days} days",
            span.as_secs()
        )));
    }
    Ok(())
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
    let mut extensions = profile_extensions(p.profile, p.sans, p.constraints)?;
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
            subject: subject_for(p.profile, p.names, p.subject_cn)?,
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

/// The DER of every PEM block of `text`, which must be nothing but blocks of
/// `label`. Read by `rustls-pki-types`.
pub fn pem_blocks(label: &str, text: &str) -> Result<Vec<Vec<u8>>, X509Error> {
    let bad = |why: &str| X509Error::Encode(format!("not a PEM {label}: {why}"));
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let blocks: Vec<(SectionKind, Vec<u8>)> =
        <(SectionKind, Vec<u8>)>::pem_slice_iter(text.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| bad(&e.to_string()))?;
    // the reader skips what is not a block, and blocks it does not know: count
    // the armor, so that neither passes unseen
    let lines = |want: &str| text.lines().filter(|l| l.trim() == want).count();
    let armored = text.lines().filter(|l| l.starts_with("-----")).count();
    if blocks.is_empty()
        || lines(&begin) != blocks.len()
        || lines(&end) != blocks.len()
        || armored != 2 * blocks.len()
        || !text.trim().starts_with(&begin)
        || !text.trim().ends_with(&end)
    {
        return Err(bad("it has other or incomplete content"));
    }
    Ok(blocks.into_iter().map(|(_, der)| der).collect())
}

/// The DER of the one PEM block with `label` that `text` is.
pub fn pem_decode(label: &str, text: &str) -> Result<Vec<u8>, X509Error> {
    let mut blocks = pem_blocks(label, text)?;
    match (blocks.pop(), blocks.is_empty()) {
        (Some(der), true) => Ok(der),
        _ => Err(X509Error::Encode(format!("not one PEM {label}"))),
    }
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

/// The subject a certificate of `profile` gets: a sub-CA's carries the CA name
/// parts, a node's and an operator's are the common name alone.
pub fn subject_for(profile: Profile, names: &CaNames, cn: &str) -> Result<Name, X509Error> {
    match profile {
        Profile::SubCa | Profile::BaoIntermediate => ca_subject(names, cn),
        Profile::Node | Profile::Operator => common_name(cn),
    }
}

/// A PKCS#10 request for a CA, signed by `key` (proof of possession).
pub fn csr(key: &CaKey, names: &CaNames, cn: &str) -> Result<Vec<u8>, X509Error> {
    let info = CertReqInfo {
        version: ReqVersion::V1,
        subject: ca_subject(names, cn)?,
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
                    profile,
                    subject_cn: "example dev-transport CA",
                    subject_point: key.public_point(),
                    sans: &["n.example.test".to_owned()]
                        .into_iter()
                        .filter(|_| profile == Profile::Node)
                        .collect::<Vec<_>>(),
                    constraints: (profile == Profile::SubCa).then_some(&Constraints::Admin),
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
                profile,
                subject_cn: "subject",
                subject_point: csr_key.public_point(),
                sans: &sans,
                constraints: (profile == Profile::SubCa).then_some(&Constraints::Admin),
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
                names: &NO_CA_NAMES,
                profile,
                subject_cn: "subject",
                subject_point: point,
                sans: &["n.example.test".to_owned()],
                constraints: (profile == Profile::SubCa).then_some(&Constraints::Admin),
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
            profile: Profile::Operator,
            subject_cn: "subject",
            subject_point: subject.public_point(),
            sans: &[],
            constraints: None,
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
