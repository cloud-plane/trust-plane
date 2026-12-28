// SPDX-License-Identifier: Apache-2.0
//! Roster documents and their validation (design 12.5).
//!
//! Public data only, in two documents that are validated separately and
//! cross-checked:
//!
//! - [`tier1`]: the per-site inventory manifest (operators, nodes, API CA).
//! - [`tier0`]: the global offline-CA custody document (the custodian pool,
//!   the root and the per-env transport and optional admin CAs).
//! - [`cross`]: the disjointness of the two sets, checked against a per-site
//!   export of the Tier 1 operators.
//!
//! Every validation collects all findings instead of stopping at the first,
//! and the tools fail closed when any error remains.

pub mod cross;
pub mod tier0;
pub mod tier1;

use serde::{Deserialize, Serialize};

pub use tier1::{Manifest, Node, Operator, Targets, parse, validate};

/// Deployment environment (design 12.6: degraded mode is refused in prod).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Env {
    /// Production.
    Prod,
    /// Staging.
    Stage,
    /// Development.
    Dev,
}

impl Env {
    /// `prod`, `stage` or `dev`, as the documents and the CA labels spell it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Prod => "prod",
            Self::Stage => "stage",
            Self::Dev => "dev",
        }
    }
}

impl std::str::FromStr for Env {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "prod" => Ok(Self::Prod),
            "stage" => Ok(Self::Stage),
            "dev" => Ok(Self::Dev),
            other => Err(format!("`{other}` is not one of prod, stage, dev")),
        }
    }
}

/// The longest site name.
pub const MAX_SITE_NAME: usize = 24;

/// The longest common name a certificate may carry (RFC 5280 `ub-common-name`).
pub const MAX_COMMON_NAME: usize = 64;

/// The common name of a site's `pki-spire` intermediate: what `trust-ops bao
/// csr` asks for and `trust-ops-tier0 ca sign` expects (design 13.6).
#[must_use]
pub fn pki_spire_cn(root_of_trust: &str, env: Env, site: &str) -> String {
    format!("{root_of_trust} {}-{site}-pki-spire CA", env.name())
}

/// The name of a site inside its env: a DNS label. It becomes part of CA
/// labels, directory names and certificate subjects. Held in place, so that
/// what names a CA stays a plain value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct SiteName {
    // zero padded, before the length, so the derived order is the string order
    bytes: [u8; MAX_SITE_NAME],
    len: u8,
}

impl SiteName {
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // ASCII: checked when it was made
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or_default()
    }
}

impl std::str::FromStr for SiteName {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let letters = s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if s.is_empty()
            || s.len() > MAX_SITE_NAME
            || !letters
            || s.starts_with('-')
            || s.ends_with('-')
        {
            return Err(format!(
                "site name `{s}`: 1 to {MAX_SITE_NAME} of a-z 0-9 -, not starting or ending with '-'"
            ));
        }
        let mut bytes = [0; MAX_SITE_NAME];
        bytes[..s.len()].copy_from_slice(s.as_bytes());
        let len = u8::try_from(s.len()).map_err(|e| e.to_string())?;
        Ok(Self { bytes, len })
    }
}

impl TryFrom<String> for SiteName {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<SiteName> for String {
    fn from(s: SiteName) -> Self {
        s.as_str().to_owned()
    }
}

impl std::fmt::Display for SiteName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Debug for SiteName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// Minimum threshold for any offline CA (no pair collusion). The test-only
/// `dev` feature lowers it to 1.
pub const MIN_CA_THRESHOLD: u8 = if cfg!(feature = "dev") { 1 } else { 3 };
/// Minimum unseal threshold for the OpenBao seal custodians.
pub const MIN_UNSEAL_THRESHOLD: u8 = 2;

/// A validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable code, e.g. `E_FINGERPRINT`.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
}

/// All findings of one validation.
#[derive(Debug, Default)]
pub struct Report {
    /// Fail-closed findings.
    pub errors: Vec<Finding>,
    /// Advisory findings.
    pub warnings: Vec<Finding>,
}

impl Report {
    fn err(&mut self, code: &'static str, message: String) {
        self.errors.push(Finding { code, message });
    }

    fn warn(&mut self, code: &'static str, message: String) {
        self.warnings.push(Finding { code, message });
    }

    /// True when no error was found.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// True when an error with `code` exists.
    #[must_use]
    pub fn has_error(&self, code: &str) -> bool {
        self.errors.iter().any(|f| f.code == code)
    }

    /// True when a warning with `code` exists.
    #[must_use]
    pub fn has_warning(&self, code: &str) -> bool {
        self.warnings.iter().any(|f| f.code == code)
    }
}

/// Normalise an OpenPGP fingerprint: 40 hex (v4) or 64 hex (v6), upper-case.
pub(crate) fn normalise_fingerprint(s: &str) -> Option<String> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if (t.len() == 40 || t.len() == 64) && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(t.to_ascii_uppercase())
    } else {
        None
    }
}

/// `5fxxxx`, but not the ids the card uses itself: `5fc1xx` (NIST PIV objects,
/// among them the certificates) and `5fffxx` (Yubico's). The retired
/// certificate objects `5fc10d`..`5fc120` are allowed: some cards have no
/// other (design 12.1).
#[must_use]
pub fn valid_piv_object(s: &str) -> bool {
    s.len() == 6
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s[..2].eq_ignore_ascii_case("5f")
        && !s[2..4].eq_ignore_ascii_case("ff")
        && (!s[2..4].eq_ignore_ascii_case("c1")
            || u8::from_str_radix(&s[4..], 16).is_ok_and(|n| (0x0D..=0x20).contains(&n)))
}

fn looks_armored_public_key(s: &str) -> bool {
    s.trim_start()
        .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
}

fn check_fingerprint(r: &mut Report, who: &str, fp: &str) -> Option<String> {
    let n = normalise_fingerprint(fp);
    if n.is_none() {
        r.err(
            "E_FINGERPRINT",
            format!("{who}: `{fp}` is not a 40 or 64 hex-digit fingerprint (placeholder?)"),
        );
    }
    n
}

/// Check a document against the sha256 the operators pinned (design 12.5).
///
/// Returns the digest so the caller can record it in the audit header.
///
/// # Errors
/// If `expected` is not a 64-digit hex digest, or the document hashes
/// differently.
pub fn verify_pin(document: &[u8], expected: &str) -> Result<crate::audit::Sha256Hex, String> {
    use crate::audit::Sha256Hex;
    let want = Sha256Hex::from_hex(&expected.trim().to_ascii_lowercase())
        .ok_or_else(|| "the pinned digest is not 64 hex digits".to_owned())?;
    let got = Sha256Hex::of(document);
    if got == want {
        Ok(got)
    } else {
        Err(format!(
            "the document hashes to {} but the pin is {}",
            got.as_str(),
            want.as_str()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_parses_from_its_wire_name() {
        assert_eq!("prod".parse(), Ok(Env::Prod));
        assert_eq!("stage".parse(), Ok(Env::Stage));
        assert_eq!("dev".parse(), Ok(Env::Dev));
        assert!("production".parse::<Env>().is_err());
    }

    #[test]
    fn the_pin_must_match_exactly() {
        let doc = b"{}";
        let digest = crate::audit::Sha256Hex::of(doc);
        assert!(verify_pin(doc, digest.as_str()).is_ok());
        assert!(verify_pin(doc, &digest.as_str().to_ascii_uppercase()).is_ok());
        assert!(verify_pin(b"{ }", digest.as_str()).is_err());
        assert!(verify_pin(doc, "abc").is_err());
    }
}
