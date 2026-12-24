// SPDX-License-Identifier: Apache-2.0
//! The audit entries that later runs read back: what made each CA and each
//! certificate. The writer and the reader of each are here together, so a
//! field cannot be spelled one way when written and another when checked.

use serde_json::Value;
use trust_ops_core::audit::{Detail, DetailError, Sha256Hex};

/// A successful `ca init` (the entry's target is the CA's label).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaMade {
    /// sha256 of the CA's public point.
    pub public_key_sha256: String,
    /// sha256 of `ca-record.json` as written.
    pub record_sha256: String,
    /// sha256 of the certificate DER, for the root.
    pub certificate_sha256: Option<String>,
    /// First eight digits of the share set's id.
    pub set: String,
    /// Shares needed.
    pub threshold: u64,
    /// Shares made.
    pub holders: u64,
}

/// A successful `ca sign` (the entry's target is the signing CA's label).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaSigned {
    /// The ticket's id, which names `issued/<id>/`.
    pub ticket: String,
    /// The profile's name.
    pub profile: String,
    /// The subject's common name.
    pub subject_cn: String,
    /// sha256 of the request file.
    pub csr_sha256: String,
    /// sha256 of the certificate DER.
    pub certificate_sha256: String,
    /// Days of validity.
    pub ttl_days: u64,
    /// The host check was bypassed.
    pub degraded: bool,
    /// The CA whose own certificate this is.
    pub for_ca: Option<String>,
}

/// The detail `key` of an entry, as text.
fn text(entry: &Value, key: &str) -> Option<String> {
    entry["detail"][key].as_str().map(str::to_owned)
}

/// Add a digest given as hex; refuses one that is not a sha256.
fn digest(detail: Detail, key: &str, hex: &str) -> Result<Detail, DetailError> {
    let digest =
        Sha256Hex::from_hex(hex).ok_or_else(|| DetailError::SecretValue(key.to_owned()))?;
    detail.sha256(key, &digest)
}

impl CaMade {
    /// The entry's detail.
    pub fn detail(&self, label: &str) -> Result<Detail, DetailError> {
        let mut d = Detail::new()
            .identifier("ca", label)?
            .identifier("set", &self.set)?
            .number("threshold", self.threshold)?
            .number("holders", self.holders)?;
        d = digest(d, "public_key_sha256", &self.public_key_sha256)?;
        d = digest(d, "record_sha256", &self.record_sha256)?;
        if let Some(c) = &self.certificate_sha256 {
            d = digest(d, "certificate_sha256", c)?;
        }
        Ok(d)
    }

    /// Read an entry back; `None` when it lacks a field.
    pub fn read(entry: &Value) -> Option<Self> {
        Some(Self {
            public_key_sha256: text(entry, "public_key_sha256")?,
            record_sha256: text(entry, "record_sha256")?,
            certificate_sha256: text(entry, "certificate_sha256"),
            set: text(entry, "set")?,
            threshold: entry["detail"]["threshold"].as_u64()?,
            holders: entry["detail"]["holders"].as_u64()?,
        })
    }
}

impl CaSigned {
    /// The entry's detail.
    pub fn detail(&self, label: &str) -> Result<Detail, DetailError> {
        let mut d = Detail::new()
            .identifier("ca", label)?
            .identifier("ticket", &self.ticket)?
            .identifier("profile", &self.profile)?
            .number("ttl_days", self.ttl_days)?
            .flag("degraded", self.degraded)?;
        // a name may look like key material (a machine id); one with characters
        // no identifier has is still checked as text
        d = match d.clone().identifier("subject_cn", &self.subject_cn) {
            Ok(named) => named,
            Err(_) => d.text("subject_cn", &self.subject_cn)?,
        };
        d = digest(d, "csr_sha256", &self.csr_sha256)?;
        d = digest(d, "certificate_sha256", &self.certificate_sha256)?;
        if let Some(for_ca) = &self.for_ca {
            d = d.identifier("for_ca", for_ca)?;
        }
        Ok(d)
    }

    /// Read an entry back; `None` when it lacks a field.
    pub fn read(entry: &Value) -> Option<Self> {
        Some(Self {
            ticket: text(entry, "ticket")?,
            profile: text(entry, "profile")?,
            subject_cn: text(entry, "subject_cn")?,
            csr_sha256: text(entry, "csr_sha256")?,
            certificate_sha256: text(entry, "certificate_sha256")?,
            ttl_days: entry["detail"]["ttl_days"].as_u64()?,
            degraded: entry["detail"]["degraded"].as_bool()?,
            for_ca: text(entry, "for_ca"),
        })
    }
}
