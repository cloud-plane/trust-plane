// SPDX-License-Identifier: Apache-2.0
//! The CA keys made inside OpenBao (design 4.1, 13.5): the two halves of
//! signing an intermediate at Tier 0, and the self-signed datastore CAs. A
//! ceremony, not something a declaration can describe.

use serde_json::{Value, json};

use super::{Api, list};
use crate::BaoError;

/// Whether `mount` has its signed intermediate.
///
/// # Errors
/// On a failed read.
pub fn has_issuer(api: &dyn Api, mount: &str) -> Result<bool, BaoError> {
    Ok(!list(api, &format!("{mount}/issuers"))?.is_empty())
}

/// Lifetime of a CA of [`generate_ca`]: the longest the mounts allow.
const CA_TTL: &str = "8760h";

/// Generate the self-signed CA of `mount` inside OpenBao and return its
/// certificate, for the site to pin (design 13.5).
///
/// # Errors
/// If the mount has an issuer, or the write fails.
pub fn generate_ca(api: &dyn Api, mount: &str, common_name: &str) -> Result<String, BaoError> {
    if has_issuer(api, mount)? {
        return Err(BaoError::Ceremony(format!("{mount} already has its CA")));
    }
    new_ca(api, mount, common_name)
}

/// Generate the CA that is to replace the one of `mount`, beside it: the old
/// one goes on signing until the declaration puts the new one first (design
/// 13.5).
///
/// # Errors
/// Unless the mount has exactly one issuer, or if the write fails.
pub fn next_ca(api: &dyn Api, mount: &str, common_name: &str) -> Result<String, BaoError> {
    match list(api, &format!("{mount}/issuers"))?.len() {
        1 => new_ca(api, mount, common_name),
        0 => Err(BaoError::Ceremony(format!("{mount} has no CA yet"))),
        _ => Err(BaoError::Ceremony(format!(
            "{mount} has more than one CA; retire one before making another"
        ))),
    }
}

/// One more self-signed CA in `mount`; OpenBao signs with it only if it is the
/// mount's first.
fn new_ca(api: &dyn Api, mount: &str, common_name: &str) -> Result<String, BaoError> {
    let body = json!({
        "common_name": common_name,
        "key_type": "ec",
        "key_bits": 384,
        "max_path_length": 0,
        "ttl": CA_TTL,
    });
    let path = format!("{mount}/root/generate/internal");
    api.call("POST", &path, Some(&body))?
        .and_then(|d| {
            d.get("certificate")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .ok_or_else(|| {
            BaoError::Ceremony(format!("{path} returned no certificate; is it mounted?"))
        })
}

/// The subject of an intermediate's request, as the Tier 0 tool expects it.
#[derive(Debug, Default)]
pub struct Subject<'a> {
    /// Common name.
    pub common_name: String,
    /// The root ceremony's `ca_names.organization`.
    pub organization: Option<&'a str>,
    /// The root ceremony's `ca_names.unit`.
    pub unit: Option<&'a str>,
    /// The root ceremony's `ca_names.country`.
    pub country: Option<&'a str>,
}

/// Generate the key of `mount`'s intermediate inside OpenBao and return its
/// request.
///
/// # Errors
/// If the mount has an issuer, or a key already waits for its certificate: a
/// second key would leave the request at Tier 0 without a use.
pub fn csr(api: &dyn Api, mount: &str, subject: &Subject<'_>) -> Result<String, BaoError> {
    if has_issuer(api, mount)? {
        return Err(BaoError::Ceremony(format!(
            "{mount} already has its intermediate"
        )));
    }
    if let Some(key) = list(api, &format!("{mount}/keys"))?.first() {
        return Err(BaoError::Ceremony(format!(
            "{mount} already has a key waiting for its certificate; use the request \
             made for it, or remove it: bao delete {mount}/key/{key}"
        )));
    }
    let mut body = json!({
        "common_name": subject.common_name,
        "key_type": "ec",
        "key_bits": 384,
    });
    for (key, value) in [
        ("organization", subject.organization),
        ("ou", subject.unit),
        ("country", subject.country),
    ] {
        if let Some(v) = value {
            body[key] = v.into();
        }
    }
    let path = format!("{mount}/intermediate/generate/internal");
    api.call("POST", &path, Some(&body))?
        .and_then(|d| d.get("csr").and_then(Value::as_str).map(ToOwned::to_owned))
        .ok_or_else(|| BaoError::Ceremony(format!("{path} returned no request; is it mounted?")))
}

/// Give `mount` the certificate Tier 0 issued, without the root's: the site's
/// SPIFFE trust bundle ends at the last certificate of this mount's chain
/// (design 13.2).
///
/// # Errors
/// If the text is not one certificate, the mount has an issuer, or the write
/// fails.
pub fn import_signed(api: &dyn Api, mount: &str, certificate: &str) -> Result<(), BaoError> {
    if certificate.matches("-----BEGIN CERTIFICATE-----").count() != 1 {
        return Err(BaoError::Ceremony(
            "expected the intermediate's certificate alone (cert.crt.pem), without the root".into(),
        ));
    }
    if has_issuer(api, mount)? {
        return Err(BaoError::Ceremony(format!(
            "{mount} already has its intermediate"
        )));
    }
    api.call(
        "POST",
        &format!("{mount}/intermediate/set-signed"),
        Some(&json!({"certificate": certificate})),
    )?
    .map(drop)
    .ok_or_else(|| BaoError::Ceremony(format!("{mount} is not mounted")))
}
