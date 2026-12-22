// SPDX-License-Identifier: Apache-2.0
//! The two halves of signing an intermediate at Tier 0 (design 4.1): a ceremony,
//! not something a declaration can describe.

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

/// Give `mount` the certificate chain Tier 0 issued.
///
/// # Errors
/// If the text is not a chain, the mount has an issuer, or the write fails.
pub fn import_signed(api: &dyn Api, mount: &str, chain: &str) -> Result<(), BaoError> {
    if chain.matches("-----BEGIN CERTIFICATE-----").count() < 2 {
        return Err(BaoError::Ceremony(
            "expected the chain file of the issuance: the intermediate, then the root".into(),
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
        Some(&json!({"certificate": chain})),
    )?
    .map(drop)
    .ok_or_else(|| BaoError::Ceremony(format!("{mount} is not mounted")))
}
