// SPDX-License-Identifier: Apache-2.0
//! Typed OpenBao API calls used by the ceremonies (design 12.7).

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use trust_ops_core::secret::Secret;
use zeroize::Zeroizing;

use crate::BaoError;
use crate::client::Client;
use crate::http::Response;

/// `sys/seal-status`, the fields the tool uses.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SealStatus {
    /// Whether the node is initialised.
    #[serde(default)]
    pub initialized: bool,
    /// Whether the node is sealed.
    #[serde(default)]
    pub sealed: bool,
    /// Threshold `t`.
    #[serde(default, rename = "t")]
    pub threshold: u64,
    /// Share count `n`.
    #[serde(default, rename = "n")]
    pub shares: u64,
    /// Shares submitted so far.
    #[serde(default)]
    pub progress: u64,
    /// OpenBao's version.
    #[serde(default)]
    pub version: String,
}

/// `sys/leader`, the fields the tool uses.
#[derive(Debug, Clone, Deserialize)]
pub struct Leader {
    /// Whether the node asked is the active one.
    #[serde(default)]
    pub is_self: bool,
    /// Address of the active node; empty when there is none.
    #[serde(default)]
    pub leader_address: String,
}

/// `sys/init` request (PGP-wrapped output).
#[derive(Debug, Serialize)]
pub struct InitRequest {
    /// Number of shares.
    pub secret_shares: u8,
    /// Threshold.
    pub secret_threshold: u8,
    /// Base64 of each recipient's binary public key, in roster order.
    pub pgp_keys: Vec<String>,
    /// Base64 of the recipient key that wraps the root token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_token_pgp_key: Option<String>,
}

/// `sys/init` response. Every value is PGP ciphertext when wrapping was
/// requested; the ceremony driver checks that before using it.
#[derive(Debug, Deserialize)]
pub struct InitResponse {
    /// Hex of each wrapped share.
    #[serde(default)]
    pub keys: Vec<String>,
    /// Base64 of each wrapped share.
    #[serde(default)]
    pub keys_base64: Vec<String>,
    /// Wrapped root token (base64).
    #[serde(default)]
    pub root_token: String,
}

pub(crate) fn api_error(resp: &Response) -> BaoError {
    #[derive(Deserialize)]
    struct Errors {
        #[serde(default)]
        errors: Vec<String>,
    }
    let message = serde_json::from_slice::<Errors>(&resp.body)
        .map(|e| e.errors.join("; "))
        .ok()
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "no error text".to_owned());
    BaoError::Status {
        status: resp.status,
        message,
    }
}

impl Client {
    fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<T, BaoError> {
        let resp = self.request(method, path, body)?;
        if resp.status != 200 {
            return Err(api_error(&resp));
        }
        Ok(serde_json::from_slice(&resp.body)?)
    }

    /// `GET /v1/sys/seal-status` (unauthenticated).
    ///
    /// # Errors
    /// On transport, status or JSON errors.
    pub fn seal_status(&self) -> Result<SealStatus, BaoError> {
        self.call("GET", "/v1/sys/seal-status", None)
    }

    /// `GET /v1/sys/leader` (unauthenticated, unsealed nodes only).
    ///
    /// # Errors
    /// On transport, status or JSON errors.
    pub fn leader(&self) -> Result<Leader, BaoError> {
        self.call("GET", "/v1/sys/leader", None)
    }

    /// `PUT /v1/sys/init`.
    ///
    /// # Errors
    /// On transport, status or JSON errors.
    pub fn init(&self, req: &InitRequest) -> Result<InitResponse, BaoError> {
        Ok(serde_json::from_slice(&self.init_raw(req)?)?)
    }

    /// `PUT /v1/sys/init`, returning the raw response body so a caller can
    /// preserve it when it cannot be understood: it may be the only copy of
    /// the wrapped shares. Uses the long init timeout.
    ///
    /// # Errors
    /// On transport or status errors.
    pub fn init_raw(&self, req: &InitRequest) -> Result<Vec<u8>, BaoError> {
        let body = serde_json::to_vec(req)?;
        let resp = self.request_with_timeout(
            "PUT",
            "/v1/sys/init",
            Some(&body),
            crate::client::INIT_TIMEOUT,
        )?;
        if resp.status != 200 {
            return Err(api_error(&resp));
        }
        Ok(resp.body)
    }

    /// `PUT /v1/sys/unseal` with one share (hex or base64 plaintext form).
    ///
    /// # Errors
    /// On a share of the wrong shape, or transport, status or JSON errors.
    pub fn unseal(&self, share: &Secret) -> Result<SealStatus, BaoError> {
        let text = std::str::from_utf8(share.expose())
            .map_err(|_| BaoError::Ceremony("share is not text".into()))?
            .trim();
        validate_share_shape(text)?;
        let body: Zeroizing<String> = Zeroizing::new(format!("{{\"key\":\"{text}\"}}"));
        self.call("PUT", "/v1/sys/unseal", Some(body.as_bytes()))
    }
}

/// A decrypted share on OpenBao 2.7.x is 66 hex characters (design 12.7); the
/// base64 form of the same 33 bytes is also accepted. Anything else is not a
/// share, and is refused before it can leave the process.
///
/// # Errors
/// If the text is neither shape.
pub fn validate_share_shape(text: &str) -> Result<(), BaoError> {
    let hex = text.len() == 66 && text.bytes().all(|b| b.is_ascii_hexdigit());
    let b64 = text.len() == 44
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if hex || b64 {
        Ok(())
    } else {
        Err(BaoError::Ceremony(
            "input is not a plaintext unseal share (expected 66 hex characters)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_shapes() {
        assert!(validate_share_shape(&"ab".repeat(33)).is_ok());
        assert!(validate_share_shape(&format!("{}=", "A".repeat(43))).is_ok());
        // ciphertext artifacts and junk are refused
        assert!(validate_share_shape(&"c1".repeat(213)).is_err());
        assert!(validate_share_shape("hunter2").is_err());
        assert!(validate_share_shape("").is_err());
    }
}
