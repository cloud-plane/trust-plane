// SPDX-License-Identifier: Apache-2.0
//! TLS client configuration: pinned CA, TLS 1.3 only, mTLS identity (design
//! 12.9). No system trust store and no trust-on-first-use.

use std::fmt::Debug;
use std::path::Path;
use std::sync::Arc;

use rustls::client::ResolvesClientCert;
use rustls::crypto::aws_lc_rs as provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::BaoError;

/// An mTLS client identity.
///
/// The software implementation reads a key file (development and tests). The
/// production implementation signs the handshake with the PIV applet of the
/// operator's card over PC/SC (design 12.9) and implements the same trait.
pub trait ClientIdentity: Send + Sync + Debug {
    /// Certificate chain and signing key for the handshake.
    fn certified_key(&self) -> Arc<CertifiedKey>;
    /// sha256 of the leaf certificate (hex): the identity recorded in audit logs.
    fn leaf_sha256(&self) -> String;
    /// `software_file` or `piv`, recorded in the audit header.
    fn kind(&self) -> &'static str;
}

/// Key and certificate read from PEM files. For development and tests only:
/// production identities live on the card.
#[derive(Debug)]
pub struct FileIdentity {
    key: Arc<CertifiedKey>,
    leaf_sha256: String,
}

impl FileIdentity {
    /// Load a certificate chain and a private key.
    ///
    /// # Errors
    /// If a file is unreadable or holds no usable certificate or key.
    pub fn load(cert_pem: &Path, key_pem: &Path) -> Result<Self, BaoError> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem)
            .map_err(|e| BaoError::Tls(format!("{}: {e}", cert_pem.display())))?
            .collect::<Result<_, _>>()
            .map_err(|e| BaoError::Tls(format!("{}: {e}", cert_pem.display())))?;
        let leaf = chain
            .first()
            .ok_or_else(|| BaoError::Tls("client certificate file holds no certificate".into()))?;
        let leaf_sha256 = hex::encode(Sha256::digest(leaf.as_ref()));
        let der = PrivateKeyDer::from_pem_file(key_pem)
            .map_err(|e| BaoError::Tls(format!("{}: {e}", key_pem.display())))?;
        let signing = provider::default_provider()
            .key_provider
            .load_private_key(der)
            .map_err(|e| BaoError::Tls(format!("client key: {e}")))?;
        Ok(Self {
            key: Arc::new(CertifiedKey::new(chain, signing)),
            leaf_sha256,
        })
    }
}

impl ClientIdentity for FileIdentity {
    fn certified_key(&self) -> Arc<CertifiedKey> {
        self.key.clone()
    }

    fn leaf_sha256(&self) -> String {
        self.leaf_sha256.clone()
    }

    fn kind(&self) -> &'static str {
        "software_file"
    }
}

#[derive(Debug)]
struct Resolver(Arc<CertifiedKey>);

impl ResolvesClientCert for Resolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Build a TLS 1.3 client configuration pinned to `ca_pem`.
///
/// # Errors
/// If the CA PEM holds no certificate or rustls rejects the configuration.
pub fn client_config(
    ca_pem: &str,
    identity: Option<&Arc<dyn ClientIdentity>>,
) -> Result<Arc<ClientConfig>, BaoError> {
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        let cert = cert.map_err(|e| BaoError::Tls(format!("CA PEM: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| BaoError::Tls(format!("CA certificate: {e}")))?;
        added += 1;
    }
    if added == 0 {
        return Err(BaoError::Tls("CA PEM holds no certificate".into()));
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| BaoError::Tls(e.to_string()))?
        .with_root_certificates(roots);
    let config = match identity {
        Some(id) => builder.with_client_cert_resolver(Arc::new(Resolver(id.certified_key()))),
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}
