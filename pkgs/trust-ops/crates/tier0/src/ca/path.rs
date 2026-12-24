// SPDX-License-Identifier: Apache-2.0
//! Path validation of a leaf certificate, by `rustls-webpki` (design 12.7).
//!
//! The other checks compare a certificate with its ticket and profile. This one
//! asks what a TLS peer asks: does it validate against its chain, within every
//! CA's name constraints and path length? Only a node's and an operator's
//! certificate can be asked: `rustls-webpki` validates no CA certificate.

use rustls_pki_types::{CertificateDer, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use super::x509::{Profile, parse_validity};

/// Validate `leaf`, signed by `signer`, up to `root`, as of the start of its
/// own validity: a tree is checked for what it was when it was made.
pub fn validate_leaf(
    leaf: &[u8],
    signer: &[u8],
    root: &[u8],
    profile: Profile,
) -> Result<(), String> {
    let refused = |e: &dyn std::fmt::Display| {
        format!("it does not validate against its chain (RFC 5280): {e}")
    };
    let usages: &[KeyUsage] = match profile {
        Profile::Node => &[KeyUsage::server_auth(), KeyUsage::client_auth()],
        Profile::Operator => &[KeyUsage::client_auth()],
        Profile::SubCa | Profile::BaoIntermediate => return Ok(()),
    };
    let (not_before, _) = parse_validity(leaf).map_err(|e| refused(&e))?;
    let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(not_before));
    let leaf = CertificateDer::from(leaf);
    let root = CertificateDer::from(root);
    let anchors = [anchor_from_trusted_cert(&root).map_err(|e| refused(&e))?];
    let intermediates = [CertificateDer::from(signer)];
    let intermediates: &[_] = if signer == root.as_ref() {
        &[]
    } else {
        &intermediates
    };
    let end_entity = EndEntityCert::try_from(&leaf).map_err(|e| refused(&e))?;
    for usage in usages {
        end_entity
            .verify_for_usage(
                &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
                &anchors,
                intermediates,
                at,
                usage,
                None,
                None,
            )
            .map_err(|e| refused(&e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
