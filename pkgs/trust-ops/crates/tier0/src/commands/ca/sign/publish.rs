// SPDX-License-Identifier: Apache-2.0
//! The certificate and its evidence, written and audited.

use std::path::PathBuf;

use trust_ops_core::audit::{Action, Outcome, Sha256Hex};
use trust_ops_core::roster::tier0::CaKind;

use super::super::common::create_file;
use super::{Loaded, Vetted};
use crate::ca::x509;
use crate::commands::entries::CaSigned;
use crate::commands::session::Session;

/// The files of one issuance, as written: what each is, where, its hash.
type Issued = Vec<(&'static str, PathBuf, Sha256Hex)>;

/// Write `issued/<ticket id>/`: the certificate, the ticket and the request it
/// answers, and the chain a consumer needs (the certificate, then its issuers).
/// A CA certificate is also installed as `ca/<for_ca>/ca.crt.pem`. Every file
/// is public.
fn write(loaded: &Loaded, vetted: &Vetted, der: &[u8]) -> Result<Issued, String> {
    let cert_pem = x509::pem("CERTIFICATE", der);
    let mut chain = cert_pem.clone();
    let root = vetted.root.as_ref().map(|(pem, _)| pem);
    for pem in std::iter::once(&loaded.cert.text).chain(root) {
        chain.push_str(pem);
        if !pem.ends_with('\n') {
            chain.push('\n');
        }
    }
    let mut written: Issued = Vec::new();
    for (role, name, text) in [
        ("certificate", "cert.crt.pem", cert_pem.as_str()),
        ("ticket", "ticket.json", loaded.ticket_input.text.as_str()),
        ("csr", "request.csr.pem", loaded.csr.text.as_str()),
        ("chain", "chain.pem", chain.as_str()),
    ] {
        let path = vetted.dir.join(name);
        create_file(&path, text.as_bytes(), 0o644)?;
        written.push((role, path, Sha256Hex::of(text.as_bytes())));
    }
    if let Some(path) = &vetted.install {
        create_file(path, cert_pem.as_bytes(), 0o644)?;
        written.push((
            "ca-certificate",
            path.clone(),
            Sha256Hex::of(cert_pem.as_bytes()),
        ));
    }
    Ok(written)
}

/// Write the certificate with its evidence and audit it. A certificate nobody
/// can find in the log is not kept.
pub(super) fn publish(
    session: &mut Session,
    signer: CaKind,
    loaded: &Loaded,
    vetted: &Vetted,
    der: &[u8],
) -> Result<(), String> {
    let label = signer.label();
    let certificate_sha256 = Sha256Hex::of(der);
    let profile = vetted.plan.spec.profile().name();
    let signed = CaSigned {
        ticket: loaded.ticket.id.clone(),
        profile: profile.to_owned(),
        subject_cn: loaded.ticket.subject_cn.clone(),
        csr_sha256: loaded.csr.sha256.as_str().to_owned(),
        certificate_sha256: certificate_sha256.as_str().to_owned(),
        ttl_days: u64::from(vetted.plan.ttl_days),
        degraded: session.degraded,
        for_ca: vetted.plan.for_ca.map(CaKind::label),
    }
    .detail(&label)
    .map_err(|e| e.to_string())?;

    let discard = || {
        let _ = std::fs::remove_dir_all(&vetted.dir);
        if let Some(path) = &vetted.install {
            let _ = std::fs::remove_file(path);
        }
    };
    let logged = write(loaded, vetted, der).and_then(|written| {
        for (role, path, digest) in &written {
            session.record_file(role, path, digest)?;
        }
        session.record(Action::CaSign, &label, Outcome::Ok, signed)
    });
    if let Err(e) = logged {
        discard();
        return Err(format!("{e} (the certificate was not kept)"));
    }

    println!(
        "{label}: signed {profile} certificate {} for {} (sha256 {})",
        loaded.ticket.id,
        loaded.ticket.subject_cn,
        certificate_sha256.as_str()
    );
    println!("certificate: {}", vetted.dir.join("cert.crt.pem").display());
    if let Some(path) = &vetted.install {
        println!("installed as the CA certificate: {}", path.display());
    }
    info!("audit log: {}", session.log_path.display());
    Ok(())
}
