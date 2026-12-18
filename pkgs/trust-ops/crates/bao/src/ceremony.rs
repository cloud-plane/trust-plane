// SPDX-License-Identifier: Apache-2.0
//! Day-0 `init` ceremony driver (design 4.5, 12.2, 12.7).
//!
//! Shares are wrapped server-side to the roster's OpenPGP keys, so the tool
//! never holds a plaintext share or root token. It binds artifacts to the
//! roster by order, fails closed on count anomalies and plaintext-shaped
//! fields, writes the per-operator ciphertext artifacts plus a key-free
//! manifest, and records every step in the audit log. The enrolment decryption
//! check, in which each holder opens their own artifact, completes the binding
//! (the init response carries no fingerprint echo).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use trust_ops_core::armor::dearmor_public_key;
use trust_ops_core::audit::{Action, AuditLog, Detail, Outcome, Sha256Hex};

use crate::BaoError;
use crate::api::{InitRequest, InitResponse};
use crate::client::Client;

/// One recipient, in roster order.
#[derive(Debug, Clone)]
pub struct PlanOperator<'a> {
    /// Person name (becomes the artifact file name).
    pub name: &'a str,
    /// OpenPGP fingerprint, recorded in the audit log.
    pub fingerprint: &'a str,
    /// Armored OpenPGP encryption-subkey public key.
    pub public_key_armor: &'a str,
}

/// What to initialise.
#[derive(Debug, Clone)]
pub struct InitPlan<'a> {
    /// Recipients in roster order; one share each.
    pub operators: Vec<PlanOperator<'a>>,
    /// Unseal threshold.
    pub threshold: u8,
    /// Index of the operator whose key wraps the root token.
    pub root_token_recipient: usize,
}

/// A written artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRecord {
    /// File name (`<operator>.pgp` or `root-token.pgp`).
    pub file: String,
    /// Where it was written.
    pub path: PathBuf,
    /// sha256 of the ciphertext.
    pub sha256: String,
}

/// Result of a successful init.
#[derive(Debug)]
pub struct InitOutcome {
    /// One artifact per operator, roster order.
    pub shares: Vec<ArtifactRecord>,
    /// The wrapped root token.
    pub root_token: ArtifactRecord,
    /// The key-free manifest.
    pub manifest: PathBuf,
}

fn ceremony_err(msg: impl Into<String>) -> BaoError {
    BaoError::Ceremony(msg.into())
}

/// Stems that name non-share artifacts in the output directory.
const RESERVED_STEMS: [&str; 3] = ["root-token", "MANIFEST", "INIT-RESPONSE"];

fn safe_file_stem(name: &str) -> Result<&str, BaoError> {
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.starts_with('.')
    {
        Ok(name)
    } else {
        Err(ceremony_err(format!(
            "operator name `{name}` is not usable as a file name"
        )))
    }
}

/// First-byte check for an OpenPGP public-key-encrypted session key packet
/// (tag 1), in either packet format.
fn looks_like_pkesk(bytes: &[u8]) -> bool {
    bytes.len() >= 100 && matches!(bytes[0], 0xc1 | 0x84 | 0x85 | 0x86)
}

fn create_private(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Run the wrapped init.
///
/// All output files are created before the server is touched, so a full disk or
/// a bad directory is discovered while init is still possible: the artifacts are
/// the only copy of the shares.
///
/// # Errors
/// On an invalid plan, an already-initialised node, any anomaly in the response,
/// or a write failure.
pub fn init(
    client: &Client,
    plan: &InitPlan<'_>,
    out_dir: &Path,
    audit: &mut AuditLog,
    actor: &str,
) -> Result<InitOutcome, BaoError> {
    let n = plan.operators.len();
    if !(2..=255).contains(&n) || usize::from(plan.threshold) < 2 || usize::from(plan.threshold) > n
    {
        return Err(ceremony_err(format!(
            "need 2 <= threshold <= shares <= 255 (threshold {}, shares {n})",
            plan.threshold
        )));
    }
    if plan.root_token_recipient >= n {
        return Err(ceremony_err("root token recipient is not in the roster"));
    }
    let target = client.endpoint().host.clone();

    let mut keys = Vec::with_capacity(n);
    let mut files = Vec::with_capacity(n);
    for op in &plan.operators {
        let stem = safe_file_stem(op.name)?;
        if RESERVED_STEMS.contains(&stem) {
            return Err(ceremony_err(format!(
                "operator name `{stem}` collides with a reserved artifact name"
            )));
        }
        if files.contains(&format!("{stem}.pgp")) {
            return Err(ceremony_err(format!("duplicate operator name `{stem}`")));
        }
        files.push(format!("{stem}.pgp"));
        let bin = dearmor_public_key(op.public_key_armor)
            .map_err(|e| ceremony_err(format!("{}: public key: {e}", op.name)))?;
        keys.push(STANDARD.encode(bin));
    }

    let status = client.seal_status()?;
    if status.initialized {
        return Err(ceremony_err("the node is already initialised"));
    }

    // Create every output file first (create_new: never overwrite). Until the
    // server is contacted a failure removes what this run created, so a rerun
    // is not blocked by empty files.
    std::fs::create_dir_all(out_dir)?;
    let mut handles = Vec::with_capacity(n + 2);
    let mut created: Vec<PathBuf> = Vec::new();
    let mut names: Vec<String> = files.clone();
    names.push("root-token.pgp".to_owned());
    names.push("MANIFEST.sha256".to_owned());
    for name in &names {
        let path = out_dir.join(name);
        match create_private(&path) {
            Ok(f) => {
                created.push(path);
                handles.push(f);
            }
            Err(e) => {
                remove_all(&created);
                return Err(ceremony_err(format!("{}: {e}", path.display())));
            }
        }
    }

    if let Err(e) = audit.append(
        actor,
        Action::Init,
        &target,
        Outcome::Started,
        None,
        Some(
            Detail::new()
                .number("share_count", n as u64)
                .and_then(|d| d.number("threshold", u64::from(plan.threshold)))
                .map_err(|e| ceremony_err(e.to_string()))?,
        ),
    ) {
        remove_all(&created);
        return Err(e.into());
    }

    let request = InitRequest {
        secret_shares: u8::try_from(n).map_err(|_| ceremony_err("too many shares"))?,
        secret_threshold: plan.threshold,
        root_token_pgp_key: Some(keys[plan.root_token_recipient].clone()),
        pgp_keys: keys,
    };
    let raw = match client.init_raw(&request) {
        Ok(r) => r,
        Err(e) => {
            // A transport error or timeout after the request was sent may mean
            // the node initialised and the response was lost; say so.
            let sent_unknown = !matches!(
                e,
                BaoError::Status { status, .. } if (400..500).contains(&status)
            );
            record_failure(audit, actor, &target, &e.to_string());
            if sent_unknown {
                return Err(ceremony_err(format!(
                    "{e}; the node may have initialised with the response lost: check \
                     seal-status and re-initialise the node from scratch if it did"
                )));
            }
            // A 4xx refusal: nothing was generated.
            remove_all(&created);
            return Err(e);
        }
    };

    // From here the shares exist only in `raw`. Anything unreadable or
    // miscounted preserves the raw body in a restricted file first: never index
    // handles by an untrusted count.
    let parsed = parse_init(&raw, n);
    let (response, decoded, token_bytes) = match parsed {
        Ok(p) => p,
        Err(e) => {
            let saved = save_raw(out_dir, &raw);
            record_failure(audit, actor, &target, &e.to_string());
            return Err(ceremony_err(format!(
                "{e}; the raw response was {saved}; the node must be re-initialised from scratch"
            )));
        }
    };

    let mut shares = Vec::with_capacity(n);
    let mut manifest = String::new();
    let mut handles = handles.into_iter();
    for (i, bytes) in decoded.iter().enumerate() {
        let mut f = handles
            .next()
            .ok_or_else(|| ceremony_err("internal: handles"))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        let sha = Sha256Hex::of(bytes);
        manifest.push_str(&format!("{}  {}\n", sha.as_str(), files[i]));
        shares.push(ArtifactRecord {
            file: files[i].clone(),
            path: out_dir.join(&files[i]),
            sha256: sha.as_str().to_owned(),
        });
    }
    let mut f = handles
        .next()
        .ok_or_else(|| ceremony_err("internal: handles"))?;
    f.write_all(&token_bytes)?;
    f.sync_all()?;
    let token_sha = Sha256Hex::of(&token_bytes);
    manifest.push_str(&format!("{}  root-token.pgp\n", token_sha.as_str()));
    let root_token = ArtifactRecord {
        file: "root-token.pgp".to_owned(),
        path: out_dir.join("root-token.pgp"),
        sha256: token_sha.as_str().to_owned(),
    };
    let mut f = handles
        .next()
        .ok_or_else(|| ceremony_err("internal: handles"))?;
    f.write_all(manifest.as_bytes())?;
    f.sync_all()?;

    // Fail-closed checks on the response (design 12.2, 12.7).
    let verdict = check_response(plan, &response.keys, &decoded, &token_bytes);
    if let Err(e) = verdict {
        record_failure(audit, actor, &target, &e.to_string());
        return Err(ceremony_err(format!(
            "{e}; the written artifacts are suspect and the node must be re-initialised from scratch"
        )));
    }

    for (op, rec) in plan.operators.iter().zip(&shares) {
        let sha = Sha256Hex::from_hex(&rec.sha256)
            .ok_or_else(|| ceremony_err("internal: artifact digest"))?;
        let detail = Detail::new()
            .fingerprint("recipient_fingerprint", op.fingerprint)
            .and_then(|d| d.sha256("artifact_sha256", &sha))
            .and_then(|d| d.text("file", &rec.file))
            .map_err(|e| ceremony_err(e.to_string()))?;
        audit.append(
            actor,
            Action::Init,
            op.name,
            Outcome::Ok,
            Some("share wrapped"),
            Some(detail),
        )?;
    }
    audit.append(
        actor,
        Action::Init,
        &target,
        Outcome::Ok,
        None,
        Some(
            Detail::new()
                .number("share_count", n as u64)
                .map_err(|e| ceremony_err(e.to_string()))?,
        ),
    )?;
    Ok(InitOutcome {
        shares,
        root_token,
        manifest: out_dir.join("MANIFEST.sha256"),
    })
}

fn remove_all(paths: &[PathBuf]) {
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}

/// Decode the init response and check its shape before anything is written.
/// A decoded init response: the parsed body, each share and the root token.
type ParsedInit = (InitResponse, Vec<Vec<u8>>, Vec<u8>);

fn parse_init(raw: &[u8], n: usize) -> Result<ParsedInit, BaoError> {
    let response: InitResponse = serde_json::from_slice(raw)?;
    if response.keys_base64.len() != n || response.keys.len() != n {
        return Err(ceremony_err(format!(
            "expected {n} wrapped shares, the response carried {} (hex) and {} (base64)",
            response.keys.len(),
            response.keys_base64.len()
        )));
    }
    let decoded = response
        .keys_base64
        .iter()
        .map(|k| {
            STANDARD
                .decode(k)
                .map_err(|_| ceremony_err("a wrapped share is not valid base64"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let token = STANDARD
        .decode(&response.root_token)
        .map_err(|_| ceremony_err("the wrapped root token is not valid base64"))?;
    Ok((response, decoded, token))
}

/// Best-effort write of an unreadable response to `INIT-RESPONSE.raw`.
fn save_raw(out_dir: &Path, raw: &[u8]) -> String {
    let path = out_dir.join("INIT-RESPONSE.raw");
    match create_private(&path).and_then(|mut f| {
        f.write_all(raw)?;
        f.sync_all()
    }) {
        Ok(()) => format!(
            "saved to {} (mode 0600; delete it after re-initialising)",
            path.display()
        ),
        Err(e) => format!("not saved ({}: {e})", path.display()),
    }
}

fn record_failure(audit: &mut AuditLog, actor: &str, target: &str, message: &str) {
    let detail = Detail::new().text("error", &message.chars().take(200).collect::<String>());
    let _ = audit.append(
        actor,
        Action::Init,
        target,
        Outcome::Failed,
        None,
        detail.ok(),
    );
}

fn check_response(
    plan: &InitPlan<'_>,
    keys_hex: &[String],
    decoded: &[Vec<u8>],
    token: &[u8],
) -> Result<(), BaoError> {
    let n = plan.operators.len();
    if decoded.len() != n || keys_hex.len() != n {
        return Err(ceremony_err(format!(
            "expected {n} wrapped shares, the response carried {}",
            decoded.len()
        )));
    }
    for (i, bytes) in decoded.iter().enumerate() {
        if !looks_like_pkesk(bytes) {
            return Err(ceremony_err(format!(
                "share {i} is not PGP ciphertext (plaintext-shaped field)"
            )));
        }
        if hex::encode(bytes) != keys_hex[i] {
            return Err(ceremony_err(format!(
                "share {i}: the hex and base64 forms differ"
            )));
        }
    }
    if !looks_like_pkesk(token) {
        return Err(ceremony_err(
            "the root token is not PGP ciphertext (plaintext-shaped field)",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(n: usize) -> InitPlan<'static> {
        InitPlan {
            operators: (0..n)
                .map(|_| PlanOperator {
                    name: "x",
                    fingerprint: "AB",
                    public_key_armor: "",
                })
                .collect(),
            threshold: 2,
            root_token_recipient: 0,
        }
    }

    fn blob(first: u8) -> Vec<u8> {
        let mut v = vec![first];
        v.extend(std::iter::repeat_n(7u8, 200));
        v
    }

    #[test]
    fn response_checks_fail_closed() {
        let good: Vec<Vec<u8>> = vec![blob(0xc1), blob(0xc1), blob(0xc1)];
        let hexes: Vec<String> = good.iter().map(hex::encode).collect();
        assert!(check_response(&plan(3), &hexes, &good, &blob(0xc1)).is_ok());

        // wrong count
        assert!(check_response(&plan(4), &hexes, &good, &blob(0xc1)).is_err());
        // a plaintext-shaped share (33 raw bytes)
        let mut bad = good.clone();
        bad[1] = vec![0x42; 33];
        let bad_hex: Vec<String> = bad.iter().map(hex::encode).collect();
        assert!(check_response(&plan(3), &bad_hex, &bad, &blob(0xc1)).is_err());
        // hex and base64 forms disagree
        let mut other = hexes.clone();
        other[0] = hex::encode(blob(0x84));
        assert!(check_response(&plan(3), &other, &good, &blob(0xc1)).is_err());
        // plaintext root token
        assert!(check_response(&plan(3), &hexes, &good, b"hvs.CAESIJ").is_err());
    }

    #[test]
    fn parse_init_rejects_miscounts_and_bad_base64() {
        let b64 = |b: &[u8]| STANDARD.encode(b);
        let ok = |k: usize| {
            let shares: Vec<Vec<u8>> = (0..k).map(|_| blob(0xc1)).collect();
            serde_json::json!({
                "keys": shares.iter().map(hex::encode).collect::<Vec<_>>(),
                "keys_base64": shares.iter().map(|s| b64(s)).collect::<Vec<_>>(),
                "root_token": b64(&blob(0xc1)),
            })
            .to_string()
        };
        assert!(parse_init(ok(3).as_bytes(), 3).is_ok());
        assert!(parse_init(ok(4).as_bytes(), 3).is_err()); // more than requested
        assert!(parse_init(ok(2).as_bytes(), 3).is_err()); // fewer
        assert!(parse_init(b"not json", 3).is_err());
        let bad = ok(3).replace("keys_base64\":[\"", "keys_base64\":[\"!!");
        assert!(parse_init(bad.as_bytes(), 3).is_err());
    }

    #[test]
    fn reserved_names_are_known() {
        assert!(RESERVED_STEMS.contains(&"root-token"));
        assert!(RESERVED_STEMS.contains(&"MANIFEST"));
    }

    #[test]
    fn file_stems_are_restricted() {
        assert!(safe_file_stem("alice").is_ok());
        assert!(safe_file_stem("a.b-c_d").is_ok());
        assert!(safe_file_stem("../x").is_err());
        assert!(safe_file_stem(".hidden").is_err());
        assert!(safe_file_stem("").is_err());
        assert!(safe_file_stem("a/b").is_err());
    }
}
