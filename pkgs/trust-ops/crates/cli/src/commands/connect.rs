// SPDX-License-Identifier: Apache-2.0
//! Arguments and setup shared by every command that talks to OpenBao.
//!
//! A site's files live in one directory, laid out the same way every time, so
//! the daily commands need no paths:
//!
//! ```text
//! <site-dir>/roster.json   the roster (pinned by hash), see `lib.mkInventory`
//! <site-dir>/audit/        the audit file of every run is written here
//! ```
//!
//! Every option can also come from the environment (`TRUST_OPS_SITE_DIR`,
//! `TRUST_OPS_NODE`, `TRUST_OPS_ACTOR`, ...), so an operator sets it once per
//! shell and runs `trust-ops unseal submit` with nothing else.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use trust_ops_bao::client::{Client, Endpoint};
use trust_ops_bao::piv::{OnSign as PivNotice, PivIdentity};
use trust_ops_bao::tls::{ClientIdentity, FileIdentity};
use trust_ops_core::audit::{AuditLog, Detail, FileSink, Sha256Hex};
use trust_ops_core::roster::{self, Manifest};
use zeroize::Zeroizing;

/// The roster and where the site keeps its files.
#[derive(Args, Default)]
pub struct SiteArgs {
    /// The site directory: `roster.json` and `audit/`.
    #[arg(long, env = "TRUST_OPS_SITE_DIR", value_hint = clap::ValueHint::DirPath)]
    pub site_dir: Option<PathBuf>,
    /// The roster file (design 12.5), for a roster that is not in the site
    /// directory. Takes precedence over `--site-dir`.
    #[arg(long, env = "TRUST_OPS_MANIFEST", value_hint = clap::ValueHint::FilePath)]
    pub manifest: Option<PathBuf>,
    /// sha256 the operators pinned for the roster (compare it with the signed
    /// commit). Without it the run goes on and warns.
    #[arg(long, env = "TRUST_OPS_ROSTER_SHA256")]
    pub roster_sha256: Option<String>,
}

impl SiteArgs {
    /// The roster file: `--manifest`, else `<site-dir>/roster.json`.
    pub fn manifest_path(&self) -> Result<PathBuf, String> {
        match (&self.manifest, &self.site_dir) {
            (Some(m), _) => Ok(m.clone()),
            (None, Some(d)) => Ok(d.join(ROSTER_FILE)),
            (None, None) => Err("give --site-dir (or TRUST_OPS_SITE_DIR), or --manifest".into()),
        }
    }
}

/// The roster inside the site directory.
pub const ROSTER_FILE: &str = "roster.json";
/// The directory of audit files inside the site directory.
pub const AUDIT_DIR: &str = "audit";

/// Where to connect and who is connecting.
#[derive(Args)]
pub struct ConnectArgs {
    /// The roster and the site directory.
    #[command(flatten)]
    pub site: SiteArgs,
    /// Node name in the manifest to talk to.
    #[arg(long, env = "TRUST_OPS_NODE")]
    pub node: String,
    /// Serial of the operator's YubiKey. The mTLS identity is its PIV 9a key:
    /// the PIN is asked for at a prompt, and each connection needs a touch
    /// (design 12.9).
    #[arg(
        long,
        env = "TRUST_OPS_CARD_SERIAL",
        conflicts_with_all = ["client_cert", "client_key"]
    )]
    pub card_serial: Option<String>,
    /// mTLS client certificate (PEM). Software identity: development and tests
    /// only; production identities live on the card (`--card-serial`).
    #[arg(long, env = "TRUST_OPS_CLIENT_CERT", requires = "client_key")]
    pub client_cert: Option<PathBuf>,
    /// mTLS client private key (PEM).
    #[arg(long, env = "TRUST_OPS_CLIENT_KEY", requires = "client_cert")]
    pub client_key: Option<PathBuf>,
}

/// Arguments of the commands that write an audit log.
#[derive(Args)]
pub struct AuditArgs {
    /// Directory for the per-ceremony audit file (default: `<site-dir>/audit`).
    #[arg(long, env = "TRUST_OPS_AUDIT_DIR")]
    pub audit_dir: Option<PathBuf>,
    /// Name recorded as the actor.
    #[arg(long, env = "TRUST_OPS_ACTOR")]
    pub actor: String,
}

/// A loaded manifest with the text it came from.
pub struct Loaded {
    /// The parsed manifest.
    pub manifest: Manifest,
    /// Digest of the manifest text, recorded in the audit header.
    pub sha256: Sha256Hex,
}

/// Read the roster, check it against the pin and parse it. Without a pin the
/// digest is shown, so the operator can compare it with the signed commit.
pub fn load_manifest(site: &SiteArgs) -> Result<Loaded, String> {
    let path = site.manifest_path()?;
    load_roster(&path, site.roster_sha256.as_deref())
}

/// [`load_manifest`] for a known path.
pub fn load_roster(path: &Path, pin: Option<&str>) -> Result<Loaded, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    match pin {
        Some(pin) => {
            roster::verify_pin(text.as_bytes(), pin).map_err(|e| format!("roster pin: {e}"))?;
        }
        None => warn!(
            "roster not pinned: sha256 {} (compare it with the signed commit, or pass --roster-sha256)",
            Sha256Hex::of(text.as_bytes()).as_str()
        ),
    }
    let manifest = roster::parse(&text).map_err(|e| format!("manifest does not parse: {e}"))?;
    Ok(Loaded {
        manifest,
        sha256: Sha256Hex::of(text.as_bytes()),
    })
}

/// Which listener a node is reached on: the optional operator listener when the
/// manifest has one (it needs a client identity), the ordinary API listener
/// otherwise (design 12.9).
fn select_endpoint(
    node: &trust_ops_core::roster::Node,
    identity_given: bool,
) -> Result<&str, String> {
    if let Some(url) = node.operator_url.as_deref() {
        if !identity_given {
            return Err(format!(
                "node `{}` has an operator listener, which requires a client \
                 identity (--client-cert/--client-key)",
                node.name
            ));
        }
        return Ok(url);
    }
    node.api_url
        .as_deref()
        .ok_or_else(|| format!("node `{}` has no api_url or operator_url", node.name))
}

/// Build the client for the named node.
pub fn build_client(args: &ConnectArgs, manifest: &Manifest) -> Result<Client, String> {
    let node = manifest
        .nodes
        .iter()
        .find(|n| n.name == args.node)
        .ok_or_else(|| format!("node `{}` is not in the manifest", args.node))?;
    let identity_given = args.client_cert.is_some() || args.card_serial.is_some();
    select_endpoint(node, identity_given)?;
    let identity = load_identity(
        args.card_serial.as_deref(),
        args.client_cert.as_deref(),
        args.client_key.as_deref(),
        manifest,
    )?;
    client_for(node, identity, manifest)
}

/// The mTLS identity the arguments name, if any.
pub fn load_identity(
    card_serial: Option<&str>,
    cert: Option<&Path>,
    key: Option<&Path>,
    manifest: &Manifest,
) -> Result<Option<Arc<dyn ClientIdentity>>, String> {
    Ok(match (card_serial, cert, key) {
        (Some(serial), _, _) => Some(card_identity(serial, manifest)?),
        (None, Some(c), Some(k)) => Some(Arc::new(
            FileIdentity::load(c, k).map_err(|e| e.to_string())?,
        )),
        _ => None,
    })
}

/// A client for `node` of the manifest.
pub fn client_for(
    node: &trust_ops_core::roster::Node,
    identity: Option<Arc<dyn ClientIdentity>>,
    manifest: &Manifest,
) -> Result<Client, String> {
    let url = select_endpoint(node, identity.is_some())?;
    let ca = manifest
        .api_ca_pem
        .as_deref()
        .ok_or("the manifest has no api_ca_pem: refusing to connect without a pinned CA")?;
    let endpoint = Endpoint::from_url(url).map_err(|e| e.to_string())?;
    Client::new(endpoint, ca, identity).map_err(|e| e.to_string())
}

/// The identity of the operator's card: slot 9a. The PIN is read at a prompt
/// and kept in memory for this run only; the card asks for a touch on every
/// signature, so the operator is told when to give it.
fn card_identity(serial: &str, manifest: &Manifest) -> Result<Arc<dyn ClientIdentity>, String> {
    let (_, piv) = trust_ops_card::find_by_serial(serial).map_err(|e| e.to_string())?;
    let pin = rpassword::prompt_password(format!("PIV PIN of card {serial}: "))
        .map_err(|e| format!("cannot read the PIN: {e}"))?;
    let on_sign: PivNotice = Arc::new(move || info!("touch the card now to sign the handshake"));
    let id = PivIdentity::open(piv, Zeroizing::new(pin.into_bytes()), on_sign)
        .map_err(|e| e.to_string())?;
    let cert = id.leaf_sha256();
    match manifest.operators.iter().find(|o| {
        o.operator_cert_sha256
            .as_deref()
            .is_some_and(|p| p.replace(':', "").eq_ignore_ascii_case(&cert))
    }) {
        Some(o) => info!("card {serial}: certificate {cert} is operator {}", o.name),
        None => warn!("card {serial}: certificate {cert} is not pinned in the roster"),
    }
    Ok(Arc::new(id))
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Start the per-ceremony audit file `<site>-<unix>-<operation>.jsonl`.
pub fn start_audit(
    audit: &AuditArgs,
    site: &SiteArgs,
    loaded: &Loaded,
    client: &Client,
    operation: &str,
) -> Result<AuditLog, String> {
    start_audit_with(audit, site, loaded, client, operation, Ok)
}

/// [`start_audit`] with more fields in the header.
pub fn start_audit_with(
    audit: &AuditArgs,
    site: &SiteArgs,
    loaded: &Loaded,
    client: &Client,
    operation: &str,
    more: impl Fn(Detail) -> Result<Detail, trust_ops_core::audit::DetailError>,
) -> Result<AuditLog, String> {
    let audit_dir = match (&audit.audit_dir, &site.site_dir) {
        (Some(d), _) => d.clone(),
        (None, Some(s)) => s.join(AUDIT_DIR),
        (None, None) => {
            return Err("give --audit-dir, or --site-dir (audit goes to its audit/)".into());
        }
    };
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&audit_dir)
            .map_err(|e| format!("{}: {e}", audit_dir.display()))?;
    }
    // Millisecond resolution plus the process id: two ceremonies started in
    // the same second must not share a file (one file per ceremony).
    let ceremony_id = format!(
        "{}-{}-{}-{operation}",
        loaded.manifest.site,
        now_ms(),
        std::process::id()
    );
    let path = audit_dir.join(format!("{ceremony_id}.jsonl"));
    let sink = FileSink::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (kind, cert) = client
        .identity()
        .map_or(("none", String::new()), |i| (i.kind(), i.leaf_sha256()));
    let build = |d: Detail| -> Result<Detail, trust_ops_core::audit::DetailError> {
        let d = d
            .text("tool_version", env!("CARGO_PKG_VERSION"))?
            .text("site", &loaded.manifest.site)?
            .text("transport", "vpn-direct")?
            .text("node", &client.endpoint().host)?
            .text("identity_kind", kind)?
            .flag("degraded", false)?
            .sha256("roster_sha256", &loaded.sha256)?;
        if cert.is_empty() {
            Ok(d)
        } else {
            d.fingerprint("client_cert_sha256", &cert)
        }
    };
    let header = build(Detail::new())
        .and_then(more)
        .map_err(|e| e.to_string())?;
    let log = AuditLog::start(
        Box::new(sink),
        Box::new(now_ms),
        &audit.actor,
        &ceremony_id,
        header,
    )
    .map_err(|e| e.to_string())?;
    info!("audit log: {}", path.display());
    Ok(log)
}

#[cfg(test)]
mod tests {
    use super::select_endpoint;
    use trust_ops_core::roster::Node;

    fn node(api: Option<&str>, operator: Option<&str>) -> Node {
        Node {
            name: "node-01".into(),
            ip: "10.0.0.1".into(),
            api_url: api.map(Into::into),
            operator_url: operator.map(Into::into),
        }
    }

    #[test]
    fn baseline_uses_the_api_listener_without_an_identity() {
        let n = node(Some("https://a:8200"), None);
        assert_eq!(select_endpoint(&n, false), Ok("https://a:8200"));
        assert_eq!(select_endpoint(&n, true), Ok("https://a:8200"));
    }

    #[test]
    fn the_operator_listener_is_preferred_and_needs_an_identity() {
        let n = node(Some("https://a:8200"), Some("https://a:8210"));
        assert_eq!(select_endpoint(&n, true), Ok("https://a:8210"));
        match select_endpoint(&n, false) {
            Err(e) => assert!(e.contains("requires a client identity"), "{e}"),
            Ok(u) => panic!("connected to {u} without an identity"),
        }
    }

    #[test]
    fn a_node_with_no_url_is_refused() {
        match select_endpoint(&node(None, None), true) {
            Err(e) => assert!(e.contains("no api_url or operator_url"), "{e}"),
            Ok(u) => panic!("selected {u} from a node with no URL"),
        }
    }
}
