// SPDX-License-Identifier: Apache-2.0
//! Shared fixtures of the `ca` functional tests: real `gpg` holder keys, a
//! Tier 0 document with matching custodians, a Tier 1 export, and the bench
//! that wires them to simulated cards.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

use serde_json::{Value, json};
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::Env;
use trust_ops_core::roster::cross::{EXPORT_VERSION, ExportedOperator, Tier1Export};
use trust_ops_core::shamir::Share;
use zeroize::Zeroizing;

pub const HOLDERS: usize = 5;

pub struct HolderKey {
    pub fingerprint: String,
    pub public: String,
    pub secret: String,
}

/// Run `gpg` in a throw-away home.
pub fn gpg(home: &Path, args: &[&str], stdin: &[u8]) -> Vec<u8> {
    let mut c = Command::new("gpg")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GNUPGHOME", home)
        .args(["--batch", "--no-tty", "--pinentry-mode", "loopback"])
        .args(["--passphrase", "pw", "--disable-dirmngr"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "gpg {}: {}",
        args.first().unwrap_or(&"?"),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

pub fn make_key(name: &str, subkey: &str) -> HolderKey {
    let dir = tempfile::tempdir().unwrap();
    let h = dir.path();
    let uid = format!("{name} <{name}@example.test>");
    let primary = if subkey == "rsa3072" {
        "rsa3072"
    } else {
        "ed25519"
    };
    gpg(
        h,
        &["--quick-generate-key", &uid, primary, "cert", "0"],
        b"",
    );
    let listing = gpg(h, &["--with-colons", "--list-keys"], b"");
    let fingerprint = String::from_utf8_lossy(&listing)
        .lines()
        .find(|l| l.starts_with("fpr:"))
        .and_then(|l| l.split(':').nth(9))
        .unwrap()
        .to_owned();
    gpg(
        h,
        &["--quick-add-key", &fingerprint, subkey, "encr", "0"],
        b"",
    );
    let public = gpg(h, &["--armor", "--export", &fingerprint], b"");
    let secret = gpg(h, &["--armor", "--export-secret-keys", &fingerprint], b"");
    let _ = Command::new("gpgconf")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GNUPGHOME", h)
        .args(["--kill", "gpg-agent"])
        .status();
    HolderKey {
        fingerprint,
        public: String::from_utf8(public).unwrap(),
        secret: String::from_utf8(secret).unwrap(),
    }
}

pub fn holder_keys() -> &'static Vec<HolderKey> {
    static KEYS: OnceLock<Vec<HolderKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        (1..=HOLDERS)
            .map(|i| {
                make_key(
                    &format!("t0-{i}"),
                    if i % 2 == 0 { "nistp384" } else { "cv25519" },
                )
            })
            .collect()
    })
}

/// Holders with no object named: the roster derives it from the CA.
pub fn holders() -> Value {
    (1..=HOLDERS)
        .map(|i| json!({"name": format!("t0-{i}")}))
        .collect()
}

/// The PIV object that holds a CA's share, as the roster derives it.
pub fn object_of(ca: &str) -> &'static str {
    match ca {
        "root" => "5f0100",
        "dev-transport" => "5f0111",
        "stage-transport" => "5f0112",
        "dev-admin" => "5f0121",
        other => panic!("no object for {other}"),
    }
}

/// The tag line a share object starts with, and the wrapped share after it.
pub fn split_tag(object: &[u8]) -> (String, &[u8]) {
    let end = object.iter().position(|&b| b == b'\n').expect("a tag line");
    let line = String::from_utf8(object[..end].to_vec()).expect("a text tag");
    assert!(line.starts_with("trust-ops share v1 "), "{line}");
    (line, &object[end + 1..])
}

pub fn custodians(keys: &[&HolderKey]) -> Value {
    keys.iter()
        .enumerate()
        .map(|(i, k)| {
            json!({
                "name": format!("t0-{}", i + 1), "fingerprint": k.fingerprint,
                "public_key_armor": k.public, "card_serial": format!("T0-{}", i + 1)
            })
        })
        .collect()
}

pub fn document(passphrase_layer: bool) -> Value {
    let keys: Vec<&HolderKey> = holder_keys().iter().collect();
    json!({
        "root_of_trust": "example",
        "custodians": custodians(&keys),
        "root": {"threshold": 3, "holders": holders(),
                 "card_policy": {"touch": "on", "min_pin_retries": 3}},
        "envs": {
            "dev": {
                "transport": {"threshold": 3, "passphrase_layer": passphrase_layer,
                              "holders": holders()},
                "admin": {"threshold": 3, "holders": holders()},
                "transport_names": {"dns_names": ["bao-1.example.test"],
                                    "ip_ranges": ["10.0.0.0/24"]}
            },
            "stage": {"transport": {"threshold": 3, "holders": holders()}}
        }
    })
}

pub fn export() -> Tier1Export {
    Tier1Export {
        version: EXPORT_VERSION,
        env: Env::Dev,
        site: "loc".into(),
        operators: (1..=3)
            .map(|i| ExportedOperator {
                name: format!("op{i}"),
                fingerprint: format!("{:040X}", 0x2000 + i),
                card_serial: format!("T1-{i}"),
            })
            .collect(),
    }
}

pub struct Bench {
    pub dir: tempfile::TempDir,
    pub manifest: PathBuf,
    pub export: PathBuf,
    pub pin: String,
    /// Whether commands carry the simulator's root hook (see `ROOT_HOOK`).
    pub hook: bool,
    /// Where `ca init` keeps wrapped shares: outside the ceremony directory.
    pub shares: tempfile::TempDir,
}

impl Bench {
    pub fn new() -> Self {
        Self::with(&document(false))
    }

    pub fn with(doc: &Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("tier0.json");
        let text = serde_json::to_string_pretty(doc).unwrap();
        fs::write(&manifest, &text).unwrap();
        fs::create_dir(dir.path().join("tier1")).unwrap();
        let export_path = dir.path().join("tier1").join("export.json");
        fs::write(&export_path, serde_json::to_string(&export()).unwrap()).unwrap();
        let b = Self {
            pin: Sha256Hex::of(text.as_bytes()).as_str().to_owned(),
            dir,
            manifest,
            export: export_path,
            hook: true,
            shares: tempfile::tempdir().unwrap(),
        };
        fs::create_dir(b.cards()).unwrap();
        for i in 1..=HOLDERS {
            let card = b.cards().join(format!("T0-{i}"));
            fs::create_dir(&card).unwrap();
            // What a real card keeps inside and asks for.
            fs::write(card.join("openpgp.key"), &holder_keys()[i - 1].secret).unwrap();
            fs::write(card.join("pin"), "pw\n").unwrap();
            // and what it reports without a PIN
            fs::write(card.join("touch"), "on\n").unwrap();
            fs::write(card.join("pinretry"), "3\n").unwrap();
        }
        b
    }

    pub fn cards(&self) -> PathBuf {
        self.dir.path().join("cards")
    }

    pub fn out(&self) -> PathBuf {
        self.dir.path().join("ca")
    }

    pub fn audit(&self) -> PathBuf {
        self.dir.path().join("audit")
    }

    /// `ca init <ca> --env <env>` with every input.
    pub fn init(&self, ca: &str, env: &str, extra: &[&str]) -> Output {
        self.init_command(ca, env, extra).output().unwrap()
    }

    /// The `ca init` command, not yet run, for a test that changes its
    /// environment.
    pub fn init_command(&self, ca: &str, env: &str, extra: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"));
        c.envs(self.hook.then_some((ROOT_HOOK, "1")))
            .args(["ca", "init", "--ca", ca])
            .args(env_arg(env))
            .arg("--ceremony-dir")
            .arg(self.dir.path())
            .args([
                "--manifest-sha256",
                &self.pin,
                "--degraded",
                "--actor",
                "ci",
                "--share-dir",
            ])
            .arg(self.shares.path())
            .arg("--cards")
            .arg(self.cards())
            .args(extra);
        c
    }
}

/// `--env <env>`, or nothing for an empty `env` (a root ceremony needs none).
fn env_arg(env: &str) -> Vec<&str> {
    if env.is_empty() {
        vec![]
    } else {
        vec!["--env", env]
    }
}

impl Bench {
    /// `ca sign` with every input; `extra` may repeat an option to override it.
    pub fn sign(&self, ca: &str, env: &str, t: &SignInputs, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"))
            .envs(self.hook.then_some((ROOT_HOOK, "1")))
            .args(["ca", "sign", "--ca", ca])
            .args(env_arg(env))
            .arg("--ceremony-dir")
            .arg(self.dir.path())
            .args([
                "--manifest-sha256",
                &self.pin,
                "--degraded",
                "--actor",
                "ci",
                "--record",
            ])
            .arg(&t.record)
            .arg("--ca-cert")
            .arg(&t.ca_cert)
            .arg("--csr")
            .arg(&t.csr)
            .arg("--ticket")
            .arg(&t.ticket)
            .arg("--cards")
            .arg(self.cards())
            .args(extra)
            .output()
            .unwrap()
    }

    /// `ca sign` with only the request and the ticket: the CA's record and
    /// certificate are found in the ceremony directory.
    pub fn sign_in_tree(&self, ca: &str, env: &str, csr: &Path, ticket: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"))
            .envs(self.hook.then_some((ROOT_HOOK, "1")))
            .args(["ca", "sign", "--ca", ca])
            .args(env_arg(env))
            .arg("--ceremony-dir")
            .arg(self.dir.path())
            .args([
                "--manifest-sha256",
                &self.pin,
                "--degraded",
                "--actor",
                "ci",
            ])
            .arg("--csr")
            .arg(csr)
            .arg("--ticket")
            .arg(ticket)
            .arg("--cards")
            .arg(self.cards())
            .output()
            .unwrap()
    }

    /// `verify` on the ceremony directory, with the pin.
    pub fn verify(&self, extra: &[&str]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"));
        c.args(["verify", "--ceremony-dir"]).arg(self.dir.path());
        if !extra.contains(&"--manifest-sha256") {
            c.args(["--manifest-sha256", &self.pin]);
        }
        c.args(extra).output().unwrap()
    }

    pub fn issued(&self) -> PathBuf {
        self.dir.path().join("issued")
    }

    /// `card list --serial <serial>` with the session inputs.
    pub fn card_list(&self, serial: &str, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"))
            .envs(self.hook.then_some((ROOT_HOOK, "1")))
            .args(["card", "list", "--env", "dev", "--ceremony-dir"])
            .arg(self.dir.path())
            .args([
                "--manifest-sha256",
                &self.pin,
                "--degraded",
                "--actor",
                "ci",
            ])
            .args(["--serial", serial])
            .arg("--cards")
            .arg(self.cards())
            .args(extra)
            .output()
            .unwrap()
    }
}

/// The files one `ca sign` run reads.
impl Bench {
    /// `card <sub> --serial <serial> --object <object>` with the session inputs.
    pub fn card(&self, sub: &str, serial: &str, object: &str, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"))
            .envs(self.hook.then_some((ROOT_HOOK, "1")))
            .args(["card", sub, "--env", "dev", "--ceremony-dir"])
            .arg(self.dir.path())
            .args([
                "--manifest-sha256",
                &self.pin,
                "--degraded",
                "--actor",
                "ci",
                "--serial",
                serial,
                "--object",
                object,
            ])
            .arg("--cards")
            .arg(self.cards())
            .args(extra)
            .output()
            .unwrap()
    }
}

pub struct SignInputs {
    pub record: PathBuf,
    pub ca_cert: PathBuf,
    pub csr: PathBuf,
    pub ticket: PathBuf,
}

pub fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

pub fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

pub fn only_log(dir: &Path) -> PathBuf {
    fs::read_dir(dir).unwrap().next().unwrap().unwrap().path()
}

/// The simulator build's test hook that lets the functional tests run the
/// root with `--degraded`. A run without it is gated as prod (see `Scope`).
pub const ROOT_HOOK: &str = "TRUST_OPS_SIMULATED_ROOT_OK";

/// What `ca init` must not have left behind.
pub fn assert_nothing_written(b: &Bench) {
    assert!(!b.out().exists(), "no output directory");
    for i in 1..=HOLDERS {
        let objs = b.cards().join(format!("T0-{i}")).join("objects");
        assert!(
            !objs.exists() || fs::read_dir(objs).unwrap().next().is_none(),
            "card T0-{i} untouched"
        );
    }
}

/// The share a card holds, decrypted with its holder's key.
pub fn decrypt_share(card_object: &Path, key: &HolderKey) -> Vec<u8> {
    let home = tempfile::tempdir().unwrap();
    gpg(home.path(), &["--import"], key.secret.as_bytes());
    let object = fs::read(card_object).unwrap();
    let out = gpg(home.path(), &["--decrypt"], split_tag(&object).1);
    let _ = Command::new("gpgconf")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GNUPGHOME", home.path())
        .args(["--kill", "gpg-agent"])
        .status();
    out
}

/// `TPS1 || set_id[16] || threshold || x || label_len || label || scalar[48]`.
pub fn parse_share(plain: &[u8]) -> ([u8; 16], String, Share) {
    assert_eq!(&plain[..4], b"TPS1");
    let mut set_id = [0u8; 16];
    set_id.copy_from_slice(&plain[4..20]);
    let (x, label_len) = (plain[21], usize::from(plain[22]));
    let label = String::from_utf8(plain[23..23 + label_len].to_vec()).unwrap();
    let y = Zeroizing::new(plain[23 + label_len..].to_vec());
    assert_eq!(y.len(), 48);
    (set_id, label, Share { x, y })
}

/// `ECPrivateKey` DER for a P-384 scalar.
pub fn ec_private_key(scalar: &[u8]) -> Vec<u8> {
    let mut body = vec![0x02, 0x01, 0x01, 0x04, 48];
    body.extend_from_slice(scalar);
    body.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    let mut der = vec![0x30, body.len() as u8];
    der.extend_from_slice(&body);
    der
}

pub fn pem_der(text: &str) -> Vec<u8> {
    use base64::Engine;
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

/// A PKCS#10 request for a fresh P-384 key, and that key's public point.
pub fn make_csr(cn: &str) -> (Vec<u8>, Vec<u8>) {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use der::Encode;
    use der::asn1::BitString;
    use std::str::FromStr;
    use x509_cert::name::Name;
    use x509_cert::request::{CertReq, CertReqInfo, Version};
    use x509_cert::spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};

    let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    let point = key.public_key().as_ref().to_vec();
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
            parameters: Some(
                der::Any::encode_from(&ObjectIdentifier::new_unwrap("1.3.132.0.34")).unwrap(),
            ),
        },
        subject_public_key: BitString::from_bytes(&point).unwrap(),
    };
    let info = CertReqInfo {
        version: Version::V1,
        subject: Name::from_str(&format!("CN={cn}")).unwrap(),
        public_key: spki,
        attributes: Default::default(),
    };
    let sig = key
        .sign(&SystemRandom::new(), &info.to_der().unwrap())
        .unwrap();
    let der = CertReq {
        info,
        algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
            parameters: None,
        },
        signature: BitString::from_bytes(sig.as_ref()).unwrap(),
    }
    .to_der()
    .unwrap();
    (der, point)
}

pub fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}
