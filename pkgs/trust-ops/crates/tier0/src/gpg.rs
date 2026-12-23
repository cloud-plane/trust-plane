// SPDX-License-Identifier: Apache-2.0
//! The `gpg` boundary (design 4.1, 12.7).
//!
//! Shares are wrapped to the holders' OpenPGP keys by GnuPG, run as a
//! subprocess: the most scrutinised OpenPGP implementation, and the ceremony
//! ISO carries it anyway. The boundary is strict: a cleared environment, a
//! fresh `GNUPGHOME` (0700, removed on every exit path), no dirmngr and no key
//! lookup, the plaintext on stdin and the ciphertext on stdout, and the holder
//! key pinned by fingerprint and restricted to Curve25519 or P-384.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use tempfile::TempDir;
use trust_ops_core::secret::Secret;
use zeroize::Zeroizing;

/// The most plaintext a decryption may produce. A share is under 200 bytes;
/// the buffer is allocated once, so no copy is left behind by growing it.
const MAX_PLAINTEXT: usize = 64 * 1024;

/// Errors from the `gpg` boundary.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GpgError {
    /// Could not run `gpg` or prepare its home.
    #[error("cannot run gpg: {0}")]
    Spawn(String),
    /// `gpg` exited non-zero.
    #[error("gpg failed: {0}")]
    Failed(String),
    /// The holder key does not meet the policy.
    #[error("holder key refused: {0}")]
    Key(String),
}

/// The error for a `gpg` that exited non-zero.
fn failed(stderr: &[u8]) -> GpgError {
    GpgError::Failed(String::from_utf8_lossy(stderr).trim().to_owned())
}

/// A `gpg` executable.
#[derive(Debug, Clone)]
pub struct Gpg {
    /// The `gpg` executable.
    path: PathBuf,
}

/// A bare program name is looked up on the caller's `PATH` now, because the
/// child runs with a cleared environment and would otherwise search a default
/// path instead of the one the package pins.
fn resolve_program(path: PathBuf, search: Option<std::ffi::OsString>) -> PathBuf {
    if path.components().count() != 1 {
        return path;
    }
    let Some(paths) = search else {
        return path;
    };
    std::env::split_paths(&paths)
        .map(|dir| dir.join(&path))
        .find(|candidate| candidate.is_file())
        .unwrap_or(path)
}

/// The facts about a holder key that the policy needs.
#[derive(Debug, PartialEq, Eq)]
struct KeyFacts {
    /// Fingerprint of the primary key.
    primary_fpr: String,
    /// Fingerprint of the one encryption subkey.
    encryption_subkey_fpr: String,
}

impl Gpg {
    /// The `gpg` the ceremony uses. The Nix package compiles its absolute
    /// store path in (`TRUST_OPS_GPG`), so `PATH` cannot substitute another
    /// program; a build without it looks `gpg` up on `PATH`.
    #[must_use]
    pub fn system() -> Self {
        Self::new(option_env!("TRUST_OPS_GPG").unwrap_or("gpg"))
    }

    /// Use the `gpg` at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: resolve_program(path.into(), std::env::var_os("PATH")),
        }
    }

    /// A fresh `GNUPGHOME`. Its agent has no `scdaemon`: wrapping never uses a
    /// card, so it should not depend on one being inserted. [`decrypt_on_card`](Self::decrypt_on_card) replaces
    /// this file.
    fn home() -> Result<TempDir, GpgError> {
        let home = tempfile::Builder::new()
            .prefix("tp-gpg")
            .tempdir()
            .map_err(|e| GpgError::Spawn(e.to_string()))?;
        write_private(&home.path().join("gpg-agent.conf"), b"disable-scdaemon\n")?;
        Ok(home)
    }

    /// A `gpg` command for the throwaway `home`: a cleared environment, no `dirmngr`,
    /// no key lookup or retrieval, and no trust prompts (the key is pinned by
    /// fingerprint instead).
    fn command(&self, home: &Path) -> Command {
        let mut c = Command::new(&self.path);
        c.env_clear()
            .env("GNUPGHOME", home)
            .env("LC_ALL", "C")
            .args([
                "--batch",
                "--no-tty",
                "--disable-dirmngr",
                "--no-auto-key-locate",
                "--no-auto-key-retrieve",
                "--no-emit-version",
                "--no-comments",
                "--no-default-recipient",
                "--no-encrypt-to",
                "--trust-model",
                "always",
            ]);
        c
    }

    /// Start `gpg` with `args`, hand it `stdin` and close the pipe.
    fn start(&self, home: &Path, args: &[&str], stdin: &[u8]) -> Result<Child, GpgError> {
        let mut child = self
            .command(home)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| GpgError::Spawn(format!("{}: {e}", self.path.display())))?;
        let mut pipe = child
            .stdin
            .take()
            .ok_or_else(|| GpgError::Spawn("no stdin".into()))?;
        // gpg that exits early (bad key, no agent) closes the pipe; its stderr
        // says why, so a broken pipe is not the error to report
        match pipe.write_all(stdin) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => return Err(GpgError::Spawn(e.to_string())),
        }
        drop(pipe);
        Ok(child)
    }

    /// Run `gpg` with `args` and `stdin`; its stderr is the error on failure.
    /// Only for output that is not secret: see [`Self::run_secret`].
    fn run(&self, home: &Path, args: &[&str], stdin: &[u8]) -> Result<Vec<u8>, GpgError> {
        let out = self
            .start(home, args, stdin)?
            .wait_with_output()
            .map_err(|e| GpgError::Spawn(e.to_string()))?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(failed(&out.stderr))
        }
    }

    /// [`Self::run`] for a decryption: standard output is plaintext, so it is
    /// read straight into one zeroizing buffer of fixed size. Nothing on the
    /// way grows, and so nothing leaves a copy in freed memory.
    fn run_secret(&self, home: &Path, args: &[&str], stdin: &[u8]) -> Result<Secret, GpgError> {
        let mut child = self.start(home, args, stdin)?;
        // drained on a thread, so a chatty gpg cannot block on a full pipe
        let mut errors = child.stderr.take();
        let errors = std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(pipe) = errors.as_mut() {
                let _ = pipe.read_to_end(&mut text);
            }
            text
        });
        let mut plain = Zeroizing::new(vec![0u8; MAX_PLAINTEXT]);
        let mut len = 0;
        let read = match child.stdout.as_mut() {
            Some(pipe) => loop {
                match pipe.read(&mut plain[len..]) {
                    Ok(0) if len < MAX_PLAINTEXT => break Ok(()),
                    Ok(0) => break Err("gpg wrote more than a share can be".to_owned()),
                    Ok(n) => len += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => break Err(e.to_string()),
                }
            },
            None => Err("no stdout".to_owned()),
        };
        if read.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().map_err(|e| GpgError::Spawn(e.to_string()))?;
        let errors = errors.join().unwrap_or_default();
        read.map_err(GpgError::Spawn)?;
        if !status.success() {
            return Err(failed(&errors));
        }
        // the same allocation, shortened: wiping a `Vec` covers its capacity
        let mut out = std::mem::take(&mut *plain);
        out.truncate(len);
        Ok(Secret::new(out))
    }

    /// Stop any agent started in `home`, so none outlives the directory.
    fn finish(&self, home: TempDir) {
        if let Some(dir) = self.path.parent() {
            let _ = Command::new(dir.join("gpgconf"))
                .env_clear()
                .env("GNUPGHOME", home.path())
                .args(["--kill", "gpg-agent"])
                .status();
        }
        drop(home);
    }

    /// Encrypt `plaintext` to the holder's encryption subkey only. The primary
    /// fingerprint must equal `fingerprint`.
    pub fn wrap(
        &self,
        public_key_armor: &str,
        fingerprint: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, GpgError> {
        let home = Self::home()?;
        let result = self.wrap_in(home.path(), public_key_armor, fingerprint, plaintext);
        self.finish(home);
        result
    }

    /// Wrap `plaintext` to the pinned key inside `home`.
    fn wrap_in(
        &self,
        home: &Path,
        armor: &str,
        fingerprint: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, GpgError> {
        self.run(home, &["--import"], armor.as_bytes())?;
        let listing = self.run(
            home,
            &["--with-colons", "--list-keys", "--fixed-list-mode"],
            b"",
        )?;
        let facts = key_facts(&String::from_utf8_lossy(&listing))?;
        if !facts.primary_fpr.eq_ignore_ascii_case(fingerprint) {
            return Err(GpgError::Key(format!(
                "fingerprint {} does not match the pinned {fingerprint}",
                facts.primary_fpr
            )));
        }
        let recipient = format!("{}!", facts.encryption_subkey_fpr);
        self.run(
            home,
            &[
                "--encrypt",
                "--recipient",
                &recipient,
                "--cipher-algo",
                "AES256",
                "--compress-algo",
                "none",
                "--output",
                "-",
            ],
            plaintext,
        )
    }

    /// Decrypt with a software secret key, to check what was wrapped.
    #[cfg(test)]
    pub fn decrypt(
        &self,
        secret_key_armor: &str,
        passphrase: &str,
        ciphertext: &[u8],
    ) -> Result<Secret, GpgError> {
        let home = Self::home()?;
        let result = (|| {
            let pw = home.path().join("pw");
            write_private(&pw, passphrase.as_bytes())?;
            let pw_arg = pw.display().to_string();
            let base = ["--pinentry-mode", "loopback", "--passphrase-file", &pw_arg];
            let mut import = base.to_vec();
            import.push("--import");
            self.run(home.path(), &import, secret_key_armor.as_bytes())?;
            let mut dec = base.to_vec();
            dec.extend(["--decrypt"]);
            self.run_secret(home.path(), &dec, ciphertext)
        })();
        self.finish(home);
        result
    }
}

/// The card a decryption must run on.
#[derive(Debug, Clone, Copy)]
pub struct CardTarget<'a> {
    /// The reader holding the card (the name PC/SC reports), so `scdaemon`
    /// does not pick another card when several are inserted.
    pub reader: &'a str,
    /// The card's serial, in decimal, as PIV reports it.
    pub serial: &'a str,
}

impl Gpg {
    /// Make `home` the one that uses the card: an agent with `scdaemon`, which
    /// talks to `pcscd` and only to this reader.
    fn use_card(&self, home: &Path, reader: &str) -> Result<(), GpgError> {
        std::fs::remove_file(home.join("gpg-agent.conf"))
            .map_err(|e| GpgError::Spawn(e.to_string()))?;
        write_private(
            &home.join("scdaemon.conf"),
            scdaemon_conf(reader)?.as_bytes(),
        )
    }

    /// Decrypt `ciphertext` with the holder's key **on the card**: the secret
    /// key never leaves it. `scdaemon` talks to the card through `pcscd` (not
    /// its own USB driver, which would fight the PIV session), the holder's
    /// public key is imported so `gpg` can link it to the card, and the card
    /// is checked to be the expected one and to hold the pinned encryption
    /// subkey before anything is sent to it. The OpenPGP PIN (not the PIV
    /// PIN) goes in on stdin and is never an argument or a file.
    ///
    /// # Errors
    /// [`GpgError::Key`] when the key, the card or the card's key is not the
    /// pinned one; [`GpgError::Failed`] with what `gpg` said otherwise (a wrong
    /// PIN is here).
    pub fn decrypt_on_card(
        &self,
        public_key_armor: &str,
        fingerprint: &str,
        card: &CardTarget<'_>,
        pin: &Secret,
        ciphertext: &[u8],
    ) -> Result<Secret, GpgError> {
        let home = Self::home()?;
        let result = (|| {
            self.use_card(home.path(), card.reader)?;
            self.run(home.path(), &["--import"], public_key_armor.as_bytes())?;
            let listing = self.run(
                home.path(),
                &["--with-colons", "--list-keys", "--fixed-list-mode"],
                b"",
            )?;
            let facts = key_facts(&String::from_utf8_lossy(&listing))?;
            if !facts.primary_fpr.eq_ignore_ascii_case(fingerprint) {
                return Err(GpgError::Key(format!(
                    "fingerprint {} does not match the pinned {fingerprint}",
                    facts.primary_fpr
                )));
            }
            let status = self.run(home.path(), &["--card-status", "--with-colons"], b"")?;
            let on_card = card_facts(&String::from_utf8_lossy(&status))?;
            if !serial_matches(&on_card.vendor, &on_card.serial, card.serial) {
                return Err(GpgError::Key(format!(
                    "the OpenPGP applet reports serial {}, not {}",
                    on_card.serial, card.serial
                )));
            }
            if !on_card
                .decryption_fpr
                .eq_ignore_ascii_case(&facts.encryption_subkey_fpr)
            {
                return Err(GpgError::Key(format!(
                    "the card holds decryption key {}, not the holder's {}",
                    on_card.decryption_fpr, facts.encryption_subkey_fpr
                )));
            }
            // the ciphertext is not secret; the PIN is, so it takes stdin
            let file = home.path().join("share.pgp");
            write_private(&file, ciphertext)?;
            let file_arg = file.display().to_string();
            // sized up front: pushing past the capacity would copy the PIN
            let mut line = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
            line.extend_from_slice(pin.expose());
            line.push(b'\n');
            self.run_secret(
                home.path(),
                &[
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--decrypt",
                    "--output",
                    "-",
                    &file_arg,
                ],
                &line,
            )
        })();
        self.finish(home);
        result
    }
}

/// `scdaemon.conf` for one run: PC/SC only, and the one reader.
fn scdaemon_conf(reader: &str) -> Result<String, GpgError> {
    if reader.is_empty() || reader.contains(['\n', '\r']) {
        return Err(GpgError::Key(format!("bad reader name {reader:?}")));
    }
    Ok(format!("disable-ccid\nreader-port {reader}\n"))
}

/// What `gpg --card-status --with-colons` says about the card's OpenPGP applet.
#[derive(Debug, PartialEq, Eq)]
struct CardFacts {
    /// The applet's manufacturer id, four hex digits.
    vendor: String,
    /// The applet's serial number, the four bytes in hex.
    serial: String,
    /// The fingerprint of the key in the decryption slot.
    decryption_fpr: String,
}

/// Parse the card's serial and decryption-key fingerprint from `--card-status --with-colons`.
fn card_facts(status: &str) -> Result<CardFacts, GpgError> {
    let mut vendor = String::new();
    let mut serial = None;
    let mut decryption = None;
    for line in status.lines() {
        let f: Vec<&str> = line.split(':').collect();
        match f.first().copied() {
            Some("vendor") => vendor = f.get(1).map_or_else(String::new, |s| (*s).to_owned()),
            Some("serial") => serial = f.get(1).map(|s| (*s).to_owned()),
            // fpr:<signature>:<decryption>:<authentication>:
            Some("fpr") => decryption = f.get(2).map(|s| (*s).to_owned()),
            _ => {}
        }
    }
    match (serial, decryption) {
        (Some(serial), Some(decryption_fpr)) if !serial.is_empty() => {
            if decryption_fpr.is_empty() || decryption_fpr.chars().all(|c| c == '0') {
                return Err(GpgError::Key(
                    "the card has no key in its decryption slot".into(),
                ));
            }
            Ok(CardFacts {
                vendor,
                serial,
                decryption_fpr,
            })
        }
        _ => Err(GpgError::Key("gpg did not report an OpenPGP card".into())),
    }
}

/// Yubico's OpenPGP manufacturer id.
const YUBICO: &str = "0006";

/// Whether the OpenPGP applet's serial is the card `piv` names (decimal).
///
/// A YubiKey puts the decimal digits into the applet's serial (BCD), so the two
/// read alike. Other makers put the same number there in binary, which `gpg`
/// prints in hex.
fn serial_matches(vendor: &str, applet: &str, piv: &str) -> bool {
    if vendor == YUBICO {
        let a = applet.trim_start_matches('0');
        let p = piv.trim_start_matches('0');
        return !p.is_empty() && a == p;
    }
    match (u32::from_str_radix(applet, 16), piv.parse::<u32>()) {
        (Ok(a), Ok(p)) => a != 0 && a == p,
        _ => false,
    }
}

/// Write `bytes` to a new file readable by the owner only.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), GpgError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| GpgError::Spawn(e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| GpgError::Spawn(e.to_string()))
}

/// Read the `--with-colons` listing of one imported key and apply the policy.
fn key_facts(listing: &str) -> Result<KeyFacts, GpgError> {
    let mut primary: Option<String> = None;
    let mut subkey: Option<String> = None;
    let mut keys = 0;
    // "pub" or "sub" whose fingerprint line comes next, with its verdict.
    let mut pending: Option<(bool, bool)> = None; // (is_primary, acceptable)
    for line in listing.lines() {
        let f: Vec<&str> = line.split(':').collect();
        match f.first().copied() {
            Some("pub") => {
                keys += 1;
                if matches!(f.get(1), Some(&("r" | "e" | "d" | "i"))) {
                    return Err(GpgError::Key(
                        "primary key revoked, expired or invalid".into(),
                    ));
                }
                pending = Some((true, true));
            }
            Some("sub") => {
                let usable = !matches!(f.get(1), Some(&("r" | "e" | "d" | "i")));
                let encrypts = f.get(11).is_some_and(|c| c.contains('e'));
                let curve_ok =
                    f.get(3) == Some(&"18") && matches!(f.get(16), Some(&("cv25519" | "nistp384")));
                pending = Some((false, usable && encrypts && curve_ok));
            }
            Some("fpr") => {
                let Some(fpr) = f.get(9) else { continue };
                match pending.take() {
                    Some((true, _)) => primary = Some((*fpr).to_owned()),
                    Some((false, true)) if subkey.is_none() => subkey = Some((*fpr).to_owned()),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if keys != 1 {
        return Err(GpgError::Key(format!("expected one key, found {keys}")));
    }
    match (primary, subkey) {
        (Some(primary_fpr), Some(encryption_subkey_fpr)) => Ok(KeyFacts {
            primary_fpr,
            encryption_subkey_fpr,
        }),
        (None, _) => Err(GpgError::Key("no primary key fingerprint".into())),
        (_, None) => Err(GpgError::Key(
            "no usable Curve25519 or P-384 encryption subkey".into(),
        )),
    }
}

#[cfg(test)]
pub mod testing {
    //! Throw-away OpenPGP keys made by the host `gpg`.

    use super::*;

    /// A generated holder key.
    pub struct TestKey {
        pub fingerprint: String,
        pub public_armor: String,
        pub secret_armor: String,
        pub subkey_fingerprint: String,
    }

    /// `curve`: `cv25519` or `nistp384`; `"rsa3072"` makes an RSA subkey.
    pub fn make_key(gpg: &Gpg, name: &str, curve: &str) -> TestKey {
        let home = Gpg::home().unwrap();
        let h = home.path();
        let pw = ["--pinentry-mode", "loopback", "--passphrase", "pw"];
        let primary = if curve == "rsa3072" {
            "rsa3072"
        } else {
            "ed25519"
        };
        let mut a = pw.to_vec();
        let uid = format!("{name} <{name}@example.test>");
        a.extend(["--quick-generate-key", &uid, primary, "cert", "0"]);
        gpg.run(h, &a, b"").unwrap();
        let fpr = fingerprint_of(gpg, h);
        let mut b = pw.to_vec();
        b.extend(["--quick-add-key", &fpr, curve, "encr", "0"]);
        gpg.run(h, &b, b"").unwrap();
        let mut e = pw.to_vec();
        e.extend(["--armor", "--export", &fpr]);
        let public = gpg.run(h, &e, b"").unwrap();
        let mut es = pw.to_vec();
        es.extend(["--armor", "--export-secret-keys", &fpr]);
        let secret = gpg.run(h, &es, b"").unwrap();
        let listing = gpg
            .run(h, &["--with-colons", "--list-keys", &fpr], b"")
            .unwrap();
        let subkey_fingerprint = String::from_utf8_lossy(&listing)
            .lines()
            .filter(|l| l.starts_with("fpr:"))
            .nth(1)
            .and_then(|l| l.split(':').nth(9))
            .unwrap()
            .to_owned();
        gpg.finish(home);
        TestKey {
            fingerprint: fpr,
            public_armor: String::from_utf8(public).unwrap(),
            secret_armor: String::from_utf8(secret).unwrap(),
            subkey_fingerprint,
        }
    }

    fn fingerprint_of(gpg: &Gpg, home: &Path) -> String {
        let out = gpg
            .run(home, &["--with-colons", "--list-keys"], b"")
            .unwrap();
        String::from_utf8_lossy(&out)
            .lines()
            .find(|l| l.starts_with("fpr:"))
            .and_then(|l| l.split(':').nth(9))
            .unwrap()
            .to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::make_key;
    use super::*;

    fn gpg() -> Gpg {
        Gpg::new("gpg")
    }

    #[test]
    fn a_wrapped_share_decrypts_with_the_holder_key_only() {
        let g = gpg();
        let k = make_key(&g, "holder", "cv25519");
        let ct = g
            .wrap(&k.public_armor, &k.fingerprint, b"share bytes")
            .unwrap();
        let pt = g.decrypt(&k.secret_armor, "pw", &ct).unwrap();
        assert_eq!(pt.expose(), b"share bytes");
        let other = make_key(&g, "other", "cv25519");
        assert!(g.decrypt(&other.secret_armor, "pw", &ct).is_err());
    }

    #[test]
    fn p384_holders_are_accepted() {
        let g = gpg();
        let k = make_key(&g, "p384", "nistp384");
        let ct = g.wrap(&k.public_armor, &k.fingerprint, b"x").unwrap();
        assert_eq!(
            g.decrypt(&k.secret_armor, "pw", &ct).unwrap().expose(),
            b"x"
        );
    }

    #[test]
    fn the_artifact_has_exactly_one_recipient_the_pinned_subkey() {
        let g = gpg();
        let k = make_key(&g, "holder", "cv25519");
        let ct = g.wrap(&k.public_armor, &k.fingerprint, b"s").unwrap();
        let home = Gpg::home().unwrap();
        let out = Command::new(&g.path)
            .env_clear()
            .env("GNUPGHOME", home.path())
            .args(["--list-packets", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                c.stdin.take().unwrap().write_all(&ct)?;
                c.wait_with_output()
            })
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert_eq!(text.matches(":pubkey enc packet:").count(), 1, "{text}");
        let keyid = &k.subkey_fingerprint[k.subkey_fingerprint.len() - 16..];
        assert!(text.to_uppercase().contains(keyid), "{text}");
    }

    #[test]
    fn a_wrong_fingerprint_is_refused() {
        let g = gpg();
        let k = make_key(&g, "holder", "cv25519");
        let err = g.wrap(&k.public_armor, &"A".repeat(40), b"x").unwrap_err();
        assert!(matches!(err, GpgError::Key(_)), "{err}");
    }

    #[test]
    fn an_rsa_subkey_is_refused() {
        let g = gpg();
        let k = make_key(&g, "rsa", "rsa3072");
        let err = g.wrap(&k.public_armor, &k.fingerprint, b"x").unwrap_err();
        assert!(
            matches!(&err, GpgError::Key(m) if m.contains("Curve25519")),
            "{err}"
        );
    }

    #[test]
    fn garbage_armor_and_a_missing_binary_fail_cleanly() {
        let g = gpg();
        assert!(g.wrap("not a key", &"A".repeat(40), b"x").is_err());
        let missing = Gpg::new("/nonexistent/gpg");
        assert!(matches!(
            missing.wrap("x", "y", b"z").unwrap_err(),
            GpgError::Spawn(_)
        ));
    }

    #[test]
    fn the_listing_policy_rejects_revoked_and_multi_key_input() {
        let revoked = "pub:r:255:22:AAAA:1:::::::ed25519:::::\nfpr:::::::::AAAA:\n";
        assert!(key_facts(revoked).is_err());
        let two = "pub:u:255:22:A:1::::::cESCA:::::ed25519:\nfpr:::::::::AA:\n\
                   sub:u:255:18:B:1::::::e::::cv25519:\nfpr:::::::::BB:\n\
                   pub:u:255:22:C:1::::::cESCA:::::ed25519:\nfpr:::::::::CC:\n";
        assert!(key_facts(two).is_err());
    }

    #[test]
    fn card_status_is_read_for_serial_and_decryption_key() {
        let status = "Reader:Yubico YubiKey 00 00:AID:D2760001240103040006401215700000:openpgp-card:\n\
                      version:0304:\nvendor:0006:Yubico:\nserial:40121570:\n\
                      fpr:AAAA:BBBB:CCCC:\n";
        assert_eq!(
            card_facts(status).unwrap(),
            CardFacts {
                vendor: "0006".into(),
                serial: "40121570".into(),
                decryption_fpr: "BBBB".into()
            }
        );
        // an empty decryption slot is a refusal, not a decrypt attempt
        let empty = "serial:40121570:\nfpr:AAAA:0000000000000000000000000000000000000000:CCCC:\n";
        assert!(card_facts(empty).is_err());
        assert!(card_facts("serial:40121570:\nfpr:AAAA::CCCC:\n").is_err());
        assert!(card_facts("").is_err());
    }

    #[test]
    fn a_yubikey_applet_serial_is_the_decimal_serial() {
        assert!(serial_matches(YUBICO, "00123456", "123456"));
        assert!(serial_matches(YUBICO, "40121570", "40121570"));
        assert!(!serial_matches(YUBICO, "40121570", "40121571"));
        assert!(!serial_matches(YUBICO, "00000000", "0"));
        assert!(!serial_matches(YUBICO, "00000000", ""));
    }

    #[test]
    fn another_makers_applet_serial_is_the_same_number_in_hex() {
        // PIV gives 0xC0FFEE01 in decimal, gpg prints the four bytes in hex
        assert!(serial_matches("000f", "C0FFEE01", "3237998081"));
        assert!(serial_matches("000F", "0000002a", "42"));
        assert!(!serial_matches("000f", "C0FFEE01", "3237998082"));
        assert!(
            !serial_matches("000f", "00000042", "42"),
            "hex, not decimal"
        );
        assert!(!serial_matches("000f", "00000000", "0"));
        assert!(!serial_matches("000f", "nonsense", "42"));
    }

    #[test]
    fn scdaemon_uses_pcsc_and_the_named_reader() {
        let c = scdaemon_conf("Yubico YubiKey OTP+FIDO+CCID 00 00").unwrap();
        assert_eq!(
            c,
            "disable-ccid\nreader-port Yubico YubiKey OTP+FIDO+CCID 00 00\n"
        );
        assert!(
            scdaemon_conf("a\nlog-file /tmp/x").is_err(),
            "no option injection"
        );
        assert!(scdaemon_conf("").is_err());
    }

    /// Needs a YubiKey whose decryption slot holds the holder key. Set
    /// `TRUST_OPS_HW_SERIAL`, `_READER`, `_PUBKEY` (armored file), `_FPR`,
    /// `_PIN` (OpenPGP user PIN) and `_GPG` (a gpg with scdaemon).
    #[test]
    #[ignore = "needs a YubiKey with the holder key on it"]
    fn a_share_wrapped_to_the_holder_decrypts_on_the_card() {
        use trust_ops_core::secret::Secret;
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
        let g = Gpg::new(var("TRUST_OPS_HW_GPG"));
        let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
        let fpr = var("TRUST_OPS_HW_FPR");
        let serial = var("TRUST_OPS_HW_SERIAL");
        let reader = var("TRUST_OPS_HW_READER");
        let target = CardTarget {
            reader: &reader,
            serial: &serial,
        };
        let ct = g.wrap(&armor, &fpr, b"TPS1 hardware share").unwrap();

        let pin = Secret::new(var("TRUST_OPS_HW_PIN").into_bytes());
        let pt = g.decrypt_on_card(&armor, &fpr, &target, &pin, &ct).unwrap();
        assert_eq!(pt.expose(), b"TPS1 hardware share");

        // a card that is not the expected one is refused before any PIN is sent
        let other = CardTarget {
            reader: &reader,
            serial: "1",
        };
        let err = g
            .decrypt_on_card(&armor, &fpr, &other, &pin, &ct)
            .unwrap_err();
        assert!(
            matches!(&err, GpgError::Key(m) if m.contains("serial")),
            "{err}"
        );

        // another holder's key is not the one on the card
        let k = make_key(&g, "other", "cv25519");
        let ct2 = g.wrap(&k.public_armor, &k.fingerprint, b"x").unwrap();
        let err = g
            .decrypt_on_card(&k.public_armor, &k.fingerprint, &target, &pin, &ct2)
            .unwrap_err();
        assert!(
            matches!(&err, GpgError::Key(m) if m.contains("decryption key")),
            "{err}"
        );

        // a wrong PIN fails and leaks nothing; it costs one of three tries
        if std::env::var("TRUST_OPS_HW_WRONG_PIN").as_deref() == Ok("1") {
            let wrong = Secret::new(b"000000".to_vec());
            let err = g
                .decrypt_on_card(&armor, &fpr, &target, &wrong, &ct)
                .unwrap_err();
            assert!(matches!(err, GpgError::Failed(_)), "{err}");
            // the right PIN still works and resets the counter
            let pt = g.decrypt_on_card(&armor, &fpr, &target, &pin, &ct).unwrap();
            assert_eq!(pt.expose(), b"TPS1 hardware share");
        }
    }

    /// Spike A18: with the decryption key's touch policy on, a decrypt waits
    /// for a touch. Prints the outcome and how long it took; retries up to
    /// `TRUST_OPS_HW_ATTEMPTS` times (default 1) so the operator has time to
    /// touch the card. Same environment as the decrypt test above.
    #[test]
    #[ignore = "needs a YubiKey with touch policy on and a person to touch it"]
    fn spike_a18_decrypt_waits_for_touch() {
        use trust_ops_core::secret::Secret;
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
        let g = Gpg::new(var("TRUST_OPS_HW_GPG"));
        let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
        let fpr = var("TRUST_OPS_HW_FPR");
        let serial = var("TRUST_OPS_HW_SERIAL");
        let reader = var("TRUST_OPS_HW_READER");
        let target = CardTarget {
            reader: &reader,
            serial: &serial,
        };
        let attempts: u32 = std::env::var("TRUST_OPS_HW_ATTEMPTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        let ct = g.wrap(&armor, &fpr, b"TPS1 touch").unwrap();
        let pin = Secret::new(var("TRUST_OPS_HW_PIN").into_bytes());
        for n in 1..=attempts {
            let started = std::time::Instant::now();
            let result = g.decrypt_on_card(&armor, &fpr, &target, &pin, &ct);
            eprintln!(
                "attempt {n}: {:?} after {:?}",
                result.as_ref().map(|_| "decrypted"),
                started.elapsed()
            );
            if result.is_ok() {
                return;
            }
        }
        panic!("not decrypted");
    }

    #[test]
    fn a_bare_name_is_resolved_on_the_given_search_path() {
        let dir = tempfile::tempdir().unwrap();
        let prog = dir.path().join("gpg-test-prog");
        std::fs::write(&prog, "").unwrap();
        let search = std::env::join_paths([Path::new("/nonexistent-dir"), dir.path()]).unwrap();
        assert_eq!(
            resolve_program("gpg-test-prog".into(), Some(search.clone())),
            prog
        );
        assert_eq!(
            resolve_program("/abs/gpg".into(), Some(search.clone())),
            PathBuf::from("/abs/gpg"),
            "a path with a directory is used as given"
        );
        assert_eq!(
            resolve_program("no-such-prog".into(), Some(search)),
            PathBuf::from("no-such-prog"),
            "an unknown name is left for spawn to report"
        );
        assert_eq!(
            resolve_program("gpg-test-prog".into(), None),
            PathBuf::from("gpg-test-prog")
        );
    }
}

#[cfg(test)]
mod run_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A gpg that gives up at once closes its stdin before the key armor is
    /// written. The error must be what gpg said, not a broken pipe.
    #[test]
    fn a_gpg_that_exits_early_is_reported_by_its_own_message() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("gpg");
        std::fs::write(
            &fake,
            "#!/bin/sh\necho 'no valid OpenPGP data found' >&2\nexit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let big = "x".repeat(4 << 20);
        let err = Gpg::new(&fake)
            .wrap(&big, &"A".repeat(40), b"share")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no valid OpenPGP data found"), "{err}");
        assert!(!err.contains("Broken pipe"), "{err}");
    }
}
