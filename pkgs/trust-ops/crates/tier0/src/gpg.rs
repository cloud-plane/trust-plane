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
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use tempfile::TempDir;
use trust_ops_core::secret::Secret;
use zeroize::Zeroizing;

/// The most plaintext a decryption may produce. A share is under 200 bytes;
/// the buffer is allocated once, so no copy is left behind by growing it.
const MAX_PLAINTEXT: usize = 64 * 1024;

/// Errors from the `gpg` boundary.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GpgError {
    /// Could not run `gpg` or prepare its home.
    #[error("cannot run gpg: {0}")]
    Spawn(String),
    /// `gpg` exited non-zero.
    #[error("gpg failed: {0}")]
    Failed(String),
    /// `gpg` could not open the card. No PIN has been used.
    #[error("gpg could not open the card: {0}")]
    CardNotOpened(String),
    /// The holder key does not meet the policy.
    #[error("holder key refused: {0}")]
    Key(String),
}

/// The error for a `gpg` that exited non-zero.
fn failed(stderr: &[u8]) -> GpgError {
    GpgError::Failed(String::from_utf8_lossy(stderr).trim().to_owned())
}

/// Waits for its standard input to close, which the kernel does for us however
/// this process ends, then stops the daemons of one GnuPG home. `scdaemon` goes
/// first: it holds the card exclusively and lets go only a moment after its
/// agent is gone, so the next card operation would be refused with a sharing
/// violation.
const STOP_DAEMONS: &str = "while read -r _; do :; done\n\
     \"$GPGCONF\" --kill scdaemon\n\
     \"$GPGCONF\" --kill gpg-agent";

/// A throwaway GnuPG home. Its daemons are stopped before the directory goes,
/// so none outlives it, and also when the run is interrupted or killed.
struct Home {
    /// The directory, removed after the daemons are stopped.
    dir: TempDir,
    /// Runs [`STOP_DAEMONS`] once its standard input closes.
    watcher: Child,
}

impl Home {
    /// The `GNUPGHOME` to run `gpg` in.
    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        drop(self.watcher.stdin.take());
        let _ = self.watcher.wait();
    }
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
    fn home(&self) -> Result<Home, GpgError> {
        let dir = tempfile::Builder::new()
            .prefix("tp-gpg")
            .tempdir()
            .map_err(|e| GpgError::Spawn(e.to_string()))?;
        write_private(&dir.path().join("gpg-agent.conf"), b"disable-scdaemon\n")?;
        let watcher = Command::new("/bin/sh")
            .args(["-c", STOP_DAEMONS])
            .env_clear()
            .env("GNUPGHOME", dir.path())
            .env("GPGCONF", self.path.with_file_name("gpgconf"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // out of the terminal's reach: Ctrl-C must not take it along
            .process_group(0)
            .spawn()
            .map_err(|e| GpgError::Spawn(format!("/bin/sh: {e}")))?;
        Ok(Home { dir, watcher })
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

    /// Encrypt `plaintext` to the holder's encryption subkey only. The primary
    /// fingerprint must equal `fingerprint`.
    pub fn wrap(
        &self,
        public_key_armor: &str,
        fingerprint: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, GpgError> {
        let home = self.home()?;
        let result = self.wrap_in(home.path(), public_key_armor, fingerprint, plaintext);
        drop(home);
        result
    }

    /// Import a holder's public key into `home` and require its primary
    /// fingerprint to be the pinned one.
    fn import_pinned(
        &self,
        home: &Path,
        armor: &str,
        fingerprint: &str,
    ) -> Result<KeyFacts, GpgError> {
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
        Ok(facts)
    }

    /// The fingerprint of the pinned key's one encryption subkey, which the
    /// holder's card must hold as its decryption key.
    ///
    /// # Errors
    /// [`GpgError::Key`] when the key is not the pinned one or cannot be used.
    pub fn encryption_subkey(&self, armor: &str, fingerprint: &str) -> Result<String, GpgError> {
        let home = self.home()?;
        let result = self.import_pinned(home.path(), armor, fingerprint);
        drop(home);
        result.map(|f| f.encryption_subkey_fpr)
    }

    /// Wrap `plaintext` to the pinned key inside `home`.
    fn wrap_in(
        &self,
        home: &Path,
        armor: &str,
        fingerprint: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, GpgError> {
        let facts = self.import_pinned(home, armor, fingerprint)?;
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
        let home = self.home()?;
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
        drop(home);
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
        let home = self.home()?;
        let result = (|| {
            self.use_card(home.path(), card.reader)?;
            let facts = self.import_pinned(home.path(), public_key_armor, fingerprint)?;
            let status = self
                .run(home.path(), &["--card-status", "--with-colons"], b"")
                .map_err(|e| match e {
                    GpgError::Failed(message) => GpgError::CardNotOpened(message),
                    other => other,
                })?;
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
        drop(home);
        result
    }
}

/// `scdaemon.conf` for one run: PC/SC only, and the one reader.
fn scdaemon_conf(reader: &str) -> Result<String, GpgError> {
    if reader.is_empty() || reader.contains(['\n', '\r']) {
        return Err(GpgError::Key(format!("bad reader name {reader:?}")));
    }
    // only the OpenPGP applet is ours to use: PIV stays with our own PC/SC code
    Ok(format!(
        "disable-ccid\nreader-port {reader}\ndisable-application piv\n"
    ))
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
        retry_corrupted(|| try_make_key(gpg, name, curve)).unwrap()
    }

    /// Run `attempt` again, three times in all, if `gpg-agent` could not read
    /// back a key file it wrote itself. GnuPG does that now and then; each
    /// attempt must start from a new home.
    pub fn retry_corrupted<T>(
        mut attempt: impl FnMut() -> Result<T, GpgError>,
    ) -> Result<T, GpgError> {
        for _ in 1..3 {
            match attempt() {
                Err(e) if e.to_string().contains("Corrupted protection") => {}
                done => return done,
            }
        }
        attempt()
    }

    fn try_make_key(gpg: &Gpg, name: &str, curve: &str) -> Result<TestKey, GpgError> {
        let home = gpg.home().unwrap();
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
        gpg.run(h, &a, b"")?;
        let fpr = fingerprint_of(gpg, h)?;
        let mut b = pw.to_vec();
        b.extend(["--quick-add-key", &fpr, curve, "encr", "0"]);
        gpg.run(h, &b, b"")?;
        let mut e = pw.to_vec();
        e.extend(["--armor", "--export", &fpr]);
        let public = gpg.run(h, &e, b"")?;
        let mut es = pw.to_vec();
        es.extend(["--armor", "--export-secret-keys", &fpr]);
        let secret = gpg.run(h, &es, b"")?;
        let listing = gpg.run(h, &["--with-colons", "--list-keys", &fpr], b"")?;
        let subkey_fingerprint = String::from_utf8_lossy(&listing)
            .lines()
            .filter(|l| l.starts_with("fpr:"))
            .nth(1)
            .and_then(|l| l.split(':').nth(9))
            .unwrap()
            .to_owned();
        drop(home);
        Ok(TestKey {
            fingerprint: fpr,
            public_armor: String::from_utf8(public).unwrap(),
            secret_armor: String::from_utf8(secret).unwrap(),
            subkey_fingerprint,
        })
    }

    fn fingerprint_of(gpg: &Gpg, home: &Path) -> Result<String, GpgError> {
        let out = gpg.run(home, &["--with-colons", "--list-keys"], b"")?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .find(|l| l.starts_with("fpr:"))
            .and_then(|l| l.split(':').nth(9))
            .unwrap()
            .to_owned())
    }
}

#[cfg(test)]
mod tests;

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
