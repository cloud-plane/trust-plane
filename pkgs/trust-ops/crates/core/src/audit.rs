// SPDX-License-Identifier: Apache-2.0
//! Hash-chained audit log (design 12.3).
//!
//! One append-only JSON-lines file per ceremony. Every line carries
//! `prev_hash` and `line_hash = sha256(prev_hash || canonical(body))`, so
//! `verify` detects edits, reordering and mid-file deletion. A truncated tail
//! is only detectable against an externally recorded or signed head hash, so
//! `verify` accepts one.
//!
//! The log never carries key material. Entry details are a restricted type
//! that rejects secret-shaped text and secret-named keys, and the secret types
//! of this crate cannot be converted into it.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// `prev_hash` of the first line.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Closed set of audited actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Header line: tool version, host environment, roster hash, KDF parameters.
    CeremonyStart,
    /// OpenBao init.
    Init,
    /// Raft join.
    Join,
    /// Seal rotation (`rotate-keys`).
    Rekey,
    /// Operator unseal submission.
    UnsealSubmit,
    /// Seal-status poll.
    SealStatus,
    /// Roster change.
    RosterChange,
    /// A roster document was validated (the verdict of a validation run).
    RosterValidate,
    /// Offline CA key generation and share staging.
    CaInit,
    /// Offline CA signing session.
    CaSign,
    /// Card object write.
    CardWrite,
    /// Card object read.
    CardRead,
    /// A card's objects were listed (by tag and hash, nothing exported).
    CardList,
    /// A card object was cleared (overwritten with nothing; PIV has no delete).
    CardClear,
    /// A write to OpenBao's bootstrap configuration.
    BaoConfigure,
    /// Operator enrolment step.
    Enroll,
    /// Node certificate CSR or issuance.
    NodeCert,
    /// A file crossed the tier boundary (recorded by sha256).
    FileTransfer,
    /// A degraded-host run (design 12.6).
    Degraded,
    /// An error.
    Error,
}

/// Result of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The action began.
    Started,
    /// The action succeeded.
    Ok,
    /// The action failed.
    Failed,
}

/// A SHA-256 digest, hex encoded. The only form in which blobs appear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Hash `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(hex::encode(Sha256::digest(bytes)))
    }

    /// Wrap an existing lowercase hex digest (64 characters), e.g. one read
    /// back from a manifest.
    #[must_use]
    pub fn from_hex(digest: &str) -> Option<Self> {
        (digest.len() == 64
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| Self(digest.to_owned()))
    }

    /// Hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a detail was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DetailError {
    /// The key names a secret.
    #[error("detail key `{0}` names secret material")]
    SecretKey(String),
    /// The value looks like key material or an encoded blob.
    #[error("detail value for `{0}` looks like key material; log a sha256 instead")]
    SecretValue(String),
}

/// Keys that must never appear in an audit detail.
const DENIED_KEYS: &[&str] = &[
    "share",
    "shares",
    "token",
    "root_token",
    "passphrase",
    "password",
    "secret",
    "pin",
    "private_key",
    "unseal_key",
];

fn looks_secret(s: &str) -> bool {
    let hexish = s.len() >= 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let b64ish = s.len() >= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    hexish || b64ish
}

/// Restricted, secret-free key/value details for an audit entry.
#[derive(Debug, Clone, Default)]
pub struct Detail(BTreeMap<String, serde_json::Value>);

impl Detail {
    /// Empty detail.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn check_key(key: &str) -> Result<(), DetailError> {
        if DENIED_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
            return Err(DetailError::SecretKey(key.to_owned()));
        }
        Ok(())
    }

    /// Add a short text value.
    ///
    /// # Errors
    /// If the key names a secret or the value looks like key material.
    pub fn text(mut self, key: &str, value: &str) -> Result<Self, DetailError> {
        Self::check_key(key)?;
        if looks_secret(value) {
            return Err(DetailError::SecretValue(key.to_owned()));
        }
        self.0.insert(key.to_owned(), value.into());
        Ok(self)
    }

    /// Add a validated identifier: a CA label, a ticket id, a subject name, a
    /// run's file name. These are public names that can be long or look like
    /// hex, which [`Self::text`] would refuse as key material. Only names
    /// that come from the pinned document, a ticket or this tool belong here.
    ///
    /// # Errors
    /// If the key names a secret, or the value has a character no name has or
    /// is longer than 256 bytes.
    pub fn identifier(mut self, key: &str, value: &str) -> Result<Self, DetailError> {
        Self::check_key(key)?;
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b" ._-".contains(&b);
        if value.len() > 256 || !value.bytes().all(allowed) {
            return Err(DetailError::SecretValue(key.to_owned()));
        }
        self.0.insert(key.to_owned(), value.into());
        Ok(self)
    }

    /// Add a number.
    ///
    /// # Errors
    /// If the key names a secret.
    pub fn number(mut self, key: &str, value: u64) -> Result<Self, DetailError> {
        Self::check_key(key)?;
        self.0.insert(key.to_owned(), value.into());
        Ok(self)
    }

    /// Add a flag.
    ///
    /// # Errors
    /// If the key names a secret.
    pub fn flag(mut self, key: &str, value: bool) -> Result<Self, DetailError> {
        Self::check_key(key)?;
        self.0.insert(key.to_owned(), value.into());
        Ok(self)
    }

    /// Add a sha256 digest (the way a file or artifact is recorded).
    ///
    /// # Errors
    /// If the key names a secret.
    pub fn sha256(mut self, key: &str, digest: &Sha256Hex) -> Result<Self, DetailError> {
        Self::check_key(key)?;
        self.0.insert(key.to_owned(), digest.as_str().into());
        Ok(self)
    }

    /// Add a public key fingerprint (hex, any length).
    ///
    /// # Errors
    /// If the key names a secret.
    pub fn fingerprint(mut self, key: &str, fingerprint: &str) -> Result<Self, DetailError> {
        Self::check_key(key)?;
        self.0.insert(key.to_owned(), fingerprint.into());
        Ok(self)
    }

    fn into_value(self) -> serde_json::Value {
        serde_json::Value::Object(self.0.into_iter().collect())
    }
}

/// The hashed body of a line (everything but `line_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Body {
    seq: u64,
    ts: u64,
    actor: String,
    action: Action,
    target: String,
    outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    progress: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<serde_json::Value>,
    prev_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Line {
    #[serde(flatten)]
    body: Body,
    line_hash: String,
}

fn hash_body(body: &Body) -> Result<String, AuditError> {
    let canonical = serde_json::to_vec(body).map_err(AuditError::Encode)?;
    let mut h = Sha256::new();
    h.update(body.prev_hash.as_bytes());
    h.update(&canonical);
    Ok(hex::encode(h.finalize()))
}

/// Audit errors.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// I/O on the log.
    #[error("audit i/o: {0}")]
    Io(#[from] io::Error),
    /// Encoding a line.
    #[error("audit encode: {0}")]
    Encode(serde_json::Error),
    /// An earlier required-sink failure left the log in an unknown state; no
    /// further entries are accepted.
    #[error("audit log is poisoned by an earlier required-sink failure")]
    Poisoned,
    /// A required sink failed; the ceremony must stop.
    #[error("required audit sink `{0}` failed: {1}")]
    RequiredSink(String, io::Error),
    /// Rejected detail.
    #[error(transparent)]
    Detail(#[from] DetailError),
}

/// Where lines go.
pub trait AuditSink {
    /// Name for diagnostics.
    fn name(&self) -> &str;
    /// Persist one complete line (without the trailing newline).
    ///
    /// # Errors
    /// On any write failure.
    fn write_line(&mut self, line: &str) -> io::Result<()>;
}

/// Append-only file sink; refuses to open an existing file.
pub struct FileSink {
    name: String,
    file: File,
}

impl FileSink {
    /// Create `path`; fails if it already exists (one file per ceremony).
    ///
    /// # Errors
    /// If the file exists or cannot be created.
    pub fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        Ok(Self {
            name: path.display().to_string(),
            file,
        })
    }
}

impl AuditSink for FileSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.sync_data()
    }
}

/// Whether a sink failure stops the ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkPolicy {
    /// A failure is an error.
    Required,
    /// A failure is recorded in [`AuditLog::sink_failures`] only.
    BestEffort,
}

struct Registered {
    sink: Box<dyn AuditSink>,
    policy: SinkPolicy,
}

/// The writer of one ceremony's chained log.
pub struct AuditLog {
    sinks: Vec<Registered>,
    seq: u64,
    prev_hash: String,
    clock: Box<dyn FnMut() -> u64>,
    failures: Vec<String>,
    poisoned: bool,
}

impl AuditLog {
    /// Start a log: the first sink is required; the header line is written
    /// immediately.
    ///
    /// # Errors
    /// If the header cannot be written.
    pub fn start(
        primary: Box<dyn AuditSink>,
        clock: Box<dyn FnMut() -> u64>,
        actor: &str,
        ceremony_id: &str,
        header: Detail,
    ) -> Result<Self, AuditError> {
        let mut log = Self {
            sinks: vec![Registered {
                sink: primary,
                policy: SinkPolicy::Required,
            }],
            seq: 0,
            prev_hash: GENESIS_HASH.to_owned(),
            clock,
            failures: Vec::new(),
            poisoned: false,
        };
        log.append(
            actor,
            Action::CeremonyStart,
            ceremony_id,
            Outcome::Started,
            None,
            Some(header),
        )?;
        Ok(log)
    }

    /// Add a further sink (object storage, syslog). It receives only lines
    /// written after it was added; callers add sinks before the first entry or
    /// replay with `audit push`.
    pub fn add_sink(&mut self, sink: Box<dyn AuditSink>, policy: SinkPolicy) {
        self.sinks.push(Registered { sink, policy });
    }

    /// Append one entry; returns its `line_hash`.
    ///
    /// # Errors
    /// On a rejected detail, an encode failure or a required sink failure.
    pub fn append(
        &mut self,
        actor: &str,
        action: Action,
        target: &str,
        outcome: Outcome,
        progress: Option<&str>,
        detail: Option<Detail>,
    ) -> Result<String, AuditError> {
        if self.poisoned {
            return Err(AuditError::Poisoned);
        }
        let body = Body {
            seq: self.seq,
            ts: (self.clock)(),
            actor: actor.to_owned(),
            action,
            target: target.to_owned(),
            outcome,
            progress: progress.map(str::to_owned),
            detail: detail.map(Detail::into_value),
            prev_hash: self.prev_hash.clone(),
        };
        let line_hash = hash_body(&body)?;
        let text = serde_json::to_string(&Line {
            body,
            line_hash: line_hash.clone(),
        })
        .map_err(AuditError::Encode)?;
        for r in &mut self.sinks {
            if let Err(e) = r.sink.write_line(&text) {
                match r.policy {
                    SinkPolicy::Required => {
                        // A partial line may be on disk; a later append would
                        // reuse this sequence number and break the chain.
                        self.poisoned = true;
                        return Err(AuditError::RequiredSink(r.sink.name().to_owned(), e));
                    }
                    SinkPolicy::BestEffort => {
                        self.failures.push(format!("{}: {e}", r.sink.name()));
                    }
                }
            }
        }
        self.seq += 1;
        self.prev_hash.clone_from(&line_hash);
        Ok(line_hash)
    }

    /// Hash of the last line written (the head to record or sign).
    #[must_use]
    pub fn head(&self) -> &str {
        &self.prev_hash
    }

    /// Best-effort sink failures so far.
    #[must_use]
    pub fn sink_failures(&self) -> &[String] {
        &self.failures
    }
}

/// Outcome of a successful verification.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// Lines verified.
    pub lines: u64,
    /// Hash of the last line.
    pub head: String,
}

/// Why verification failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    /// Unreadable file.
    #[error("cannot read log: {0}")]
    Read(String),
    /// A line is not valid JSON of the expected shape.
    #[error("line {line}: malformed")]
    Malformed {
        /// 1-based line number.
        line: u64,
    },
    /// Sequence number out of order.
    #[error("line {line}: sequence break")]
    Sequence {
        /// 1-based line number.
        line: u64,
    },
    /// `prev_hash` does not link to the previous line.
    #[error("line {line}: chain break")]
    Chain {
        /// 1-based line number.
        line: u64,
    },
    /// `line_hash` does not match the content.
    #[error("line {line}: content altered")]
    Altered {
        /// 1-based line number.
        line: u64,
    },
    /// The first line is not a `ceremony_start` header.
    #[error("missing header line")]
    Header,
    /// The log is empty.
    #[error("empty log")]
    Empty,
    /// The head differs from the recorded one: the tail was truncated or
    /// extended.
    #[error("head mismatch: log ends at {actual}, expected {expected}")]
    Head {
        /// Recorded head.
        expected: String,
        /// Head found.
        actual: String,
    },
}

/// Verify a log file, optionally against a recorded or signed head.
///
/// # Errors
/// The first inconsistency found.
pub fn verify(path: &Path, expected_head: Option<&str>) -> Result<VerifyReport, VerifyError> {
    let file = File::open(path).map_err(|e| VerifyError::Read(e.to_string()))?;
    verify_reader(BufReader::new(file), expected_head)
}

/// Verify from any reader (tests, streamed sinks).
///
/// # Errors
/// The first inconsistency found.
pub fn verify_reader<R: BufRead>(
    reader: R,
    expected_head: Option<&str>,
) -> Result<VerifyReport, VerifyError> {
    let mut prev = GENESIS_HASH.to_owned();
    let mut count = 0u64;
    for (i, raw) in reader.lines().enumerate() {
        let n = i as u64 + 1;
        let raw = raw.map_err(|e| VerifyError::Read(e.to_string()))?;
        let line: Line =
            serde_json::from_str(&raw).map_err(|_| VerifyError::Malformed { line: n })?;
        if line.body.seq != count {
            return Err(VerifyError::Sequence { line: n });
        }
        if count == 0 && line.body.action != Action::CeremonyStart {
            return Err(VerifyError::Header);
        }
        if line.body.prev_hash != prev {
            return Err(VerifyError::Chain { line: n });
        }
        let want = hash_body(&line.body).map_err(|_| VerifyError::Malformed { line: n })?;
        if want != line.line_hash {
            return Err(VerifyError::Altered { line: n });
        }
        prev = line.line_hash;
        count += 1;
    }
    if count == 0 {
        return Err(VerifyError::Empty);
    }
    if let Some(expected) = expected_head {
        if expected != prev {
            return Err(VerifyError::Head {
                expected: expected.to_owned(),
                actual: prev,
            });
        }
    }
    Ok(VerifyReport {
        lines: count,
        head: prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct MemSink(Rc<RefCell<Vec<String>>>);
    impl AuditSink for MemSink {
        fn name(&self) -> &str {
            "mem"
        }
        fn write_line(&mut self, line: &str) -> io::Result<()> {
            self.0.borrow_mut().push(line.to_owned());
            Ok(())
        }
    }

    struct FailSink;
    impl AuditSink for FailSink {
        fn name(&self) -> &str {
            "fail"
        }
        fn write_line(&mut self, _: &str) -> io::Result<()> {
            Err(io::Error::other("down"))
        }
    }

    fn clock() -> Box<dyn FnMut() -> u64> {
        let mut t = 1_700_000_000_000u64;
        Box::new(move || {
            t += 1;
            t
        })
    }

    fn sample(lines: &Rc<RefCell<Vec<String>>>) -> AuditLog {
        let header = Detail::new()
            .text("tool_version", "0.1.0")
            .unwrap()
            .flag("degraded", false)
            .unwrap();
        let mut log = AuditLog::start(
            Box::new(MemSink(lines.clone())),
            clock(),
            "alice",
            "2026-12-17-dus-01",
            header,
        )
        .unwrap();
        log.append(
            "alice",
            Action::UnsealSubmit,
            "node-01",
            Outcome::Ok,
            Some("2/3"),
            Some(Detail::new().fingerprint("client_cert", "AB12").unwrap()),
        )
        .unwrap();
        log.append(
            "alice",
            Action::SealStatus,
            "node-01",
            Outcome::Ok,
            None,
            None,
        )
        .unwrap();
        log
    }

    fn joined(lines: &Rc<RefCell<Vec<String>>>) -> String {
        lines.borrow().join("\n")
    }

    #[test]
    fn chain_verifies_and_head_matches() {
        let lines = Rc::new(RefCell::new(Vec::new()));
        let log = sample(&lines);
        let text = joined(&lines);
        let rep = verify_reader(text.as_bytes(), Some(log.head())).unwrap();
        assert_eq!(rep.lines, 3);
        assert_eq!(rep.head, log.head());
    }

    #[test]
    fn edit_is_detected() {
        let lines = Rc::new(RefCell::new(Vec::new()));
        sample(&lines);
        let text = joined(&lines).replace("node-01", "node-02");
        assert!(matches!(
            verify_reader(text.as_bytes(), None),
            Err(VerifyError::Altered { .. })
        ));
    }

    #[test]
    fn deletion_and_reorder_are_detected() {
        let lines = Rc::new(RefCell::new(Vec::new()));
        sample(&lines);
        let v = lines.borrow().clone();
        let deleted = [v[0].clone(), v[2].clone()].join("\n");
        assert!(matches!(
            verify_reader(deleted.as_bytes(), None),
            Err(VerifyError::Sequence { .. })
        ));
        let swapped = [v[0].clone(), v[2].clone(), v[1].clone()].join("\n");
        assert!(verify_reader(swapped.as_bytes(), None).is_err());
    }

    #[test]
    fn truncation_needs_the_recorded_head() {
        let lines = Rc::new(RefCell::new(Vec::new()));
        let log = sample(&lines);
        let head = log.head().to_owned();
        let v = lines.borrow().clone();
        let cut = v[..2].join("\n");
        assert!(verify_reader(cut.as_bytes(), None).is_ok());
        assert!(matches!(
            verify_reader(cut.as_bytes(), Some(&head)),
            Err(VerifyError::Head { .. })
        ));
    }

    #[test]
    fn missing_header_and_empty_are_rejected() {
        assert_eq!(verify_reader(&b""[..], None), Err(VerifyError::Empty));
        let lines = Rc::new(RefCell::new(Vec::new()));
        sample(&lines);
        let v = lines.borrow().clone();
        // A valid chain that does not start with the header is still wrong.
        let body = serde_json::from_str::<serde_json::Value>(&v[1]).unwrap();
        assert_eq!(body["seq"], 1);
        assert!(verify_reader(v[1].as_bytes(), None).is_err());
    }

    #[test]
    fn details_reject_secret_shapes() {
        assert!(matches!(
            Detail::new().text("note", &"ab".repeat(33)),
            Err(DetailError::SecretValue(_))
        ));
        assert!(matches!(
            Detail::new().text("note", &"Zm9vYmFy".repeat(10)),
            Err(DetailError::SecretValue(_))
        ));
        assert!(matches!(
            Detail::new().text("share", "x"),
            Err(DetailError::SecretKey(_))
        ));
        assert!(matches!(
            Detail::new().number("Root_Token", 1),
            Err(DetailError::SecretKey(_))
        ));
        let ok = Detail::new()
            .sha256("artifact", &Sha256Hex::of(b"blob"))
            .unwrap();
        assert!(ok.0["artifact"].as_str().unwrap().len() == 64);
    }

    #[test]
    fn best_effort_sink_failure_does_not_stop_a_ceremony() {
        let lines = Rc::new(RefCell::new(Vec::new()));
        let mut log = sample(&lines);
        log.add_sink(Box::new(FailSink), SinkPolicy::BestEffort);
        log.append("alice", Action::Join, "ring", Outcome::Ok, None, None)
            .unwrap();
        assert_eq!(log.sink_failures().len(), 1);
    }

    #[test]
    fn required_sink_failure_stops_a_ceremony() {
        let lines = Rc::new(RefCell::new(Vec::new()));
        let mut log = sample(&lines);
        log.add_sink(Box::new(FailSink), SinkPolicy::Required);
        let err = log
            .append("alice", Action::Join, "ring", Outcome::Ok, None, None)
            .unwrap_err();
        assert!(matches!(err, AuditError::RequiredSink(..)));
        // the log refuses to continue past a possibly partial line
        let again = log
            .append("alice", Action::Join, "ring", Outcome::Ok, None, None)
            .unwrap_err();
        assert!(matches!(again, AuditError::Poisoned));
    }

    #[test]
    fn file_sink_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.jsonl");
        FileSink::create(&p).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn file_sink_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.jsonl");
        FileSink::create(&p).unwrap();
        assert!(FileSink::create(&p).is_err());
    }

    #[test]
    fn file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.jsonl");
        let mut log = AuditLog::start(
            Box::new(FileSink::create(&p).unwrap()),
            clock(),
            "alice",
            "c1",
            Detail::new(),
        )
        .unwrap();
        log.append("alice", Action::CaSign, "admin", Outcome::Ok, None, None)
            .unwrap();
        let rep = verify(&p, Some(log.head())).unwrap();
        assert_eq!(rep.lines, 2);
    }
}
