// SPDX-License-Identifier: Apache-2.0
//! The commit a node takes from its site repository (design 7.5, 14.2): the
//! head of the branch, signed by a listed key and descending from the commit
//! taken before. The forge enforces the approvals; the node does not count them.
//!
//! `git`, `gpg` and `ssh-keygen` come from `PATH`, and the caller's environment
//! carries the read credential (`GIT_SSH_COMMAND`, `GIT_ASKPASS`).

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;

/// What the node's own configuration says, never the repository.
pub struct Config {
    /// Repository to follow.
    pub url: String,
    /// Protected branch.
    pub branch: String,
    /// Directory of the local clone.
    pub state_dir: PathBuf,
    /// SSH public keys, any one of which may sign the head.
    pub ssh_keys: Vec<String>,
    /// Armored GPG public keys, any one of which may sign the head.
    pub gpg_key_files: Vec<PathBuf>,
}

/// The commit to apply.
#[derive(Debug)]
pub struct Pick {
    /// The head, or the commit accepted before when the head is refused.
    pub commit: String,
    /// Why the head is not taken: to be alerted on.
    pub refused: Option<String>,
    /// Why the repository was not fetched: to be alerted on.
    pub unfetched: Option<String>,
}

/// Nothing can be applied.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SourceError(pub String);

impl From<io::Error> for SourceError {
    fn from(e: io::Error) -> Self {
        Self(e.to_string())
    }
}

/// The last commit whose declaration was accepted. A ref, so that it survives
/// a rewrite of the branch and `git gc`.
const ACCEPTED: &str = "refs/trust/accepted";
const FETCHED: &str = "refs/trust/fetched";

/// The local clone and the keys.
pub struct Source {
    config: Config,
    /// Holds the listed keys and nothing else, so that no key of the user or
    /// the system counts.
    keys: TempDir,
}

impl Source {
    /// Creates the clone if it is not there and loads the keys.
    pub fn open(config: Config) -> Result<Self, SourceError> {
        let keys = tempfile::tempdir()?;
        fs::set_permissions(keys.path(), fs::Permissions::from_mode(0o700))?;
        let signers: String = config
            .ssh_keys
            .iter()
            .map(|key| format!("site {key}\n"))
            .collect();
        fs::write(keys.path().join("allowed_signers"), signers)?;
        let source = Self { config, keys };
        for file in &source.config.gpg_key_files {
            let out = source
                .command("gpg")
                .args(["--batch", "--quiet", "--import"])
                .arg(file)
                .output()?;
            succeeded("gpg --import", &out)?;
        }
        if !source.config.state_dir.join("HEAD").exists() {
            fs::create_dir_all(&source.config.state_dir)?;
            source.git(&["init", "--quiet", "--bare"])?;
        }
        Ok(source)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env("GNUPGHOME", self.keys.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
        command
    }

    fn output(&self, args: &[&str]) -> Result<Output, SourceError> {
        let signers = self.keys.path().join("allowed_signers");
        Ok(self
            .command("git")
            .arg("-c")
            .arg(format!("gpg.ssh.allowedSignersFile={}", signers.display()))
            .arg("--git-dir")
            .arg(&self.config.state_dir)
            .args(args)
            .output()?)
    }

    fn git(&self, args: &[&str]) -> Result<Vec<u8>, SourceError> {
        let out = self.output(args)?;
        succeeded(&format!("git {}", args.join(" ")), &out)?;
        Ok(out.stdout)
    }

    /// The commit a ref names, if it exists.
    fn resolve(&self, name: &str) -> Result<Option<String>, SourceError> {
        let out = self.output(&["rev-parse", "--verify", "--quiet", name])?;
        Ok(out
            .status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned()))
    }

    /// Why `head` may not be taken after `accepted`.
    fn objection(&self, head: &str, accepted: Option<&str>) -> Result<Option<String>, SourceError> {
        if !self.output(&["verify-commit", head])?.status.success() {
            return Ok(Some(format!("{head}: no signature of a listed key")));
        }
        match accepted {
            Some(before)
                if !self
                    .output(&["merge-base", "--is-ancestor", before, head])?
                    .status
                    .success() =>
            {
                Ok(Some(format!(
                    "{head}: its history does not contain the accepted {before}"
                )))
            }
            _ => Ok(None),
        }
    }

    /// Fetches and chooses the commit to apply. An unreachable repository
    /// leaves what was fetched before.
    pub fn pick(&self) -> Result<Pick, SourceError> {
        let refspec = format!("+refs/heads/{}:{FETCHED}", self.config.branch);
        let fetched = self.git(&[
            "fetch",
            "--quiet",
            "--no-tags",
            "--",
            &self.config.url,
            &refspec,
        ]);
        let unfetched = fetched.err().map(|e| e.0);
        let Some(head) = self.resolve(FETCHED)? else {
            return Err(SourceError(
                unfetched.unwrap_or_else(|| "nothing was fetched".into()),
            ));
        };
        let accepted = self.resolve(ACCEPTED)?;
        match self.objection(&head, accepted.as_deref())? {
            None => Ok(Pick {
                commit: head,
                refused: None,
                unfetched,
            }),
            Some(why) => match accepted {
                Some(commit) => Ok(Pick {
                    commit,
                    refused: Some(why),
                    unfetched,
                }),
                None => Err(SourceError(why)),
            },
        }
    }

    /// The commit accepted before, if any.
    pub fn accepted(&self) -> Result<Option<String>, SourceError> {
        self.resolve(ACCEPTED)
    }

    /// The content of `path` in `commit`.
    pub fn read(&self, commit: &str, path: &str) -> Result<Vec<u8>, SourceError> {
        self.git(&["cat-file", "blob", &format!("{commit}:{path}")])
    }

    /// Records that the declaration of `commit` was accepted: no later head
    /// may drop it.
    pub fn accept(&self, commit: &str) -> Result<(), SourceError> {
        self.git(&["update-ref", ACCEPTED, commit]).map(drop)
    }
}

fn succeeded(what: &str, out: &Output) -> Result<(), SourceError> {
    if out.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr);
    Err(SourceError(format!("{what}: {}", why.trim())))
}
