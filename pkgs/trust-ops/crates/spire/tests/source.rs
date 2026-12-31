// SPDX-License-Identifier: Apache-2.0
//! The commit a node takes from its site repository (design 7.5, 14.2), with
//! real `git`, `ssh-keygen` and `gpg`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use trust_ops_spire::{Pick, Source};

use common::{Site, run};

fn taken(source: &Source) -> Pick {
    let pick = source.pick().unwrap();
    source.accept(&pick.commit).unwrap();
    pick
}

#[test]
fn a_signed_head_is_taken_and_read() {
    let site = Site::new();
    let commit = site.commit("one", "signer");
    let source = site.source(&[]);
    let pick = source.pick().unwrap();
    assert_eq!(
        (pick.commit.as_str(), pick.refused, pick.unfetched),
        (commit.as_str(), None, None)
    );
    assert_eq!(source.read(&commit, "file").unwrap(), b"one");
    assert!(source.read(&commit, "absent").is_err());
}

#[test]
fn an_unsigned_or_foreign_head_leaves_the_accepted_commit() {
    let site = Site::new();
    let good = site.commit("one", "signer");
    let source = site.source(&[]);
    taken(&source);
    for bad in [
        site.commit_with("unsigned", &[]),
        site.commit("foreign", "stranger"),
    ] {
        site.git(&["reset", "-q", "--hard", &bad]);
        let pick = source.pick().unwrap();
        assert_eq!(pick.commit, good);
        assert!(pick.refused.unwrap().contains("signature"));
    }
}

#[test]
fn without_an_accepted_commit_a_bad_head_gives_nothing() {
    let site = Site::new();
    site.commit_with("unsigned", &[]);
    assert!(site.source(&[]).pick().unwrap_err().0.contains("signature"));
}

#[test]
fn an_older_or_rewritten_head_is_refused() {
    let site = Site::new();
    let first = site.commit("one", "signer");
    let second = site.commit("two", "signer");
    let source = site.source(&[]);
    taken(&source);

    site.git(&["reset", "-q", "--hard", &first]);
    let older = source.pick().unwrap();
    assert_eq!(older.commit, second);
    assert!(older.refused.unwrap().contains("history"));

    site.commit("other", "signer");
    let rewritten = source.pick().unwrap();
    assert_eq!(rewritten.commit, second);
    assert!(rewritten.refused.unwrap().contains("history"));
}

#[test]
fn an_unreachable_repository_leaves_what_was_fetched() {
    let site = Site::new();
    let commit = site.commit("one", "signer");
    let source = site.source(&[]);
    taken(&source);
    fs::rename(site.path("repo"), site.path("away")).unwrap();
    let pick = source.pick().unwrap();
    assert_eq!(pick.commit, commit);
    assert!(pick.unfetched.is_some() && pick.refused.is_none());
}

#[test]
fn a_gpg_key_counts_only_when_it_is_listed() {
    let site = Site::new();
    fs::create_dir(site.path("gnupg")).unwrap();
    run(site.dir.path(), "chmod", &["700", "gnupg"]);
    for name in ["listed", "other"] {
        let id = format!("{name}@example.org");
        run(
            site.dir.path(),
            "gpg",
            &[
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                &id,
                "ed25519",
                "sign",
                "never",
            ],
        );
    }
    let public = run(
        site.dir.path(),
        "gpg",
        &["--armor", "--export", "listed@example.org"],
    );
    fs::write(site.path("listed.pub"), public).unwrap();
    let sign = |name: &str| {
        let key = format!("user.signingkey={name}@example.org");
        [
            "-c",
            "gpg.format=openpgp",
            "-c",
            &key,
            "-c",
            "commit.gpgsign=true",
        ]
        .map(String::from)
    };
    let source = site.source(&[site.path("listed.pub")]);

    let good = site.commit_with("one", &sign("listed"));
    assert_eq!(taken(&source).commit, good);
    site.commit_with("two", &sign("other"));
    let pick = source.pick().unwrap();
    assert_eq!(pick.commit, good);
    assert!(pick.refused.unwrap().contains("signature"));
    run(site.dir.path(), "gpgconf", &["--kill", "all"]);
}
