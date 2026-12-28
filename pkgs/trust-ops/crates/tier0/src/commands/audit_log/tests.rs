// SPDX-License-Identifier: Apache-2.0
//! The runs form one chain, whatever the clock said.

use super::*;

fn run(dir: &Path, operation: &str, accept: bool) -> Result<PathBuf, String> {
    start(dir, "tester", "example", operation, Detail::new(), accept).map(|(_, p, _)| p)
}

fn stems(dir: &Path) -> Vec<String> {
    read_runs(dir).runs.into_iter().map(|r| r.stem).collect()
}

/// A run whose header is dated `ts`, following whatever is there.
fn run_at(dir: &Path, operation: &str, ts: u64) {
    let tip = read_runs(dir);
    let header = match tip.tip() {
        Some(r) => Detail::new()
            .identifier("prev_run", &r.stem)
            .and_then(|d| d.sha256("prev_run_head", &Sha256Hex::from_hex(&r.head).unwrap())),
        None => Detail::new().identifier("prev_run", "none"),
    }
    .unwrap();
    let id = format!("example-{ts}-1-{operation}");
    let sink = FileSink::create(&dir.join(format!("{id}.jsonl"))).unwrap();
    AuditLog::start(Box::new(sink), Box::new(move || ts), "tester", &id, header).unwrap();
}

#[test]
fn the_order_is_the_chain_not_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let year = 365 * 24 * 3_600_000;
    run_at(d, "a", now_ms());
    run_at(d, "b", now_ms() + year);
    let err = run(d, "c", false).unwrap_err();
    assert!(err.contains("behind the newest audit run"), "{err}");
    run(d, "c", true).unwrap();
    let runs = read_runs(d);
    assert_eq!(runs.problems, Vec::<String>::new());
    let order = stems(d);
    assert!(
        order[1].ends_with("-b") && order[2].ends_with("-c"),
        "{order:?}"
    );
}

#[test]
fn an_unfinished_line_does_not_break_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let first = run(d, "a", false).unwrap();
    let mut text = std::fs::read(&first).unwrap();
    text.extend_from_slice(b"{\"seq\":1,");
    std::fs::write(&first, text).unwrap();
    // a run that crashed before its header
    std::fs::write(d.join("example-0-0-empty.jsonl"), b"{\"se").unwrap();
    run(d, "b", false).unwrap();
    let runs = read_runs(d);
    assert_eq!(runs.problems, Vec::<String>::new());
    assert!(runs.runs[0].unfinished);
    assert_eq!(runs.runs.len(), 2);
}

#[test]
fn a_removed_run_is_a_problem() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    run(d, "a", false).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let second = run(d, "b", false).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    run(d, "c", false).unwrap();
    std::fs::remove_file(second).unwrap();
    let runs = read_runs(d);
    assert_eq!(runs.problems.len(), 1, "{:?}", runs.problems);
}

/// Two runs at once would follow the same predecessor and fork the chain for
/// good.
#[test]
fn a_second_run_waits_for_the_first_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let open = || start(d, "tester", "example", "a", Detail::new(), false);
    let first = open().unwrap();
    let err = open().err().unwrap();
    assert!(err.contains("another run"), "{err}");
    drop(first);
    std::thread::sleep(std::time::Duration::from_millis(2));
    open().unwrap();
    assert_eq!(read_runs(d).problems, Vec::<String>::new());
}
