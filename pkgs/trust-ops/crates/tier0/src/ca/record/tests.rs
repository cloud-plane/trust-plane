// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

use super::*;

fn record() -> CaRecordFile {
    CaRecordFile {
        ca: "root".into(),
        env: "dev".into(),
        build: BUILD.into(),
        set_id: "00".repeat(16),
        curve: "P-384".into(),
        public_key_sha256: "ab".repeat(32),
        threshold: 5,
        holders: vec![RecordHolder {
            name: "t0-1".into(),
            fingerprint: "A".repeat(40),
            piv_object: "5f0001".into(),
            artifact_sha256: "cd".repeat(32),
        }],
        certificate_sha256: None,
    }
}

#[test]
fn a_record_round_trips() {
    let r = record();
    assert_eq!(CaRecordFile::parse(&r.to_json().unwrap()).unwrap(), r);
}

#[test]
fn unknown_fields_are_refused() {
    let mut v: serde_json::Value = serde_json::to_value(record()).unwrap();
    v["extra"] = true.into();
    assert!(CaRecordFile::parse(&v.to_string()).is_err());
}
