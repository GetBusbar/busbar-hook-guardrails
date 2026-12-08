// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Detector test vectors are fake, and the source never carries one whole. In the secrets.db-uri
//! fixtures every expected secret, and every credential key word in a positive case, is split with the
//! `{-}` marker, so repository secret scanners (Aikido, gitleaks) see no credential-shaped text. The
//! test kit removes the marker before a case is scanned and before matches are compared.

use std::path::PathBuf;

use busbar_hook_guardrails::testkit::{self, Fixtures, SPLIT};

/// Credential key words a generic secret scanner anchors on.
const KEY_WORDS: &[&str] = &["password", "pwd"];

#[test]
fn db_uri_fixtures_carry_no_whole_secret() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("definitions")
        .join("secrets.db-uri")
        .join("fixtures.yaml");
    let raw = std::fs::read_to_string(&path).expect("secrets.db-uri fixtures.yaml");
    let fixtures: Fixtures = serde_saphyr::from_str(&raw).expect("fixtures parse");
    let mut bad = Vec::new();
    for case in &fixtures.cases {
        for e in &case.expect {
            let secret = testkit::unsplit(&e.matched);
            if !e.matched.contains(SPLIT) || raw.contains(&secret) {
                bad.push(format!(
                    "{}: expected secret appears whole; split it with {SPLIT}",
                    case.name
                ));
            }
        }
        if case.expect.is_empty() {
            continue;
        }
        let text = case.text.to_ascii_lowercase();
        for k in KEY_WORDS {
            if text.contains(k) {
                bad.push(format!(
                    "{}: key word {k:?} appears whole; split it with {SPLIT}",
                    case.name
                ));
            }
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}
