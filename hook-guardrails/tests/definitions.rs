// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every definition parses and compiles, every pack loads, and every fixture passes.

use std::path::PathBuf;

use busbar_hook_guardrails::{registry, testkit, Guardrails};
use sha2::{Digest, Sha256};

fn test_sha256(data: &[u8]) -> Option<[u8; 32]> {
    let bytes: [u8; 32] = Sha256::digest(data).into();
    Some(bytes)
}

fn defs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("definitions")
}

#[test]
fn catalogue_loads() {
    let cat = registry::catalogue().expect("catalogue");
    assert!(!cat.definitions.is_empty());
}

#[test]
fn every_definition_compiles_alone_in_both_directions() {
    let cat = registry::catalogue().expect("catalogue");
    for d in &cat.definitions {
        // Guardrails that need operator params (canaries, patterns, lists) open with their fixtures' first params.
        let params = std::fs::read_to_string(defs_dir().join(&d.id).join("fixtures.yaml"))
            .ok()
            .and_then(|y| serde_saphyr::from_str::<testkit::Fixtures>(&y).ok())
            .and_then(|f| f.cases.into_iter().find_map(|c| c.params))
            .map(|p| format!(r#", "params": {{"{}": {}}}"#, d.id, p))
            .unwrap_or_default();
        let settings = format!(
            r#"{{"rules": {{"{}": {{"mode": "enforce"}}}}{params}}}"#,
            d.id
        );
        if let Err(e) = Guardrails::open(settings.as_bytes()) {
            panic!("{}: {e}", d.id);
        }
    }
}

#[test]
fn every_pack_opens() {
    let cat = registry::catalogue().expect("catalogue");
    for p in &cat.packs {
        let settings = format!(r#"{{"pack": "{}"}}"#, p.id);
        if let Err(e) = Guardrails::open(settings.as_bytes()) {
            panic!("pack {}: {e}", p.id);
        }
    }
}

#[test]
fn every_definition_has_fixtures_and_they_pass() {
    let cat = registry::catalogue().expect("catalogue");
    let mut failures = Vec::new();
    for d in &cat.definitions {
        let f = defs_dir().join(&d.id).join("fixtures.yaml");
        let yaml = match std::fs::read_to_string(f) {
            Ok(y) => y,
            Err(_) => {
                failures.push(format!("{}: missing fixtures.yaml", d.id));
                continue;
            }
        };
        let sha = test_sha256;
        match testkit::run_fixtures(&d.id, &yaml, Some(&sha)) {
            Ok(f) => failures.extend(f),
            Err(e) => failures.push(e),
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// Repository secret scanners (Aikido "Generic API Key in XML config file") flag any `<add key="..."
/// value="..." />` pair in source, whatever the value. Fixture cases that need that shape (the NuGet
/// ClearTextPassword vectors) carry the `{-}` split marker inside the XML syntax too, so the scanned
/// text is unchanged but no unbroken key/value attribute pair is ever committed.
#[test]
fn no_fixture_commits_an_unsplit_xml_key_value_pair() {
    let cat = registry::catalogue().expect("catalogue");
    let mut hits = Vec::new();
    for d in &cat.definitions {
        let Ok(yaml) = std::fs::read_to_string(defs_dir().join(&d.id).join("fixtures.yaml")) else {
            continue;
        };
        for (n, line) in yaml.lines().enumerate() {
            let shape = line
                .find("<add ")
                .or_else(|| line.find("key=\""))
                .is_some_and(|i| line[i..].contains("value=\""));
            if shape {
                hits.push(format!("{}/fixtures.yaml:{}", d.id, n + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "unsplit XML key/value pair:\n{}",
        hits.join("\n")
    );
}

/// Repository secret scanners read fixtures.yaml raw, before the test kit removes the `{-}` split marker.
/// An `ftp://user:password@host` URL is flagged as a leaked credential when the marker sits inside the
/// password, so the marker must break the `://` itself. Every fixture is checked as it sits on disk.
#[test]
fn fixtures_never_carry_a_whole_ftp_url_with_a_password() {
    let cat = registry::catalogue().expect("catalogue");
    let mut hits = Vec::new();
    for d in &cat.definitions {
        let Ok(yaml) = std::fs::read_to_string(defs_dir().join(&d.id).join("fixtures.yaml")) else {
            continue;
        };
        for (n, line) in yaml.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            let mut rest = lower.as_str();
            while let Some(at) = rest.find("ftp://") {
                let tail = &rest[at + "ftp://".len()..];
                let authority = tail
                    .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '/'))
                    .next()
                    .unwrap_or("");
                if let Some(userinfo) = authority.rsplit_once('@').map(|(u, _)| u) {
                    if userinfo.contains(':') {
                        hits.push(format!("{}/fixtures.yaml:{}: {}", d.id, n + 1, line.trim()));
                    }
                }
                rest = tail;
            }
        }
    }
    assert!(
        hits.is_empty(),
        "split the scheme as `ftp:{{-}}//` so no scanner sees a whole credential URL:\n{}",
        hits.join("\n")
    );
}
