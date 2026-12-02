// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every definition parses and compiles, every pack loads, and every fixture passes.

use std::path::PathBuf;

use busbar_hook_guardrails::{registry, testkit, Guardrails};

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
        let yaml = match std::fs::read_to_string(&f) {
            Ok(y) => y,
            Err(_) => {
                failures.push(format!("{}: missing fixtures.yaml", d.id));
                continue;
            }
        };
        match testkit::run_fixtures(&d.id, &yaml) {
            Ok(f) => failures.extend(f),
            Err(e) => failures.push(e),
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
