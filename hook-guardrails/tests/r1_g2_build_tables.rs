// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The build-generated tables hold everything on disk: no definition is dropped and the Gitleaks rules are
//! converted (a build that read nothing must not pass as an empty catalogue).

use std::path::PathBuf;

use busbar_hook_guardrails::{gitleaks, registry};

#[test]
fn every_definition_directory_is_in_the_catalogue() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("definitions");
    let on_disk = std::fs::read_dir(&dir)
        .expect("definitions dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.join("def.yaml").is_file())
        .count();
    let cat = registry::catalogue().expect("catalogue");
    assert!(on_disk > 0);
    assert_eq!(cat.definitions.len(), on_disk);
}

#[test]
fn gitleaks_rules_are_converted() {
    assert_eq!(gitleaks::RULES.len(), 220);
    assert_eq!(gitleaks::variants().len(), 220);
}
