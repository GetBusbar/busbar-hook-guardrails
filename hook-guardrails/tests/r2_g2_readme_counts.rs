// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The README's catalogue figures match the embedded catalogue, so they cannot drift silently.

use busbar_hook_guardrails::{gitleaks, registry};

#[test]
fn readme_counts_match_the_catalogue() {
    let cat = registry::catalogue().expect("catalogue");
    let rules: usize = cat.definitions.iter().map(|d| d.variants.len()).sum();
    let want = format!(
        "- **{} guardrails**, **{rules} detection rules** ({} from Gitleaks v8.30.1), **{} packs**.",
        cat.definitions.len(),
        gitleaks::RULES.len(),
        cat.packs.len()
    );
    let readme = include_str!("../../README.md");
    assert!(readme.contains(&want), "README.md should say: {want}");
}
