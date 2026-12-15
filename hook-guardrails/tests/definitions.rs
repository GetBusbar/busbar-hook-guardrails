// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every definition parses and compiles, every pack loads, every fixture passes, and build/README/pack/regex
//! invariants hold.

pub mod common;

use std::path::PathBuf;

use busbar_hook_guardrails::testkit::{self, Fixtures, SPLIT};
use busbar_hook_guardrails::{
    gitleaks, registry, Action, Decision, Direction, Guardrails, Metric, Role, Scratch,
};
use regex_automata::meta::Regex;
use regex_automata::nfa::thompson::{Compiler, Config, WhichCaptures};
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
        // Guardrails that need operator params (canaries, patterns, lists) open with their fixtures' first params,
        // or a minimal valid sample for whole-call modules whose fixtures live in unit tests.
        let params = std::fs::read_to_string(defs_dir().join(&d.id).join("fixtures.yaml"))
            .ok()
            .and_then(|y| serde_saphyr::from_str::<testkit::Fixtures>(&y).ok())
            .and_then(|f| f.cases.into_iter().find_map(|c| c.params))
            .map(|p| format!(r#", "params": {{"{}": {}}}"#, d.id, p))
            .unwrap_or_else(|| match d.id.as_str() {
                "agent.tool-acl" => {
                    r#", "params": {"agent.tool-acl": {"deny": ["dangerous_*"]}}"#.to_owned()
                }
                "content.size" => {
                    r#", "params": {"content.size": {"max_body_bytes": 1024}}"#.to_owned()
                }
                "content.tool-args-schema" => {
                    r#", "params": {"content.tool-args-schema": {"tools": {"ping": {"type": "object"}}}}"#
                        .to_owned()
                }
                _ => String::new(),
            });
        let settings = format!(r#"{{"rules": {{"{}": {{}}}}{params}}}"#, d.id);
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

#[test]
fn every_non_generated_variant_has_a_positive_fixture() {
    let cat = registry::catalogue().expect("catalogue");
    let mut missing = Vec::new();
    for d in &cat.definitions {
        if d.id == "secrets.gitleaks" {
            continue;
        }
        let path = defs_dir().join(&d.id).join("fixtures.yaml");
        let yaml = std::fs::read_to_string(&path).expect("fixtures.yaml");
        let fx: Fixtures = serde_saphyr::from_str(&yaml).expect("parse fixtures");
        if fx.cases.is_empty() {
            continue;
        }
        let covered: std::collections::HashSet<&str> = fx
            .cases
            .iter()
            .flat_map(|c| c.expect.iter().map(|e| e.variant.as_str()))
            .collect();
        for v in &d.variants {
            if d.id == "pii.phone" && v.id == "national" {
                continue;
            }
            if !covered.contains(v.id.as_str()) {
                missing.push(format!("{}/{}", d.id, v.id));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "variants without a positive fixture:\n{}",
        missing.join("\n")
    );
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

#[test]
fn db_uri_fixtures_carry_no_whole_secret() {
    let path = defs_dir().join("secrets.db-uri").join("fixtures.yaml");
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
        for k in ["password", "pwd"] {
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

#[test]
fn every_definition_directory_is_in_the_catalogue() {
    let on_disk = std::fs::read_dir(defs_dir())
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

#[test]
fn health_identifiers_masks_a_bare_ssn_next_to_its_label() {
    let g = common::open(r#"{"pack": "health-identifiers"}"#);
    let body = br#"{"model":"m","messages":[{"role":"user","content":"patient SSN: 123456789"}]}"#;
    let v = g.screen(
        &common::input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            common::JSON,
        ),
        &mut Scratch::default(),
    );
    match v.decision {
        Decision::Rewrite(out) => {
            let text = String::from_utf8(out).expect("utf8");
            assert!(!text.contains("123456789"), "{text}");
            assert!(text.contains("[SSN]") || text.contains("****"), "{text}");
        }
        other => panic!("expected a mask rewrite, got {other:?}"),
    }
    assert!(v.counts.iter().any(|c| c.metric == Metric::Masked));
}

#[test]
fn owasp_pack_names_the_guardrails_section_8_maps() {
    let cat = registry::catalogue().expect("catalogue");
    let p = cat
        .packs
        .iter()
        .find(|p| p.id == "owasp-llm-top-10")
        .expect("owasp pack");
    for id in [
        "leak.canary",
        "content.size",
        "content.params-limit",
        "content.json-schema",
        "content.tool-args-schema",
    ] {
        assert!(
            p.rules.contains_key(id),
            "owasp-llm-top-10 does not name {id}"
        );
    }
}

#[test]
fn default_block_actions_are_pinned_for_params_limit_and_private_key() {
    let cat = registry::catalogue().expect("catalogue");
    let params_limit = cat
        .definitions
        .iter()
        .find(|d| d.id == "content.params-limit")
        .expect("content.params-limit");
    for vid in ["over-max", "denied-param"] {
        let v = params_limit
            .variants
            .iter()
            .find(|v| v.id == vid)
            .unwrap_or_else(|| panic!("missing variant {vid}"));
        assert_eq!(
            v.default_action,
            Action::Block,
            "content.params-limit/{vid} default must be block"
        );
    }
    let pk = cat
        .definitions
        .iter()
        .find(|d| d.id == "secrets.private-key")
        .expect("secrets.private-key");
    let full = pk
        .variants
        .iter()
        .find(|v| v.id == "full")
        .expect("secrets.private-key/full");
    assert_eq!(full.default_action, Action::Block);
    assert!(full.default_action_by_direction.is_none());
    let header = pk
        .variants
        .iter()
        .find(|v| v.id == "header")
        .expect("secrets.private-key/header");
    let by_dir = header
        .default_action_by_direction
        .expect("secrets.private-key/header must set default_action_by_direction");
    assert_eq!(by_dir.send, Action::Audit);
    assert_eq!(by_dir.output, Action::Block);
}

/// The meta regex default NFA size limit, which `compile.rs` builds definition patterns with.
const META_DEFAULT_NFA_LIMIT: usize = 10 * (1 << 20);

fn email_pattern() -> &'static str {
    let cat = registry::catalogue().expect("catalogue");
    let d = cat
        .definitions
        .iter()
        .find(|d| d.id == "pii.email")
        .expect("pii.email");
    let v = d
        .variants
        .iter()
        .find(|v| v.id == "email")
        .expect("email variant");
    v.pattern.as_deref().expect("email pattern")
}

#[test]
fn email_pattern_fits_the_nfa_size_limit_forward_and_reverse() {
    let p = email_pattern();
    for reverse in [false, true] {
        let built = Compiler::new()
            .configure(
                Config::new()
                    .nfa_size_limit(Some(META_DEFAULT_NFA_LIMIT))
                    .reverse(reverse)
                    .which_captures(WhichCaptures::None),
            )
            .build(p);
        if let Err(e) = built {
            panic!("pii.email NFA (reverse: {reverse}) does not fit: {e}");
        }
    }
}

#[test]
fn email_pattern_finds_long_idn_labels_and_stops_at_cjk_punctuation() {
    let re = Regex::new(email_pattern()).expect("pii.email compiles");
    let label = "д".repeat(63);
    let text = format!("mail user@{label}.пример.рф now");
    let m = re.find(text.as_str()).expect("idn address");
    assert_eq!(&text[m.range()], format!("user@{label}.пример.рф"));
    let text = "请联系bob@example.com。www.example.org";
    let m = re.find(text).expect("address before 。");
    assert_eq!(&text[m.range()], "bob@example.com");
}

#[test]
fn embedded_json_catalogue_matches_source_yaml_definitions_and_packs() {
    let cat = registry::catalogue().expect("catalogue");
    for d in &cat.definitions {
        let path = defs_dir().join(&d.id).join("def.yaml");
        let yaml = std::fs::read_to_string(&path).expect("def.yaml");
        let mut from_yaml =
            busbar_hook_guardrails::def::parse_definition(&d.id, &yaml).expect("parse yaml def");
        if from_yaml.id == "secrets.gitleaks" {
            from_yaml.variants.extend(gitleaks::variants());
        }
        assert_eq!(
            format!("{d:?}"),
            format!("{from_yaml:?}"),
            "JSON-decoded definition {} diverged from YAML",
            d.id
        );
    }
    let packs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packs");
    for p in &cat.packs {
        let path = packs_dir.join(format!("{}.yaml", p.id));
        let yaml = std::fs::read_to_string(&path).expect("pack yaml");
        let from_yaml =
            busbar_hook_guardrails::def::parse_pack(&p.id, &yaml).expect("parse yaml pack");
        assert_eq!(
            format!("{p:?}"),
            format!("{from_yaml:?}"),
            "JSON-decoded pack {} diverged from YAML",
            p.id
        );
    }
}
