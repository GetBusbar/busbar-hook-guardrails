// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Contract tests for `settings.schema.json`: validates all 7 packs, the 4 canonical actions
//! (`audit`, `mask`, `strip`, `block`, plus `off`), and absence of `enforce`/`monitor` mode fields.

use busbar_hook_guardrails::{registry, Guardrails, SCHEMA};
use serde_json::Value;

#[test]
fn settings_schema_is_valid_json_and_lists_every_pack() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("settings.schema.json is valid JSON");
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    let schema_packs: Vec<&str> = schema["properties"]["pack"]["enum"]
        .as_array()
        .expect("pack enum")
        .iter()
        .map(|v| v.as_str().expect("pack string"))
        .collect();
    let cat = registry::catalogue().expect("catalogue");
    let mut cat_packs: Vec<&str> = cat.packs.iter().map(|p| p.id.as_str()).collect();
    cat_packs.sort();
    assert_eq!(schema_packs, cat_packs);
}

#[test]
fn split_finding_description_distinguishes_the_two_behaviors() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("settings schema");
    let description = schema["properties"]["split_finding"]["description"]
        .as_str()
        .expect("split_finding description");
    assert!(description.contains("`split_unmasked`"));
    assert!(description.contains("`count`"));
    assert!(description.contains("`block`") && description.contains("split-specific"));
}

#[test]
fn settings_schema_exposes_four_actions_and_no_mode_fields() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("settings.schema.json is valid JSON");
    let actions: Vec<&str> = schema["$defs"]["action"]["enum"]
        .as_array()
        .expect("action enum")
        .iter()
        .map(|v| v.as_str().expect("action string"))
        .collect();
    assert_eq!(actions, vec!["off", "audit", "mask", "strip", "block"]);
    assert!(schema["properties"].get("default_mode").is_none());
    assert!(schema["$defs"].get("mode").is_none());
    assert!(schema["$defs"]["rule"]["properties"].get("mode").is_none());
    assert_eq!(
        schema["properties"]["count"]["enum"],
        serde_json::json!(["new"])
    );
    assert_eq!(
        schema["properties"]["unsupported_format"]["enum"],
        serde_json::json!(["reject", "pass", "text"])
    );
    assert_eq!(
        schema["$defs"]["rule"]["properties"]["threshold"]["minimum"],
        0
    );
    assert_eq!(
        schema["$defs"]["rule"]["properties"]["threshold"]["maximum"],
        1
    );
    assert!(Guardrails::open(
        br#"{"count":"new","rules":{"pii.payment-card":{"action":"block","threshold":0.5}}}"#
    )
    .is_ok());
    assert!(Guardrails::open(br#"{"rules":{"pii.payment-card":{"action":"mask"}}}"#).is_ok());
    assert!(Guardrails::open(br#"{"rules":{"injection.hidden-text":{"action":"strip"}}}"#).is_ok());
    assert!(Guardrails::open(br#"{"rules":{"pii.email":{"action":"audit"}}}"#).is_ok());
    // Legacy monitor/enforce keys are rejected as unknown.
    assert!(Guardrails::open(br#"{"default_mode":"enforce"}"#).is_err());
    assert!(Guardrails::open(br#"{"rules":{"pii.payment-card":{"mode":"monitor"}}}"#).is_err());
}

/// L2: the schema has no nullable setting, so an explicit `null` is refused at open like a schema violation.
#[test]
fn explicit_null_settings_are_refused_like_the_schema() {
    for doc in [
        br#"{"pack":null}"#.as_slice(),
        br#"{"rules":null}"#,
        br#"{"opaque":null}"#,
        br#"{"unsupported_format":null}"#,
        br#"{"refuse_logprobs":null}"#,
        br#"{"rules":{"pii.payment-card":{"action":null}}}"#,
        br#"{"rules":{"pii.payment-card":{"threshold":null}}}"#,
    ] {
        assert!(
            Guardrails::open(doc).is_err(),
            "{} must be refused",
            String::from_utf8_lossy(doc)
        );
    }
    assert!(Guardrails::open(br#"{"pack":"payment-cards"}"#).is_ok());
}

#[test]
fn empty_default_region_strings_are_refused_unconditionally() {
    let Err(err) = Guardrails::open(br#"{"default_region":[""]}"#) else {
        panic!("expected empty default_region to be refused");
    };
    assert!(err.contains("default_region"), "{err}");
}

#[test]
fn settings_schema_enforces_conditional_params_for_explicitly_enabled_modules() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("settings.schema.json is valid JSON");
    let all_of = schema["allOf"]
        .as_array()
        .expect("settings.schema.json must carry allOf conditional param rules");
    for id in [
        "agent.tool-acl",
        "leak.canary",
        "content.custom-regex",
        "content.size",
        "content.tool-args-schema",
    ] {
        let found = all_of.iter().any(|entry| {
            entry["then"]["properties"]["params"]["required"]
                .as_array()
                .is_some_and(|req| req.iter().any(|v| v.as_str() == Some(id)))
        });
        assert!(found, "missing conditional params requirement for {id}");
    }
    let count_desc = schema["properties"]["count"]["description"]
        .as_str()
        .expect("count description");
    assert!(
        count_desc.contains("block_scope"),
        "count description should document block_scope history audit counts: {count_desc}"
    );
}
