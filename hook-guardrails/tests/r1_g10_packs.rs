// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Packs carry the guardrails their documentation names (GUARDRAILS §8).

use busbar_hook_guardrails::{
    registry, Decision, Direction, Grant, Guardrails, Input, Role, Scratch,
};

#[test]
fn health_identifiers_masks_a_bare_ssn_next_to_its_label() {
    let g = Guardrails::open(br#"{"pack": "health-identifiers"}"#).expect("open");
    let body = br#"{"model":"m","messages":[{"role":"user","content":"patient SSN: 123456789"}]}"#;
    let v = g.screen(
        &Input {
            bytes: body,
            direction: Direction::Send,
            role: Role::Gate,
            grant: Grant::Rw,
            wire_format: "openai_chat",
            content_type: "application/json",
            path: "/v1/chat/completions",
            prior_tail: b"",
            tail_at_start: false,
            release_len: None,
            is_final: true,
            deadline: None,
        },
        &mut Scratch::default(),
    );
    match v.decision {
        Decision::Rewrite(b) => {
            let out = String::from_utf8(b).expect("utf8");
            assert!(!out.contains("123456789"), "SSN left in {out}");
        }
        other => panic!("expected a rewrite, got {other:?}"),
    }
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
