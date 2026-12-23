// SPDX-License-Identifier: Apache-2.0
//! The whole engine with the standard catalogue enforced: never panics, and a rewrite is valid UTF-8 JSON
//! whenever the input was.
#![no_main]
use std::sync::OnceLock;

use busbar_hook_guardrails::{
    registry, Decision, Direction, EngineMeta, Grant, Guardrails, Input, Role, Scratch,
};
use libfuzzer_sys::fuzz_target;

fn engine() -> &'static Guardrails {
    static G: OnceLock<Guardrails> = OnceLock::new();
    G.get_or_init(|| {
        let cat = registry::catalogue().expect("catalogue");
        let rules: Vec<String> = cat
            .definitions
            .iter()
            .filter(|d| {
                !matches!(
                    d.id.as_str(),
                    "agent.tool-acl"
                        | "leak.canary"
                        | "content.custom-regex"
                        | "content.size"
                        | "content.tool-args-schema"
                )
            })
            .map(|d| format!("\"{}\": {{}}", d.id))
            .collect();
        Guardrails::open(format!("{{\"rules\": {{{}}}}}", rules.join(",")).as_bytes())
            .expect("open")
    })
}

fuzz_target!(|data: &[u8]| {
    let mut s = Scratch::default();
    let g = engine();
    for (fmt, ct) in [
        ("openai_chat", "application/json"),
        ("openai_chat", "text/event-stream"),
        ("anthropic_messages", "application/json"),
        ("mcp", "application/json"),
    ] {
        let gate_input = Input {
            bytes: data,
            direction: Direction::Output,
            role: Role::Gate,
            grant: Grant::Rw,
            wire_format: fmt,
            content_type: ct,
            path: "/v1/chat/completions",
            prior_tail: b"",
            tail_at_start: false,
            release_len: None,
            is_final: true,
            deadline: None,
            message_kind: None,
            meta: EngineMeta::default(),
        };
        let d1 = g.screen(&gate_input, &mut s).decision;
        let d2 = g.screen(&gate_input, &mut s).decision;
        assert_eq!(d1, d2, "gate decision must be deterministic");
        if let Decision::Rewrite(ref out) = d1 {
            assert!(
                core::str::from_utf8(out).is_ok() || core::str::from_utf8(data).is_err(),
                "rewrite of valid UTF-8 input must remain valid UTF-8"
            );
            if ct == "application/json" && serde_json::from_slice::<serde_json::Value>(data).is_ok()
            {
                assert!(
                    serde_json::from_slice::<serde_json::Value>(out).is_ok(),
                    "rewrite of valid JSON input must remain valid JSON"
                );
            }
        }

        let tap_input = Input {
            role: Role::Tap,
            ..gate_input
        };
        assert_eq!(
            g.screen(&tap_input, &mut s).decision,
            Decision::Abstain,
            "tap must always abstain"
        );
    }
});
