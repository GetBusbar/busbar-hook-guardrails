// SPDX-License-Identifier: Apache-2.0
//! The whole engine with the standard catalogue enforced: never panics, and a rewrite is valid UTF-8 JSON
//! whenever the input was.
#![no_main]
use std::sync::OnceLock;

use busbar_hook_guardrails::{
    registry, Decision, Direction, Grant, Guardrails, Input, Role, Scratch,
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
                    "leak.canary"
                        | "content.custom-regex"
                        | "content.size"
                        | "content.tool-args-schema"
                )
            })
            .map(|d| format!("\"{}\": {{\"mode\": \"enforce\"}}", d.id))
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
            grant: Grant::Ro,
            wire_format: fmt,
            content_type: ct,
            path: "/v1/chat/completions",
            prior_tail: b"",
            tail_at_start: false,
            release_len: None,
            is_final: true,
            deadline: None,
        };
        let d1 = g.screen(&gate_input, &mut s).decision;
        let d2 = g.screen(&gate_input, &mut s).decision;
        assert_eq!(d1, d2, "gate decision must be deterministic");
        assert!(
            !matches!(d1, Decision::Rewrite(_)),
            "1.6.0 never emits Decision::Rewrite"
        );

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
