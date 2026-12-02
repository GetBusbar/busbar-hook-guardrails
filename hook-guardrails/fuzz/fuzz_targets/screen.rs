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
            .map(|d| format!("\"{}\": {{\"mode\": \"enforce\"}}", d.id))
            .collect();
        Guardrails::open(format!("{{\"rules\": {{{}}}}}", rules.join(",")).as_bytes())
            .expect("open")
    })
}

fuzz_target!(|data: &[u8]| {
    let mut s = Scratch::default();
    for (fmt, ct) in [
        ("openai_chat", "application/json"),
        ("openai_chat", "text/event-stream"),
        ("anthropic_messages", "application/json"),
        ("mcp", "application/json"),
    ] {
        let input = Input {
            bytes: data,
            direction: Direction::Output,
            role: Role::Gate,
            grant: Grant::Rw,
            wire_format: fmt,
            content_type: ct,
            path: "/v1/chat/completions",
            prior_tail: b"",
            release_len: None,
            is_final: true,
            deadline: None,
        };
        if let Decision::Rewrite(x) = engine().screen(&input, &mut s).decision {
            if ct == "application/json" && serde_json_valid(data) {
                assert!(serde_json_valid(&x), "a rewrite broke valid JSON");
            }
        }
    }
});

fn serde_json_valid(b: &[u8]) -> bool {
    let mut v = Valid;
    matches!(busbar_hook_guardrails::json::walk(b, 0, &mut v), Ok(busbar_hook_guardrails::json::End::Complete(n)) if b[n..].iter().all(|c| c.is_ascii_whitespace()))
}

struct Valid;
impl<'a> busbar_hook_guardrails::json::Visitor<'a> for Valid {}
