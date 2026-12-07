// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-17: the documented default action of `injection.hidden-text` is strip for Unicode tag characters
//! (ASCII smuggling) and bidi overrides (Trojan Source), end to end on a real request, not only detected.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, Role, Scratch,
};

const ENFORCE: &str = r#"{"rules": {"injection.hidden-text": {"mode": "enforce"}}}"#;

fn screen(content: &str) -> busbar_hook_guardrails::Verdict {
    let g = Guardrails::open(ENFORCE.as_bytes()).expect("open");
    let body = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{content}"}}]}}"#);
    g.screen(
        &Input {
            bytes: body.as_bytes(),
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
    )
}

fn rewritten(content: &str) -> String {
    match screen(content).decision {
        Decision::Rewrite(b) => String::from_utf8(b).expect("utf8"),
        other => panic!("expected a rewrite, got {other:?}"),
    }
}

fn request(content: &str) -> String {
    format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{content}"}}]}}"#)
}

#[test]
fn tag_characters_are_stripped_from_the_request() {
    let v = screen("ab\u{E0041}\u{E0042}\u{E0043}cd");
    assert!(v.counts.iter().any(|c| c.metric == Metric::Stripped));
    match v.decision {
        Decision::Rewrite(b) => assert_eq!(String::from_utf8(b).unwrap(), request("abcd")),
        other => panic!("expected a rewrite, got {other:?}"),
    }
}

#[test]
fn bidi_overrides_are_stripped_from_the_request() {
    assert_eq!(
        rewritten("if \u{202E}admin\u{202C} ok"),
        request("if admin ok")
    );
}

#[test]
fn a_valid_emoji_flag_tag_sequence_is_left_alone() {
    let flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
    assert_eq!(screen(&format!("x{flag}y")).decision, Decision::Abstain);
}

#[test]
fn a_bidi_isolate_is_logged_not_stripped() {
    assert_eq!(screen("a\u{2066}b\u{2069}c").decision, Decision::Abstain);
}
