// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-17: the documented default action of `injection.hidden-text` is strip for Unicode tag characters
//! (ASCII smuggling) and bidi overrides (Trojan Source), end to end on a real request, not only detected.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch,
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

#[test]
fn tag_characters_are_blocked_in_160_block_only_mode() {
    let v = screen("ab\u{E0041}\u{E0042}\u{E0043}cd");
    assert!(v.counts.iter().any(|c| c.metric == Metric::Blocked));
    match v.decision {
        Decision::Reject(RejectReason::Blocked(id)) => {
            assert_eq!(id.as_ref(), "injection.hidden-text")
        }
        other => panic!("expected a block, got {other:?}"),
    }
}

#[test]
fn bidi_overrides_are_blocked_in_160_block_only_mode() {
    let v = screen("if \u{202E}admin\u{202C} ok");
    assert!(v.counts.iter().any(|c| c.metric == Metric::Blocked));
    match v.decision {
        Decision::Reject(RejectReason::Blocked(id)) => {
            assert_eq!(id.as_ref(), "injection.hidden-text")
        }
        other => panic!("expected a block, got {other:?}"),
    }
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
