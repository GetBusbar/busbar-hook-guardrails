// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-17: the documented default action of `injection.hidden-text` is strip for Unicode tag characters
//! (ASCII smuggling) and bidi overrides (Trojan Source), end to end on a real request, not only detected.

pub mod common;

use busbar_hook_guardrails::{Decision, Direction, Guardrails, Metric, Role, Scratch};

const HIDDEN_TEXT: &str = r#"{"rules": {"injection.hidden-text": {}}}"#;

fn screen(content: &str) -> busbar_hook_guardrails::Verdict {
    let g = Guardrails::open(HIDDEN_TEXT.as_bytes()).expect("open");
    let body = format!(r#"{{"model":"m","messages":[{{"role":"user","content":"{content}"}}]}}"#);
    g.screen(
        &common::input(
            body.as_bytes(),
            Direction::Send,
            Role::Gate,
            "openai_chat",
            common::JSON,
        ),
        &mut Scratch::default(),
    )
}

#[test]
fn tag_characters_are_stripped_end_to_end() {
    let v = screen("ab\u{E0041}\u{E0042}\u{E0043}cd");
    assert!(v.counts.iter().any(|c| c.metric == Metric::Stripped));
    match v.decision {
        Decision::Rewrite(out) => {
            let text = String::from_utf8(out).expect("utf8");
            assert!(text.contains(r#""content":"abcd""#), "{text}");
        }
        other => panic!("expected a strip rewrite, got {other:?}"),
    }
}

#[test]
fn bidi_overrides_are_stripped_end_to_end() {
    let v = screen("if \u{202E}admin\u{202C} ok");
    assert!(v.counts.iter().any(|c| c.metric == Metric::Stripped));
    match v.decision {
        Decision::Rewrite(out) => {
            let text = String::from_utf8(out).expect("utf8");
            assert!(text.contains(r#""content":"if admin ok""#), "{text}");
        }
        other => panic!("expected a strip rewrite, got {other:?}"),
    }
}

#[test]
fn a_valid_emoji_flag_tag_sequence_is_left_alone() {
    let flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
    assert_eq!(screen(&format!("x{flag}y")).decision, Decision::Abstain);
}

#[test]
fn a_bidi_isolate_is_audited_not_stripped() {
    let v = screen("a\u{2066}b\u{2069}c");
    assert_eq!(v.decision, Decision::Abstain);
    assert!(v.counts.iter().any(|c| c.metric == Metric::Audited));
}
