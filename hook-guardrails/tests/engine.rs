// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end behaviour of `screen` on real wire shapes.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch,
};

const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;
const MONITOR_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#;

fn input<'a>(bytes: &'a [u8], dir: Direction, role: Role, fmt: &'a str, ct: &'a str) -> Input<'a> {
    Input {
        bytes,
        direction: dir,
        role,
        grant: Grant::Rw,
        wire_format: fmt,
        content_type: ct,
        path: "/v1/chat/completions",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
    }
}

#[test]
fn openai_request_card_is_blocked_in_160() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body =
        br#"{"model":"m","messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
    assert!(v.counts.iter().any(|c| c.metric == Metric::Blocked));
}

#[test]
fn clean_request_abstains() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"model":"m","messages":[{"role":"user","content":"hello there"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}

#[test]
fn sse_value_split_across_events_is_blocked_in_160() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card 4111 1111\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" 1111 1111 ok\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
    );
    let v = g.screen(
        &input(
            body.as_bytes(),
            Direction::Output,
            Role::Gate,
            "openai_chat",
            "text/event-stream",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
}

#[test]
fn match_running_into_the_holdback_is_deferred() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card 4111 1111 1111 1111\"}}]}\n\n";
    let mut i = input(
        body.as_bytes(),
        Direction::Output,
        Role::Gate,
        "openai_chat",
        "text/event-stream",
    );
    i.is_final = false;
    i.release_len = Some(10);
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(
        v.decision,
        Decision::Abstain,
        "the next window sees it whole"
    );
}

#[test]
fn tap_never_changes_traffic_and_counts_would_mask() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Tap,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(v.counts.iter().any(|c| c.metric == Metric::WouldMask));
}

/// R7: an enforce-mode variant belongs to the gate alone. A tap in the same scope neither counts `would_mask`
/// for it nor counts it `detected` a second time.
#[test]
fn tap_does_not_count_an_enforce_mode_finding() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"}]}"#;
    let card = |v: &busbar_hook_guardrails::Verdict, m: Metric| {
        v.counts
            .iter()
            .any(|c| c.metric == m && c.guardrail.as_deref() == Some("pii.payment-card"))
    };
    let gate = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(card(&gate, Metric::Detected), "{:?}", gate.counts);
    let tap = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Tap,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(tap.decision, Decision::Abstain);
    assert!(!card(&tap, Metric::WouldMask), "{:?}", tap.counts);
    assert!(!card(&tap, Metric::Detected), "{:?}", tap.counts);
}

#[test]
fn block_in_history_shadow_audits_block_in_new_turn_refuses() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action": "block"}}}"#,
    )
    .expect("open");
    let history = br#"{"messages":[{"role":"user","content":"4111111111111111"},{"role":"assistant","content":"ok"},{"role":"user","content":"thanks"}]}"#;
    let v = g.screen(
        &input(
            history,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(v.counts.iter().any(|c| c.metric == Metric::Detected));
    assert!(v.counts.iter().any(|c| c.metric == Metric::Logged));
    let new = br#"{"messages":[{"role":"assistant","content":"ok"},{"role":"user","content":"4111111111111111"}]}"#;
    let v = g.screen(
        &input(
            new,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));
}

#[test]
fn logprobs_request_is_refused_when_configured() {
    let g = Guardrails::open(
        br#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {"mode": "enforce"}}}"#,
    )
    .expect("open");
    let body = br#"{"logprobs":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Reject(RejectReason::Logprobs));
}

#[test]
fn ro_grant_blocks_cleanly_without_needing_rw() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"4111111111111111"}]}"#;
    let mut i = input(
        body,
        Direction::Send,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.grant = Grant::Ro;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));
}

#[test]
fn unknown_text_format_fails_closed_for_gates_only() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = b"{\"x\":1}";
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "nope",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Reject(RejectReason::UnknownFormat));
    let v = g.screen(
        &input(body, Direction::Send, Role::Tap, "nope", "application/json"),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}

#[test]
fn anthropic_thinking_is_signed_and_blocked_without_editing() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"content":[{"type":"thinking","thinking":"card 4111111111111111","signature":"abc"},{"type":"text","text":"done"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Output,
            Role::Gate,
            "anthropic_messages",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));
    assert!(v.counts.iter().any(|c| c.metric == Metric::Blocked));
}
