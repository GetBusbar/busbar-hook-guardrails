// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 2, group g1: monitor-mode alert counting, continued document windows (PRIOR_TAIL context,
//! plain text not degraded, edits outside JSON strings), and a tap's empty final window.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch, Unscreened,
    Verdict,
};

const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;
const MONITOR_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#;

fn input<'a>(bytes: &'a [u8], role: Role, wire: &'a str, ct: &'a str) -> Input<'a> {
    Input {
        bytes,
        direction: Direction::Output,
        role,
        grant: Grant::Rw,
        wire_format: wire,
        content_type: ct,
        path: "/v1/chat/completions",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
    }
}

fn has(v: &Verdict, m: Metric) -> bool {
    v.counts.iter().any(|c| c.metric == m)
}

/// R11: a monitor-mode variant whose action is `alert` counts `would_alert`, never `alerted`.
#[test]
fn monitor_alert_counts_would_alert() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "monitor", "action": "alert"}}}"#,
    )
    .expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;
    let mut i = input(body, Role::Tap, "openai_chat", "application/json");
    i.direction = Direction::Send;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::WouldAlert), "{:?}", v.counts);
    assert!(!has(&v, Metric::Alerted), "{:?}", v.counts);
}

/// R12: a tap on a plain-text unit sees a value split across two windows whole through PRIOR_TAIL.
#[test]
fn tap_sees_a_plain_text_value_split_across_windows() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let mut i = input(b" 1111 1111 thanks", Role::Tap, "text", "text/plain");
    i.prior_tail = b"hello card 4111 1111";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::WouldMask), "{:?}", v.counts);
    // R13 / R44: plain text loses nothing when continued: it is not degraded.
    assert!(
        !has(&v, Metric::Unscreened(Unscreened::Degraded)),
        "{:?}",
        v.counts
    );
}

/// R12: a gate blocks a value straddling the window boundary and counts it split.
#[test]
fn gate_blocks_a_split_plain_text_value() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = input(b" 1111 1111 thanks", Role::Gate, "text", "text/plain");
    i.prior_tail = b"hello card 4111 1111";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
    assert!(
        has(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
        "{:?}",
        v.counts
    );
    assert!(has(&v, Metric::Blocked), "{:?}", v.counts);
}

/// R13 / R44: a continued plain-text window blocks a card after a literal backslash.
#[test]
fn continued_plain_text_is_not_checked_as_json() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = input(
        br"path C:\4111 1111 1111 1111 end",
        Role::Gate,
        "text",
        "text/plain",
    );
    i.prior_tail = b"earlier text ";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
}

const GEMINI_TAIL: &str =
    r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"pay","args":{"note":"x","#;

/// R43 / R183: in a degraded JSON window, block-only mode refuses both bare numbers and strings cleanly.
#[test]
fn degraded_window_blocks_card_without_splicing_json() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = input(
        br#""card": 4111111111111111}}}]}}]}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.prior_tail = GEMINI_TAIL.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
    let mut i = input(
        br#""card": "4111111111111111"}}}]}}]}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.prior_tail = GEMINI_TAIL.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
}

/// R45: a tap defers a match running into the end of an open window; an empty final window counts it from
/// PRIOR_TAIL.
#[test]
fn tap_counts_a_deferred_match_on_an_empty_final_window() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let first = b"contact card 4111 1111 1111 1111";
    let mut i = input(first, Role::Tap, "text", "text/plain");
    i.is_final = false;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(!has(&v, Metric::WouldMask), "{:?}", v.counts);
    let mut i = input(b"", Role::Tap, "text", "text/plain");
    i.prior_tail = first;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert!(has(&v, Metric::WouldMask), "{:?}", v.counts);
}
