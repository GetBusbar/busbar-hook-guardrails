// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 1, cross-group engine fixes: SSE resync from the first event boundary, continued windows
//! that can't be resynced, Masked counted only when something was edited, signed history under
//! `signed_finding: block`, and per-message `content.size` counting.

use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch,
    Unscreened, Verdict,
};

const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;
const MONITOR_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#;
const SSE: &str = "text/event-stream";

fn input<'a>(bytes: &'a [u8], dir: Direction, role: Role, wire: &'a str, ct: &'a str) -> Input<'a> {
    Input {
        bytes,
        direction: dir,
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

fn delta(text: &str) -> String {
    format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n")
}

const FINISH: &str =
    "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n";

/// F17 / F88: a value split across two events of PRIOR_TAIL and the new window is seen whole, because the tail
/// is reparsed from its first event boundary, not only from the start of its last event.
#[test]
fn tap_sees_a_value_split_across_events_of_the_tail() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let e2 = delta(" 1111 1111");
    let cut = e2.find("1111 11").expect("cut") + "1111 11".len();
    let tail = format!("\"}}}}]}}\n\n{}{}", delta("card 4111 1111"), &e2[..cut]);
    let bytes = format!("{}{FINISH}", &e2[cut..]);
    let mut i = input(
        bytes.as_bytes(),
        Direction::Output,
        Role::Tap,
        "openai_chat",
        SSE,
    );
    i.prior_tail = tail.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::WouldMask), "{:?}", v.counts);
}

/// F96: a continued SSE window whose tail holds no event boundary starts mid-event: its leading fragment can't
/// be screened, so it is counted `short_tail` and a gate fails closed, unless core states the tail starts the
/// unit.
#[test]
fn sse_window_without_a_resync_point_fails_closed() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let e = delta("card 4111 1111 1111 1111 thanks");
    let cut = e.find("1111 1111 1111").expect("cut");
    let (tail, rest) = e.split_at(cut);
    let bytes = format!("{rest}{FINISH}");
    let mut i = input(
        bytes.as_bytes(),
        Direction::Output,
        Role::Gate,
        "openai_chat",
        SSE,
    );
    i.prior_tail = tail.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed));
    assert!(
        has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // A tap counts it and never changes traffic (taps carry monitor-mode variants only, R7).
    let g_tap = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    i.role = Role::Tap;
    let v = g_tap.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert!(
        has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // The tail starts the unit: the whole event is context, and the value is seen.
    i.role = Role::Gate;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert_ne!(v.decision, Decision::Fail(FailReason::Malformed));
    assert!(
        !has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    assert!(has(&v, Metric::Detected), "{:?}", v.counts);
}

/// F228: a value whose only piece starts in released context can't be edited: it is counted `split_unmasked`,
/// never `masked`.
#[test]
fn masked_is_not_counted_when_nothing_was_edited() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let e = delta("card 4111 1111 1111 1111 thanks");
    let cut = e.find("1111 1111 1111").expect("cut");
    let (part, rest) = e.split_at(cut);
    let tail = format!("{}{part}", delta("hello"));
    let bytes = format!("{rest}{FINISH}");
    let mut i = input(
        bytes.as_bytes(),
        Direction::Output,
        Role::Gate,
        "openai_chat",
        SSE,
    );
    i.prior_tail = tail.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        has(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
        "{:?}",
        v.counts
    );
    assert!(!has(&v, Metric::Masked), "{:?}", v.counts);
    assert!(has(&v, Metric::Blocked), "{:?}", v.counts);
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));
}

/// Unreported g1 item: under `signed_finding: block`, a finding in a signed span of request history is only
/// logged (GUARDRAILS §2); a new signed span still blocks.
#[test]
fn signed_history_is_not_blocked_under_signed_finding_block() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}, "signed_finding": "block"}"#,
    )
    .expect("open");
    let body = br#"{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"thinking","thinking":"card 4111 1111 1111 1111","signature":"c2ln"},{"type":"text","text":"ok"}]},{"role":"user","content":"thanks"}]}"#;
    let mut i = input(
        body,
        Direction::Send,
        Role::Gate,
        "anthropic_messages",
        "application/json",
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);

    // New signed output (a thinking delta) still blocks.
    let out = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"card 4111 1111 1111 1111\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    let mut i = input(
        out.as_bytes(),
        Direction::Output,
        Role::Gate,
        "anthropic_messages",
        SSE,
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Signed(_))),
        "{:?}",
        v.decision
    );
    assert!(has(&v, Metric::Blocked), "{:?}", v.counts);
}

/// F109: `content.size` counts a request message once, however many parts it has.
#[test]
fn content_size_counts_messages_not_parts() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "enforce"}}, "params": {"content.size": {"max_messages": 1}}}"#,
    )
    .expect("open");
    let body = br#"{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"one"},{"type":"text","text":"two"},{"type":"text","text":"three"}]}]}"#;
    let mut i = input(
        body,
        Direction::Send,
        Role::Gate,
        "anthropic_messages",
        "application/json",
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);
}
