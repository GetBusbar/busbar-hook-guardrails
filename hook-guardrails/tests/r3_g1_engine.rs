// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 3, group g1: a tap's deferred finding is counted in the next window, monitor-mode members
//! count what enforcing would do, edits cover only enforcing members, whole-call modules honour the deadline,
//! and an event-stream value in a frame whose prelude is released is handled as split, not malformed.

use std::time::Instant;

use busbar_hook_guardrails::framing::crc32;
use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Grant, Guardrails, Input, Metric, Role, Scratch, Unscreened,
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

fn n(v: &Verdict, m: Metric) -> usize {
    v.counts.iter().filter(|c| c.metric == m).count()
}

fn n_for(v: &Verdict, m: Metric, g: &str) -> usize {
    v.counts
        .iter()
        .filter(|c| c.metric == m && c.guardrail.as_deref() == Some(g))
        .count()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// R33: a tap defers a card that ends an open SSE delta stream; the next window counts it once, even though its
/// raw end lies before the closing bytes of its event in PRIOR_TAIL.
#[test]
fn tap_counts_a_deferred_sse_finding_in_the_next_window() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let w1: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"pay 4111 1111 1111 1111\"}}]}\n\n";
    let w2: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" thanks\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    let mut i = input(w1, Role::Tap, "openai_chat", "text/event-stream");
    i.is_final = false;
    let v1 = g.screen(&i, &mut Scratch::default());
    assert_eq!(n(&v1, Metric::WouldMask), 0, "deferred: {:?}", v1.counts);

    let mut i = input(w2, Role::Tap, "openai_chat", "text/event-stream");
    i.prior_tail = w1;
    i.tail_at_start = true;
    let v2 = g.screen(&i, &mut Scratch::default());
    assert_eq!(n(&v2, Metric::WouldMask), 1, "{:?}", v2.counts);
}

/// R33: a finding followed by more text inside PRIOR_TAIL was handled by the previous window and is not
/// counted again.
#[test]
fn tap_does_not_recount_a_finding_inside_prior_tail() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let w1: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"pay 4111 1111 1111 1111 now\"}}]}\n\n";
    let w2: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" thanks\"},\"finish_reason\":\"stop\"}]}\n\n";
    let mut i = input(w2, Role::Tap, "openai_chat", "text/event-stream");
    i.prior_tail = w1;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(n(&v, Metric::WouldMask), 0, "{:?}", v.counts);
}

/// R35: a monitor-mode mask overlapped by a higher-confidence logging finding is still counted as
/// `would_mask` for its own guardrail.
#[test]
fn monitor_member_that_is_not_the_label_counts_would() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {}, "content.custom-regex": {}},
            "params": {"content.custom-regex": {"patterns": [{"id": "card-word", "regex": "card [0-9 ]{19}"}]}}}"#,
    )
    .expect("open");
    let mut i = input(
        b"my card 4111 1111 1111 1111 ok",
        Role::Tap,
        "text",
        "text/plain",
    );
    i.direction = Direction::Send;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(
        n_for(&v, Metric::WouldMask, "pii.payment-card"),
        1,
        "{:?}",
        v.counts
    );
    assert_eq!(
        n_for(&v, Metric::Logged, "content.custom-regex"),
        1,
        "{:?}",
        v.counts
    );
}

/// R104: a mask applies to the enforcing finding's span, not to a whole code block a logging member overlaps.
#[test]
fn mask_covers_only_enforcing_members() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce"},
            "content.code": {"mode": "enforce", "action": "log", "action_by_kind": {"tool_result": "mask"}}}}"#,
    )
    .expect("open");
    let body = b"here:\n```rust\nlet card = \"4111 1111 1111 1111\";\n```\nbye";
    let v = g.screen(
        &input(body, Role::Gate, "text", "text/plain"),
        &mut Scratch::default(),
    );
    let want = b"here:\n```rust\nlet card = \"**** **** **** 1111\";\n```\nbye".to_vec();
    assert_eq!(v.decision, Decision::Rewrite(want), "{:?}", v.counts);
}

/// R92: the deadline is checked before whole-call modules, even when there is no stream to scan.
#[test]
fn whole_call_modules_honour_the_deadline() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "enforce"}}, "params": {"content.size": {"max_body_bytes": 100000}}}"#,
    )
    .expect("open");
    let mut i = input(
        br#"{"model":"m"}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.direction = Direction::Send;
    i.deadline = Some(Instant::now());
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Fail(FailReason::Deadline));

    // A tap carries content.size only in monitor mode (R7).
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "monitor"}}, "params": {"content.size": {"max_body_bytes": 100000}}}"#,
    )
    .expect("open");
    i.role = Role::Tap;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::Deadline)), 1);
}

/// One event-stream message with valid prelude and message CRCs.
fn frame(event: &str, payload: &str) -> Vec<u8> {
    let mut h = Vec::new();
    for (name, value) in [
        (":event-type", event),
        (":content-type", "application/json"),
        (":message-type", "event"),
    ] {
        h.push(name.len() as u8);
        h.extend_from_slice(name.as_bytes());
        h.push(7);
        h.extend_from_slice(&(value.len() as u16).to_be_bytes());
        h.extend_from_slice(value.as_bytes());
    }
    let total = 12 + h.len() + payload.len() + 4;
    let mut out = Vec::new();
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(h.len() as u32).to_be_bytes());
    let pc = crc32(&out[..8]);
    out.extend_from_slice(&pc.to_be_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(payload.as_bytes());
    let mc = crc32(&out);
    out.extend_from_slice(&mc.to_be_bytes());
    out
}

/// R7: a card in the rest of a frame whose prelude is in PRIOR_TAIL can't be masked (the frame can't be
/// rebuilt): it is counted `split_unmasked`, and a card in a whole frame of the window is still masked.
#[test]
fn event_stream_value_in_a_released_frame_is_split_not_malformed() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let a = frame("messageStart", r#"{"role":"assistant"}"#);
    let b = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"pay 4111 1111 1111 1111 now"}}"#,
    );
    let c = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":" and 5555 5555 5555 4444 ok"}}"#,
    );
    let stop = frame("contentBlockStop", r#"{"contentBlockIndex":0}"#);
    let end = frame("messageStop", r#"{"stopReason":"end_turn"}"#);
    let cut = b.windows(3).position(|w| w == b"pay").expect("pay");
    let mut tail = a;
    tail.extend_from_slice(&b[..cut]);
    let mut bytes = b[cut..].to_vec();
    bytes.extend_from_slice(&c);
    bytes.extend_from_slice(&stop);
    bytes.extend_from_slice(&end);

    let mut i = input(
        &bytes,
        Role::Gate,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i.path = "/model/m/converse-stream";
    i.prior_tail = &tail;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    let Decision::Rewrite(x) = &v.decision else {
        panic!("{:?} {:?}", v.decision, v.counts);
    };
    assert!(
        x.starts_with(&b[cut..]),
        "the released frame's rest is unchanged"
    );
    assert!(!contains(x, b"5555 5555 5555 4444"));
    assert!(contains(x, b"**** **** **** 4444"));
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)), 1);
    assert_eq!(n(&v, Metric::Masked), 1);
}
