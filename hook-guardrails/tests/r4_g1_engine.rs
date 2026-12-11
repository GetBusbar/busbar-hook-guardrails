// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 4, group g1: only the enforcing members' spans decide whether a finding straddles released
//! context, and an event-stream value in a trailing frame cut off by the window end is deferred (wholly held
//! back) or handled as split, never failed as malformed.

use busbar_hook_guardrails::framing::crc32;
use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch, Unscreened,
    Verdict,
};

const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;

fn input<'a>(bytes: &'a [u8], wire: &'a str, ct: &'a str) -> Input<'a> {
    Input {
        bytes,
        direction: Direction::Output,
        role: Role::Gate,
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

/// R10: a logging member that starts in PRIOR_TAIL widens the group into released context, but the enforcing
/// card lies wholly in the new content: it blocks as normal, not refused as split nor counted `split_unmasked`.
#[test]
fn a_logging_member_in_released_context_does_not_make_a_finding_split() {
    let settings = |split: &str| {
        format!(
            r#"{{"split_finding": "{split}", "rules": {{"pii.payment-card": {{"mode": "enforce"}},
                "content.custom-regex": {{"mode": "enforce", "action": "log", "action_by_kind": {{"tool_result": "block"}}}}}},
                "params": {{"content.custom-regex": {{"patterns": [{{"id": "pay", "regex": "pay [0-9 ]{{19}}"}}]}}}}}}"#
        )
    };
    let w1: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"pay \"}}]}\n\n";
    let w2: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"4111 1111 1111 1111 now\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    for split in ["block", "count"] {
        let g = Guardrails::open(settings(split).as_bytes()).expect("open");
        let mut i = input(w2, "openai_chat", "text/event-stream");
        i.prior_tail = w1;
        i.tail_at_start = true;
        let v = g.screen(&i, &mut Scratch::default());
        assert!(
            matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
            "{split}: {:?} {:?}",
            v.decision,
            v.counts
        );
        assert_eq!(
            n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
            0,
            "{split}: {:?}",
            v.counts
        );
    }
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

/// The frames of a Converse stream whose second delta carries a card followed by more text.
fn frames() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut head = frame("messageStart", r#"{"role":"assistant"}"#);
    head.extend_from_slice(&frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"hello "}}"#,
    ));
    let card = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"pay 4111 1111 1111 1111 now"}}"#,
    );
    let mut rest = frame("contentBlockStop", r#"{"contentBlockIndex":0}"#);
    rest.extend_from_slice(&frame("messageStop", r#"{"stopReason":"end_turn"}"#));
    (head, card, rest)
}

/// R27: a card in a trailing frame cut off before its message CRC is blocked cleanly (never failed as
/// malformed), whether in the cut window or the completed next window.
#[test]
fn event_stream_card_in_a_cut_frame_blocks_cleanly() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let (head, card, rest) = frames();
    let mut w1 = head.clone();
    w1.extend_from_slice(&card[..card.len() - 2]);
    let mut i = input(
        &w1,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i.path = "/model/m/converse-stream";
    i.is_final = false;
    i.release_len = Some(head.len());
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)), 0);

    // The next window leads with the held-back frame, now whole, and blocks too.
    let mut w2 = card.clone();
    w2.extend_from_slice(&rest);
    let mut i = input(
        &w2,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i.path = "/model/m/converse-stream";
    i.prior_tail = &head;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
    assert_eq!(n(&v, Metric::Blocked), 1);
}

/// R27: a card in a trailing cut frame blocks cleanly under both `split_finding` policies without failing as
/// malformed.
#[test]
fn event_stream_card_in_a_released_cut_frame_blocks_not_malformed() {
    let (head, card, _) = frames();
    let mut w1 = head.clone();
    w1.extend_from_slice(&card[..card.len() - 2]);
    let screen = |settings: &str| {
        let g = Guardrails::open(settings.as_bytes()).expect("open");
        let mut i = input(
            &w1,
            "bedrock_converse",
            "application/vnd.amazon.eventstream",
        );
        i.path = "/model/m/converse-stream";
        i.is_final = false;
        i.release_len = Some(head.len() + 4);
        g.screen(&i, &mut Scratch::default())
    };

    for settings in [
        ENFORCE_CARD,
        r#"{"split_finding": "block", "rules": {"pii.payment-card": {"mode": "enforce"}}}"#,
    ] {
        let v = screen(settings);
        assert!(
            matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
            "{:?} {:?}",
            v.decision,
            v.counts
        );
        assert_eq!(n(&v, Metric::Blocked), 1);
    }
}
