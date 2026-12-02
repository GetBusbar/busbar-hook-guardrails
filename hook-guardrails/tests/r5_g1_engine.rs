// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 5, group g1: a block in a new signed span is enforced, a request labelled as an AWS event
//! stream is still masked, and an unlabelled Bedrock event stream is framed as the adapter reads it.

use busbar_hook_guardrails::framing::crc32;
use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, RejectReason, Role, Scratch,
};

const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;

fn input<'a>(bytes: &'a [u8], direction: Direction, wire: &'a str, ct: &'a str) -> Input<'a> {
    Input {
        bytes,
        direction,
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

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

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

/// Every frame of `buf` has a total length that tiles the buffer and correct prelude and message CRCs.
fn frames_valid(buf: &[u8]) -> bool {
    let be = |at: usize| u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
    let mut pos = 0;
    while pos < buf.len() {
        if pos + 16 > buf.len() {
            return false;
        }
        let total = be(pos) as usize;
        if total < 16 || pos + total > buf.len() {
            return false;
        }
        if crc32(&buf[pos..pos + 8]) != be(pos + 8) {
            return false;
        }
        if crc32(&buf[pos..pos + total - 4]) != be(pos + total - 4) {
            return false;
        }
        pos += total;
    }
    true
}

/// R6: a private-key header in a new signed thinking block is refused at output under the default
/// `signed_finding: log`; a block edits nothing, so it isn't only logged.
#[test]
fn a_block_in_new_signed_output_is_enforced() {
    let g = Guardrails::open(br#"{"rules": {"secrets.private-key": {"mode": "enforce"}}}"#)
        .expect("open");
    let header = concat!("-----BEGIN OPENSSH PRIV", "ATE KEY-----");
    let body = format!(
        r#"{{"content":[{{"type":"thinking","thinking":"found {header}\nb3BlbnNzaC1rZXktdjE","signature":"abc"}},{{"type":"text","text":"done"}}]}}"#
    );
    let mut i = input(
        body.as_bytes(),
        Direction::Output,
        "anthropic_messages",
        "application/json",
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
}

/// R55: a JSON request whose caller labels it an AWS event stream is still masked, not passed unedited.
#[test]
fn a_request_labelled_as_an_event_stream_is_still_masked() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"}]}"#;
    let i = input(
        body,
        Direction::Send,
        "openai_chat",
        "application/vnd.amazon.eventstream",
    );
    let v = g.screen(&i, &mut Scratch::default());
    let Decision::Rewrite(x) = &v.decision else {
        panic!("{:?} {:?}", v.decision, v.counts);
    };
    assert!(!contains(x, b"4111111111111111"));
}

fn converse_stream() -> (Vec<u8>, Vec<u8>) {
    let start = frame("messageStart", r#"{"role":"assistant"}"#);
    let mut rest = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"pay 4111 1111 1111 1111 now"}}"#,
    );
    rest.extend_from_slice(&frame("contentBlockStop", r#"{"contentBlockIndex":0}"#));
    rest.extend_from_slice(&frame("messageStop", r#"{"stopReason":"end_turn"}"#));
    (start, rest)
}

/// R56: an unlabelled ConverseStream output (the adapter sniffs its frames) is masked with its frames rebuilt:
/// lengths and CRCs stay valid.
#[test]
fn an_unlabelled_bedrock_event_stream_is_rebuilt_after_a_mask() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let (mut bytes, rest) = converse_stream();
    bytes.extend_from_slice(&rest);
    assert!(frames_valid(&bytes));
    let mut i = input(&bytes, Direction::Output, "bedrock_converse", "");
    i.path = "/model/m/converse-stream";
    let v = g.screen(&i, &mut Scratch::default());
    let Decision::Rewrite(x) = &v.decision else {
        panic!("{:?} {:?}", v.decision, v.counts);
    };
    assert!(!contains(x, b"4111 1111 1111 1111"));
    assert!(frames_valid(x), "frames must be rebuilt");
}
