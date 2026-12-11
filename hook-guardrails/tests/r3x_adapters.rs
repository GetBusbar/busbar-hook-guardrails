// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round-3 cross regressions: Gemini's unseen-thinking fallback only when the unit's start is really unseen
//! (R34); a duplicate `role` key or `messages` / `contents` array resolves to its last copy in the Bedrock,
//! Cohere and Gemini adapters (R32, R96); and a stream index that is not a whole `u32` fails the event in the
//! Bedrock, Cohere and Responses adapters instead of aliasing stream 0 (R65).

use base64::Engine;
use busbar_hook_guardrails::adapters::{
    bedrock, cohere, gemini, openai_responses, Adapter, Cx, ParseError, Parsed,
};
use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch, SpanKind,
    Unscreened,
};

const SSE: &str = "text/event-stream";
const JSON: &str = "application/json";
const ES: &str = "application/vnd.amazon.eventstream";
const GEMINI: &str = "/v1beta/models/m:generateContent";
const GEMINI_STREAM: &str = "/v1beta/models/m:streamGenerateContent";

fn run_cx(a: &dyn Adapter, body: &[u8], cx: &Cx<'_>) -> Result<Parsed, ParseError> {
    let mut out = Parsed::default();
    a.parse(body, cx, &mut out).map(|()| out)
}

fn run(
    a: &dyn Adapter,
    body: &[u8],
    direction: Direction,
    path: &str,
    content_type: &str,
) -> Result<Parsed, ParseError> {
    let cx = Cx {
        direction,
        path,
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    run_cx(a, body, &cx)
}

fn ok(a: &dyn Adapter, body: &[u8], direction: Direction, path: &str, ct: &str) -> Parsed {
    run(a, body, direction, path, ct).expect("parse")
}

/// `(kind, new, text)` per stream.
fn spans(p: &Parsed) -> Vec<(SpanKind, bool, String)> {
    p.streams
        .iter()
        .map(|s| (s.kind, s.new, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}

fn has(p: &Parsed, kind: SpanKind, new: bool, text: &str) -> bool {
    spans(p)
        .iter()
        .any(|(k, n, t)| *k == kind && *n == new && t == text)
}

// ---------------------------------------------------------------------------------------------------------------
// R34: Gemini's unseen-thinking fallback.

fn gemini_event(text: &str) -> String {
    format!(
        "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":\"{text}\"}}],\"role\":\"model\"}}}}]}}\n\n"
    )
}

/// R34: a window whose tail starts at the unit's first byte (`continued` false) has the whole unit in its buffer,
/// so a non-zero `prefix_len` alone does not mark its text signed.
#[test]
fn gemini_prefix_without_continuation_is_not_signed() {
    let first = gemini_event("hello ");
    let buf = format!("{first}{}", gemini_event("world"));
    let cx = |continued: bool| Cx {
        direction: Direction::Output,
        path: GEMINI_STREAM,
        content_type: SSE,
        prefix_len: first.len(),
        continued,
        is_final: true,
    };
    let out = run_cx(&gemini::ADAPTER, buf.as_bytes(), &cx(false)).expect("parse");
    assert!(!out.streams.is_empty());
    assert!(out.streams.iter().all(|s| !s.signed), "{:?}", spans(&out));
    // The unit's start is really unseen: the thought part may lie before it.
    let out = run_cx(&gemini::ADAPTER, buf.as_bytes(), &cx(true)).expect("parse");
    assert!(out.streams.iter().any(|s| s.signed), "{:?}", spans(&out));
}

/// R34, end to end: with `tail_at_start` the card in a later window is not treated as a signed finding.
#[test]
fn gemini_tail_at_start_window_blocks_without_signed_flag() {
    let g = Guardrails::open(
        br#"{"signed_finding": "block", "rules": {"pii.payment-card": {"mode": "enforce"}}}"#,
    )
    .expect("open");
    let tail = gemini_event("hello ");
    let bytes = gemini_event("card 4111 1111 1111 1111 thanks");
    let mut i = Input {
        bytes: bytes.as_bytes(),
        direction: Direction::Output,
        role: Role::Gate,
        grant: Grant::Rw,
        wire_format: "gemini",
        content_type: SSE,
        path: GEMINI_STREAM,
        prior_tail: tail.as_bytes(),
        tail_at_start: true,
        release_len: None,
        is_final: true,
        deadline: None,
    };
    let signed = |v: &busbar_hook_guardrails::Verdict| {
        v.counts
            .iter()
            .any(|c| c.metric == Metric::Unscreened(Unscreened::Signed))
    };
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{v:?}"
    );
    assert!(!signed(&v), "{:?}", v.counts);
    // Without that statement the thought part may be before the tail: the text stays signed.
    i.tail_at_start = false;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Signed(_))),
        "{v:?}"
    );
    assert!(signed(&v), "{:?}", v.counts);
}

// ---------------------------------------------------------------------------------------------------------------
// R32 / R96: last-wins roles.

/// A duplicate `role` key resolves to its last copy: the model reads a user turn, so it is new input.
#[test]
fn duplicate_role_last_copy_wins() {
    let p = ok(
        &bedrock::ADAPTER,
        br#"{"messages":[{"role":"assistant","role":"user","content":[{"text":"bedrock q"}]}]}"#,
        Direction::Send,
        "/model/m/converse",
        JSON,
    );
    assert!(
        has(&p, SpanKind::User, true, "bedrock q"),
        "{:?}",
        spans(&p)
    );

    let p = ok(
        &cohere::ADAPTER,
        br#"{"messages":[{"role":"assistant","role":"user","content":"cohere q"}]}"#,
        Direction::Send,
        "/v2/chat",
        JSON,
    );
    assert!(has(&p, SpanKind::User, true, "cohere q"), "{:?}", spans(&p));

    let p = ok(
        &gemini::ADAPTER,
        br#"{"contents":[{"role":"model","role":"user","parts":[{"text":"gemini q"}]}]}"#,
        Direction::Send,
        GEMINI,
        JSON,
    );
    assert!(has(&p, SpanKind::User, true, "gemini q"), "{:?}", spans(&p));

    // And the other way round: the last copy makes the turn history.
    let p = ok(
        &gemini::ADAPTER,
        br#"{"contents":[{"role":"user","role":"model","parts":[{"text":"answer"}]},{"role":"user","parts":[{"text":"next"}]}]}"#,
        Direction::Send,
        GEMINI,
        JSON,
    );
    assert!(
        has(&p, SpanKind::Assistant, false, "answer"),
        "{:?}",
        spans(&p)
    );
    assert!(has(&p, SpanKind::User, true, "next"), "{:?}", spans(&p));
}

/// A second `messages` / `contents` array replaces the first: its roles are the ones that count.
#[test]
fn duplicate_messages_array_uses_last_roles() {
    let p = ok(
        &bedrock::ADAPTER,
        br#"{"messages":[{"role":"user","content":[{"text":"a"}]},{"role":"assistant","content":[{"text":"b"}]}],
            "messages":[{"role":"user","content":[{"text":"bedrock c"}]}]}"#,
        Direction::Send,
        "/model/m/converse",
        JSON,
    );
    assert!(
        has(&p, SpanKind::User, true, "bedrock c"),
        "{:?}",
        spans(&p)
    );

    let p = ok(
        &cohere::ADAPTER,
        br#"{"messages":[{"role":"user","content":"a"},{"role":"assistant","content":"b"}],
            "messages":[{"role":"user","content":"cohere c"}]}"#,
        Direction::Send,
        "/v2/chat",
        JSON,
    );
    assert!(has(&p, SpanKind::User, true, "cohere c"), "{:?}", spans(&p));

    let p = ok(
        &gemini::ADAPTER,
        br#"{"contents":[{"role":"user","parts":[{"text":"a"}]},{"role":"model","parts":[{"text":"b"}]}],
            "contents":[{"role":"user","parts":[{"text":"gemini c"}]}]}"#,
        Direction::Send,
        GEMINI,
        JSON,
    );
    assert!(has(&p, SpanKind::User, true, "gemini c"), "{:?}", spans(&p));
}

// ---------------------------------------------------------------------------------------------------------------
// R65: hostile stream indexes.

/// One event-stream message (CRCs zeroed: the adapter doesn't check them).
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
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&h);
    out.extend_from_slice(payload.as_bytes());
    out.extend_from_slice(&[0; 4]);
    out
}

fn chunk(event: &str) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(event.as_bytes());
    frame("chunk", &format!(r#"{{"bytes":"{b64}"}}"#))
}

const HOSTILE: [&str; 5] = ["5000000000", "-1", "1.5", "\"1\"", "true"];

#[test]
fn bedrock_hostile_stream_index_fails() {
    for idx in HOSTILE {
        // ConverseStream: the event fails.
        let buf = frame(
            "contentBlockDelta",
            &format!(r#"{{"contentBlockIndex":{idx},"delta":{{"text":"x"}}}}"#),
        );
        assert!(
            run(
                &bedrock::ADAPTER,
                &buf,
                Direction::Output,
                "/model/m/converse-stream",
                ES
            )
            .is_err(),
            "converse index {idx}"
        );
        // InvokeModel stream chunks (Anthropic and Converse-shaped): unreadable, so counted opaque and not
        // joined with block 0.
        for ev in [
            format!(
                r#"{{"type":"content_block_delta","index":{idx},"delta":{{"type":"text_delta","text":"x"}}}}"#
            ),
            format!(
                r#"{{"contentBlockDelta":{{"contentBlockIndex":{idx},"delta":{{"text":"x"}}}}}}"#
            ),
        ] {
            let p = ok(
                &bedrock::ADAPTER,
                &chunk(&ev),
                Direction::Output,
                "/model/m/invoke-with-response-stream",
                ES,
            );
            assert!(p.streams.is_empty(), "invoke index {idx}: {:?}", spans(&p));
            assert_eq!(p.opaque_parts, 1, "invoke index {idx}");
        }
    }
    // `null` still reads as absent.
    let p = ok(
        &bedrock::ADAPTER,
        &frame(
            "contentBlockDelta",
            r#"{"contentBlockIndex":null,"delta":{"text":"ok"}}"#,
        ),
        Direction::Output,
        "/model/m/converse-stream",
        ES,
    );
    assert!(has(&p, SpanKind::Assistant, true, "ok"), "{:?}", spans(&p));
}

#[test]
fn cohere_hostile_stream_index_fails() {
    for idx in HOSTILE {
        let body = format!(
            "data: {{\"type\":\"content-delta\",\"index\":{idx},\"delta\":{{\"message\":{{\"content\":{{\"text\":\"x\"}}}}}}}}\n\n"
        );
        assert!(
            run(
                &cohere::ADAPTER,
                body.as_bytes(),
                Direction::Output,
                "/v2/chat",
                SSE
            )
            .is_err(),
            "cohere index {idx}"
        );
    }
    let p = ok(
        &cohere::ADAPTER,
        b"data: {\"type\":\"content-delta\",\"index\":null,\"delta\":{\"message\":{\"content\":{\"text\":\"ok\"}}}}\n\n",
        Direction::Output,
        "/v2/chat",
        SSE,
    );
    assert!(has(&p, SpanKind::Assistant, true, "ok"), "{:?}", spans(&p));
}

#[test]
fn responses_hostile_stream_index_fails() {
    for field in [
        "output_index",
        "content_index",
        "summary_index",
        "command_index",
    ] {
        for idx in HOSTILE {
            let body = format!(
                "data: {{\"type\":\"response.output_text.delta\",\"{field}\":{idx},\"delta\":\"x\"}}\n\n"
            );
            assert!(
                run(
                    &openai_responses::ADAPTER,
                    body.as_bytes(),
                    Direction::Output,
                    "/v1/responses",
                    SSE
                )
                .is_err(),
                "responses {field} {idx}"
            );
        }
    }
    let p = ok(
        &openai_responses::ADAPTER,
        b"data: {\"type\":\"response.output_text.delta\",\"output_index\":null,\"content_index\":0,\"delta\":\"ok\"}\n\n",
        Direction::Output,
        "/v1/responses",
        SSE,
    );
    assert!(has(&p, SpanKind::Assistant, true, "ok"), "{:?}", spans(&p));
}
