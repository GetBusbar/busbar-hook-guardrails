// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bedrock InvokeModelWithResponseStream regressions (codeaudit round 1 review, group g4): a decoded chunk
//! without an Anthropic `type` is either read (Converse-shaped, as Amazon Nova streams) or counted opaque, never
//! passed unscreened and unrecorded.

use base64::Engine;
use busbar_hook_guardrails::adapters::{bedrock, Adapter, Cx, Parsed};
use busbar_hook_guardrails::view::Stream;
use busbar_hook_guardrails::{Direction, SpanKind};

const ES: &str = "application/vnd.amazon.eventstream";
const PATH: &str = "/model/amazon.nova-pro-v1:0/invoke-with-response-stream";

fn cx() -> Cx<'static> {
    Cx {
        direction: Direction::Output,
        path: PATH,
        content_type: ES,
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

fn parse(buf: &[u8]) -> Parsed {
    let mut out = Parsed::default();
    bedrock::ADAPTER.parse(buf, &cx(), &mut out).expect("parse");
    out
}

fn texts(out: &Parsed) -> Vec<String> {
    out.streams
        .iter()
        .map(|s| String::from_utf8_lossy(&s.text).into_owned())
        .collect()
}

fn find<'p>(out: &'p Parsed, text: &str) -> &'p Stream {
    out.streams
        .iter()
        .find(|s| s.text == text.as_bytes())
        .unwrap_or_else(|| panic!("no stream {text:?} in {:?}", texts(out)))
}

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

/// A `chunk` message carrying `event` base64-encoded.
fn chunk(event: &str) -> Vec<u8> {
    let b = base64::engine::general_purpose::STANDARD.encode(event.as_bytes());
    frame("chunk", &format!(r#"{{"bytes":"{b}"}}"#))
}

/// Amazon Nova's Converse-shaped stream events are read, joined per block and closed by `contentBlockStop`.
#[test]
fn nova_invoke_stream_text_is_read() {
    let mut buf = Vec::new();
    for ev in [
        r#"{"messageStart":{"role":"assistant"}}"#,
        r#"{"contentBlockDelta":{"delta":{"text":"SSN 123-45"},"contentBlockIndex":0}}"#,
        r#"{"contentBlockDelta":{"delta":{"text":"-6789"},"contentBlockIndex":0}}"#,
        r#"{"contentBlockStop":{"contentBlockIndex":0}}"#,
        r#"{"messageStop":{"stopReason":"end_turn"}}"#,
        r#"{"metadata":{"usage":{"inputTokens":5,"outputTokens":4}},"amazon-bedrock-invocationMetrics":{"inputTokenCount":5}}"#,
    ] {
        buf.extend(chunk(ev));
    }
    let out = parse(&buf);
    let s = find(&out, "SSN 123-45-6789");
    assert_eq!(
        (s.kind, s.signed, s.open),
        (SpanKind::Assistant, true, false)
    );
    assert_eq!(out.opaque_parts, 0);
}

/// Nova tool input and reasoning deltas are read too.
#[test]
fn nova_invoke_stream_tool_and_reasoning_are_read() {
    let mut buf = Vec::new();
    for ev in [
        r#"{"contentBlockDelta":{"delta":{"reasoningContent":{"text":"think"}},"contentBlockIndex":0}}"#,
        r#"{"contentBlockDelta":{"delta":{"toolUse":{"input":"{\"q\":\"x\"}"}},"contentBlockIndex":1}}"#,
    ] {
        buf.extend(chunk(ev));
    }
    let out = parse(&buf);
    assert_eq!(find(&out, "think").kind, SpanKind::Reasoning);
    assert_eq!(find(&out, r#"{"q":"x"}"#).kind, SpanKind::ToolCall);
}

/// A decoded event of another family (neither Anthropic nor Converse-shaped) can't be screened: counted opaque.
#[test]
fn unreadable_invoke_stream_event_is_counted_opaque() {
    let buf = chunk(r#"{"outputText":"SSN 123-45-6789","index":0}"#);
    let out = parse(&buf);
    assert!(out.streams.is_empty(), "{:?}", texts(&out));
    assert_eq!(out.opaque_parts, 1);
}
