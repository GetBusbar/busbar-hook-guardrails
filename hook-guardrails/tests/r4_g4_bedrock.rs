// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bedrock adapter regressions (codeaudit round 4, group g4): a `guardContent` block holding an image is
//! opaque, in `messages[].content[]` and in `system[]` (R1), and a ConverseStream `delta.image` is opaque (R2).

use busbar_hook_guardrails::adapters::{bedrock, Adapter, Cx, Parsed};
use busbar_hook_guardrails::Direction;

fn cx<'a>(direction: Direction, path: &'a str, content_type: &'a str) -> Cx<'a> {
    Cx {
        direction,
        path,
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

fn parse(buf: &[u8], c: &Cx<'_>) -> Parsed {
    let mut out = Parsed::default();
    bedrock::ADAPTER.parse(buf, c, &mut out).expect("parse");
    out
}

/// Header block bytes for the usual event headers.
fn headers(event: &str) -> Vec<u8> {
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
    h
}

/// One event-stream message (CRCs zeroed: the adapter doesn't check them).
fn frame(event: &str, payload: &str) -> Vec<u8> {
    let h = headers(event);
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

/// R1: a guardContent image reaches the model like a plain image block, so it counts as an unscreened part.
#[test]
fn guard_content_image_is_opaque() {
    let body = br#"{"system":[{"text":"be brief"},{"guardContent":{"image":{"format":"png","source":{"bytes":"iVBORw0KGgo="}}}}],
        "messages":[{"role":"user","content":[
            {"guardContent":{"image":{"format":"png","source":{"bytes":"iVBORw0KGgo="}}}},
            {"text":"what is in it"}]}]}"#;
    let out = parse(
        body,
        &cx(
            Direction::Send,
            "/model/amazon.nova-pro-v1:0/converse",
            "application/json",
        ),
    );
    assert_eq!(out.opaque_parts, 2);
    assert!(out.streams.iter().any(|s| s.text == b"what is in it"));
}

/// R2: a streamed image delta is output the guardrail can't read: counted opaque, as in a whole response.
#[test]
fn converse_stream_image_delta_is_opaque() {
    let mut buf = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"image":{"source":{"bytes":"iVBORw0KGgo="}}}}"#,
    );
    buf.extend(frame("contentBlockStop", r#"{"contentBlockIndex":0}"#));
    let out = parse(
        &buf,
        &cx(
            Direction::Output,
            "/model/m/converse-stream",
            "application/vnd.amazon.eventstream",
        ),
    );
    assert_eq!(out.opaque_parts, 1);
}
