// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 1, cross-group adapter fixes: stream events that can't be walked fail the parse, escaped
//! discriminators compare decoded, `text/*` media types are case-insensitive, and request streams carry their
//! message index.

use busbar_hook_guardrails::adapters::{
    a2a, anthropic, bedrock, cohere, mcp, openai_chat, openai_responses, Adapter, Cx, ParseError,
    Parsed,
};
use busbar_hook_guardrails::view::Stream;
use busbar_hook_guardrails::{Direction, SpanKind};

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

fn try_parse(
    a: &dyn Adapter,
    body: &[u8],
    direction: Direction,
    path: &str,
    ct: &str,
) -> (Result<(), ParseError>, Parsed) {
    let mut out = Parsed::default();
    let r = a.parse(body, &cx(direction, path, ct), &mut out);
    (r, out)
}

fn parse(a: &dyn Adapter, body: &[u8], direction: Direction, path: &str, ct: &str) -> Parsed {
    let (r, out) = try_parse(a, body, direction, path, ct);
    r.expect("parse");
    out
}

fn find<'p>(out: &'p Parsed, text: &str) -> &'p Stream {
    out.streams
        .iter()
        .find(|s| s.text == text.as_bytes())
        .unwrap_or_else(|| {
            let all: Vec<String> = out
                .streams
                .iter()
                .map(|s| String::from_utf8_lossy(&s.text).into_owned())
                .collect();
            panic!("no stream {text:?} in {all:?}")
        })
}

const JSON: &str = "application/json";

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

/// F26 / F10 / F208: a ConverseStream payload that is not JSON fails the parse instead of being skipped.
#[test]
fn bedrock_stream_payload_that_cannot_be_walked_fails() {
    let ok = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"hi"}}"#,
    );
    let bad = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"card 4111111111111111"},"x":NaN}"#,
    );
    let body = [ok.clone(), bad].concat();
    let es = "application/vnd.amazon.eventstream";
    let (r, _) = try_parse(
        &bedrock::ADAPTER,
        &body,
        Direction::Output,
        "/model/m/converse-stream",
        es,
    );
    assert!(r.is_err());
    // A well-formed stream still parses.
    let out = parse(
        &bedrock::ADAPTER,
        &ok,
        Direction::Output,
        "/model/m/converse-stream",
        es,
    );
    find(&out, "hi");
}

/// F359 / F347: an escaped part type is the same type to the provider.
#[test]
fn responses_escaped_part_type_is_counted_opaque() {
    let body = br#"{"input":[{"role":"user","content":[{"type":"input_te\u0078t","text":"hi"},{"type":"input_im\u0061ge","image_url":"https://example.com/x.png"}]}]}"#;
    let out = parse(
        &openai_responses::ADAPTER,
        body,
        Direction::Send,
        "/v1/responses",
        JSON,
    );
    assert_eq!(out.opaque_parts, 1);
    find(&out, "hi");
}

/// F359 / F347: an escaped item role decides the kind and what is history.
#[test]
fn responses_escaped_role_is_decoded() {
    let body = br#"{"input":[{"role":"user","content":"q"},{"role":"assist\u0061nt","content":"a"},{"role":"user","content":"b"}]}"#;
    let out = parse(
        &openai_responses::ADAPTER,
        body,
        Direction::Send,
        "/v1/responses",
        JSON,
    );
    assert_eq!(find(&out, "a").kind, SpanKind::Assistant);
    assert!(!find(&out, "q").new);
    assert!(find(&out, "b").new);
}

/// F359 / F347: an escaped A2A part kind still selects the part's text.
#[test]
fn a2a_escaped_part_kind_is_decoded() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"te\u0078t","text":"hello there"}]}}}"#;
    let out = parse(&a2a::ADAPTER, body, Direction::Send, "/a2a", JSON);
    assert_eq!(find(&out, "hello there").kind, SpanKind::User);
}

/// F359 / F266: an escaped Cohere role is decoded.
#[test]
fn cohere_escaped_role_is_decoded() {
    let body = br#"{"messages":[{"role":"user","content":"q"},{"role":"assist\u0061nt","content":"a"},{"role":"user","content":"b"}]}"#;
    let out = parse(&cohere::ADAPTER, body, Direction::Send, "/v2/chat", JSON);
    assert_eq!(find(&out, "a").kind, SpanKind::Assistant);
    assert!(!find(&out, "q").new);
    assert!(find(&out, "b").new);
}

/// F347: an escaped Bedrock document format is still a text format.
#[test]
fn bedrock_escaped_document_format_is_decoded() {
    // "aGVsbG8gZG9j" = "hello doc"
    let body = br#"{"messages":[{"role":"user","content":[{"document":{"format":"tx\u0074","name":"d","source":{"bytes":"aGVsbG8gZG9j"}}}]}]}"#;
    let out = parse(
        &bedrock::ADAPTER,
        body,
        Direction::Send,
        "/model/m/converse",
        JSON,
    );
    assert_eq!(out.opaque_parts, 0);
    find(&out, "hello doc");
}

/// F12: a `Text/Plain` Anthropic document is text.
#[test]
fn anthropic_media_type_is_case_insensitive() {
    let body = br#"{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"Text/Plain","data":"aGVsbG8gZG9j"}}]}]}"#;
    let out = parse(
        &anthropic::ADAPTER,
        body,
        Direction::Send,
        "/v1/messages",
        JSON,
    );
    assert_eq!(out.opaque_parts, 0);
    find(&out, "hello doc");
}

/// F12: a `TEXT/plain` MCP blob is decoded.
#[test]
fn mcp_mime_type_is_case_insensitive() {
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///b","blob":"aGVsbG8gZG9j","mimeType":"TEXT/plain"}]}}"#;
    let out = parse(&mcp::ADAPTER, body, Direction::Output, "/mcp", JSON);
    assert_eq!(out.opaque_parts, 0);
    find(&out, "hello doc");
}

/// F12: a `data:Text/Plain;base64,` Responses file is decoded.
#[test]
fn responses_data_url_media_type_is_case_insensitive() {
    let body = br#"{"input":[{"role":"user","content":[{"type":"input_file","filename":"a.txt","file_data":"data:Text/Plain;base64,aGVsbG8gZG9j"}]}]}"#;
    let out = parse(
        &openai_responses::ADAPTER,
        body,
        Direction::Send,
        "/v1/responses",
        JSON,
    );
    find(&out, "hello doc");
}

/// F109: the parts of one request message share its message index; separate messages don't.
#[test]
fn request_streams_carry_their_message_index() {
    let body = br#"{"system":"sys","messages":[{"role":"user","content":[{"type":"text","text":"one"},{"type":"text","text":"two"}]},{"role":"assistant","content":"three"}]}"#;
    let out = parse(
        &anthropic::ADAPTER,
        body,
        Direction::Send,
        "/v1/messages",
        JSON,
    );
    assert_eq!(find(&out, "one").msg, Some(0));
    assert_eq!(find(&out, "two").msg, Some(0));
    assert_eq!(find(&out, "three").msg, Some(1));
    assert_eq!(find(&out, "sys").msg, None);

    let body = br#"{"messages":[{"role":"user","content":[{"type":"text","text":"one"},{"type":"text","text":"two"}]}]}"#;
    let out = parse(
        &openai_chat::ADAPTER,
        body,
        Direction::Send,
        "/v1/chat/completions",
        JSON,
    );
    assert_eq!(find(&out, "one").msg, Some(0));
    assert_eq!(find(&out, "two").msg, Some(0));
}
