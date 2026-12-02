// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bedrock adapter regressions (codeaudit round 1, group g4): request routing between the Converse and
//! Anthropic rules, event-stream payload whitespace, undecodable invoke chunks, and the resync work bound.

use base64::Engine;
use busbar_hook_guardrails::adapters::{bedrock, Adapter, Cx, ParseError, Parsed};
use busbar_hook_guardrails::view::Stream;
use busbar_hook_guardrails::{Direction, SpanKind};

const ES: &str = "application/vnd.amazon.eventstream";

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

fn try_parse(buf: &[u8], c: &Cx<'_>) -> (Result<(), ParseError>, Parsed) {
    let mut out = Parsed::default();
    let r = bedrock::ADAPTER.parse(buf, c, &mut out);
    (r, out)
}

fn parse(buf: &[u8], c: &Cx<'_>) -> Parsed {
    let (r, out) = try_parse(buf, c);
    r.expect("parse");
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

/// F11 / F213: an Amazon Nova InvokeModel request (Converse-shaped blocks, no `type`) is screened, not handed
/// to the Anthropic rules that drop untyped blocks.
#[test]
fn nova_invoke_request_is_screened() {
    let body = br#"{"schemaVersion":"messages-v1","system":[{"text":"be brief"}],
        "messages":[{"role":"user","content":[{"text":"my SSN is 123-45-6789"}]}],
        "inferenceConfig":{"maxTokens":100}}"#;
    let out = parse(
        body,
        &cx(
            Direction::Send,
            "/model/amazon.nova-pro-v1:0/invoke",
            "application/json",
        ),
    );
    let s = find(&out, "my SSN is 123-45-6789");
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::User, true, false));
    assert_eq!(find(&out, "be brief").kind, SpanKind::System);
}

/// F11 / F213: one untyped block among string and typed content sends the body to the Converse rules, which
/// read all three.
#[test]
fn invoke_request_with_an_untyped_block_reads_every_shape() {
    let body = br#"{"anthropic_version":"bedrock-2023-05-31","system":"sys words",
        "messages":[
          {"role":"user","content":"plain string"},
          {"role":"user","content":[{"type":"text","text":"typed block"},{"text":"untyped block"}]}]}"#;
    let out = parse(
        body,
        &cx(Direction::Send, "/model/m/invoke", "application/json"),
    );
    assert_eq!(find(&out, "plain string").kind, SpanKind::User);
    assert_eq!(find(&out, "typed block").kind, SpanKind::User);
    assert_eq!(find(&out, "untyped block").kind, SpanKind::User);
    assert_eq!(find(&out, "sys words").kind, SpanKind::System);
}

/// F353: a Converse call carrying a stray `anthropic_version` key is still read by the Converse rules.
#[test]
fn converse_path_ignores_anthropic_version_key() {
    let body = br#"{"anthropic_version":"bedrock-2023-05-31",
        "messages":[{"role":"user","content":[{"type":"image","text":"hidden words"}]}]}"#;
    let out = parse(
        body,
        &cx(Direction::Send, "/model/m/converse", "application/json"),
    );
    let s = find(&out, "hidden words");
    assert_eq!((s.kind, s.new), (SpanKind::User, true));
}

/// F212: an event payload that starts with JSON whitespace is still a message, and its text is read.
#[test]
fn event_payload_with_leading_whitespace_is_read() {
    let mut buf = frame(
        "contentBlockDelta",
        r#" {"contentBlockIndex":0,"delta":{"text":"first part "}}"#,
    );
    buf.extend(frame(
        "contentBlockDelta",
        "\r\n{\"contentBlockIndex\":0,\"delta\":{\"text\":\"second part\"}}",
    ));
    buf.extend(frame("contentBlockStop", r#"{"contentBlockIndex":0}"#));
    let out = parse(&buf, &cx(Direction::Output, "/model/m/converse-stream", ES));
    let s = find(&out, "first part second part");
    assert_eq!((s.kind, s.open), (SpanKind::Assistant, false));
}

/// F211: an invoke-stream chunk whose bytes don't decode is counted opaque, not dropped silently.
#[test]
fn undecodable_invoke_chunk_is_counted() {
    let ev =
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hel"}}"#;
    let padded = base64::engine::general_purpose::STANDARD.encode(ev.as_bytes());
    assert!(padded.ends_with('='));
    let unpadded = padded.trim_end_matches('=');
    let buf = frame("chunk", &format!(r#"{{"bytes":"{unpadded}"}}"#));
    let out = parse(
        &buf,
        &cx(
            Direction::Output,
            "/model/m/invoke-with-response-stream",
            ES,
        ),
    );
    assert_eq!(out.opaque_parts, 1);

    // Valid base64 of something that isn't JSON.
    let junk = base64::engine::general_purpose::STANDARD.encode(b"{not json");
    let buf = frame("chunk", &format!(r#"{{"bytes":"{junk}"}}"#));
    let out = parse(
        &buf,
        &cx(
            Direction::Output,
            "/model/m/invoke-with-response-stream",
            ES,
        ),
    );
    assert_eq!(out.opaque_parts, 1);
}

/// F273: bytes where every fifth offset poses as a prelude with a 64 KiB block of valid headers exhaust the
/// framing work bound and fail the parse, instead of costing offsets x header entries.
#[test]
fn adversarial_resync_is_bounded_and_fails_closed() {
    // At offsets = 3 (mod 5): total 0x01000378 (in range), headers length 0x00010003, and the header block is
    // 13107 valid 5-byte headers (name length 3, bool type) followed by a cut-off one.
    let pattern = [0x03u8, b'x', 0x00, 0x01, 0x00];
    let buf: Vec<u8> = pattern.iter().copied().cycle().take(200_000).collect();
    // All released context (a continued window), so resyncing may skip every byte: the work bound must stop it.
    let c = Cx {
        prefix_len: buf.len(),
        continued: true,
        ..cx(Direction::Output, "/model/m/converse-stream", ES)
    };
    let (r, out) = try_parse(&buf, &c);
    assert!(r.is_err(), "parsed {:?}", texts(&out));
}
