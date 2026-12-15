// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared helpers for integration tests.

use base64::Engine;
use busbar_hook_guardrails::adapters::{Adapter, Cx, ParseError, Parsed};
use busbar_hook_guardrails::framing::crc32;
use busbar_hook_guardrails::view::Stream;
use busbar_hook_guardrails::{
    Direction, EngineMeta, Grant, Guardrails, Input, Metric, Role, SpanKind, Verdict,
};

pub const JSON: &str = "application/json";
pub const SSE: &str = "text/event-stream";
pub const ES: &str = "application/vnd.amazon.eventstream";

/// `pii.payment-card` configured with `action: block` (explicit blocking gate/tap tests).
pub const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"action": "block"}}}"#;
/// `pii.payment-card` at its default action (`mask`); on a `tap`, counts `WouldMask`.
pub const MONITOR_CARD: &str = r#"{"rules": {"pii.payment-card": {}}}"#;

/// A `(kind, text)` span, as `kind_texts` lists them.
pub fn s(kind: SpanKind, text: &str) -> (SpanKind, String) {
    (kind, text.to_string())
}

/// Whether the verdict counted metric `m` at least once.
pub fn has_metric(v: &Verdict, m: Metric) -> bool {
    v.counts.iter().any(|c| c.metric == m)
}

pub fn cx<'a>(direction: Direction, path: &'a str, content_type: &'a str) -> Cx<'a> {
    Cx {
        direction,
        path,
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

pub fn try_parse_with_out(
    adapter: &dyn Adapter,
    buf: &[u8],
    c: &Cx<'_>,
) -> (Result<(), ParseError>, Parsed) {
    let mut out = Parsed::default();
    let r = adapter.parse(buf, c, &mut out);
    (r, out)
}

pub fn try_parse(adapter: &dyn Adapter, buf: &[u8], c: &Cx<'_>) -> Result<Parsed, ParseError> {
    let (r, out) = try_parse_with_out(adapter, buf, c);
    r.map(|()| out)
}

pub fn parse(adapter: &dyn Adapter, buf: &[u8], c: &Cx<'_>) -> Parsed {
    try_parse(adapter, buf, c).expect("parse")
}

pub fn try_parse_at(
    adapter: &dyn Adapter,
    buf: &[u8],
    direction: Direction,
    path: &str,
    content_type: &str,
) -> Result<Parsed, ParseError> {
    try_parse(adapter, buf, &cx(direction, path, content_type))
}

pub fn parse_at(
    adapter: &dyn Adapter,
    buf: &[u8],
    direction: Direction,
    path: &str,
    content_type: &str,
) -> Parsed {
    parse(adapter, buf, &cx(direction, path, content_type))
}

pub fn texts(p: &Parsed) -> Vec<String> {
    p.streams
        .iter()
        .map(|s| String::from_utf8_lossy(&s.text).into_owned())
        .collect()
}

pub fn kind_texts(p: &Parsed) -> Vec<(SpanKind, String)> {
    p.streams
        .iter()
        .map(|s| (s.kind, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}

pub fn kind_new_texts(p: &Parsed) -> Vec<(SpanKind, bool, String)> {
    p.streams
        .iter()
        .map(|s| (s.kind, s.new, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}

pub fn spans(p: &Parsed) -> Vec<(SpanKind, bool, bool, bool, String)> {
    p.streams
        .iter()
        .map(|s| {
            (
                s.kind,
                s.new,
                s.signed,
                s.open,
                String::from_utf8_lossy(&s.text).into_owned(),
            )
        })
        .collect()
}

pub fn has(p: &Parsed, kind: SpanKind, text: &str) -> bool {
    p.streams
        .iter()
        .any(|s| s.kind == kind && String::from_utf8_lossy(&s.text) == text)
}

pub fn has_new(p: &Parsed, kind: SpanKind, text: &str) -> bool {
    p.streams
        .iter()
        .any(|s| s.kind == kind && s.new && String::from_utf8_lossy(&s.text) == text)
}

pub fn find<'p>(p: &'p Parsed, text: &str) -> &'p Stream {
    p.streams
        .iter()
        .find(|s| s.text == text.as_bytes())
        .unwrap_or_else(|| panic!("no stream {text:?} in {:?}", texts(p)))
}

pub fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

/// One AWS event-stream message with valid prelude and message CRCs.
pub fn es_frame(event: &str, payload: &str) -> Vec<u8> {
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
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(h.len() as u32).to_be_bytes());
    let prelude_crc = crc32(&out[..8]);
    out.extend_from_slice(&prelude_crc.to_be_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(payload.as_bytes());
    let message_crc = crc32(&out);
    out.extend_from_slice(&message_crc.to_be_bytes());
    out
}

/// A Bedrock `chunk` event-stream frame carrying `event` base64-encoded.
pub fn es_chunk(event: &str) -> Vec<u8> {
    es_frame("chunk", &format!(r#"{{"bytes":"{}"}}"#, b64(event)))
}

pub fn input<'a>(
    bytes: &'a [u8],
    direction: Direction,
    role: Role,
    wire_format: &'a str,
    content_type: &'a str,
) -> Input<'a> {
    Input {
        bytes,
        direction,
        role,
        grant: Grant::Rw,
        wire_format,
        content_type,
        path: "/v1/chat/completions",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
        message_kind: None,
        meta: EngineMeta::default(),
    }
}

pub fn open(settings: &str) -> Guardrails {
    Guardrails::open(settings.as_bytes()).expect("open")
}
