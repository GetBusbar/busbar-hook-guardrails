// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Format adapters: wire bytes → [`Stream`]s.
//!
//! One adapter per format family. Each reads the request body (send), the response body (output) and its SSE
//! stream (output, windowed). They know where text lives, what kind it is, whether it is history, signed or
//! still growing, and which request parameters matter (logprobs). They never decide anything.
//!
//! Adding a format: a file here with `pub static ADAPTER: <type>` and a row in [`for_format`].

use std::collections::HashMap;

use crate::json::{self, JStr};
use crate::types::{Direction, SpanKind};
use crate::view::{Enc, Stream};

pub mod a2a;
pub mod anthropic;
pub mod bedrock;
pub mod cohere;
pub mod gemini;
pub mod mcp;
pub mod openai_chat;
pub mod openai_responses;
pub mod text;

/// What a parse is told.
#[derive(Clone, Copy, Debug)]
pub struct Cx<'a> {
    /// Send or output.
    pub direction: Direction,
    /// The request path (e.g. `/v1/chat/completions`).
    pub path: &'a str,
    /// The content type.
    pub content_type: &'a str,
    /// Bytes before this offset are already released (read-only context from `PRIOR_TAIL`).
    pub prefix_len: usize,
    /// This window continues a unit (`PRIOR_TAIL` is non-empty), even when `prefix_len` is 0 because the
    /// previous window ended exactly on a boundary.
    pub continued: bool,
    /// The last window of the unit.
    pub is_final: bool,
}

impl Cx<'_> {
    /// Whether the body is an SSE stream.
    pub fn is_sse(&self, buf: &[u8]) -> bool {
        self.content_type.starts_with("text/event-stream")
            || buf.starts_with(b"data:")
            || buf.starts_with(b"event:")
    }
}

/// An adapter's output.
#[derive(Debug, Default)]
pub struct Parsed {
    /// The text streams.
    pub streams: Vec<Stream>,
    /// The request asks for logprobs (GUARDRAILS §2).
    pub wants_logprobs: bool,
    /// Parts no detector can read (images, PDFs, audio).
    pub opaque_parts: u32,
    /// The structure couldn't be followed (a window starting mid-document); streams are raw text.
    pub degraded: bool,
}

/// Why a parse failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Not this format, or malformed.
    Malformed(&'static str),
}

/// One format family.
pub trait Adapter: Sync {
    /// The family name.
    fn name(&self) -> &'static str;
    /// Parse `buf` (prefix included).
    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError>;
}

/// The adapter for a wire format (`S_WIRE_FORMAT`).
pub fn for_format(wire_format: &str) -> Option<&'static dyn Adapter> {
    Some(match wire_format {
        "openai_chat" | "openai.chat" | "openai_compatible" => &openai_chat::ADAPTER,
        "anthropic_messages" | "anthropic" | "anthropic.messages" => &anthropic::ADAPTER,
        "openai_responses" | "openai.responses" => &openai_responses::ADAPTER,
        "gemini" | "google_gemini" | "vertex_gemini" => &gemini::ADAPTER,
        "bedrock_converse" | "bedrock" | "bedrock_invoke" => &bedrock::ADAPTER,
        "cohere" | "cohere_chat" => &cohere::ADAPTER,
        "mcp" => &mcp::ADAPTER,
        "a2a" => &a2a::ADAPTER,
        "text" | "text/plain" => &text::ADAPTER,
        _ => return None,
    })
}

/// Joins pieces that belong to one logical stream (deltas of one choice, one block) across events.
#[derive(Default)]
pub struct Joiner {
    by_key: HashMap<u64, usize>,
}

impl Joiner {
    /// The stream for `key`, created with `kind`/`new`/`signed` the first time.
    pub fn get(
        &mut self,
        out: &mut Parsed,
        key: u64,
        kind: SpanKind,
        new: bool,
        signed: bool,
    ) -> usize {
        *self.by_key.entry(key).or_insert_with(|| {
            out.streams.push(Stream::new(kind, new, signed));
            out.streams.len() - 1
        })
    }

    /// Mark `key`'s stream closed.
    pub fn close(&mut self, out: &mut Parsed, key: u64) {
        if let Some(&i) = self.by_key.get(&key) {
            out.streams[i].open = false;
        }
    }
}

/// Append a JSON string token to a stream.
pub fn push_json(stream: &mut Stream, buf: &[u8], s: JStr) {
    let raw = &buf[s.raw_start..s.raw_end];
    let (text, map, consumed) = json::decode(raw);
    stream.push(s.raw_start, consumed, Enc::Json, &text, map);
    if !s.complete {
        stream.open = true;
    }
}

/// Append a base64 JSON string (a `text/*` document part) to a stream, decoded.
pub fn push_base64(stream: &mut Stream, buf: &[u8], s: JStr) -> bool {
    use base64::Engine;
    if !s.complete {
        return false;
    }
    let raw = &buf[s.raw_start..s.raw_end];
    match base64::engine::general_purpose::STANDARD.decode(raw) {
        Ok(text) => {
            stream.push(s.raw_start, raw.len(), Enc::Base64, &text, None);
            true
        }
        Err(_) => false,
    }
}

/// Push a single JSON string as its own stream.
pub fn push_single(out: &mut Parsed, buf: &[u8], s: JStr, kind: SpanKind, new: bool, signed: bool) {
    let mut st = Stream::new(kind, new, signed);
    push_json(&mut st, buf, s);
    if st.text.is_empty() {
        return;
    }
    out.streams.push(st);
}

/// One SSE event's data payload: `(start, end)` in the buffer, the event name if any, and whether the event
/// was terminated by a blank line (complete).
#[derive(Clone, Copy, Debug)]
pub struct SseEvent<'a> {
    /// The `event:` name.
    pub event: Option<&'a [u8]>,
    /// Start of the (first) `data:` payload.
    pub data_start: usize,
    /// End of the payload.
    pub data_end: usize,
    /// A blank line ended it.
    pub complete: bool,
}

/// Split an SSE buffer into events. Multi-line `data:` fields are reported by their first line only (the
/// formats we read put one JSON document per `data:` line). A window can start mid-event: everything before
/// the first line start is skipped (it is in `PRIOR_TAIL`, or was screened by the previous window).
pub fn sse_events(buf: &[u8], from: usize) -> Vec<SseEvent<'_>> {
    let mut out = Vec::new();
    let mut i = from;
    // Resync to a line start.
    if i > 0 && buf.get(i - 1) != Some(&b'\n') {
        match memchr::memchr(b'\n', &buf[i..]) {
            Some(off) => i += off + 1,
            None => return out,
        }
    }
    let mut event: Option<&[u8]> = None;
    let mut data: Option<(usize, usize)> = None;
    while i < buf.len() {
        let line_end = memchr::memchr(b'\n', &buf[i..]).map(|o| i + o);
        let (le, next, terminated) = match line_end {
            Some(e) => (e, e + 1, true),
            None => (buf.len(), buf.len(), false),
        };
        let mut line = &buf[i..le];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() && terminated {
            if let Some((s, e)) = data.take() {
                out.push(SseEvent {
                    event: event.take(),
                    data_start: s,
                    data_end: e,
                    complete: true,
                });
            }
            event = None;
        } else if let Some(rest) = line.strip_prefix(b"data:") {
            let skip = usize::from(rest.first() == Some(&b' '));
            let s = i + 5 + skip;
            if data.is_none() {
                data = Some((s, i + line.len()));
            }
        } else if let Some(rest) = line.strip_prefix(b"event:") {
            let rest = rest.strip_prefix(b" ").unwrap_or(rest);
            event = Some(rest);
        }
        i = next;
    }
    if let Some((s, e)) = data {
        out.push(SseEvent {
            event,
            data_start: s,
            data_end: e,
            complete: false,
        });
    }
    out
}

/// Where the last complete SSE event boundary in `tail` ends (so a window that starts mid-event can be parsed
/// with its event's beginning as read-only context).
pub fn sse_resync_point(tail: &[u8]) -> usize {
    memchr::memmem::rfind(tail, b"\n\n").map_or(tail.len(), |i| i + 2)
}

/// A key for a joined stream from small parts.
#[inline]
pub fn key(a: u32, b: u32, c: u32) -> u64 {
    ((a as u64) << 40) | ((b as u64 & 0xFFFFF) << 20) | (c as u64 & 0xFFFFF)
}
