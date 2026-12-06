// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Format adapters: wire bytes → [`Stream`]s.
//!
//! One adapter per format family. Each reads the request body (send), the response body (output) and its SSE
//! stream (output, windowed). They know where text lives, what kind it is, whether it is history, signed or
//! still growing, and which request parameters matter (logprobs). They never decide anything.
//!
//! Adding a format: a file here with `pub static ADAPTER: <type>` and a row in [`for_format`].

use std::borrow::Cow;
use std::collections::HashMap;

use crate::json::{self, JStr, PathSeg};
use crate::types::{Direction, Role, SpanKind};
use crate::view::{Enc, Stream};

pub mod a2a;
pub mod anthropic;
pub mod bedrock;
pub mod cohere;
pub mod gemini;
pub mod json_generic;
pub mod mcp;
pub mod multipart;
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
    /// The unit's start is not in the parse buffer: `PRIOR_TAIL` is non-empty and core did not state that it
    /// starts at the unit's first byte (even when `prefix_len` is 0 because the previous window ended exactly on
    /// a boundary).
    pub continued: bool,
    /// The last window of the unit.
    pub is_final: bool,
}

impl Cx<'_> {
    /// Whether the body is an SSE stream.
    pub fn is_sse(&self, buf: &[u8]) -> bool {
        crate::framing::Framing::detect(self.content_type, self.path, buf, &[])
            == crate::framing::Framing::Sse
    }
}

/// An adapter's output.
#[derive(Debug, Default)]
pub struct Parsed {
    /// The text streams.
    pub streams: Vec<Stream>,
    /// Stream indices in reply assembly order, empty when it matches detection order.
    pub reply_order: Vec<usize>,
    /// The request asks for logprobs (GUARDRAILS §2).
    pub wants_logprobs: bool,
    /// The response carries logprobs data (OpenAI Chat/Responses, Gemini `logprobsResult`, Cohere `logprobs`).
    pub has_logprobs: bool,
    /// The response repeats its text in pieces that no edit can follow reliably (a transcription's `words[]`): a gate
    /// whose edit hits this response must refuse it, or the value it masked goes out in the other copy.
    pub unmaskable_copy: bool,
    /// Parts no detector can read (images, PDFs, audio). Count only parts newly
    /// visible after `Cx::prefix_len`. The engine replays with a longer prefix to
    /// separate released parts from holdback, including for single JSON bodies.
    pub opaque_parts: u32,
    /// The structure couldn't be followed (a window starting mid-document); streams are raw text.
    pub degraded: bool,
    /// A JSON document, event payload, or array stream was cut off before completion.
    pub truncated: bool,
    /// A declared `text/*` base64 part failed to decode (malformed content, fails closed at a gate).
    pub malformed_text: bool,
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

    /// Gates must screen bytes in their current context before releasing them.
    /// Most formats use the same parse for gates and taps.
    fn parse_for_role(
        &self,
        buf: &[u8],
        cx: &Cx<'_>,
        out: &mut Parsed,
        _role: Role,
    ) -> Result<(), ParseError> {
        self.parse(buf, cx, out)
    }
}

/// Normalize a wire format or content-type fallback value: drop `;params` and trim ASCII whitespace.
#[inline]
fn normalize_format_token(raw: &str) -> &str {
    raw.split(';').next().unwrap_or("").trim()
}

fn is_openai_chat_alias(fmt: &str) -> bool {
    fmt.eq_ignore_ascii_case("openai")
        || fmt.eq_ignore_ascii_case("openai-chat")
        || fmt.eq_ignore_ascii_case("openai_chat")
        || fmt.eq_ignore_ascii_case("openai.chat")
        || fmt.eq_ignore_ascii_case("openai_compatible")
        || fmt.eq_ignore_ascii_case("openai-compatible")
}

fn is_generic_json_token(tok: &str) -> bool {
    tok.eq_ignore_ascii_case("json") || tok.eq_ignore_ascii_case("application/json")
}

fn is_generic_mime_token(tok: &str) -> bool {
    is_generic_json_token(tok)
        || tok.eq_ignore_ascii_case("text/event-stream")
        || (tok.len() > 5 && tok.as_bytes()[tok.len() - 5..].eq_ignore_ascii_case(b"+json"))
}

fn is_llm_plane(plane: &str) -> bool {
    plane.eq_ignore_ascii_case("pools")
        || plane.eq_ignore_ascii_case("models")
        || plane.eq_ignore_ascii_case("llm")
}

/// Match only dedicated wire-format dialects (excluding generic MIME/JSON fallbacks).
fn for_dedicated_format(fmt: &str, path: &str) -> Option<&'static dyn Adapter> {
    if is_openai_chat_alias(fmt) {
        if path.ends_with("/responses") || path.contains("/responses/") {
            return Some(&openai_responses::ADAPTER);
        }
        return Some(&openai_chat::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("anthropic_messages")
        || fmt.eq_ignore_ascii_case("anthropic-messages")
        || fmt.eq_ignore_ascii_case("anthropic")
        || fmt.eq_ignore_ascii_case("anthropic.messages")
    {
        return Some(&anthropic::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("responses")
        || fmt.eq_ignore_ascii_case("openai-responses")
        || fmt.eq_ignore_ascii_case("openai_responses")
        || fmt.eq_ignore_ascii_case("openai.responses")
    {
        return Some(&openai_responses::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("gemini")
        || fmt.eq_ignore_ascii_case("google_gemini")
        || fmt.eq_ignore_ascii_case("google-gemini")
        || fmt.eq_ignore_ascii_case("vertex_gemini")
        || fmt.eq_ignore_ascii_case("vertex-gemini")
    {
        return Some(&gemini::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("bedrock_converse")
        || fmt.eq_ignore_ascii_case("bedrock-converse")
        || fmt.eq_ignore_ascii_case("bedrock")
        || fmt.eq_ignore_ascii_case("bedrock_invoke")
        || fmt.eq_ignore_ascii_case("bedrock-invoke")
    {
        return Some(&bedrock::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("cohere")
        || fmt.eq_ignore_ascii_case("cohere_chat")
        || fmt.eq_ignore_ascii_case("cohere-chat")
    {
        return Some(&cohere::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("mcp") {
        return Some(&mcp::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("a2a") {
        return Some(&a2a::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("decisions")
        || fmt.eq_ignore_ascii_case("jev")
        || fmt.eq_ignore_ascii_case("nanojev")
        || fmt.eq_ignore_ascii_case("gemini-decisions")
        || fmt.eq_ignore_ascii_case("gemini_decisions")
        || fmt.eq_ignore_ascii_case("openai-decisions")
        || fmt.eq_ignore_ascii_case("openai_decisions")
        || fmt.eq_ignore_ascii_case("ag-ui")
        || fmt.eq_ignore_ascii_case("ag_ui")
        || fmt.eq_ignore_ascii_case("openai_realtime")
        || fmt.eq_ignore_ascii_case("openai-realtime")
        || fmt.eq_ignore_ascii_case("gemini_live")
        || fmt.eq_ignore_ascii_case("gemini-live")
    {
        return Some(&json_generic::ADAPTER);
    }
    if fmt.eq_ignore_ascii_case("text") || fmt.eq_ignore_ascii_case("text/plain") {
        return Some(&text::ADAPTER);
    }
    None
}

/// The adapter for a wire format (`S_WIRE_FORMAT`).
pub fn for_format(wire_format: &str) -> Option<&'static dyn Adapter> {
    for_format_with_path(wire_format, "")
}

/// The adapter for a wire format (`S_WIRE_FORMAT`) with request path disambiguation (e.g. OpenAI
/// chat/compatible aliases on `/v1/responses` route to the Responses adapter).
pub(crate) fn for_format_with_path(wire_format: &str, path: &str) -> Option<&'static dyn Adapter> {
    let fmt = normalize_format_token(wire_format);
    if let Some(a) = for_dedicated_format(fmt, path) {
        return Some(a);
    }
    if is_generic_json_token(fmt) {
        return Some(&json_generic::ADAPTER);
    }
    None
}

/// Select the output adapter from the caller's request path before consulting `wire_format`.
/// Core may label an output body with the upstream provider's dialect even though the wire bytes
/// are already translated into the caller's dialect.
pub(crate) fn answer_adapter(path: &str) -> Option<&'static dyn Adapter> {
    let clean = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    if clean.starts_with("/v2/") {
        return Some(&cohere::ADAPTER);
    }
    if clean.starts_with("/v1beta/models/") {
        return Some(&gemini::ADAPTER);
    }
    if clean.starts_with("/ag-ui/")
        || clean == "/ag-ui"
        || clean.starts_with("/ui-message-stream/")
        || clean == "/ui-message-stream"
    {
        return Some(&json_generic::ADAPTER);
    }
    let last = clean.rsplit('/').next().unwrap_or("");
    match last {
        "responses" => Some(&openai_responses::ADAPTER),
        "completions" => Some(&openai_chat::ADAPTER),
        "messages" | "count_tokens" => Some(&anthropic::ADAPTER),
        "converse" | "converse-stream" | "invoke" | "invoke-with-response-stream" => {
            Some(&bedrock::ADAPTER)
        }
        _ => None,
    }
}

/// Adapter selection incorporating direction, `content_type`, and plane metadata hints.
pub(crate) fn for_direction_and_context(
    direction: Direction,
    wire_format: &str,
    path: &str,
    content_type: &str,
    plane_hint: &str,
) -> Option<&'static dyn Adapter> {
    let ct = normalize_format_token(content_type);
    let clean = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    if direction == Direction::Send
        && ct.eq_ignore_ascii_case("multipart/form-data")
        && (clean.ends_with("/audio/transcriptions") || clean.ends_with("/audio/translations"))
    {
        return Some(&multipart::ADAPTER);
    }
    if direction == Direction::Output && ct.eq_ignore_ascii_case("text/plain") {
        return Some(&text::ADAPTER);
    }
    if let Some(a) = for_format_with_context(wire_format, path, content_type, plane_hint) {
        return Some(a);
    }
    if direction == Direction::Output {
        return answer_adapter(path);
    }
    None
}

/// Adapter selection incorporating `content_type` and plane-agnostic engine metadata hints
/// (`P_FIELD` `plane`).
///
/// Precedence:
/// 1. Explicit dedicated dialect `wire_format` (e.g. `openai`, `anthropic`, `mcp`, `a2a`, `jev`,
///    `nanojev`, `gemini-decisions`, `openai-decisions`, `text/plain`).
/// 2. When `wire_format` is empty, a generic MIME (`application/json`, `text/event-stream`, etc.),
///    or matches the plane token and `plane_hint` is present: resolve `plane_hint` first (`tools`
///    -> MCP, `agents` -> A2A, `decisions`/`streams` -> generic JSON, `pools`/`models`/`llm` ->
///    generic JSON/SSE fallback, or plain text for `text/plain`) so dedicated plane adapters are
///    never hijacked by generic JSON while non-textual/binary formats stay fail-closed.
/// 3. Bare `application/json` (or empty `wire_format` with `application/json` / `text/plain`
///    content type) fallback only when `plane_hint` did not select a dedicated adapter.
pub(crate) fn for_format_with_context(
    wire_format: &str,
    path: &str,
    content_type: &str,
    plane_hint: &str,
) -> Option<&'static dyn Adapter> {
    let fmt = normalize_format_token(wire_format);
    if let Some(a) = for_dedicated_format(fmt, path) {
        return Some(a);
    }
    let ct = normalize_format_token(content_type);
    let plane = normalize_format_token(plane_hint);
    if !plane.is_empty() {
        let generic_or_plane_fmt = fmt.is_empty() || fmt.eq_ignore_ascii_case(plane);
        let allows_plane_fallback = is_generic_mime_token(fmt)
            || (generic_or_plane_fmt && (ct.is_empty() || is_generic_mime_token(ct)));
        if allows_plane_fallback {
            if plane.eq_ignore_ascii_case("tools") {
                return Some(&mcp::ADAPTER);
            }
            if plane.eq_ignore_ascii_case("agents") {
                return Some(&a2a::ADAPTER);
            }
            if plane.eq_ignore_ascii_case("decisions") || plane.eq_ignore_ascii_case("streams") {
                return Some(&json_generic::ADAPTER);
            }
        }
        if is_llm_plane(plane) {
            if allows_plane_fallback {
                return Some(&json_generic::ADAPTER);
            }
            if generic_or_plane_fmt && ct.eq_ignore_ascii_case("text/plain") {
                return Some(&text::ADAPTER);
            }
        }
    }
    if is_generic_json_token(fmt) {
        return Some(&json_generic::ADAPTER);
    }
    if fmt.is_empty() {
        if is_generic_json_token(ct) {
            return Some(&json_generic::ADAPTER);
        }
        if ct.eq_ignore_ascii_case("text/plain") {
            return Some(&text::ADAPTER);
        }
    }
    None
}

/// Joins pieces that belong to one logical stream (deltas of one choice, one block) across events.
#[derive(Default)]
pub struct Joiner {
    by_key: HashMap<u128, usize>,
}

impl Joiner {
    /// The stream for `key`, created with `kind`/`new`/`signed` the first time.
    pub fn get(
        &mut self,
        out: &mut Parsed,
        key: u128,
        kind: SpanKind,
        new: bool,
        signed: bool,
    ) -> usize {
        *self.by_key.entry(key).or_insert_with(|| {
            out.streams.push(Stream::new(kind, new, signed));
            out.streams.len() - 1
        })
    }

    /// Mark `key`'s stream closed at wire offset `at`.
    pub fn close(&mut self, out: &mut Parsed, key: u128, at: usize) {
        if let Some(&i) = self.by_key.get(&key) {
            out.streams[i].close_at(at);
        }
    }

    /// Append a JSON string token to the joined stream for `key`, marking it open.
    /// Returns `(stream_index, was_open)`.
    pub(crate) fn push(
        &mut self,
        out: &mut Parsed,
        buf: &[u8],
        key: u128,
        kind: SpanKind,
        signed: bool,
        s: JStr,
    ) -> (usize, bool) {
        let i = self.get(out, key, kind, true, signed);
        let st = &mut out.streams[i];
        let was_open = st.open;
        push_json(st, buf, s);
        st.set_open(true, s.raw_start);
        (i, was_open)
    }

    /// Close every family stream for `(b, c)` at wire offset `at`.
    pub(crate) fn close_families(
        &mut self,
        out: &mut Parsed,
        families: &[u32],
        b: u32,
        c: u32,
        at: usize,
    ) {
        for &f in families {
            self.close(out, key(f, b, c), at);
        }
    }
}

/// Exclusive end offset of subslice `slice` inside `buf`.
#[inline]
fn buf_end_offset(buf: &[u8], slice: &[u8]) -> usize {
    let base = buf.as_ptr() as usize;
    let ptr = slice.as_ptr() as usize;
    debug_assert!(ptr >= base && ptr + slice.len() <= base + buf.len());
    ptr.saturating_sub(base) + slice.len()
}

/// Append a JSON string token to a stream.
pub fn push_json(stream: &mut Stream, buf: &[u8], s: JStr) {
    let raw = &buf[s.raw_start..s.raw_end];
    let (text, map, consumed) = json::decode_str(raw, s.complete);
    stream.push(s.raw_start, consumed, Enc::Json, &text, map);
    if !s.complete {
        stream.open = true;
    }
}

/// A snapshot settles at its closing quote, even when the last match
/// ended before trailing punctuation in the preceding window.
fn push_snapshot_text(stream: &mut Stream, buf: &[u8], s: JStr) {
    push_json(stream, buf, s);
    stream.closed_at = s.complete.then_some(s.raw_end);
}

/// Decode base64 leniently across standard and URL-safe alphabets, with or without `=` padding
/// (matching proto3 JSON and common API encoders).
fn decode_base64_lenient(b64: &[u8]) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    STANDARD
        .decode(b64)
        .or_else(|_| STANDARD_NO_PAD.decode(b64))
        .or_else(|_| URL_SAFE.decode(b64))
        .or_else(|_| URL_SAFE_NO_PAD.decode(b64))
        .ok()
}

/// Append a base64 JSON string (a `text/*` document part) to a stream, decoded.
pub fn push_base64(stream: &mut Stream, buf: &[u8], s: JStr) -> bool {
    if !s.complete {
        return false;
    }
    let raw = &buf[s.raw_start..s.raw_end];
    // The JSON string may escape base64 characters (`\/`, `\u002b`): unescape before decoding. The segment
    // still covers the whole raw string, which a rewrite replaces with plain (escape-free) base64.
    let unescaped;
    let b64: &[u8] = if s.escaped {
        unescaped = json::decode_str(raw, true).0;
        &unescaped
    } else {
        raw
    };
    match decode_base64_lenient(b64) {
        Some(text) => {
            stream.push(s.raw_start, raw.len(), Enc::Base64, &text, None);
            true
        }
        None => false,
    }
}

/// Shorter integers are counts, indexes, years and times, not identifiers.
const MIN_NUMBER_DIGITS: usize = 6;

/// Push a bare JSON number (`raw` is a subslice of `buf`, as [`json::Visitor::scalar`] lends it) as its own
/// stream. Only integers long enough to be an identifier are read; everything else is skipped, so arrays of
/// measurements or embeddings cost nothing. A masked number becomes a quoted placeholder ([`Enc::JsonNumber`]).
pub(crate) fn push_number(out: &mut Parsed, buf: &[u8], raw: &[u8], kind: SpanKind, new: bool) {
    let digits = raw.strip_prefix(b"-").unwrap_or(raw);
    if digits.len() < MIN_NUMBER_DIGITS || !digits.iter().all(u8::is_ascii_digit) {
        return;
    }
    let end = buf_end_offset(buf, raw);
    let mut st = Stream::new(kind, new, false);
    st.push(end - raw.len(), raw.len(), Enc::JsonNumber, raw, None);
    st.closed_at = Some(end);
    out.streams.push(st);
}

/// Push a single JSON string as its own stream.
pub fn push_single(out: &mut Parsed, buf: &[u8], s: JStr, kind: SpanKind, new: bool, signed: bool) {
    push_snapshot(out, buf, s, kind, new, signed, false);
}

/// Preserve explicit empty assistant replies for schema validation, while dropping empty
/// history, metadata, incomplete strings and placeholders on added events.
pub(crate) fn push_snapshot(
    out: &mut Parsed,
    buf: &[u8],
    s: JStr,
    kind: SpanKind,
    new: bool,
    signed: bool,
    completed_text: bool,
) {
    let mut st = Stream::new(kind, new, signed);
    st.from_structured_tool = kind == SpanKind::ToolDescription;
    push_snapshot_text(&mut st, buf, s);
    if !st.text.is_empty() || (completed_text && new && kind == SpanKind::Assistant && s.complete) {
        out.streams.push(st);
    }
}

/// Decode a base64 JSON string for a declared `text/*` part as a single stream.
/// When `skip_empty` is true, an empty decoded payload is dropped. Complete payloads that fail
/// base64 decoding mark `out.malformed_text` so gates fail closed rather than treating them opaque.
pub(crate) fn push_base64_single(
    out: &mut Parsed,
    buf: &[u8],
    s: JStr,
    kind: SpanKind,
    new: bool,
    signed: bool,
    skip_empty: bool,
) {
    let mut st = Stream::new(kind, new, signed);
    if push_base64(&mut st, buf, s) {
        if !skip_empty || !st.text.is_empty() {
            out.streams.push(st);
        }
    } else if s.complete {
        out.malformed_text = true;
    } else {
        out.opaque_parts += 1;
    }
}

/// A small JSON string value (`type`, `role`, `media_type`) with its escapes decoded, so a JSON-escaped spelling
/// (`te\u0078t`) compares equal to the plain one, as it does for the receiver's parser.
pub(crate) fn value(buf: &[u8], s: JStr) -> Cow<'_, [u8]> {
    let raw = json::str_value(buf, s);
    if s.escaped {
        json::decode_str(raw, s.complete).0
    } else {
        Cow::Borrowed(raw)
    }
}

/// One SSE event's data payload: `(start, end)` in the buffer, the event name if any, and whether the event
/// was terminated by a blank line (complete).
#[derive(Clone, Copy, Debug)]
pub struct SseEvent<'a> {
    /// The `event:` name.
    pub event: Option<&'a [u8]>,
    /// Start of the (first) `data:` payload.
    pub data_start: usize,
    /// End of the payload: the end of the event's last `data:` line.
    pub data_end: usize,
    /// A blank line ended it.
    pub complete: bool,
}

/// Split an SSE buffer into events. Lines end in LF, CRLF or a bare CR (WHATWG SSE). The formats we read put
/// one JSON document per `data:` line; an event with several `data:` lines (which a client joins with LF) is
/// reported from its first payload to the end of its last line, so the interleaved `data:` prefixes make the
/// JSON walk fail instead of silently screening only the first line. A window can start mid-event: everything
/// before the first line start is skipped (it is in `PRIOR_TAIL`, or was screened by the previous window). A UTF-8
/// byte order mark at offset 0 is skipped: the WHATWG UTF-8 decode that SSE clients run strips it, so the first
/// line still reads as a field there and must here too.
pub fn sse_events(buf: &[u8], from: usize) -> Vec<SseEvent<'_>> {
    split_sse_events(buf, from, None, |ev, _, _| ev)
}

/// Keep the last complete field until its replacement is complete. A
/// divergent partial name must not erase the prior payload classification.
fn event_name<'a>(previous: Option<&'a [u8]>, line: &'a [u8], complete: bool) -> Option<&'a [u8]> {
    let name = if line == b"event" {
        // A field without a colon has an empty value.
        &line[5..]
    } else if let Some(rest) = line.strip_prefix(b"event:") {
        rest.strip_prefix(b" ").unwrap_or(rest)
    } else {
        return previous;
    };
    if !complete && previous.is_some() {
        return previous;
    }
    Some(name)
}

/// Project each event with its dispatch offset and the name visible at the
/// previous window boundary. The last field can repeat or replace an earlier one.
fn split_sse_events<'a, T>(
    buf: &'a [u8],
    from: usize,
    window: Option<&Cx<'_>>,
    project: impl Fn(SseEvent<'a>, Option<usize>, Option<&'a [u8]>) -> T,
) -> Vec<T> {
    let mut out = Vec::new();
    let prefix_len = window.map_or(0, |cx| cx.prefix_len);
    let is_final = window.is_none_or(|cx| cx.is_final);
    let mut i = from;
    if i == 0 && buf.starts_with(b"\xEF\xBB\xBF") {
        i = 3;
    }
    // Resync to a line start.
    if from > 0 && !matches!(buf.get(i - 1), Some(b'\n' | b'\r')) {
        match memchr::memchr2(b'\n', b'\r', &buf[i..]) {
            Some(off) => {
                i += off + 1;
                if buf[i - 1] == b'\r' && buf.get(i) == Some(&b'\n') {
                    i += 1;
                }
            }
            None => return out,
        }
    }
    let mut event: Option<&[u8]> = None;
    let mut prefix_event = None;
    let mut data: Option<(usize, usize)> = None;
    while i < buf.len() {
        let line_end = memchr::memchr2(b'\n', b'\r', &buf[i..]).map(|o| i + o);
        let (le, next, terminated) = match line_end {
            Some(e) if buf[e] == b'\r' && buf.get(e + 1) == Some(&b'\n') => (e, e + 2, true),
            Some(e) => (e, e + 1, true),
            None => (buf.len(), buf.len(), false),
        };
        let line = &buf[i..le];
        if line.is_empty() && terminated {
            if let Some((s, e)) = data.take() {
                out.push(project(
                    SseEvent {
                        event: event.take(),
                        data_start: s,
                        data_end: e,
                        complete: true,
                    },
                    Some(i),
                    prefix_event,
                ));
            }
            event = None;
            prefix_event = None;
        } else if let Some(rest) = line.strip_prefix(b"data:") {
            let skip = usize::from(rest.first() == Some(&b' '));
            let s = i + 5 + skip;
            let e = i + line.len();
            data = Some(match data {
                None => (s, e),
                Some((first, _)) => (first, e),
            });
        } else {
            event = event_name(event, line, terminated || is_final);
            if i < prefix_len {
                prefix_event =
                    event_name(prefix_event, &buf[i..le.min(prefix_len)], le < prefix_len);
            }
        }
        i = next;
    }
    if let Some((s, e)) = data {
        out.push(project(
            SseEvent {
                event,
                data_start: s,
                data_end: e,
                complete: false,
            },
            None,
            prefix_event,
        ));
    }
    out
}

impl SseEvent<'_> {
    /// A terminal `[DONE]` marker, or an incomplete prefix of one at the end of a non-final window.
    pub(crate) fn is_done_or_prefix(&self, buf: &[u8], is_final: bool) -> bool {
        let data = buf[self.data_start..self.data_end].trim_ascii_start();
        data.trim_ascii_end() == b"[DONE]"
            || (!is_final
                && !self.complete
                && buf[self.data_end..]
                    .iter()
                    .all(|b| matches!(b, b'\r' | b'\n'))
                && b"[DONE]".starts_with(data))
    }
}

/// Ensure a non-empty SSE buffer that yielded no `data:` events contains only what an SSE client ignores: comments
/// (`:`-prefixed lines), whitespace, fields (`name: value`, known or not), known names without a colon, or (on
/// non-final windows) an incomplete BOM or last line. Mislabelled plain JSON and other text fail closed.
pub(crate) fn ensure_sse_events(
    buf: &[u8],
    is_final: bool,
    saw_event: bool,
    msg: &'static str,
) -> Result<(), ParseError> {
    const BOM: &[u8] = b"\xEF\xBB\xBF";
    const FIELDS: [&[u8]; 4] = [b"event", b"id", b"retry", b"data"];
    if saw_event || (!is_final && BOM.starts_with(buf)) {
        return Ok(());
    }
    let body = buf.strip_prefix(BOM).unwrap_or(buf);
    let mut lines = body.split(|&b| b == b'\n' || b == b'\r').peekable();
    while let Some(line) = lines.next() {
        let t = line.trim_ascii();
        if t.is_empty() || t.starts_with(b":") {
            continue;
        }
        // Everything before the first colon is the field name. An unknown name needs its colon, unless the window
        // ends before it.
        let colon = memchr::memchr(b':', line);
        let named = colon.is_some() || (!is_final && lines.peek().is_none());
        if FIELDS.contains(&line) || (named && is_field_name(&line[..colon.unwrap_or(line.len())]))
        {
            continue;
        }
        return Err(ParseError::Malformed(msg));
    }
    Ok(())
}

/// Whether `name` reads as an SSE field name (`event`, `x-ping`) rather than the start of JSON or prose.
fn is_field_name(name: &[u8]) -> bool {
    name.first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

/// Whether a media type is `text/*`. Media types are case-insensitive (RFC 9110 §8.3.1), so `Text/Plain` is text.
pub(crate) fn is_text_media(m: &[u8]) -> bool {
    m.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"text/"))
}

/// Tag the streams pushed since `from` with message `msg`, so a message's parts and blocks count as one message
/// (`content.size`) and a reply's parts validate as one text (`content.json-schema`).
pub(crate) fn tag_msg(out: &mut Parsed, from: usize, msg: Option<u32>) {
    for st in out.streams.iter_mut().skip(from) {
        st.msg = msg;
    }
}

/// Mark the streams pushed since `from` as reply metadata (`Stream::meta`).
pub(crate) fn mark_meta(out: &mut Parsed, from: usize) {
    for st in out.streams.iter_mut().skip(from) {
        st.meta = true;
    }
}

/// Map stream positions to source indices in ascending key order. Unlisted
/// positions stay fixed. An empty map denotes the original order.
fn stream_order_by_key<K: Ord + Copy>(len: usize, mut ordered: Vec<(K, usize)>) -> Vec<usize> {
    ordered.sort_by_key(|&(_, si)| si);
    if ordered.is_sorted_by_key(|&(k, _)| k) {
        return Vec::new();
    }
    let positions: Vec<usize> = ordered.iter().map(|&(_, si)| si).collect();
    ordered.sort_by_key(|&(k, _)| k);
    let mut order: Vec<usize> = (0..len).collect();
    for (pos, (_, si)) in positions.into_iter().zip(ordered) {
        order[pos] = si;
    }
    order
}

/// Reorder only the listed streams, preserving relative order of equal keys.
pub(crate) fn reorder_streams_by_key<K: Ord + Copy>(out: &mut Parsed, ordered: Vec<(K, usize)>) {
    let order = stream_order_by_key(out.streams.len(), ordered);
    if order.is_empty() {
        return;
    }
    let mut slots: Vec<Option<Stream>> = out.streams.drain(..).map(Some).collect();
    out.streams.extend(
        order
            .into_iter()
            .map(|si| slots[si].take().expect("unique stream index")),
    );
}

/// Walk one JSON value at `b[start..]` and require only whitespace after it. Returns `Ok(true)` when the
/// value was cut off by the end of `b` (a non-final window can end inside it) and `Ok(false)` when complete.
/// A second value after the first is an error: `json::walk` stops at the first, so the rest would go out
/// unscreened.
pub(crate) fn walk_one<'a, V: json::Visitor<'a>>(
    b: &'a [u8],
    start: usize,
    v: &mut V,
) -> Result<bool, json::Malformed> {
    match json::walk(b, start, v)? {
        json::End::Truncated => Ok(true),
        json::End::Complete(end) => {
            match b[end..]
                .iter()
                .position(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
            {
                None => Ok(false),
                Some(off) => Err(json::Malformed(end + off)),
            }
        }
    }
}

/// Walk one SSE event's JSON payload. A blank-line-terminated (`ev.complete`) event whose JSON is cut off
/// is malformed even mid-stream; an unterminated trailing event returns `Ok(true)` so a final window fails
/// closed while a non-final window still screens what arrived.
pub(crate) fn walk_sse_event_raw<'a, V: json::Visitor<'a>>(
    b: &'a [u8],
    ev: &SseEvent<'_>,
    v: &mut V,
) -> Result<bool, json::Malformed> {
    let truncated = walk_one(&b[..ev.data_end], ev.data_start, v)?;
    if truncated && ev.complete {
        return Err(json::Malformed(ev.data_end));
    }
    Ok(truncated)
}

/// Walk one SSE event's JSON payload and record truncation in `out.truncated`.
pub(crate) fn walk_sse_event<'a, V: json::Visitor<'a>>(
    b: &'a [u8],
    ev: &SseEvent<'_>,
    v: &mut V,
    out: &mut Parsed,
) -> Result<(), json::Malformed> {
    if walk_sse_event_raw(b, ev, v)? {
        out.truncated = true;
    }
    Ok(())
}

/// A JSON number used as a stream index (`choices[].index`, a block `index`), read as a JavaScript or Python
/// client keys it: `1`, `1.0` and `1e0` are the same index. `None` unless it is a whole number in `u32` range.
pub(crate) fn index_num(raw: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(raw).ok()?;
    if let Ok(n) = s.parse::<u32>() {
        return Some(n);
    }
    let f: f64 = s.parse().ok()?;
    (f.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&f)).then_some(f as u32)
}

/// A key for a joined stream from its parts (family, index, sub-index). Each part keeps all 32 bits, so two
/// distinct wire indexes (a hostile `1048576` next to `0`) never share a stream.
#[inline]
pub const fn key(a: u32, b: u32, c: u32) -> u128 {
    ((a as u128) << 64) | ((b as u128) << 32) | (c as u128)
}

/// Parse a stream index scalar into `dst`, flagging non-null invalid values in `bad`.
/// Returns `true` when `dst` was updated.
pub(crate) fn set_index(raw: &[u8], dst: &mut u32, bad: &mut bool) -> bool {
    match index_num(raw) {
        Some(n) => {
            *dst = n;
            true
        }
        None => {
            *bad |= raw != b"null";
            false
        }
    }
}

/// Whether `p` names one of `keys` at the top level of the document. An adapter that finds none of the keys it
/// reads in a complete body fails it: a shape it doesn't know would otherwise parse into no streams and pass
/// with nothing screened.
pub(crate) fn is_top_key(p: &[PathSeg<'_>], keys: &[&[u8]]) -> bool {
    matches!(p, [PathSeg::Key(k)] if keys.contains(k))
}

/// Whether `p` ends in a key that differs only in case from one the adapter reads there. `keys_at` lists the keys
/// read from the object at a path, and nothing for free-form objects (tool arguments, metadata, schemas), whose
/// keys are the caller's. A receiver that matches names case-insensitively (Go's `encoding/json`) reads the field;
/// the adapter would skip it, so it fails the body instead.
pub(crate) fn is_case_variant(
    p: &[PathSeg<'_>],
    keys_at: impl FnOnce(&[PathSeg<'_>]) -> &'static [&'static [u8]],
) -> bool {
    let Some((PathSeg::Key(k), parent)) = p.split_last() else {
        return false;
    };
    let keys = keys_at(parent);
    !keys.contains(k) && keys.iter().any(|known| known.eq_ignore_ascii_case(k))
}

/// Whether `p` is text in the body's top-level `error` (a string, or an object with a `message`): upstreams often
/// echo the input there. Its short enumerated fields are not text.
pub(crate) fn is_error_text(p: &[PathSeg<'_>]) -> bool {
    matches!(p.first(), Some(PathSeg::Key(b"error")))
        && !matches!(
            p.last(),
            Some(PathSeg::Key(b"type" | b"code" | b"param" | b"status"))
        )
}

/// The last path segment when it is an object key.
pub(crate) fn last_key<'a>(p: &[PathSeg<'a>]) -> Option<&'a [u8]> {
    match p.last() {
        Some(PathSeg::Key(k)) => Some(*k),
        _ => None,
    }
}

/// Whether `p` is a `description` key anywhere inside a schema object at `prefix`.
pub(crate) fn is_schema_desc(p: &[PathSeg<'_>], prefix: &[&str]) -> bool {
    is_schema_text(p, prefix)
}

/// Whether `p` is a text string inside a JSON Schema object at `prefix` (every string except
/// structural schema keywords such as `type`, `format`, `required`, `$ref`, `$schema`, `$id`, `pattern`).
pub(crate) fn is_schema_text(p: &[PathSeg<'_>], prefix: &[&str]) -> bool {
    json::path_starts(p, prefix)
        && !matches!(
            last_key(p),
            Some(b"type" | b"format" | b"required" | b"$ref" | b"$schema" | b"$id" | b"pattern")
        )
}

/// The base64 body of a `data:text/*;base64,` URL inside a JSON string, or bare base64 when
/// `filename` names a plain-text file extension.
pub(crate) fn text_data_url(buf: &[u8], s: JStr, filename: Option<&[u8]>) -> Option<JStr> {
    let raw = &buf[s.raw_start..s.raw_end];
    if let Some(rest) = raw.strip_prefix(b"data:") {
        let comma = memchr::memchr(b',', rest)?;
        let header = &rest[..comma];
        let text = is_text_media(header)
            || header
                .get(..6)
                .is_some_and(|h| h.eq_ignore_ascii_case(b"text\\/"));
        let b64 = header.len() >= 7 && header[header.len() - 7..].eq_ignore_ascii_case(b";base64");
        if !text || !b64 {
            return None;
        }
        return Some(JStr {
            raw_start: s.raw_start + 5 + comma + 1,
            raw_end: s.raw_end,
            complete: s.complete,
            escaped: s.escaped,
        });
    }
    if filename.is_some_and(is_text_filename) {
        return Some(s);
    }
    None
}

/// Whether `name` ends in a common plain-text file extension.
pub(crate) fn is_text_filename(name: &[u8]) -> bool {
    let Some(dot) = name.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = &name[dot + 1..];
    [
        b"txt".as_slice(),
        b"md",
        b"csv",
        b"tsv",
        b"json",
        b"jsonl",
        b"xml",
        b"yaml",
        b"yml",
        b"html",
        b"htm",
        b"css",
        b"js",
        b"ts",
        b"py",
        b"rs",
        b"go",
        b"java",
        b"c",
        b"h",
        b"cpp",
        b"sh",
        b"sql",
        b"toml",
        b"ini",
        b"log",
    ]
    .iter()
    .any(|e| ext.eq_ignore_ascii_case(e))
}

/// The last value recorded for index `idx` in a non-decreasing `(index, value)` list,
/// calling `step` on each binary-search comparison.
pub(crate) fn last_at_by<T>(items: &[(u32, T)], idx: u32, mut step: impl FnMut()) -> Option<&T> {
    let k = items.partition_point(|(m, _)| {
        step();
        *m <= idx
    });
    k.checked_sub(1)
        .and_then(|k| items.get(k))
        .filter(|(m, _)| *m == idx)
        .map(|(_, v)| v)
}

/// The last value recorded for index `idx` in a non-decreasing `(index, value)` list.
pub(crate) fn last_at<T>(items: &[(u32, T)], idx: u32) -> Option<&T> {
    last_at_by(items, idx, || {})
}

/// The resolved role recorded for message `m` (last copy wins).
pub(crate) fn role_at<'a>(roles: &'a [(u32, Cow<'_, [u8]>)], m: u32) -> Option<&'a [u8]> {
    last_at(roles, m).map(|r| &r[..])
}

/// The resolved role of message `m`, defaulting to `b"user"`.
pub(crate) fn role_of<'a>(roles: &'a [(u32, Cow<'_, [u8]>)], m: u32) -> &'a [u8] {
    role_at(roles, m).unwrap_or(b"user")
}

/// The highest message index whose resolved (last-copy) role satisfies `pred`,
/// for a non-decreasing `(msg_index, role)` table.
pub(crate) fn last_role(
    roles: &[(u32, Cow<'_, [u8]>)],
    mut pred: impl FnMut(&[u8]) -> bool,
) -> Option<u32> {
    roles
        .iter()
        .enumerate()
        .filter(|&(k, (m, r))| roles.get(k + 1).is_none_or(|(n, _)| n != m) && pred(&r[..]))
        .map(|(_, (m, _))| *m)
        .max()
}

#[cfg(test)]
pub(crate) fn test_cx<'a>(direction: Direction, path: &'a str, content_type: &'a str) -> Cx<'a> {
    Cx {
        direction,
        path,
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

#[cfg(test)]
pub(crate) fn test_parse(
    adapter: &dyn Adapter,
    buf: &[u8],
    direction: Direction,
    path: &str,
    content_type: &str,
) -> Parsed {
    let mut out = Parsed::default();
    adapter
        .parse(buf, &test_cx(direction, path, content_type), &mut out)
        .expect("parse");
    out
}

#[cfg(test)]
mod format_path_tests {
    use super::*;

    #[test]
    fn openai_chat_aliases_route_to_responses_on_responses_path() {
        for alias in [
            "openai",
            "openai_compatible",
            "openai-compatible",
            "openai-chat",
            "openai_chat",
            "openai.chat",
        ] {
            assert_eq!(
                for_format_with_path(alias, "/v1/responses").map(Adapter::name),
                Some("openai_responses"),
                "alias {alias} on /v1/responses"
            );
            assert_eq!(
                for_format_with_path(alias, "/v1/responses/resp_123").map(Adapter::name),
                Some("openai_responses"),
                "alias {alias} on /v1/responses/resp_123"
            );
            assert_eq!(
                for_format_with_path(alias, "/v1/chat/completions").map(Adapter::name),
                Some("openai_chat"),
                "alias {alias} on /v1/chat/completions"
            );
        }
    }

    #[test]
    fn is_sse_matches_complete_media_type_only() {
        assert!(test_cx(Direction::Output, "/v1/chat", "text/event-stream").is_sse(b"{}"));
        assert!(test_cx(
            Direction::Output,
            "/v1/chat",
            "Text/Event-Stream; charset=utf-8"
        )
        .is_sse(b"{}"));
        assert!(!test_cx(Direction::Output, "/v1/chat", "text/event-stream-extra").is_sse(b"{}"));
    }

    #[test]
    fn ensure_sse_events_accepts_complete_control_fields_on_final_window() {
        assert!(ensure_sse_events(b"retry: 5000\n\n", true, false, "bad").is_ok());
        assert!(ensure_sse_events(b"id: 42\n\n", true, false, "bad").is_ok());
        assert!(ensure_sse_events(b"event: ping\n\n", true, false, "bad").is_ok());
        // Incomplete field prefixes remain rejected on final windows, accepted on non-final windows.
        assert!(ensure_sse_events(b"ret", true, false, "bad").is_err());
        assert!(ensure_sse_events(b"ret", false, false, "bad").is_ok());
        assert!(ensure_sse_events(b"{\"a\":1}", true, false, "bad").is_err());
    }

    #[test]
    fn for_format_with_context_resolves_decisions_and_plane_precedence() {
        let resolve = |wf: &str, ct: Option<&str>, plane: Option<&str>| {
            for_format_with_context(wf, "", ct.unwrap_or_default(), plane.unwrap_or_default())
                .map(Adapter::name)
        };

        // Decisions wire dialects resolve to json_generic.
        for dialect in ["jev", "nanojev", "gemini-decisions", "openai-decisions"] {
            assert_eq!(
                for_format(dialect).map(Adapter::name),
                Some("json"),
                "for_format({dialect})"
            );
            assert_eq!(
                resolve(dialect, Some("application/json"), Some("decisions")),
                Some("json"),
                "dialect {dialect} on decisions plane"
            );
        }

        // Tools and agents planes are never hijacked by generic MIME/JSON or rejected on SSE.
        assert_eq!(
            resolve("", Some("application/json"), Some("tools")),
            Some("mcp")
        );
        assert_eq!(
            resolve("application/json", Some("application/json"), Some("tools")),
            Some("mcp")
        );
        assert_eq!(
            resolve("", Some("text/event-stream"), Some("agents")),
            Some("a2a")
        );
        assert_eq!(
            resolve(
                "text/event-stream",
                Some("text/event-stream"),
                Some("tools")
            ),
            Some("mcp")
        );
        assert_eq!(
            resolve(
                "text/event-stream",
                Some("text/event-stream"),
                Some("decisions")
            ),
            Some("json")
        );
        assert_eq!(
            resolve("", Some("text/event-stream"), Some("streams")),
            Some("json")
        );

        // Models plane keeps generic JSON/SSE fallback cleanly while preserving dedicated dialects.
        assert_eq!(
            resolve("", Some("application/json"), Some("models")),
            Some("json")
        );
        assert_eq!(
            resolve("", Some("text/event-stream"), Some("models")),
            Some("json")
        );
        assert_eq!(
            resolve("openai", Some("application/json"), Some("models")),
            Some("openai_chat")
        );

        // Bare application/json falls back to json_generic when plane_hint does not pick a dialect.
        assert_eq!(
            resolve("application/json", Some("application/json"), None),
            Some("json")
        );
        assert_eq!(resolve("", Some("application/json"), None), Some("json"));
        assert_eq!(resolve("", Some("text/plain"), None), Some("text"));

        // Unknown wire format on an unknown plane returns None (never hijacked).
        assert_eq!(
            resolve("unknown-vpn", Some("application/octet-stream"), Some("vpn")),
            None
        );
        assert_eq!(
            resolve("future-plane-v9", Some("application/json"), Some("future")),
            None
        );
    }

    #[test]
    fn for_format_with_context_resolves_llm_planes_and_fails_closed_on_binary() {
        let resolve = |wf: &str, ct: &str, plane: &str| {
            for_format_with_context(wf, "", ct, plane).map(Adapter::name)
        };

        // `pools` (plane-llm ROOT_TERM), `models`, and `llm` route generic/plane fallbacks cleanly.
        for plane in ["pools", "POOLS", "models", "llm", "LLM"] {
            assert_eq!(
                resolve(plane, "application/json", plane),
                Some("json"),
                "plane token wire_format with JSON on {plane}"
            );
            assert_eq!(
                resolve(plane, "application/json; charset=utf-8", plane),
                Some("json"),
                "plane token wire_format with JSON+charset on {plane}"
            );
            assert_eq!(
                resolve(plane, "text/event-stream", plane),
                Some("json"),
                "plane token wire_format with SSE on {plane}"
            );
            assert_eq!(
                resolve(plane, "", plane),
                Some("json"),
                "plane token wire_format with empty content-type on {plane}"
            );
            assert_eq!(
                resolve(plane, "text/plain", plane),
                Some("text"),
                "plane token wire_format with text/plain on {plane}"
            );
            assert_eq!(
                resolve("application/json", "application/json", plane),
                Some("json"),
                "application/json wire_format on {plane}"
            );
            assert_eq!(
                resolve("application/json", "", plane),
                Some("json"),
                "application/json wire_format with empty content-type on {plane}"
            );
            assert_eq!(
                resolve("", "application/json", plane),
                Some("json"),
                "empty wire_format with JSON on {plane}"
            );
            assert_eq!(
                resolve("openai", "application/json", plane),
                Some("openai_chat"),
                "dedicated dialect keeps precedence on {plane}"
            );
        }

        // Case-insensitive plane token match between wire_format and plane hint.
        assert_eq!(resolve("POOLS", "application/json", "pools"), Some("json"));

        // Non-textual/binary MIME and unknown wire formats remain fail-closed (None).
        assert_eq!(resolve("pools", "application/octet-stream", "pools"), None);
        assert_eq!(resolve("pools", "image/png", "pools"), None);
        assert_eq!(resolve("", "application/octet-stream", "pools"), None);
        assert_eq!(
            resolve(
                "application/octet-stream",
                "application/octet-stream",
                "pools"
            ),
            None
        );
        assert_eq!(
            resolve("unknown-dialect", "application/json", "pools"),
            None
        );
    }
}
