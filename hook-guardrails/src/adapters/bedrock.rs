// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bedrock Converse / ConverseStream and InvokeModel / InvokeModelWithResponseStream.
//!
//! - **Converse request:** `system[].text` is `system` (history); `messages[].content[]` blocks by key: `text`,
//!   `guardContent.text.text`, `citationsContent.content[].text` and `searchResult.content[].text` follow the
//!   message role; strings inside `toolUse.input` are `tool_call`; `toolResult.content[]` `text`, strings inside
//!   `json`, search results and documents are `tool_result`; `document` with a text `format` (`txt`, `md`,
//!   `html`, `csv`; also `markdown`, `text`) and base64 `source.bytes` is decoded and screened, `source.text` /
//!   `source.content[].text` read as text, and a document's `context` follows the document; other documents,
//!   `image` (also `guardContent.image`, here and in `system[]`), `video` and `audio` are opaque.
//!   `reasoningContent.reasoningText.text` is `reasoning` and signed; `redactedContent` is opaque.
//!   `toolConfig.tools[].toolSpec.description` and every `description` inside its `inputSchema.json` are
//!   `tool_description`. New spans are those after the last assistant message.
//!   `promptVariables.*.text` (values filled into a Prompt management prompt) are new `user` spans.
//! - **Converse response:** `output.message.content[]`, the same blocks, all new. An output body with none of
//!   the known keys is an error body (`message`, `__type`) with nothing to screen; a top-level value that is not
//!   an object fails.
//! - **ConverseStream:** AWS event-stream binary framing (`application/vnd.amazon.eventstream`): prelude (total
//!   length u32 BE, headers length u32 BE, prelude CRC), headers, a JSON payload, message CRC. CRCs are not
//!   checked, only bounds. `contentBlockDelta` payloads (`delta.text`, `delta.toolUse.input`,
//!   `delta.reasoningContent.text`, `delta.toolResult[]` `text` and strings inside `json` as `tool_result`,
//!   `delta.citation.sourceContent[].text` as `assistant`) are joined per `contentBlockIndex`;
//!   `contentBlockStop` closes the block; a `delta.image` is opaque. A frame cut off at the end of the buffer is
//!   read as far as it goes. A payload may start with JSON whitespace. Only the buffer's start resyncs to the
//!   first plausible message, and only within the released `PRIOR_TAIL` of a continued window (a buffer that
//!   starts at the unit's first byte must start on a message): a message after it that doesn't parse, or a
//!   resync that reaches the window's own bytes, fails the body (skipping them would pass them unscreened;
//!   GUARDRAILS §11a O22). Header parsing is bounded per buffer byte: a body that exhausts the bound while
//!   resyncing is malformed.
//! - **InvokeModel** with an Anthropic Messages body (request with `anthropic_version`, response with
//!   `content[]`) uses the Anthropic adapter. A request whose content blocks carry no `type` (Converse-shaped, as
//!   Amazon Nova sends), and every request on a `converse` / `converse-stream` path, is read by the Converse
//!   rules (which also read string `messages[].content` and a string `system`).
//! - **InvokeModelWithResponseStream:** event-stream `chunk` frames carry `{"bytes": base64(Anthropic event)}`.
//!   The events are decoded and joined per block index, but the spans are marked **signed** (read-only): a
//!   value inside base64-wrapped JSON inside a length-prefixed frame can't be spliced by the byte-level
//!   rewriter, so findings there are logged (or blocked with `signed_finding: block`), never masked. Besides the
//!   joined deltas, citation `cited_text` (`citations_delta`, `content_block.citations[]`), strings inside a
//!   `content_block.input`, server tool results in `content_block.content` (with search result titles and a
//!   text editor replace's diff `lines`), and the text, thinking and tool input of blocks in a `message_start`
//!   `message.content` are read as single read-only spans (nested base64 media there is opaque). A chunk whose bytes don't decode (base64, then JSON) is
//!   counted opaque. A chunk cut off by the end of the window is read as far as its whole base64 quanta go (its
//!   message's start may not be in the next window's `PRIOR_TAIL`); in the last window, one too short to show
//!   what it is counts opaque. A decoded event without an Anthropic `type` that
//!   is Converse-shaped (`{"contentBlockDelta": {...}}`, as Amazon Nova streams) is read by the ConverseStream
//!   rules into the same read-only streams; any other event (another model family's body) is counted opaque.

use std::borrow::Cow;

use base64::Engine;

use super::{
    anthropic, index_num, key, push_base64, push_json, push_single, tag_msg, value, walk_one,
    Adapter, Cx, Joiner, ParseError, Parsed,
};
use crate::json::{self, index_at, path_is, path_starts, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::{Enc, Stream};

/// The adapter.
pub struct Bedrock;

/// The instance.
pub static ADAPTER: Bedrock = Bedrock;

impl Adapter for Bedrock {
    fn name(&self) -> &'static str {
        "bedrock"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        if cx.direction == Direction::Output && is_event_stream(buf, cx) {
            return parse_event_stream(buf, cx, out);
        }
        let top = sniff(buf)?;
        if top.truncated {
            out.truncated = true;
        }
        match cx.direction {
            Direction::Send => {
                // The path decides Converse; an Anthropic body is one whose blocks all carry a `type` (a
                // Converse-shaped body, such as Amazon Nova's on InvokeModel, has none).
                let anthropic_shaped = !is_converse_path(cx.path)
                    && !top.untyped_block
                    && (top.anthropic_version || (top.messages && cx.path.contains("/invoke")));
                if anthropic_shaped {
                    anthropic::ADAPTER.parse(buf, cx, out)
                } else if top.messages || top.system || top.tool_config || top.prompt_variables {
                    parse_body(buf, out, true)
                } else {
                    Err(ParseError::Malformed(
                        "bedrock request: neither Converse nor Anthropic",
                    ))
                }
            }
            Direction::Output => {
                if top.output {
                    parse_body(buf, out, false)
                } else if top.content {
                    anthropic::ADAPTER.parse(buf, cx, out)
                } else if !top.unknown {
                    // An error body (`message`, `__type`) or an empty object: nothing to screen.
                    Ok(())
                } else {
                    Err(ParseError::Malformed(
                        "bedrock response: neither Converse nor Anthropic",
                    ))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Body sniffing.

/// The top-level keys that tell the body families apart.
#[derive(Default)]
struct Top {
    anthropic_version: bool,
    messages: bool,
    system: bool,
    tool_config: bool,
    /// Converse `promptVariables` (a Prompt management request may carry nothing else).
    prompt_variables: bool,
    output: bool,
    content: bool,
    /// A top-level key other than the ones an error body carries.
    unknown: bool,
    /// A request content block (`messages[i].content[j]` object) without a `type` key: Converse-shaped.
    untyped_block: bool,
    /// The content block being walked, and whether it has a `type` key so far.
    block: Option<bool>,
    /// Whether the sniffed JSON body was cut off before completion.
    truncated: bool,
}

/// A request content block: `messages[i].content[j]`.
fn is_block(p: &[PathSeg<'_>]) -> bool {
    p.len() == 4
        && path_is(p, &["messages", "*", "content", "*"])
        && index_at(p, 1).is_some()
        && index_at(p, 3).is_some()
}

/// The Converse API (`/model/{id}/converse`, `/model/{id}/converse-stream`), by the path's last segment.
fn is_converse_path(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or("");
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    last == "converse" || last == "converse-stream"
}

impl Top {
    fn see(&mut self, p: &[PathSeg<'_>]) {
        if p.len() == 5 && matches!(p[4], PathSeg::Key(b"type")) && is_block(&p[..4]) {
            if let Some(typed) = self.block.as_mut() {
                *typed = true;
            }
        }
        let [PathSeg::Key(k)] = p else { return };
        match *k {
            b"anthropic_version" => self.anthropic_version = true,
            b"messages" => self.messages = true,
            b"system" => self.system = true,
            b"toolConfig" => self.tool_config = true,
            b"promptVariables" => self.prompt_variables = true,
            b"output" => self.output = true,
            b"content" => self.content = true,
            b"message" | b"Message" | b"__type" | b"code" => return,
            _ => {}
        }
        self.unknown = true;
    }

    /// A top-level value that is not an object (an array or a scalar) is no Bedrock body: not the error body (an
    /// object of `message` / `__type`) that an output with no known key may be.
    fn see_root(&mut self, p: &[PathSeg<'_>], is_obj: bool) {
        if !is_obj && (p.is_empty() || matches!(p, [PathSeg::Index(_)])) {
            self.unknown = true;
        }
    }
}

impl<'a> Visitor<'a> for Top {
    fn string(&mut self, p: &[PathSeg<'a>], _s: JStr) {
        self.see_root(p, false);
        self.see(p);
    }
    fn scalar(&mut self, p: &[PathSeg<'a>], _raw: &'a [u8]) {
        self.see_root(p, false);
        self.see(p);
    }
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.see_root(p, is_obj);
        self.see(p);
        if is_obj && is_block(p) {
            self.block = Some(false);
        }
    }
    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && is_block(p) && self.block.take() == Some(false) {
            self.untyped_block = true;
        }
    }
}

fn sniff(buf: &[u8]) -> Result<Top, ParseError> {
    let mut t = Top::default();
    t.truncated = walk_one(buf, 0, &mut t).map_err(|_| ParseError::Malformed("bedrock body"))?;
    if t.block == Some(false) {
        // Truncated inside a block that had no `type` yet.
        t.untyped_block = true;
    }
    Ok(t)
}

// ---------------------------------------------------------------------------------------------------------------
// Converse request and response bodies.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cat {
    /// Follows the message role.
    Text,
    Reasoning,
    ToolCall,
    ToolResult,
    System,
    ToolDesc,
    /// `promptVariables.*.text`: input of this call.
    PromptVar,
}

/// A `document` block (or a document inside a tool result), held until its `format` is known.
struct Doc<'b> {
    msg: Option<u32>,
    tool_result: bool,
    format: Cow<'b, [u8]>,
    bytes: Option<JStr>,
    has_text: bool,
}

struct Body<'b> {
    buf: &'b [u8],
    request: bool,
    roles: Vec<(u32, Cow<'b, [u8]>)>,
    items: Vec<(Option<u32>, Cat, JStr)>,
    docs: Vec<Doc<'b>>,
    doc: Option<Doc<'b>>,
    opaque: u32,
}

impl Body<'_> {
    /// The content block a path is inside (request `messages[i].content[j]`, response
    /// `output.message.content[j]`): its message index and the rest of the path.
    fn block<'p, 'a>(&self, p: &'p [PathSeg<'a>]) -> Option<(Option<u32>, &'p [PathSeg<'a>])> {
        if p.len() < 4 || index_at(p, 3).is_none() {
            return None;
        }
        if self.request {
            if path_starts(p, &["messages", "*", "content", "*"]) && index_at(p, 1).is_some() {
                return Some((index_at(p, 1), &p[4..]));
            }
        } else if path_starts(p, &["output", "message", "content", "*"]) {
            return Some((None, &p[4..]));
        }
        None
    }
}

/// Where a document object sits in a block's path: whether it is inside a tool result, and the prefix length
/// up to and including the `document` key.
fn doc_prefix(rest: &[PathSeg<'_>]) -> Option<(bool, usize)> {
    match rest {
        [PathSeg::Key(b"document"), ..] => Some((false, 1)),
        [PathSeg::Key(b"toolResult"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"document"), ..] => {
            Some((true, 4))
        }
        _ => None,
    }
}

impl<'a> Visitor<'a> for Body<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        // A duplicate `messages` key: the receiver's JSON parser keeps the last array, so its roles are the
        // ones that count. (The earlier array's strings are still screened.)
        if self.request && !is_obj && path_is(p, &["messages"]) {
            self.roles.clear();
        }
        if !is_obj {
            return;
        }
        // A system guardContent block may hold an image (GuardrailConverseContentBlock): the model reads it.
        if self.request && path_is(p, &["system", "*", "guardContent", "image"]) {
            self.opaque += 1;
            return;
        }
        let Some((msg, rest)) = self.block(p) else {
            return;
        };
        if let Some((tool_result, n)) = doc_prefix(rest) {
            if rest.len() == n {
                self.doc = Some(Doc {
                    msg,
                    tool_result,
                    format: Cow::Borrowed(&[]),
                    bytes: None,
                    has_text: false,
                });
            }
            return;
        }
        if matches!(
            rest,
            [PathSeg::Key(b"image" | b"video" | b"audio")]
                | [PathSeg::Key(b"guardContent"), PathSeg::Key(b"image")]
                | [
                    PathSeg::Key(b"toolResult"),
                    PathSeg::Key(b"content"),
                    PathSeg::Index(_),
                    PathSeg::Key(b"image" | b"video")
                ]
        ) {
            self.opaque += 1;
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if !is_obj {
            return;
        }
        let Some((_, rest)) = self.block(p) else {
            return;
        };
        if let Some((_, n)) = doc_prefix(rest) {
            if rest.len() == n {
                if let Some(d) = self.doc.take() {
                    self.docs.push(d);
                }
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        if let Some((msg, rest)) = self.block(p) {
            if let Some((tool_result, n)) = doc_prefix(rest) {
                let cat = if tool_result {
                    Cat::ToolResult
                } else {
                    Cat::Text
                };
                match &rest[n..] {
                    [PathSeg::Key(b"format")] => {
                        if let Some(d) = self.doc.as_mut() {
                            d.format = value(self.buf, s);
                        }
                    }
                    [PathSeg::Key(b"source"), PathSeg::Key(b"bytes")] => {
                        if let Some(d) = self.doc.as_mut() {
                            d.bytes = Some(s);
                        }
                    }
                    [PathSeg::Key(b"source"), PathSeg::Key(b"text")]
                    | [PathSeg::Key(b"source"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"text")] =>
                    {
                        if let Some(d) = self.doc.as_mut() {
                            d.has_text = true;
                        }
                        self.items.push((msg, cat, s));
                    }
                    // Read by the model alongside the document; doesn't make the document readable.
                    [PathSeg::Key(b"context")] => self.items.push((msg, cat, s)),
                    _ => {}
                }
                return;
            }
            let cat = match rest {
                [PathSeg::Key(b"text")]
                | [PathSeg::Key(b"guardContent"), PathSeg::Key(b"text"), PathSeg::Key(b"text")]
                | [PathSeg::Key(b"citationsContent"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"text")]
                | [PathSeg::Key(b"searchResult"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"text")] => {
                    Cat::Text
                }
                [PathSeg::Key(b"reasoningContent"), PathSeg::Key(b"reasoningText"), PathSeg::Key(b"text")] => {
                    Cat::Reasoning
                }
                [PathSeg::Key(b"reasoningContent"), PathSeg::Key(b"redactedContent")] => {
                    self.opaque += 1;
                    return;
                }
                [PathSeg::Key(b"toolUse"), PathSeg::Key(b"input"), ..] => Cat::ToolCall,
                [PathSeg::Key(b"toolResult"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"text")]
                | [PathSeg::Key(b"toolResult"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"json"), ..]
                | [PathSeg::Key(b"toolResult"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"searchResult"), PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"text")] => {
                    Cat::ToolResult
                }
                _ => return,
            };
            self.items.push((msg, cat, s));
            return;
        }
        if !self.request {
            return;
        }
        if path_is(p, &["messages", "*", "role"]) {
            if let Some(i) = index_at(p, 1) {
                self.roles.push((i, value(self.buf, s)));
            }
        } else if path_is(p, &["messages", "*", "content"]) {
            // String content (a non-Anthropic `messages` body on InvokeModel): by role.
            self.items.push((index_at(p, 1), Cat::Text, s));
        } else if path_is(p, &["system"])
            || path_is(p, &["system", "*", "text"])
            || path_is(p, &["system", "*", "guardContent", "text", "text"])
        {
            self.items.push((None, Cat::System, s));
        } else if path_is(p, &["toolConfig", "tools", "*", "toolSpec", "description"])
            // Every `description` inside the tool's input schema: the model reads them as instructions.
            || (path_starts(
                p,
                &["toolConfig", "tools", "*", "toolSpec", "inputSchema", "json"],
            ) && matches!(p.last(), Some(PathSeg::Key(b"description"))))
        {
            self.items.push((None, Cat::ToolDesc, s));
        } else if path_is(p, &["promptVariables", "*", "text"]) {
            self.items.push((None, Cat::PromptVar, s));
        }
    }
}

/// Document formats whose bytes are text.
fn is_text_format(f: &[u8]) -> bool {
    matches!(f, b"txt" | b"md" | b"html" | b"csv" | b"markdown" | b"text")
}

/// The role recorded for message `m`; `roles` is in walk order, so sorted by message index. A duplicate `role` key
/// resolves to its last copy, as the receiver's JSON parser (Python, JavaScript, Go) reads it.
fn role_at<'r>(roles: &'r [(u32, Cow<'_, [u8]>)], m: u32) -> Option<&'r [u8]> {
    let k = roles.partition_point(|(i, _)| *i <= m);
    k.checked_sub(1)
        .and_then(|k| roles.get(k))
        .filter(|(i, _)| *i == m)
        .map(|(_, r)| &r[..])
}

fn parse_body(buf: &[u8], out: &mut Parsed, request: bool) -> Result<(), ParseError> {
    let mut v = Body {
        buf,
        request,
        roles: Vec::new(),
        items: Vec::new(),
        docs: Vec::new(),
        doc: None,
        opaque: 0,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("bedrock converse body"))? {
        out.truncated = true;
    }
    if let Some(d) = v.doc.take() {
        // Truncated inside a document.
        v.docs.push(d);
    }
    let role = |m: Option<u32>| -> SpanKind {
        let r = m.and_then(|m| role_at(&v.roles, m));
        match r {
            Some(b"assistant") => SpanKind::Assistant,
            Some(_) => SpanKind::User,
            None if request => SpanKind::User,
            None => SpanKind::Assistant,
        }
    };
    let last_assistant = v
        .roles
        .iter()
        .map(|(m, _)| *m)
        .filter(|&m| role_at(&v.roles, m) == Some(b"assistant".as_slice()))
        .max();
    let is_new = |m: Option<u32>| -> bool {
        if !request {
            return true;
        }
        match m {
            None => false, // system: history
            Some(m) => last_assistant.is_none_or(|a| m > a),
        }
    };
    for &(m, cat, s) in &v.items {
        let (kind, new, signed) = match cat {
            Cat::Text => (role(m), is_new(m), false),
            Cat::Reasoning => (SpanKind::Reasoning, is_new(m), true),
            Cat::ToolCall => (SpanKind::ToolCall, is_new(m), false),
            Cat::ToolResult => (SpanKind::ToolResult, is_new(m), false),
            Cat::System => (SpanKind::System, false, false),
            Cat::ToolDesc => (SpanKind::ToolDescription, true, false),
            Cat::PromptVar => (SpanKind::User, true, false),
        };
        let from = out.streams.len();
        push_single(out, buf, s, kind, new, signed);
        tag_msg(out, from, m);
    }
    for d in &v.docs {
        let kind = if d.tool_result {
            SpanKind::ToolResult
        } else {
            role(d.msg)
        };
        match d.bytes {
            Some(b) if is_text_format(&d.format) => {
                let mut st = Stream::new(kind, is_new(d.msg), false);
                st.msg = d.msg;
                if push_base64(&mut st, buf, b) {
                    if !st.text.is_empty() {
                        out.streams.push(st);
                    }
                } else {
                    v.opaque += 1;
                }
            }
            Some(_) => v.opaque += 1,
            // `s3Location`: nothing to read here.
            None if !d.has_text => v.opaque += 1,
            None => {}
        }
    }
    out.opaque_parts += v.opaque;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// AWS event-stream framing.

/// Prelude: total length, headers length, prelude CRC.
const PRELUDE: usize = 12;
/// Message CRC.
const TRAILER: usize = 4;
/// A bound on one message: the event-stream caps (24 MB of payload, 128 KB of headers, read as binary units so
/// the bound is never tighter than the spec) plus the prelude and message CRC.
const MAX_FRAME: usize = (24 << 20) + (128 << 10) + PRELUDE + TRAILER;
/// Framing work (header entries read, payload whitespace skipped) one buffer may cost, per byte, plus a floor.
/// Sequential parsing reads each byte's worth at most twice (the resync look-ahead), so real streams stay below
/// this; it bounds resync over adversarial bytes, where every offset can pose as a prelude with a long header
/// block.
const WORK_PER_BYTE: usize = 4;
/// The floor of the framing work bound.
const WORK_FLOOR: usize = 4096;

/// One event-stream message.
struct Frame<'b> {
    /// One past its last byte (may lie beyond the buffer when cut off).
    end: usize,
    /// Payload range, clamped to the buffer.
    payload: (usize, usize),
    /// `:event-type` header.
    event_type: Option<&'b [u8]>,
    /// `:message-type` header.
    message_type: Option<&'b [u8]>,
}

fn be32(b: &[u8], i: usize) -> Option<usize> {
    let s = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

/// The `:event-type` and `:message-type` header values.
type Names<'b> = (Option<&'b [u8]>, Option<&'b [u8]>);

/// Parse the headers block; `None` when it isn't well formed or `work` (header entries) runs out. Returns
/// `(:event-type, :message-type)`.
fn headers<'h>(h: &'h [u8], work: &mut usize) -> Option<Names<'h>> {
    let (mut et, mut mt) = (None, None);
    let mut i = 0usize;
    while i < h.len() {
        *work = work.checked_sub(1)?;
        let nlen = h[i] as usize;
        i += 1;
        if nlen == 0 {
            return None;
        }
        let name = h.get(i..i + nlen)?;
        i += nlen;
        let ty = *h.get(i)?;
        i += 1;
        let vlen = match ty {
            0 | 1 => 0,
            2 => 1,
            3 => 2,
            4 => 4,
            5 | 8 => 8,
            9 => 16,
            6 | 7 => {
                let s = h.get(i..i + 2)?;
                i += 2;
                u16::from_be_bytes([s[0], s[1]]) as usize
            }
            _ => return None,
        };
        let val = h.get(i..i + vlen)?;
        i += vlen;
        if ty == 7 {
            match name {
                b":event-type" => et = Some(val),
                b":message-type" => mt = Some(val),
                _ => {}
            }
        }
    }
    Some((et, mt))
}

/// The message starting at `at`, bounds-checked (CRCs are not verified). Header parsing spends `work`.
fn frame_at<'b>(buf: &'b [u8], at: usize, work: &mut usize) -> Option<Frame<'b>> {
    if buf.len() < at.checked_add(PRELUDE)? {
        return None;
    }
    let total = be32(buf, at)?;
    let hlen = be32(buf, at + 4)?;
    if !(PRELUDE + TRAILER..=MAX_FRAME).contains(&total) || hlen > total - PRELUDE - TRAILER {
        return None;
    }
    let h_start = at + PRELUDE;
    let h_end = h_start + hlen;
    let (mut event_type, mut message_type) = (None, None);
    if h_end <= buf.len() {
        let (e, m) = headers(&buf[h_start..h_end], work)?;
        event_type = e;
        message_type = m;
    }
    let p_end = at + total - TRAILER;
    let payload = (h_end.min(buf.len()), p_end.min(buf.len()));
    // A JSON payload (or none yet), possibly after JSON whitespace (each byte skipped spends `work`).
    let mut j = payload.0;
    while j < payload.1 && matches!(buf[j], b' ' | b'\t' | b'\n' | b'\r') {
        *work = work.checked_sub(1)?;
        j += 1;
    }
    if j < payload.1 && buf[j] != b'{' {
        return None;
    }
    Some(Frame {
        end: at + total,
        payload,
        event_type,
        message_type,
    })
}

/// A plausible message starts at `at`: it parses and is followed by another (or by the end of the buffer).
fn synced_at<'b>(buf: &'b [u8], at: usize, work: &mut usize) -> Option<Frame<'b>> {
    let f = frame_at(buf, at, work)?;
    if f.end.saturating_add(PRELUDE) > buf.len() || frame_at(buf, f.end, work).is_some() {
        Some(f)
    } else {
        None
    }
}

/// The work bound for one buffer.
fn work_bound(buf: &[u8]) -> usize {
    buf.len()
        .saturating_mul(WORK_PER_BYTE)
        .saturating_add(WORK_FLOOR)
}

/// The body is an event stream: by content type, or by a plausible first message.
fn is_event_stream(buf: &[u8], cx: &Cx<'_>) -> bool {
    // A media type is case-insensitive (RFC 9110 §8.3.1); agree with `Cx::is_sse` and `Framing::detect`.
    const ES: &[u8] = b"application/vnd.amazon.eventstream";
    let ct = cx.content_type.trim_start().as_bytes();
    if ct
        .get(..ES.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(ES))
    {
        return true;
    }
    let mut work = work_bound(buf);
    buf.first().is_some_and(|&b| b != b'{') && synced_at(buf, 0, &mut work).is_some()
}

/// Every message in the buffer. A buffer that doesn't start on a message boundary resyncs to the first
/// plausible one; the last message may be cut off. Once synced, a message that doesn't parse fails the body:
/// resyncing past it would drop its bytes unscreened. Also an error when the work bound runs out.
///
/// Only bytes before `keep` (the released `PRIOR_TAIL` context of a continued window) may be skipped while
/// resyncing: skipping a byte at or past it would pass the window's own bytes unscreened (the rest of a message
/// whose start is lost, or a first message that doesn't parse), so the body fails instead, as a short tail does
/// for SSE (GUARDRAILS §11a O22). A buffer that starts at the unit's first byte passes `keep = 0`.
fn frames(buf: &[u8], keep: usize) -> Result<(Vec<Frame<'_>>, bool), ParseError> {
    let mut out = Vec::new();
    let mut work = work_bound(buf);
    let mut i = 0usize;
    let mut need_sync = true;
    let mut truncated_tail = false;
    while i < buf.len() {
        let f = if need_sync {
            synced_at(buf, i, &mut work)
        } else {
            frame_at(buf, i, &mut work)
        };
        match f {
            Some(f) => {
                i = f.end;
                need_sync = false;
                out.push(f);
            }
            None => {
                if work == 0 {
                    return Err(ParseError::Malformed(
                        "bedrock event stream: framing work bound exceeded",
                    ));
                }
                if buf.len() - i < PRELUDE {
                    if need_sync && i < keep && buf.len() > keep {
                        return Err(ParseError::Malformed(
                        "bedrock event stream: no message boundary before the window's own bytes",
                    ));
                    }
                    truncated_tail = true;
                    break; // a cut-off prelude (or trailing bytes too short to be one)
                }
                if !need_sync {
                    return Err(ParseError::Malformed(
                        "bedrock event stream: a message after the first doesn't parse",
                    ));
                }
                if i >= keep {
                    return Err(ParseError::Malformed(
                        "bedrock event stream: no message boundary before the window's own bytes",
                    ));
                }
                i += 1;
            }
        }
    }
    Ok((out, truncated_tail))
}

/// Event names a payload may be wrapped in (`{"contentBlockDelta": {...}}`) instead of carried in a header.
fn unwrap<'p, 'a>(p: &'p [PathSeg<'a>]) -> (Option<&'a [u8]>, &'p [PathSeg<'a>]) {
    match p.first() {
        Some(PathSeg::Key(
            k @ (b"contentBlockDelta" | b"contentBlockStart" | b"contentBlockStop"
            | b"messageStart" | b"messageStop" | b"metadata" | b"chunk"),
        )) => (Some(*k), &p[1..]),
        _ => (None, p),
    }
}

/// Slots in a joined key.
const SLOT_TEXT: u32 = 0;
const SLOT_REASONING: u32 = 1;
const SLOT_TOOL: u32 = 2;
const SLOT_RESULT: u32 = 3;
const SLOT_CITE: u32 = 4;
/// Every slot a block stop closes.
const SLOTS: [u32; 5] = [SLOT_TEXT, SLOT_REASONING, SLOT_TOOL, SLOT_RESULT, SLOT_CITE];
/// Invoke-stream (Anthropic events) slots start here: past every slot in `SLOTS`.
const SLOT_INVOKE: u32 = SLOTS.len() as u32;

/// `delta.toolResult[]`: its `text`, or a string inside its `json`.
fn is_delta_tool_result(p: &[PathSeg<'_>]) -> bool {
    use PathSeg::{Index, Key};
    matches!(
        p,
        [Key(b"delta"), Key(b"toolResult"), Index(_), Key(b"text")]
            | [
                Key(b"delta"),
                Key(b"toolResult"),
                Index(_),
                Key(b"json"),
                ..
            ]
    )
}

/// `delta.citation.sourceContent[].text`.
fn is_delta_citation(p: &[PathSeg<'_>]) -> bool {
    use PathSeg::{Index, Key};
    matches!(
        p,
        [
            Key(b"delta"),
            Key(b"citation"),
            Key(b"sourceContent"),
            Index(_),
            Key(b"text")
        ]
    )
}

/// One ConverseStream payload.
#[derive(Default)]
struct StreamEv<'b> {
    wrapper: Option<&'b [u8]>,
    index: u32,
    /// A `contentBlockIndex` that is not a whole `u32` (or `null`): keying it as 0 would join it with the real
    /// block 0, so the event fails instead.
    bad_index: bool,
    has_delta: bool,
    saw_index: bool,
    found: Vec<(u32, SpanKind, bool, JStr)>,
    chunk: Option<JStr>,
    opaque: u32,
}

impl<'a> Visitor<'a> for StreamEv<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        let (w, p) = unwrap(p);
        if w.is_some() {
            self.wrapper = w;
        }
        if path_is(p, &["delta"]) || path_is(p, &["start"]) {
            self.has_delta = true;
        }
        // An image delta (ImageBlockDelta) is model output that can't be screened.
        if is_obj && path_is(p, &["delta", "image"]) {
            self.opaque += 1;
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        let (w, p) = unwrap(p);
        if w.is_some() {
            self.wrapper = w;
        }
        if path_is(p, &["contentBlockIndex"]) {
            match index_num(raw) {
                Some(n) => {
                    self.index = n;
                    self.saw_index = true;
                }
                None => self.bad_index |= raw != b"null",
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        let (w, p) = unwrap(p);
        if w.is_some() {
            self.wrapper = w;
        }
        if path_is(p, &["contentBlockIndex"]) {
            // A string index is not a block index either.
            self.bad_index = true;
            return;
        }
        let (slot, kind, signed) = if path_is(p, &["delta", "text"]) {
            (SLOT_TEXT, SpanKind::Assistant, false)
        } else if path_is(p, &["delta", "toolUse", "input"]) {
            (SLOT_TOOL, SpanKind::ToolCall, false)
        } else if path_is(p, &["delta", "reasoningContent", "text"]) {
            (SLOT_REASONING, SpanKind::Reasoning, true)
        } else if is_delta_tool_result(p) {
            (SLOT_RESULT, SpanKind::ToolResult, false)
        } else if is_delta_citation(p) {
            (SLOT_CITE, SpanKind::Assistant, false)
        } else if path_is(p, &["delta", "reasoningContent", "redactedContent"]) {
            self.opaque += 1;
            return;
        } else if path_is(p, &["bytes"]) {
            self.chunk = Some(s);
            return;
        } else {
            return;
        };
        self.found.push((slot, kind, signed, s));
    }
}

fn parse_event_stream(buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
    let is_final = cx.is_final;
    // A buffer that starts at the unit's first byte must start on a message.
    let keep = if cx.continued { cx.prefix_len } else { 0 };
    let (frames, truncated_tail) = frames(buf, keep)?;
    if truncated_tail {
        out.truncated = true;
    }
    let mut joiner = Joiner::default();
    for f in frames {
        if f.end > buf.len() {
            out.truncated = true;
        }
        if f.message_type.is_some_and(|m| m != b"event") {
            continue; // exception / error messages
        }
        let (ps, pe) = f.payload;
        if ps >= pe {
            continue;
        }
        let mut v = StreamEv::default();
        // A frame cut off at the end of the buffer walks as truncated; a complete frame whose JSON payload is
        // truncated, or any payload that is not JSON, can't be screened, so the body fails.
        match walk_one(&buf[..pe], ps, &mut v) {
            Ok(false) if !v.bad_index => {}
            Ok(true) if !v.bad_index && f.end > buf.len() => {
                out.truncated = true;
            }
            _ => {
                return Err(ParseError::Malformed("bedrock stream event"));
            }
        }
        out.opaque_parts += v.opaque;
        let idx = v.index;
        for &(slot, kind, signed, s) in &v.found {
            let i = joiner.get(out, key(slot, idx, 0), kind, true, signed);
            let st: &mut Stream = &mut out.streams[i];
            push_json(st, buf, s);
            st.open = true;
        }
        let event = f.event_type.or(v.wrapper);
        let stop = match event {
            Some(e) => e == b"contentBlockStop",
            // No name: an index with no delta or start is a stop.
            None => v.saw_index && !v.has_delta && v.chunk.is_none(),
        };
        if stop {
            for t in SLOTS {
                joiner.close(out, key(t, idx, 0));
            }
        }
        if let Some(c) = v.chunk {
            invoke_chunk(buf, c, is_final, &mut joiner, out);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// InvokeModelWithResponseStream: base64 Anthropic events inside `chunk` messages.

/// One decoded Anthropic stream event.
#[derive(Default)]
struct AnthEv {
    ty: Option<JStr>,
    block_ty: Option<JStr>,
    index: u32,
    /// An `index` that is not a whole `u32` (or `null`): keying it as 0 would join it with the real block 0, so
    /// the chunk is unreadable instead.
    bad_index: bool,
    found: Vec<(u32, SpanKind, JStr)>,
    /// Strings that arrive whole (citations, tool input and results in `content_block_start`).
    whole: Vec<(SpanKind, JStr)>,
    /// Nested media in a server tool result.
    opaque: u32,
}

impl<'a> Visitor<'a> for AnthEv {
    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if path_is(p, &["index"]) {
            match index_num(raw) {
                Some(n) => self.index = n,
                None => self.bad_index |= raw != b"null",
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        if path_is(p, &["index"]) {
            // A string index is not a block index either.
            self.bad_index = true;
            return;
        }
        let (slot, kind) = if path_is(p, &["delta", "text"])
            || path_is(p, &["content_block", "text"])
        {
            (SLOT_TEXT, SpanKind::Assistant)
        } else if path_is(p, &["delta", "thinking"]) || path_is(p, &["content_block", "thinking"]) {
            (SLOT_REASONING, SpanKind::Reasoning)
        } else if path_is(p, &["delta", "partial_json"]) {
            (SLOT_TOOL, SpanKind::ToolCall)
        } else {
            // The same fields the Anthropic adapter's stream reads (`anthropic.rs`, `Ev::string`).
            use PathSeg::{Index, Key};
            if let [Key(b"content_block"), rest @ ..] = p {
                match rest {
                    [Key(b"type")] => self.block_ty = Some(s),
                    [Key(b"citations"), Index(_), Key(b"cited_text")] => {
                        self.whole.push((SpanKind::Assistant, s))
                    }
                    [Key(b"input"), ..] => self.whole.push((SpanKind::ToolCall, s)),
                    [Key(b"content"), Key(b"content"), Key(b"source"), Key(b"data")] => {
                        self.opaque += 1
                    }
                    [Key(b"content")]
                    | [Key(b"content"), Index(_), Key(b"text")]
                    | [Key(b"content"), Key(b"stdout" | b"stderr" | b"content")]
                    // A text editor replace's diff `lines`.
                    | [Key(b"content"), Key(b"lines"), Index(_)]
                    // A search result's title (`web_search_result`) is web text the model reads.
                    | [Key(b"content"), Index(_), Key(b"title")] => {
                        self.whole.push((SpanKind::ToolResult, s))
                    }
                    _ => {}
                }
            } else if let [Key(b"message"), Key(b"content"), Index(_), rest @ ..] = p {
                // Blocks in a `message_start` message's `content` (SDKs keep them in the accumulated message).
                match rest {
                    [Key(b"text")] => self.whole.push((SpanKind::Assistant, s)),
                    [Key(b"thinking")] => self.whole.push((SpanKind::Reasoning, s)),
                    [Key(b"input"), ..] => self.whole.push((SpanKind::ToolCall, s)),
                    _ => {}
                }
            } else if path_is(p, &["type"]) {
                self.ty = Some(s);
            } else if path_is(p, &["delta", "citation", "cited_text"]) {
                self.whole.push((SpanKind::Assistant, s));
            }
            return;
        };
        self.found.push((slot, kind, s));
    }
}

fn invoke_chunk(buf: &[u8], c: JStr, is_final: bool, joiner: &mut Joiner, out: &mut Parsed) {
    let (mut b64, _, _) = json::decode(&buf[c.raw_start..c.raw_end]);
    if !c.complete {
        // Cut off by the end of the window: read the whole base64 quanta so far, as far as the event goes. The
        // next window carries the message whole only if its start is still in `PRIOR_TAIL`.
        b64.truncate(b64.len() - b64.len() % 4);
    }
    // Bytes that don't decode can't be screened: counted, like any other unreadable part.
    let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(&b64) else {
        out.opaque_parts += 1;
        return;
    };
    let mut v = AnthEv::default();
    if walk_one(&dec, 0, &mut v).is_err() || v.bad_index {
        out.opaque_parts += 1;
        return;
    }
    if v.ty.is_none() {
        // A cut-off chunk too short to show what it is: only the last window can't see the rest.
        let unsure = !c.complete && !is_final;
        converse_chunk(c, &dec, unsure, joiner, out);
        return;
    }
    out.opaque_parts += v.opaque;
    for &(kind, s) in &v.whole {
        emit_whole(c, &dec, kind, s, out);
    }
    let ty = v.ty.map(|s| value(&dec, s));
    let ty: &[u8] = ty.as_deref().unwrap_or(&b""[..]);
    if v.block_ty
        .is_some_and(|s| &value(&dec, s)[..] == b"redacted_thinking")
    {
        out.opaque_parts += 1;
    }
    let found = v.found.iter().copied();
    emit_invoke(c, &dec, v.index, found, joiner, out);
    if ty == b"content_block_stop" {
        close_invoke(v.index, joiner, out);
    }
}

/// A decoded chunk without an Anthropic `type`: a Converse-shaped event (`{"contentBlockDelta": {...}}`, as
/// Amazon Nova streams), read by the ConverseStream rules into the same read-only invoke streams. Any other
/// event (another model family's body) can't be screened and is counted opaque. `unsure`: a chunk cut off in a
/// non-final window, which may not show its wrapper yet; one without it is left to the next window.
fn converse_chunk(c: JStr, dec: &[u8], unsure: bool, joiner: &mut Joiner, out: &mut Parsed) {
    let mut v = StreamEv::default();
    let walked = walk_one(dec, 0, &mut v).is_ok() && !v.bad_index;
    if walked && unsure && v.wrapper.is_none() && v.chunk.is_none() {
        return;
    }
    if !walked || v.chunk.is_some() || matches!(v.wrapper, None | Some(b"chunk")) {
        out.opaque_parts += 1;
        return;
    }
    out.opaque_parts += v.opaque;
    let found = v.found.iter().map(|&(slot, kind, _, s)| (slot, kind, s));
    emit_invoke(c, dec, v.index, found, joiner, out);
    if v.wrapper == Some(&b"contentBlockStop"[..]) {
        close_invoke(v.index, joiner, out);
    }
}

/// Join the strings of one decoded invoke chunk `c` (`dec` is its decoded payload) into the read-only invoke
/// streams of block `index`: each `(slot, kind, string)` maps to the whole base64 value on the wire.
fn emit_invoke(
    c: JStr,
    dec: &[u8],
    index: u32,
    found: impl Iterator<Item = (u32, SpanKind, JStr)>,
    joiner: &mut Joiner,
    out: &mut Parsed,
) {
    let raw_len = c.raw_end - c.raw_start;
    for (slot, kind, s) in found {
        let (text, _, _) = json::decode(&dec[s.raw_start..s.raw_end]);
        if text.is_empty() {
            continue;
        }
        // Read-only (signed): see the module docs.
        let i = joiner.get(out, key(SLOT_INVOKE + slot, index, 0), kind, true, true);
        let st: &mut Stream = &mut out.streams[i];
        st.push(c.raw_start, raw_len, Enc::Base64, &text, None);
        st.open = true;
    }
}

/// One complete string of a decoded invoke chunk `c` (a citation, or a tool input or result that arrives whole)
/// as its own read-only stream over the whole base64 value.
fn emit_whole(c: JStr, dec: &[u8], kind: SpanKind, s: JStr, out: &mut Parsed) {
    let (text, _, _) = json::decode(&dec[s.raw_start..s.raw_end]);
    if text.is_empty() {
        return;
    }
    // Read-only (signed): see the module docs.
    let mut st = Stream::new(kind, true, true);
    st.push(
        c.raw_start,
        c.raw_end - c.raw_start,
        Enc::Base64,
        &text,
        None,
    );
    st.open = !s.complete;
    out.streams.push(st);
}

/// Close every invoke stream of block `index`.
fn close_invoke(index: u32, joiner: &mut Joiner, out: &mut Parsed) {
    for t in SLOTS {
        joiner.close(out, key(SLOT_INVOKE + t, index, 0));
    }
}
