// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Anthropic Messages (also `count_tokens`, which has the same body): request, response and SSE stream.
//!
//! Signed scope: `thinking` blocks (text plus `signature`) are signed and never edited; `redacted_thinking` is
//! opaque. `tool_use.input` is an object: each string inside it is a `tool_call` (history) or, at output, a
//! `tool_call` stream. Base64 `text/plain` documents are decoded and screened.

use std::borrow::Cow;

use super::{
    is_text_media, key, push_base64, push_json, push_single, sse_events, tag_msg, value, Adapter,
    Cx, Joiner, ParseError, Parsed,
};
use crate::json::{self, index_at, path_is, path_starts, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::Stream;

/// The adapter.
pub struct Anthropic;

/// The instance.
pub static ADAPTER: Anthropic = Anthropic;

impl Adapter for Anthropic {
    fn name(&self) -> &'static str {
        "anthropic_messages"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        match cx.direction {
            Direction::Send => parse_body(buf, out, true),
            Direction::Output if cx.is_sse(buf) => parse_stream(buf, out),
            Direction::Output => parse_body(buf, out, false),
        }
    }
}

/// A content block's strings, held until the block's `type` is known.
#[derive(Default)]
struct Block {
    msg: Option<u32>,
    /// For a block nested in a tool result's `content` list: its position there.
    at: u32,
    ty: Vec<u8>,
    media_type: Vec<u8>,
    source_type: Vec<u8>,
    texts: Vec<(Field, JStr)>,
    /// Blocks nested in this block's `content` list that carry their own source (`document`, `image`), in order.
    nested: Vec<Block>,
}

impl Block {
    /// The nested block at `content[n]`, opened on first sight (the walk visits positions in order).
    fn nested_at(&mut self, n: u32) -> &mut Block {
        if self.nested.last().is_none_or(|x| x.at != n) {
            self.nested.push(Block {
                at: n,
                ..Block::default()
            });
        }
        let last = self.nested.len() - 1;
        &mut self.nested[last]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Text,
    Thinking,
    InputString,
    ToolResultText,
    Data,
}

struct Body<'b> {
    buf: &'b [u8],
    request: bool,
    /// `(message index, role)`, in message order (the walk visits messages in order).
    roles: Vec<(u32, Cow<'b, [u8]>)>,
    blocks: Vec<Block>,
    cur: Option<Block>,
    plain: Vec<(Option<u32>, SpanKind, JStr)>,
    tool_desc: Vec<JStr>,
}

impl Body<'_> {
    /// The block a path is inside: request `messages[i].content[j]`; response `content[j]`. (`system[j]` text
    /// blocks are read as plain system text.)
    fn block_depth(&self, p: &[PathSeg<'_>]) -> Option<usize> {
        if self.request
            && path_starts(p, &["messages", "*", "content", "*"])
            && index_at(p, 3).is_some()
        {
            Some(4)
        } else if !self.request && path_starts(p, &["content", "*"]) && index_at(p, 1).is_some() {
            Some(2)
        } else {
            None
        }
    }
}

impl<'a> Visitor<'a> for Body<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && self.block_depth(p) == Some(p.len()) {
            self.cur = Some(Block {
                msg: if self.request { index_at(p, 1) } else { None },
                ..Block::default()
            });
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && self.block_depth(p) == Some(p.len()) {
            if let Some(b) = self.cur.take() {
                self.blocks.push(b);
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        use PathSeg::{Index, Key};
        if let Some(d) = self.block_depth(p) {
            let rest = &p[d..];
            let Some(b) = self.cur.as_mut() else { return };
            match rest {
                [Key(b"type")] => b.ty = value(self.buf, s).into_owned(),
                [Key(b"text")] => b.texts.push((Field::Text, s)),
                [Key(b"thinking")] => b.texts.push((Field::Thinking, s)),
                // Tool results: string or block-list content (`tool_result`, `mcp_tool_result`, `search_result`,
                // and blocks nested one level, such as a `search_result` inside a `tool_result`); code
                // execution output; a text editor view.
                [Key(b"content")]
                | [Key(b"content"), Index(_), Key(b"text")]
                | [Key(b"content"), Index(_), Key(b"content"), Index(_), Key(b"text")]
                | [Key(b"content"), Key(b"stdout" | b"stderr" | b"content")] => {
                    b.texts.push((Field::ToolResultText, s))
                }
                // A block nested in a tool result's content list with its own source (`document`, `image`).
                [Key(b"content"), Index(n), Key(b"type")] => {
                    b.nested_at(*n).ty = value(self.buf, s).into_owned()
                }
                [Key(b"content"), Index(n), Key(b"source"), Key(b"type")] => {
                    b.nested_at(*n).source_type = value(self.buf, s).into_owned()
                }
                [Key(b"content"), Index(n), Key(b"source"), Key(b"media_type")] => {
                    b.nested_at(*n).media_type = value(self.buf, s).into_owned()
                }
                [Key(b"content"), Index(n), Key(b"source"), Key(b"data")] => {
                    b.nested_at(*n).texts.push((Field::Data, s))
                }
                [Key(b"content"), Index(n), Key(b"source"), Key(b"content")]
                | [Key(b"content"), Index(n), Key(b"source"), Key(b"content"), Index(_), Key(b"text")] => {
                    b.nested_at(*n).texts.push((Field::Text, s))
                }
                // `document` (and a `web_fetch_tool_result`'s fetched document) source.
                [Key(b"source"), Key(b"type")]
                | [Key(b"content"), Key(b"content"), Key(b"source"), Key(b"type")] => {
                    b.source_type = value(self.buf, s).into_owned()
                }
                [Key(b"source"), Key(b"media_type")]
                | [Key(b"content"), Key(b"content"), Key(b"source"), Key(b"media_type")] => {
                    b.media_type = value(self.buf, s).into_owned()
                }
                [Key(b"source"), Key(b"data")]
                | [Key(b"content"), Key(b"content"), Key(b"source"), Key(b"data")] => {
                    b.texts.push((Field::Data, s))
                }
                // A custom-content document: `source.content[].text`.
                [Key(b"source"), Key(b"content")]
                | [Key(b"source"), Key(b"content"), Index(_), Key(b"text")] => {
                    b.texts.push((Field::Text, s))
                }
                [Key(b"input"), ..] => b.texts.push((Field::InputString, s)),
                _ => {}
            }
            return;
        }
        if self.request {
            if path_is(p, &["messages", "*", "role"]) {
                if let Some(i) = index_at(p, 1) {
                    self.roles.push((i, value(self.buf, s)));
                }
            } else if path_is(p, &["messages", "*", "content"]) {
                // String content: kind decided by role later.
                self.plain.push((index_at(p, 1), SpanKind::User, s));
            } else if path_is(p, &["system"]) || path_is(p, &["system", "*", "text"]) {
                self.plain.push((None, SpanKind::System, s));
            } else if path_is(p, &["tools", "*", "description"]) {
                self.tool_desc.push(s);
            }
        }
    }
}

/// A document's `source.data`: decoded base64 `text/*`, plain `text`, otherwise opaque.
fn push_data(out: &mut Parsed, buf: &[u8], b: &Block, s: JStr, kind: SpanKind, new: bool) {
    if b.source_type == b"base64" && is_text_media(&b.media_type) {
        let mut st = Stream::new(kind, new, false);
        if push_base64(&mut st, buf, s) {
            out.streams.push(st);
        } else {
            out.opaque_parts += 1;
        }
    } else if b.source_type == b"text" {
        push_single(out, buf, s, kind, new, false);
    } else {
        out.opaque_parts += 1;
    }
}

/// A block whose `type` was never seen (a window cut before it, or keys written in another order, such as
/// sorted): screen its strings as `kind` rather than drop them. Signed thinking stays signed.
fn push_untyped(out: &mut Parsed, buf: &[u8], b: &Block, kind: SpanKind, new: bool) {
    for &(f, s) in &b.texts {
        match f {
            Field::Thinking => push_single(out, buf, s, SpanKind::Reasoning, new, true),
            Field::Data => push_data(out, buf, b, s, kind, new),
            _ => push_single(out, buf, s, kind, new, false),
        }
    }
    push_nested(out, buf, b, new);
}

/// The blocks nested in a tool result's content list: a document's text is a tool result; an image is opaque.
fn push_nested(out: &mut Parsed, buf: &[u8], b: &Block, new: bool) {
    for n in &b.nested {
        match n.ty.as_slice() {
            b"document" => {
                for &(f, s) in &n.texts {
                    match f {
                        Field::Data => push_data(out, buf, n, s, SpanKind::ToolResult, new),
                        Field::Text => push_single(out, buf, s, SpanKind::ToolResult, new, false),
                        _ => {}
                    }
                }
            }
            b"image" => out.opaque_parts += 1,
            b"" => push_untyped(out, buf, n, SpanKind::ToolResult, new),
            _ => {}
        }
    }
}

fn parse_body(buf: &[u8], out: &mut Parsed, request: bool) -> Result<(), ParseError> {
    let mut v = Body {
        buf,
        request,
        roles: Vec::new(),
        blocks: Vec::new(),
        cur: None,
        plain: Vec::new(),
        tool_desc: Vec::new(),
    };
    json::walk(buf, 0, &mut v).map_err(|_| ParseError::Malformed("anthropic body"))?;
    // A body cut off at the end of the window leaves its last block open: screen what it has.
    if let Some(b) = v.cur.take() {
        v.blocks.push(b);
    }
    let role = |m: Option<u32>| -> SpanKind {
        let r = m.and_then(|m| {
            let k = v.roles.partition_point(|(i, _)| *i < m);
            v.roles.get(k).filter(|(i, _)| *i == m).map(|(_, r)| &r[..])
        });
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
        .filter(|(_, r)| &r[..] == b"assistant")
        .map(|(m, _)| *m)
        .max();
    let is_new = |m: Option<u32>| -> bool {
        if !request {
            return true;
        }
        match (m, last_assistant) {
            (None, _) => false, // system: history
            (Some(_), None) => true,
            (Some(m), Some(a)) => m > a,
        }
    };
    for &(m, k, s) in &v.plain {
        let kind = if k == SpanKind::System { k } else { role(m) };
        let from = out.streams.len();
        push_single(out, buf, s, kind, is_new(m), false);
        tag_msg(out, from, m);
    }
    for b in &v.blocks {
        let new = is_new(b.msg);
        let from = out.streams.len();
        match b.ty.as_slice() {
            b"text" => {
                for &(f, s) in &b.texts {
                    if f == Field::Text {
                        push_single(out, buf, s, role(b.msg), new, false);
                    }
                }
            }
            b"thinking" => {
                for &(f, s) in &b.texts {
                    if f == Field::Thinking {
                        push_single(out, buf, s, SpanKind::Reasoning, new, true);
                    }
                }
            }
            b"tool_use" | b"server_tool_use" | b"mcp_tool_use" => {
                for &(f, s) in &b.texts {
                    if f == Field::InputString {
                        push_single(out, buf, s, SpanKind::ToolCall, new, false);
                    }
                }
            }
            b"tool_result"
            | b"web_search_tool_result"
            | b"mcp_tool_result"
            | b"search_result"
            | b"code_execution_tool_result"
            | b"bash_code_execution_tool_result"
            | b"text_editor_code_execution_tool_result" => {
                for &(f, s) in &b.texts {
                    if f == Field::ToolResultText {
                        push_single(out, buf, s, SpanKind::ToolResult, new, false);
                    }
                }
                push_nested(out, buf, b, new);
            }
            b"web_fetch_tool_result" => {
                for &(f, s) in &b.texts {
                    if f == Field::Data {
                        push_data(out, buf, b, s, SpanKind::ToolResult, new);
                    }
                }
            }
            b"document" => {
                for &(f, s) in &b.texts {
                    match f {
                        Field::Data => push_data(out, buf, b, s, role(b.msg), new),
                        Field::Text => push_single(out, buf, s, role(b.msg), new, false),
                        _ => {}
                    }
                }
            }
            b"image" | b"redacted_thinking" => out.opaque_parts += 1,
            b"" => push_untyped(out, buf, b, role(b.msg), new),
            _ => {}
        }
        tag_msg(out, from, b.msg);
    }
    for &s in &v.tool_desc {
        push_single(out, buf, s, SpanKind::ToolDescription, true, false);
    }
    Ok(())
}

/// One SSE event. Its strings are keyed after the walk, so an `index` member that follows `delta` still
/// applies (JSON member order is not significant).
struct Ev<'b> {
    buf: &'b [u8],
    index: u32,
    stop: bool,
    /// Delta strings: `(family, kind, signed, string)`.
    deltas: Vec<(u32, SpanKind, bool, JStr)>,
    /// Strings in a `content_block_start` block's `input`.
    calls: Vec<JStr>,
    /// A server tool result that arrives whole in `content_block_start` (`mcp_tool_result`, code execution,
    /// a fetched document).
    block: Block,
}

impl<'a> Visitor<'a> for Ev<'_> {
    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if path_is(p, &["index"]) {
            if let Some(n) = std::str::from_utf8(raw).ok().and_then(|s| s.parse().ok()) {
                self.index = n;
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        use PathSeg::{Index, Key};
        if path_is(p, &["type"]) {
            self.stop = &value(self.buf, s)[..] == b"content_block_stop";
            return;
        }
        let d = if path_is(p, &["delta", "text"]) {
            Some((0, SpanKind::Assistant, false))
        } else if path_is(p, &["delta", "thinking"]) {
            Some((1, SpanKind::Reasoning, true))
        } else if path_is(p, &["delta", "partial_json"]) {
            Some((2, SpanKind::ToolCall, false))
        } else if path_is(p, &["content_block", "text"]) {
            Some((0, SpanKind::Assistant, false))
        } else {
            None
        };
        if let Some((f, kind, signed)) = d {
            self.deltas.push((f, kind, signed, s));
            return;
        }
        if !path_starts(p, &["content_block"]) {
            return;
        }
        let b = &mut self.block;
        match &p[1..] {
            [Key(b"input"), ..] => self.calls.push(s),
            [Key(b"content")]
            | [Key(b"content"), Index(_), Key(b"text")]
            | [Key(b"content"), Key(b"stdout" | b"stderr" | b"content")] => {
                b.texts.push((Field::ToolResultText, s))
            }
            [Key(b"content"), Key(b"content"), Key(b"source"), Key(b"type")] => {
                b.source_type = value(self.buf, s).into_owned()
            }
            [Key(b"content"), Key(b"content"), Key(b"source"), Key(b"media_type")] => {
                b.media_type = value(self.buf, s).into_owned()
            }
            [Key(b"content"), Key(b"content"), Key(b"source"), Key(b"data")] => {
                b.texts.push((Field::Data, s))
            }
            _ => {}
        }
    }
}

fn parse_stream(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut joiner = Joiner::default();
    for ev in sse_events(buf, 0) {
        let mut v = Ev {
            buf,
            index: 0,
            stop: false,
            deltas: Vec::new(),
            calls: Vec::new(),
            block: Block::default(),
        };
        // An event that is not JSON (or carries several `data:` lines) can't be screened: fail rather than
        // pass it.
        if json::walk(&buf[..ev.data_end], ev.data_start, &mut v).is_err() {
            return Err(ParseError::Malformed("anthropic stream event"));
        }
        let idx = v.index;
        for &(f, kind, signed, s) in &v.deltas {
            let i = joiner.get(out, key(f, idx, 0), kind, true, signed);
            let st: &mut Stream = &mut out.streams[i];
            push_json(st, buf, s);
            st.open = true;
        }
        for &s in &v.calls {
            push_single(out, buf, s, SpanKind::ToolCall, true, false);
        }
        for &(f, s) in &v.block.texts {
            match f {
                Field::Data => push_data(out, buf, &v.block, s, SpanKind::ToolResult, true),
                _ => push_single(out, buf, s, SpanKind::ToolResult, true, false),
            }
        }
        if v.stop {
            for t in 0..3 {
                joiner.close(out, key(t, idx, 0));
            }
        }
    }
    Ok(())
}
