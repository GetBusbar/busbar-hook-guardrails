// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Anthropic Messages (also `count_tokens`, which has the same body): request, response and SSE stream.
//!
//! Signed scope: `thinking` blocks (text plus `signature`) are signed and never edited; `redacted_thinking` is
//! opaque. `tool_use.input` is an object: each string inside it is a `tool_call` (history) or, at output, a
//! `tool_call` stream. Base64 `text/plain` documents are decoded and screened.

use super::{
    key, push_base64, push_json, push_single, sse_events, Adapter, Cx, Joiner, ParseError, Parsed,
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
            Direction::Output if cx.is_sse(buf) => {
                parse_stream(buf, out);
                Ok(())
            }
            Direction::Output => parse_body(buf, out, false),
        }
    }
}

/// A content block's strings, held until the block's `type` is known.
#[derive(Default)]
struct Block {
    msg: Option<u32>,
    ty: Vec<u8>,
    media_type: Vec<u8>,
    source_type: Vec<u8>,
    texts: Vec<(Field, JStr)>,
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
    roles: Vec<(u32, &'b [u8])>,
    blocks: Vec<Block>,
    cur: Option<Block>,
    plain: Vec<(Option<u32>, SpanKind, JStr)>,
    tool_desc: Vec<JStr>,
}

impl<'a> Body<'a> {
    /// The block a path is inside: request `messages[i].content[j]`, `system[j]`; response `content[j]`.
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
        if let Some(d) = self.block_depth(p) {
            let rest = &p[d..];
            let Some(b) = self.cur.as_mut() else { return };
            match rest {
                [PathSeg::Key(b"type")] => b.ty = json::str_value(self.buf, s).to_vec(),
                [PathSeg::Key(b"text")] => b.texts.push((Field::Text, s)),
                [PathSeg::Key(b"thinking")] => b.texts.push((Field::Thinking, s)),
                [PathSeg::Key(b"content")] => b.texts.push((Field::ToolResultText, s)),
                [PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"text")] => {
                    b.texts.push((Field::ToolResultText, s))
                }
                [PathSeg::Key(b"source"), PathSeg::Key(b"type")] => {
                    b.source_type = json::str_value(self.buf, s).to_vec()
                }
                [PathSeg::Key(b"source"), PathSeg::Key(b"media_type")] => {
                    b.media_type = json::str_value(self.buf, s).to_vec()
                }
                [PathSeg::Key(b"source"), PathSeg::Key(b"data")] => b.texts.push((Field::Data, s)),
                [PathSeg::Key(b"input"), ..] => b.texts.push((Field::InputString, s)),
                _ => {}
            }
            return;
        }
        if self.request {
            if path_is(p, &["messages", "*", "role"]) {
                if let Some(i) = index_at(p, 1) {
                    self.roles.push((i, json::str_value(self.buf, s)));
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
    let role = |m: Option<u32>| -> SpanKind {
        let r = m.and_then(|m| v.roles.iter().find(|(i, _)| *i == m).map(|(_, r)| *r));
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
        .filter(|(_, r)| *r == b"assistant")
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
        push_single(out, buf, s, kind, is_new(m), false);
    }
    for b in &v.blocks {
        let new = is_new(b.msg);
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
            b"tool_use" | b"server_tool_use" => {
                for &(f, s) in &b.texts {
                    if f == Field::InputString {
                        push_single(out, buf, s, SpanKind::ToolCall, new, false);
                    }
                }
            }
            b"tool_result" | b"web_search_tool_result" | b"mcp_tool_result" => {
                for &(f, s) in &b.texts {
                    if f == Field::ToolResultText {
                        push_single(out, buf, s, SpanKind::ToolResult, new, false);
                    }
                }
            }
            b"document" => {
                let text_doc = b.media_type.starts_with(b"text/");
                for &(f, s) in &b.texts {
                    match f {
                        Field::Data if b.source_type == b"base64" && text_doc => {
                            let mut st = Stream::new(role(b.msg), new, false);
                            if push_base64(&mut st, buf, s) {
                                out.streams.push(st);
                            } else {
                                out.opaque_parts += 1;
                            }
                        }
                        Field::Data if b.source_type == b"text" => {
                            push_single(out, buf, s, role(b.msg), new, false)
                        }
                        Field::Data => out.opaque_parts += 1,
                        Field::Text => push_single(out, buf, s, role(b.msg), new, false),
                        _ => {}
                    }
                }
            }
            b"image" | b"redacted_thinking" => out.opaque_parts += 1,
            _ => {}
        }
    }
    for &s in &v.tool_desc {
        push_single(out, buf, s, SpanKind::ToolDescription, true, false);
    }
    Ok(())
}

struct Ev<'j> {
    joiner: &'j mut Joiner,
    out: &'j mut Parsed,
    buf: &'j [u8],
    index: u32,
    stop: bool,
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
        if path_is(p, &["type"]) {
            self.stop = json::str_value(self.buf, s) == b"content_block_stop";
            return;
        }
        let (k, kind, signed) = if path_is(p, &["delta", "text"]) {
            (key(0, self.index, 0), SpanKind::Assistant, false)
        } else if path_is(p, &["delta", "thinking"]) {
            (key(1, self.index, 0), SpanKind::Reasoning, true)
        } else if path_is(p, &["delta", "partial_json"]) {
            (key(2, self.index, 0), SpanKind::ToolCall, false)
        } else if path_is(p, &["content_block", "text"]) {
            (key(0, self.index, 0), SpanKind::Assistant, false)
        } else {
            return;
        };
        let i = self.joiner.get(self.out, k, kind, true, signed);
        let st: &mut Stream = &mut self.out.streams[i];
        push_json(st, self.buf, s);
        st.open = true;
    }
}

fn parse_stream(buf: &[u8], out: &mut Parsed) {
    let mut joiner = Joiner::default();
    for ev in sse_events(buf, 0) {
        let mut v = Ev {
            joiner: &mut joiner,
            out: &mut *out,
            buf,
            index: 0,
            stop: false,
        };
        let _ = json::walk(&buf[..ev.data_end], ev.data_start, &mut v);
        if v.stop {
            let idx = v.index;
            for t in 0..3 {
                joiner.close(out, key(t, idx, 0));
            }
        }
    }
}
