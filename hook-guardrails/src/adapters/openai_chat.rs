// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OpenAI Chat Completions (and the many OpenAI-compatible APIs): request, response and SSE stream.

use super::{key, push_json, push_single, sse_events, Adapter, Cx, Joiner, ParseError, Parsed};
use crate::json::{self, index_at, path_is, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::Stream;

/// The adapter.
pub struct OpenAiChat;

/// The instance.
pub static ADAPTER: OpenAiChat = OpenAiChat;

impl Adapter for OpenAiChat {
    fn name(&self) -> &'static str {
        "openai_chat"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        match cx.direction {
            Direction::Send => parse_request(buf, out),
            Direction::Output if cx.is_sse(buf) => {
                parse_stream(buf, out);
                Ok(())
            }
            Direction::Output => parse_response(buf, out),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Content,
    Reasoning,
    ToolArgs,
}

struct Req<'b> {
    buf: &'b [u8],
    pending: Vec<(u32, Which, JStr)>,
    roles: Vec<(u32, &'b [u8])>,
    tool_desc: Vec<JStr>,
    logprobs: bool,
    opaque: u32,
}

impl<'a> Visitor<'a> for Req<'a> {
    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        let Some(i) = index_at(p, 1) else {
            if path_is(p, &["tools", "*", "function", "description"]) {
                self.tool_desc.push(s);
            }
            return;
        };
        if !matches!(p.first(), Some(PathSeg::Key(b"messages"))) {
            return;
        }
        if path_is(p, &["messages", "*", "role"]) {
            self.roles.push((i, json::str_value(self.buf, s)));
        } else if path_is(p, &["messages", "*", "content"])
            || path_is(p, &["messages", "*", "content", "*", "text"])
            || path_is(p, &["messages", "*", "refusal"])
        {
            self.pending.push((i, Which::Content, s));
        } else if path_is(p, &["messages", "*", "reasoning_content"]) {
            self.pending.push((i, Which::Reasoning, s));
        } else if path_is(
            p,
            &["messages", "*", "tool_calls", "*", "function", "arguments"],
        ) {
            self.pending.push((i, Which::ToolArgs, s));
        } else if path_is(p, &["messages", "*", "content", "*", "type"]) {
            let t = json::str_value(self.buf, s);
            if matches!(t, b"image_url" | b"input_audio" | b"file") {
                self.opaque += 1;
            }
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if (path_is(p, &["logprobs"]) && raw == b"true")
            || (path_is(p, &["top_logprobs"]) && raw != b"null" && raw != b"0")
        {
            self.logprobs = true;
        }
    }
}

fn role_kind(role: &[u8]) -> SpanKind {
    match role {
        b"system" | b"developer" => SpanKind::System,
        b"assistant" => SpanKind::Assistant,
        b"tool" | b"function" => SpanKind::ToolResult,
        _ => SpanKind::User,
    }
}

fn parse_request(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Req {
        buf,
        pending: Vec::new(),
        roles: Vec::new(),
        tool_desc: Vec::new(),
        logprobs: false,
        opaque: 0,
    };
    json::walk(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat request"))?;
    let last_assistant = v
        .roles
        .iter()
        .filter(|(_, r)| *r == b"assistant")
        .map(|(m, _)| *m)
        .max();
    for &(i, which, s) in &v.pending {
        let new = last_assistant.is_none_or(|a| i > a);
        let kind = match which {
            Which::Content => role_kind(role_of(&v.roles, i)),
            Which::Reasoning => SpanKind::Reasoning,
            Which::ToolArgs => SpanKind::ToolCall,
        };
        push_single(out, buf, s, kind, new, false);
    }
    for &s in &v.tool_desc {
        push_single(out, buf, s, SpanKind::ToolDescription, true, false);
    }
    out.wants_logprobs |= v.logprobs;
    out.opaque_parts += v.opaque;
    Ok(())
}

struct Resp {
    found: Vec<(SpanKind, JStr)>,
}

impl<'a> Visitor<'a> for Resp {
    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        let kind = if path_is(p, &["choices", "*", "message", "content"])
            || path_is(p, &["choices", "*", "message", "refusal"])
        {
            SpanKind::Assistant
        } else if path_is(p, &["choices", "*", "message", "reasoning_content"]) {
            SpanKind::Reasoning
        } else if path_is(
            p,
            &[
                "choices",
                "*",
                "message",
                "tool_calls",
                "*",
                "function",
                "arguments",
            ],
        ) {
            SpanKind::ToolCall
        } else {
            return;
        };
        self.found.push((kind, s));
    }
}

fn parse_response(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Resp { found: Vec::new() };
    json::walk(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat response"))?;
    for &(kind, s) in &v.found {
        push_single(out, buf, s, kind, true, false);
    }
    Ok(())
}

struct Ev<'j> {
    joiner: &'j mut Joiner,
    out: &'j mut Parsed,
    buf: &'j [u8],
    choice: u32,
    tool: u32,
}

impl<'a> Visitor<'a> for Ev<'_> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && path_is(p, &["choices", "*"]) {
            self.choice = index_at(p, 1).unwrap_or(0);
        }
        if is_obj && path_is(p, &["choices", "*", "delta", "tool_calls", "*"]) {
            self.tool = index_at(p, 4).unwrap_or(0);
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        let n = || {
            std::str::from_utf8(raw)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
        };
        if path_is(p, &["choices", "*", "index"]) {
            if let Some(n) = n() {
                self.choice = n;
            }
        } else if path_is(p, &["choices", "*", "delta", "tool_calls", "*", "index"]) {
            if let Some(n) = n() {
                self.tool = n;
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        let (k, kind) = if path_is(p, &["choices", "*", "delta", "content"]) {
            (key(0, self.choice, 0), SpanKind::Assistant)
        } else if path_is(p, &["choices", "*", "delta", "refusal"]) {
            (key(1, self.choice, 0), SpanKind::Assistant)
        } else if path_is(p, &["choices", "*", "delta", "reasoning_content"])
            || path_is(p, &["choices", "*", "delta", "reasoning"])
        {
            (key(2, self.choice, 0), SpanKind::Reasoning)
        } else if path_is(
            p,
            &[
                "choices",
                "*",
                "delta",
                "tool_calls",
                "*",
                "function",
                "arguments",
            ],
        ) {
            (key(3, self.choice, self.tool), SpanKind::ToolCall)
        } else if path_is(p, &["choices", "*", "finish_reason"]) {
            for t in 0..4 {
                self.joiner.close(self.out, key(t, self.choice, 0));
            }
            for tool in 0..64 {
                self.joiner.close(self.out, key(3, self.choice, tool));
            }
            return;
        } else {
            return;
        };
        let i = self.joiner.get(self.out, k, kind, true, false);
        let st: &mut Stream = &mut self.out.streams[i];
        push_json(st, self.buf, s);
        st.open = true;
    }
}

fn parse_stream(buf: &[u8], out: &mut Parsed) {
    let mut joiner = Joiner::default();
    for ev in sse_events(buf, 0) {
        let data = &buf[ev.data_start..ev.data_end];
        if data.starts_with(b"[DONE]") {
            continue;
        }
        let mut v = Ev {
            joiner: &mut joiner,
            out: &mut *out,
            buf,
            choice: 0,
            tool: 0,
        };
        // Walk within the full buffer so offsets are absolute; a malformed event is skipped.
        let _ = json::walk(&buf[..ev.data_end], ev.data_start, &mut v);
    }
}

fn role_of<'b>(roles: &[(u32, &'b [u8])], i: u32) -> &'b [u8] {
    roles
        .iter()
        .find(|(m, _)| *m == i)
        .map_or(b"user".as_slice(), |(_, r)| *r)
}
