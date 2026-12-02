// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OpenAI Chat Completions (and the many OpenAI-compatible APIs): request, response and SSE stream.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::{
    index_num, key, push_json, push_single, sse_events, tag_msg, value, walk_one, Adapter, Cx,
    Joiner, ParseError, Parsed,
};
use crate::json::{index_at, path_is, path_starts, JStr, PathSeg, Visitor};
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
            Direction::Output if cx.is_sse(buf) => parse_stream(buf, out),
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
    /// `(message index, role)`, in message order (the walk visits messages in order).
    roles: Vec<(u32, Cow<'b, [u8]>)>,
    tool_desc: Vec<JStr>,
    logprobs: bool,
    opaque: u32,
}

impl<'a> Visitor<'a> for Req<'a> {
    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        // A tool's description, the legacy `functions[]` one, and every `description` inside its parameter
        // schema: the model reads all of them as instructions.
        if path_is(p, &["tools", "*", "function", "description"])
            || path_is(p, &["tools", "*", "custom", "description"])
            || path_is(p, &["functions", "*", "description"])
            || ((path_starts(p, &["tools", "*", "function", "parameters"])
                || path_starts(p, &["functions", "*", "parameters"]))
                && matches!(p.last(), Some(PathSeg::Key(b"description"))))
        {
            self.tool_desc.push(s);
            return;
        }
        let Some(i) = index_at(p, 1) else {
            return;
        };
        if !matches!(p.first(), Some(PathSeg::Key(b"messages"))) {
            return;
        }
        if path_is(p, &["messages", "*", "role"]) {
            self.roles.push((i, value(self.buf, s)));
        } else if path_is(p, &["messages", "*", "content"])
            || path_is(p, &["messages", "*", "content", "*", "text"])
            || path_is(p, &["messages", "*", "content", "*", "refusal"])
            || path_is(p, &["messages", "*", "refusal"])
        {
            self.pending.push((i, Which::Content, s));
        } else if path_is(p, &["messages", "*", "reasoning_content"])
            || path_is(p, &["messages", "*", "reasoning"])
        {
            self.pending.push((i, Which::Reasoning, s));
        } else if path_is(
            p,
            &["messages", "*", "tool_calls", "*", "function", "arguments"],
        ) || path_is(p, &["messages", "*", "tool_calls", "*", "custom", "input"])
            || path_is(p, &["messages", "*", "function_call", "arguments"])
        {
            self.pending.push((i, Which::ToolArgs, s));
        } else if path_is(p, &["messages", "*", "content", "*", "type"]) {
            // Every part that is not text (`image_url`, `input_audio`, `file`, and extension types such as
            // `video_url`) is unscreened: count it.
            let t = value(self.buf, s);
            if !matches!(&t[..], b"text" | b"refusal") {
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
    walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat request"))?;
    let last_assistant = v
        .roles
        .iter()
        .filter(|(_, r)| &r[..] == b"assistant")
        .map(|(m, _)| *m)
        .max();
    for &(i, which, s) in &v.pending {
        let kind = match which {
            Which::Content => role_kind(role_of(&v.roles, i)),
            Which::Reasoning => SpanKind::Reasoning,
            Which::ToolArgs => SpanKind::ToolCall,
        };
        // The caller's system/developer prompt is history wherever it sits (GUARDRAILS §11a O12), as in the
        // Anthropic, Gemini and Bedrock adapters.
        let new = kind != SpanKind::System && last_assistant.is_none_or(|a| i > a);
        let from = out.streams.len();
        push_single(out, buf, s, kind, new, false);
        tag_msg(out, from, Some(i));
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
        } else if path_is(p, &["choices", "*", "message", "audio", "transcript"]) {
            SpanKind::Transcript
        } else if path_is(p, &["choices", "*", "message", "reasoning_content"])
            || path_is(p, &["choices", "*", "message", "reasoning"])
        {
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
        ) || path_is(
            p,
            &[
                "choices",
                "*",
                "message",
                "tool_calls",
                "*",
                "custom",
                "input",
            ],
        ) || path_is(
            p,
            &["choices", "*", "message", "function_call", "arguments"],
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
    walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat response"))?;
    for &(kind, s) in &v.found {
        push_single(out, buf, s, kind, true, false);
    }
    Ok(())
}

/// Joined-stream families of one choice: `key(family, choice, tool)`.
const K_CONTENT: u32 = 0;
const K_REFUSAL: u32 = 1;
const K_REASONING: u32 = 2;
const K_TOOL: u32 = 3;
const K_FUNCTION: u32 = 4;
const K_AUDIO: u32 = 5;

/// One SSE event. A choice's strings are keyed when its object closes (or the event ends), so a `choices[].index`
/// or `tool_calls[].index` member that follows `delta` still applies (JSON member order is not significant).
struct Ev<'j> {
    joiner: &'j mut Joiner,
    out: &'j mut Parsed,
    buf: &'j [u8],
    /// Tool-call streams opened in this parse, by choice, closed when their choice finishes. A map, not a
    /// list: the number of distinct tool indexes is the wire's to choose.
    tools: &'j mut HashMap<u32, HashSet<u128>>,
    choice: u32,
    tool: u32,
    finish: bool,
    /// The current choice's strings: `(family, tool, string)`.
    pending: Vec<(u32, u32, JStr)>,
    /// The current tool call's argument strings.
    tool_pending: Vec<JStr>,
}

impl Ev<'_> {
    fn flush_tool(&mut self) {
        let t = self.tool;
        for s in self.tool_pending.drain(..) {
            self.pending.push((K_TOOL, t, s));
        }
    }

    fn flush_choice(&mut self) {
        self.flush_tool();
        let c = self.choice;
        for (fam, tool, s) in self.pending.drain(..) {
            let k = key(fam, c, tool);
            let kind = match fam {
                K_CONTENT | K_REFUSAL => SpanKind::Assistant,
                K_REASONING => SpanKind::Reasoning,
                K_AUDIO => SpanKind::Transcript,
                _ => SpanKind::ToolCall,
            };
            if fam == K_TOOL {
                self.tools.entry(c).or_default().insert(k);
            }
            let i = self.joiner.get(self.out, k, kind, true, false);
            let st: &mut Stream = &mut self.out.streams[i];
            push_json(st, self.buf, s);
            st.open = true;
        }
        if std::mem::take(&mut self.finish) {
            for fam in [K_CONTENT, K_REFUSAL, K_REASONING, K_FUNCTION, K_AUDIO] {
                self.joiner.close(self.out, key(fam, c, 0));
            }
            if let Some(keys) = self.tools.remove(&c) {
                for k in keys {
                    self.joiner.close(self.out, k);
                }
            }
        }
    }
}

impl<'a> Visitor<'a> for Ev<'_> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && path_is(p, &["choices", "*"]) {
            self.choice = index_at(p, 1).unwrap_or(0);
            self.tool = 0;
            self.finish = false;
        }
        if is_obj && path_is(p, &["choices", "*", "delta", "tool_calls", "*"]) {
            self.tool = index_at(p, 4).unwrap_or(0);
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && path_is(p, &["choices", "*", "delta", "tool_calls", "*"]) {
            self.flush_tool();
        } else if is_obj && path_is(p, &["choices", "*"]) {
            self.flush_choice();
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if path_is(p, &["choices", "*", "index"]) {
            if let Some(n) = index_num(raw) {
                self.choice = n;
            }
        } else if path_is(p, &["choices", "*", "delta", "tool_calls", "*", "index"]) {
            if let Some(n) = index_num(raw) {
                self.tool = n;
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        if path_is(p, &["choices", "*", "delta", "content"]) {
            self.pending.push((K_CONTENT, 0, s));
        } else if path_is(p, &["choices", "*", "delta", "refusal"]) {
            self.pending.push((K_REFUSAL, 0, s));
        } else if path_is(p, &["choices", "*", "delta", "reasoning_content"])
            || path_is(p, &["choices", "*", "delta", "reasoning"])
        {
            self.pending.push((K_REASONING, 0, s));
        } else if path_is(p, &["choices", "*", "delta", "audio", "transcript"]) {
            self.pending.push((K_AUDIO, 0, s));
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
        ) || path_is(
            p,
            &[
                "choices",
                "*",
                "delta",
                "tool_calls",
                "*",
                "custom",
                "input",
            ],
        ) {
            self.tool_pending.push(s);
        } else if path_is(p, &["choices", "*", "delta", "function_call", "arguments"]) {
            self.pending.push((K_FUNCTION, 0, s));
        } else if path_is(p, &["choices", "*", "finish_reason"]) {
            self.finish = true;
        }
    }
}

fn parse_stream(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut joiner = Joiner::default();
    let mut tools: HashMap<u32, HashSet<u128>> = HashMap::new();
    for ev in sse_events(buf, 0) {
        let data = &buf[ev.data_start..ev.data_end];
        if data.starts_with(b"[DONE]") {
            continue;
        }
        let mut v = Ev {
            joiner: &mut joiner,
            out: &mut *out,
            buf,
            tools: &mut tools,
            choice: 0,
            tool: 0,
            finish: false,
            pending: Vec::new(),
            tool_pending: Vec::new(),
        };
        // Walk within the full buffer so offsets are absolute. An event that is not JSON (or carries several
        // `data:` lines, or a second document after the first) can't be screened: fail rather than pass it.
        if walk_one(&buf[..ev.data_end], ev.data_start, &mut v).is_err() {
            return Err(ParseError::Malformed("openai_chat stream event"));
        }
        // A truncated event never closed its choice.
        v.flush_choice();
    }
    Ok(())
}

/// The role of message `i` (`user` when it has none). `roles` is in message order.
fn role_of<'r>(roles: &'r [(u32, Cow<'_, [u8]>)], i: u32) -> &'r [u8] {
    let k = roles.partition_point(|(m, _)| *m < i);
    match roles.get(k) {
        Some((m, r)) if *m == i => &r[..],
        _ => b"user".as_slice(),
    }
}
