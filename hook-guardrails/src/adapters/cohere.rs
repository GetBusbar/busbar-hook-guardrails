// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cohere Chat v2 (`/v2/chat`): request, response and SSE stream.
//!
//! Request: `messages[]` with `role` `system`/`user`/`assistant`/`tool`; `content` is a string or an array of
//! parts (`{type: text, text}`, `{type: thinking, thinking}`, `{type: document, document: {id?, data}}`,
//! and any other part type, such as `image_url`, which is opaque). Assistant turns carry `tool_plan`,
//! `tool_calls[].function.arguments` and `citations[].text`. Top-level `documents[]` (a string, or
//! `{id?, data}` whose `data` is a string or an object of strings) are `tool_result`.
//! `tools[].function.description` and every `description` in its `parameters` schema are `tool_description`;
//! `logprobs: true` asks for logprobs. "New" is every message after the last assistant message, except the
//! system prompt, which is always history (GUARDRAILS §11a O12).
//!
//! Response: `message.content[].text` (and `message.citations[].text`) is `assistant`, `message.content[].thinking`
//! is `reasoning`, `message.tool_plan` is `assistant`, `message.tool_calls[].function.arguments` is `tool_call`.
//!
//! Stream: each event's JSON carries `type` (the SSE `event:` name repeats it). `content-start`/`content-delta`
//! carry `index` and `delta.message.content.text` (or `.thinking` on reasoning models), joined per index and
//! closed by `content-end`; `tool-plan-delta` carries `delta.message.tool_plan` (one stream, closed when content
//! or a tool call starts); `tool-call-start`/`tool-call-delta` carry `index` and
//! `delta.message.tool_calls.function.arguments`, joined per index and closed by `tool-call-end`;
//! `citation-start` carries a whole `delta.message.citations.text`; `message-end` closes everything.
//!
//! Cohere has no signed scope: nothing is signed. Response `logprobs` token strings are not screened
//! (GUARDRAILS §2: a request asking for them is refused when an enforcing windowed output gate exists).

use std::borrow::Cow;

use super::{
    index_num, key, push_json, push_single, sse_events, tag_msg, value, walk_one, walk_sse_event,
    Adapter, Cx, Joiner, ParseError, Parsed,
};
use crate::json::{index_at, path_is, path_starts, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::Stream;

/// The adapter.
pub struct Cohere;

/// The instance.
pub static ADAPTER: Cohere = Cohere;

impl Adapter for Cohere {
    fn name(&self) -> &'static str {
        "cohere"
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
    /// Text whose kind follows the message's role.
    Content,
    Reasoning,
    ToolArgs,
}

struct Req<'b> {
    buf: &'b [u8],
    pending: Vec<(u32, Which, JStr)>,
    /// `(message index, role)` of the last `messages` array, in message order (the walk visits messages in
    /// order, and a duplicate `role` key's copies are adjacent).
    roles: Vec<(u32, Cow<'b, [u8]>)>,
    documents: Vec<JStr>,
    tool_desc: Vec<JStr>,
    logprobs: bool,
    opaque: u32,
}

impl<'a> Visitor<'a> for Req<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        // A duplicate `messages` key: the receiver's JSON parser keeps the last array, so its roles are the
        // ones that count. (The earlier array's strings are still screened.)
        if !is_obj && path_is(p, &["messages"]) {
            self.roles.clear();
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        match p.first() {
            Some(PathSeg::Key(b"messages")) => {}
            Some(PathSeg::Key(b"documents")) => {
                // `documents[i]` as a string, or any string inside `documents[i].data`.
                if path_is(p, &["documents", "*"]) || path_starts(p, &["documents", "*", "data"]) {
                    self.documents.push(s);
                }
                return;
            }
            Some(PathSeg::Key(b"tools")) => {
                // The tool's description and every `description` inside its parameter schema: the model
                // reads all of them as instructions.
                if path_is(p, &["tools", "*", "function", "description"])
                    || (path_starts(p, &["tools", "*", "function", "parameters"])
                        && matches!(p.last(), Some(PathSeg::Key(b"description"))))
                {
                    self.tool_desc.push(s);
                }
                return;
            }
            _ => return,
        }
        let Some(i) = index_at(p, 1) else { return };
        if path_is(p, &["messages", "*", "role"]) {
            self.roles.push((i, value(self.buf, s)));
        } else if path_is(p, &["messages", "*", "content"])
            || path_is(p, &["messages", "*", "content", "*", "text"])
            || path_starts(p, &["messages", "*", "content", "*", "document", "data"])
            || path_is(p, &["messages", "*", "tool_plan"])
            || path_is(p, &["messages", "*", "citations", "*", "text"])
        {
            self.pending.push((i, Which::Content, s));
        } else if path_is(p, &["messages", "*", "content", "*", "thinking"]) {
            self.pending.push((i, Which::Reasoning, s));
        } else if path_is(
            p,
            &["messages", "*", "tool_calls", "*", "function", "arguments"],
        ) {
            self.pending.push((i, Which::ToolArgs, s));
        } else if path_is(p, &["messages", "*", "content", "*", "type"])
            && !matches!(&value(self.buf, s)[..], b"text" | b"thinking" | b"document")
        {
            // Every part that is not read above (`image_url`, and any other type) is unscreened: count it.
            self.opaque += 1;
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if path_is(p, &["logprobs"]) && raw == b"true" {
            self.logprobs = true;
        }
    }
}

fn role_kind(role: &[u8]) -> SpanKind {
    match role {
        b"system" => SpanKind::System,
        b"assistant" => SpanKind::Assistant,
        b"tool" => SpanKind::ToolResult,
        _ => SpanKind::User,
    }
}

/// The role of message `i` (`user` when it has none); `roles` is sorted (stably) by message index. A duplicate
/// `role` key resolves to its last copy, as the receiver's JSON parser (Python, JavaScript, Go) reads it.
fn role_of<'r>(roles: &'r [(u32, Cow<'_, [u8]>)], i: u32) -> &'r [u8] {
    let at = roles.partition_point(|(m, _)| {
        work(1);
        *m <= i
    });
    match at.checked_sub(1).and_then(|at| roles.get(at)) {
        Some((m, r)) if *m == i => &r[..],
        _ => b"user".as_slice(),
    }
}

#[cfg(test)]
thread_local! {
    /// Comparisons and stream closes done so far on this thread (tests only), so a test can bound the work without
    /// a clock.
    static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Count `n` units of work (tests only).
#[cfg(test)]
fn work(n: u64) {
    WORK.with(|w| w.set(w.get() + n));
}

/// Count `n` units of work: a no-op outside tests.
#[cfg(not(test))]
#[inline(always)]
fn work(_: u64) {}

fn parse_request(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Req {
        buf,
        pending: Vec::new(),
        roles: Vec::new(),
        documents: Vec::new(),
        tool_desc: Vec::new(),
        logprobs: false,
        opaque: 0,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("cohere request"))? {
        out.truncated = true;
    }
    // A binary search per string, not a scan: the lookup stays O(log n) however many messages there are.
    // The sort is stable, so a message's last `role` copy is still its last entry.
    v.roles.sort_by_key(|&(m, _)| m);
    // The last assistant message by its resolved role: the last entry recorded for each message.
    let last_assistant = v
        .roles
        .iter()
        .enumerate()
        .filter(|&(k, (m, r))| {
            &r[..] == b"assistant" && v.roles.get(k + 1).is_none_or(|(n, _)| n != m)
        })
        .map(|(_, (m, _))| *m)
        .max();
    for &(i, which, s) in &v.pending {
        let kind = match which {
            Which::Content => role_kind(role_of(&v.roles, i)),
            Which::Reasoning => SpanKind::Reasoning,
            Which::ToolArgs => SpanKind::ToolCall,
        };
        // The caller's system prompt is history wherever it sits (GUARDRAILS §11a O12).
        let new = kind != SpanKind::System && last_assistant.is_none_or(|a| i > a);
        let from = out.streams.len();
        push_single(out, buf, s, kind, new, false);
        tag_msg(out, from, Some(i));
    }
    // Top-level documents are grounding supplied with this request: new tool results.
    for &s in &v.documents {
        push_single(out, buf, s, SpanKind::ToolResult, true, false);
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
        let kind = if path_is(p, &["message", "content"])
            || path_is(p, &["message", "content", "*", "text"])
            || path_is(p, &["message", "tool_plan"])
            || path_is(p, &["message", "citations", "*", "text"])
        {
            SpanKind::Assistant
        } else if path_is(p, &["message", "content", "*", "thinking"]) {
            SpanKind::Reasoning
        } else if path_is(p, &["message", "tool_calls", "*", "function", "arguments"]) {
            SpanKind::ToolCall
        } else {
            return;
        };
        self.found.push((kind, s));
    }
}

fn parse_response(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Resp { found: Vec::new() };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("cohere response"))? {
        out.truncated = true;
    }
    for &(kind, s) in &v.found {
        push_single(out, buf, s, kind, true, false);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Delta {
    Text,
    Thinking,
    Plan,
    ToolArgs,
    Citation,
}

/// One stream event's fields, gathered before acting (the `type` member need not come first).
struct Ev<'b> {
    buf: &'b [u8],
    ty: Option<Cow<'b, [u8]>>,
    index: u32,
    /// An `index` that is not a whole `u32` (or `null`): keying it as 0 would join it with the real content or
    /// tool call 0, so the event fails instead.
    bad_index: bool,
    found: Vec<(Delta, JStr)>,
}

impl<'a> Visitor<'a> for Ev<'a> {
    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if path_is(p, &["index"]) {
            match index_num(raw) {
                Some(n) => self.index = n,
                None => self.bad_index |= raw != b"null",
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        if path_is(p, &["type"]) {
            self.ty = Some(value(self.buf, s));
            return;
        }
        if path_is(p, &["index"]) {
            // A string index is not a stream index either.
            self.bad_index = true;
            return;
        }
        if !path_starts(p, &["delta", "message"]) {
            return;
        }
        let d = if path_is(p, &["delta", "message", "content", "text"])
            || path_is(p, &["delta", "message", "content"])
        {
            Delta::Text
        } else if path_is(p, &["delta", "message", "content", "thinking"]) {
            Delta::Thinking
        } else if path_is(p, &["delta", "message", "tool_plan"]) {
            Delta::Plan
        } else if path_is(
            p,
            &["delta", "message", "tool_calls", "function", "arguments"],
        ) || path_is(
            p,
            &[
                "delta",
                "message",
                "tool_calls",
                "*",
                "function",
                "arguments",
            ],
        ) {
            Delta::ToolArgs
        } else if path_is(p, &["delta", "message", "citations", "text"])
            || path_is(p, &["delta", "message", "citations", "*", "text"])
        {
            Delta::Citation
        } else {
            return;
        };
        self.found.push((d, s));
    }
}

/// Joined-stream families (the first part of a joiner key).
const F_TEXT: u32 = 0;
const F_THINKING: u32 = 1;
const F_PLAN: u32 = 2;
const F_TOOL_ARGS: u32 = 3;

/// The tool plan's joined stream (one per message, no index).
const PLAN_KEY: u128 = key(F_PLAN, 0, 0);

fn parse_stream(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut joiner = Joiner::default();
    // Every stream opened since the last `message-end` (each time it went from closed to open; some may have
    // closed since): `message-end` closes these only, so repeated `message-end` events don't each walk every
    // stream.
    let mut opened: Vec<usize> = Vec::new();
    for ev in sse_events(buf, 0) {
        let data = &buf[ev.data_start..ev.data_end];
        if data.starts_with(b"[DONE]") {
            continue;
        }
        let mut v = Ev {
            buf,
            ty: None,
            index: 0,
            bad_index: false,
            found: Vec::new(),
        };
        // Walk within the full buffer so offsets are absolute. An event cut off at the end of the window is
        // read as far as it goes; a malformed one can't be screened, so the body fails.
        if walk_sse_event(buf, &ev, &mut v, out).is_err() || v.bad_index {
            return Err(ParseError::Malformed("cohere stream event"));
        }
        let ty: &[u8] = v.ty.as_deref().or(ev.event).unwrap_or(&b""[..]);
        let idx = v.index;
        if matches!(ty, b"content-start" | b"tool-call-start") {
            joiner.close(out, PLAN_KEY);
        }
        for &(d, s) in &v.found {
            let (k, kind) = match d {
                Delta::Text => (key(F_TEXT, idx, 0), SpanKind::Assistant),
                Delta::Thinking => (key(F_THINKING, idx, 0), SpanKind::Reasoning),
                Delta::Plan => (PLAN_KEY, SpanKind::Assistant),
                Delta::ToolArgs => (key(F_TOOL_ARGS, idx, 0), SpanKind::ToolCall),
                Delta::Citation => {
                    push_single(out, buf, s, SpanKind::Assistant, true, false);
                    continue;
                }
            };
            let i = joiner.get(out, k, kind, true, false);
            let st: &mut Stream = &mut out.streams[i];
            push_json(st, buf, s);
            if !st.open {
                opened.push(i);
            }
            st.open = true;
        }
        match ty {
            b"content-end" => {
                joiner.close(out, key(F_TEXT, idx, 0));
                joiner.close(out, key(F_THINKING, idx, 0));
            }
            b"tool-call-end" => joiner.close(out, key(F_TOOL_ARGS, idx, 0)),
            // Only joined streams are ever open (citations are whole), and each is in `opened`.
            b"message-end" => {
                for i in opened.drain(..) {
                    work(1);
                    out.streams[i].open = false;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx(direction: Direction, content_type: &str) -> Cx<'_> {
        Cx {
            direction,
            path: "/v2/chat",
            content_type,
            prefix_len: 0,
            continued: false,
            is_final: true,
        }
    }

    fn parse(buf: &[u8], direction: Direction, ct: &str) -> Parsed {
        let mut out = Parsed::default();
        ADAPTER
            .parse(buf, &cx(direction, ct), &mut out)
            .expect("parse");
        out
    }

    fn texts(out: &Parsed) -> Vec<(SpanKind, bool, String)> {
        out.streams
            .iter()
            .map(|s| (s.kind, s.new, String::from_utf8_lossy(&s.text).into_owned()))
            .collect()
    }

    #[test]
    fn request_kinds_history_and_logprobs() {
        let body = br#"{"model":"command-a","logprobs":true,
            "messages":[
              {"role":"system","content":"be nice"},
              {"role":"user","content":[{"type":"text","text":"old q"},{"type":"image_url","image_url":{"url":"x"}}]},
              {"role":"assistant","tool_plan":"plan it","content":[{"type":"thinking","thinking":"hmm"}],
               "tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}}]},
              {"role":"tool","tool_call_id":"c1","content":[{"type":"document","document":{"id":"d","data":"tool out"}}]},
              {"role":"user","content":"new q"}],
            "documents":["doc one",{"id":"x","data":{"title":"t","snippet":"doc two"}}],
            "tools":[{"type":"function","function":{"name":"f","description":"does f","parameters":{}}}]}"#;
        let out = parse(body, Direction::Send, "application/json");
        assert!(out.wants_logprobs);
        assert_eq!(out.opaque_parts, 1);
        let t = texts(&out);
        let has = |k: SpanKind, n: bool, s: &str| t.contains(&(k, n, s.to_string()));
        assert!(has(SpanKind::System, false, "be nice"));
        assert!(has(SpanKind::User, false, "old q"));
        assert!(has(SpanKind::Assistant, false, "plan it"));
        assert!(has(SpanKind::Reasoning, false, "hmm"));
        assert!(has(SpanKind::ToolCall, false, "{\"a\":1}"));
        assert!(has(SpanKind::ToolResult, true, "tool out"));
        assert!(has(SpanKind::User, true, "new q"));
        assert!(has(SpanKind::ToolResult, true, "doc one"));
        assert!(has(SpanKind::ToolResult, true, "t"));
        assert!(has(SpanKind::ToolResult, true, "doc two"));
        assert!(has(SpanKind::ToolDescription, true, "does f"));
        assert!(!t.iter().any(|(_, _, s)| s == "x" || s == "d" || s == "c1"));
    }

    #[test]
    fn response_kinds() {
        let body = br#"{"id":"r","finish_reason":"COMPLETE","message":{"role":"assistant",
            "tool_plan":"I will call f",
            "content":[{"type":"thinking","thinking":"think"},{"type":"text","text":"answer"}],
            "tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{\"q\":\"x\"}"}}],
            "citations":[{"start":0,"end":6,"text":"answer","sources":[]}]},
            "logprobs":[{"text":"ans","token_ids":[1],"logprobs":[-0.1]}]}"#;
        let out = parse(body, Direction::Output, "application/json");
        let t = texts(&out);
        let has = |k: SpanKind, s: &str| t.contains(&(k, true, s.to_string()));
        assert!(has(SpanKind::Assistant, "I will call f"));
        assert!(has(SpanKind::Reasoning, "think"));
        assert!(has(SpanKind::Assistant, "answer"));
        assert!(has(SpanKind::ToolCall, "{\"q\":\"x\"}"));
        assert!(!t.iter().any(|(_, _, s)| s == "ans"));
        assert!(out.streams.iter().all(|s| !s.signed && !s.open));
    }

    #[test]
    fn stream_joins_per_index_and_closes() {
        let body = concat!(
            "event: message-start\ndata: {\"id\":\"m\",\"type\":\"message-start\",\"delta\":{\"message\":{\"role\":\"assistant\"}}}\n\n",
            "event: tool-plan-delta\ndata: {\"type\":\"tool-plan-delta\",\"delta\":{\"message\":{\"tool_plan\":\"I will \"}}}\n\n",
            "event: tool-plan-delta\ndata: {\"type\":\"tool-plan-delta\",\"delta\":{\"message\":{\"tool_plan\":\"search\"}}}\n\n",
            "event: tool-call-start\ndata: {\"type\":\"tool-call-start\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"id\":\"c\",\"type\":\"function\",\"function\":{\"name\":\"f\",\"arguments\":\"\"}}}}}\n\n",
            "event: tool-call-delta\ndata: {\"type\":\"tool-call-delta\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"function\":{\"arguments\":\"{\\\"q\\\":\"}}}}}\n\n",
            "event: tool-call-delta\ndata: {\"type\":\"tool-call-delta\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"function\":{\"arguments\":\"\\\"x\\\"}\"}}}}}\n\n",
            "event: tool-call-end\ndata: {\"type\":\"tool-call-end\",\"index\":0}\n\n",
            "event: content-start\ndata: {\"type\":\"content-start\",\"index\":1,\"delta\":{\"message\":{\"content\":{\"type\":\"text\",\"text\":\"\"}}}}\n\n",
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":1,\"delta\":{\"message\":{\"content\":{\"text\":\"Hello \"}}}}\n\n",
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":1,\"delta\":{\"message\":{\"content\":{\"text\":\"world\"}}}}\n\n",
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":2,\"delta\":{\"message\":{\"content\":{\"text\":\"still\"}}}}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let find = |s: &str| {
            out.streams
                .iter()
                .find(|st| st.text == s.as_bytes())
                .unwrap_or_else(|| panic!("no stream {s}"))
        };
        let plan = find("I will search");
        assert_eq!(plan.kind, SpanKind::Assistant);
        assert!(!plan.open);
        let args = find("{\"q\":\"x\"}");
        assert_eq!(args.kind, SpanKind::ToolCall);
        assert!(!args.open);
        let text = find("Hello world");
        assert_eq!(text.kind, SpanKind::Assistant);
        assert!(text.open);
        assert!(find("still").open);

        let mut closed = body.to_string();
        closed.push_str("event: content-end\ndata: {\"type\":\"content-end\",\"index\":1}\n\n");
        let out = parse(closed.as_bytes(), Direction::Output, "text/event-stream");
        let t = out
            .streams
            .iter()
            .find(|s| s.text == b"Hello world")
            .expect("text");
        assert!(!t.open);
        closed.push_str("event: message-end\ndata: {\"type\":\"message-end\",\"delta\":{\"finish_reason\":\"COMPLETE\"}}\n\n");
        let out = parse(closed.as_bytes(), Direction::Output, "text/event-stream");
        assert!(out.streams.iter().all(|s| !s.open));
    }

    #[test]
    fn malformed_stream_event_fails() {
        // F218: the event's text was read, then the JSON broke; it can't be screened, so the body fails.
        let body = concat!(
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"secret\"}}},]\n\n",
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"more\"}}}}\n\n",
        );
        let mut out = Parsed::default();
        let r = ADAPTER.parse(
            body.as_bytes(),
            &cx(Direction::Output, "text/event-stream"),
            &mut out,
        );
        assert!(r.is_err());
        // An event cut off at the end of the window is not malformed.
        let cut = "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"sec";
        let out = parse(cut.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"sec");
    }

    #[test]
    fn role_lookup_many_messages_last_role_wins() {
        // F267/F313 behaviour guard, R96: a duplicate `role` key resolves to its last copy (bounded work:
        // role_lookup_bounded_work).
        let mut body = String::from("{\"messages\":[");
        for i in 0..2000 {
            if i > 0 {
                body.push(',');
            }
            let role = if i % 2 == 0 { "system" } else { "tool" };
            body.push_str(&format!(
                "{{\"role\":\"user\",\"role\":\"{role}\",\"content\":\"m{i}\"}}"
            ));
        }
        body.push_str("]}");
        let out = parse(body.as_bytes(), Direction::Send, "application/json");
        let t = texts(&out);
        assert_eq!(t.len(), 2000);
        assert!(t.contains(&(SpanKind::System, false, "m0".to_string())));
        assert!(t.contains(&(SpanKind::ToolResult, true, "m1".to_string())));
        assert!(t.contains(&(SpanKind::System, false, "m1998".to_string())));
        assert!(t.contains(&(SpanKind::ToolResult, true, "m1999".to_string())));
    }

    #[test]
    fn role_lookup_bounded_work() {
        // F267/F313 (deterministic, R217): one binary search per string, so about log2(roles) + 1
        // comparisons each; the old first-match scan compared against every earlier role. Most messages are
        // empty, so they cost a lookup but make no stream.
        const N: usize = 2000;
        let mut body = String::from("{\"messages\":[");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            let (role, text) = if i % 500 == 1 {
                ("tool", format!("m{i}"))
            } else if i.is_multiple_of(500) {
                ("system", format!("m{i}"))
            } else {
                ("user", String::new())
            };
            body.push_str(&format!(
                "{{\"role\":\"user\",\"role\":\"{role}\",\"content\":\"{text}\"}}"
            ));
        }
        body.push_str("]}");
        WORK.with(|w| w.set(0));
        let t = texts(&parse(body.as_bytes(), Direction::Send, "application/json"));
        let w = WORK.with(|w| w.get());
        // 2N roles: about log2(2N) + 1 comparisons per search; the old scan averaged about N per string.
        let per = u64::from((2 * N as u32 + 1).next_power_of_two().trailing_zeros()) + 2;
        assert!(w <= N as u64 * per, "work {w}, bound {}", N as u64 * per);
        assert_eq!(t.len(), 2 * N / 500);
        assert!(t.contains(&(SpanKind::System, false, "m0".to_string())));
        assert!(t.contains(&(SpanKind::ToolResult, true, "m1".to_string())));
        assert!(t.contains(&(SpanKind::System, false, "m1500".to_string())));
        assert!(t.contains(&(SpanKind::ToolResult, true, "m1501".to_string())));
    }

    #[test]
    fn repeated_message_end_closes_each_stream_once() {
        // R139: every `message-end` walked every stream built so far (streams x events). Now it closes only the
        // streams opened since the last one.
        const N: usize = 200;
        const M: usize = 200;
        let mut body = String::new();
        for i in 0..N {
            body.push_str(&format!(
                "event: content-delta\ndata: {{\"type\":\"content-delta\",\"index\":{i},\"delta\":{{\"message\":{{\"content\":{{\"text\":\"t{i}\"}}}}}}}}\n\n"
            ));
        }
        for _ in 0..M {
            body.push_str("event: message-end\ndata: {\"type\":\"message-end\"}\n\n");
        }
        WORK.with(|w| w.set(0));
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let w = WORK.with(|w| w.get());
        assert_eq!(out.streams.len(), N);
        assert!(out.streams.iter().all(|s| !s.open));
        assert_eq!(w, N as u64, "work {w}");

        // A stream that reopens after a `message-end` is closed by the next one.
        let mut body = String::from(concat!(
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"a\"}}}}\n\n",
            "event: message-end\ndata: {\"type\":\"message-end\"}\n\n",
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"b\"}}}}\n\n",
        ));
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"ab");
        assert!(out.streams[0].open);
        body.push_str("event: message-end\ndata: {\"type\":\"message-end\"}\n\n");
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(!out.streams[0].open);
    }

    #[test]
    fn stream_thinking_is_reasoning() {
        let body = concat!(
            "event: content-start\ndata: {\"type\":\"content-start\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"type\":\"thinking\",\"thinking\":\"Let \"}}}}\n\n",
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"thinking\":\"me\"}}}}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].kind, SpanKind::Reasoning);
        assert_eq!(out.streams[0].text, b"Let me");
        assert!(!out.streams[0].signed);
    }
}
