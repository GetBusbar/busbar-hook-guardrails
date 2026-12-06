// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cohere Chat v2 (`/v2/chat`): request, response and SSE stream.
//!
//! Request: `messages[]` with `role` `system`/`user`/`assistant`/`tool`; `content` is a string or an array of
//! parts (`{type: text, text}`, `{type: thinking, thinking}`, `{type: document, document: {id?, data}}`,
//! and any other part type, such as `image_url`, which is opaque). Assistant turns carry `tool_plan`,
//! `tool_calls[].function.arguments` and `citations[]`. Top-level `documents[]` (a string, or
//! `{id?, data}` whose `data` is a string or an object of strings) are `tool_result`.
//! `tools[].function.description` and every `description` in its `parameters` schema are `tool_description`;
//! `logprobs: true` asks for logprobs. "New" is every message after the last answered turn (assistant messages
//! that end the request are a prefill, not an answer), except the system prompt, which is always history
//! (GUARDRAILS §11a O12).
//!
//! Response: `message.content[].text` is `assistant`, `message.content[].thinking`
//! is `reasoning`, `message.tool_plan` is `assistant`, `message.tool_calls[].function.arguments` is `tool_call`.
//! `message.citations[]` (its `text`, and each source's `document` and `tool_output`) and an error body's `message`
//! are assistant metadata, and so are the fields of a Chat v1 response's `documents[]`.
//!
//! Stream: each event's JSON carries `type` (the SSE `event:` name repeats it). `content-start`/`content-delta`
//! carry `index` and `delta.message.content.text` (or `.thinking` on reasoning models), joined per index and
//! closed by `content-end`; `tool-plan-delta` carries `delta.message.tool_plan` (one stream, closed when content
//! or a tool call starts); `tool-call-start`/`tool-call-delta` carry `index` and
//! `delta.message.tool_calls.function.arguments`, joined per index and closed by `tool-call-end`;
//! `citation-start` carries a whole `delta.message.citations`; `message-end` closes everything, and may carry a
//! `delta.error` (metadata).
//!
//! Chat v1 (`/v1/chat`): request `message` is new `user` text, `preamble` is `system`, `chat_history[]`
//! `message` follows its `role` (`USER`, `CHATBOT`, `SYSTEM`, `TOOL`; new after the last `CHATBOT` turn), tool
//! result `outputs` are `tool_result`, and the `parameters` of a tool result's `call` and of a history tool call
//! are `tool_call`; `documents[]` fields are `tool_result`. Response `text`, `citations[].text` and `CHATBOT`
//! history are `assistant`, other `chat_history[]` turns follow their role, `tool_calls[].parameters` are
//! `tool_call`, and `tools[].description` / `tools[].parameter_definitions.*.description` are
//! `tool_description`. Embed `texts[]`, v2 `inputs[].content[]` text (non-text parts and `images[]` are
//! opaque), Classify `inputs[]` and `examples[].text`, and Rerank `query` are new `user` text; Rerank `documents[]`
//! are `tool_result`. Their responses' echoes (`texts[]`, `classifications[].input`, `results[].document`) are read
//! as what they repeat. A complete body or stream event with none of the
//! top-level keys read here fails (it would otherwise pass with nothing screened), and so does one with a field read
//! here spelled in another letter case (a receiver that ignores case would read it). Long numbers in free-form values
//! (documents, tool parameters and outputs) are read like their strings.
//!
//! Thinking parts are `reasoning` on assistant turns only; on another turn they are that turn's text.
//!
//! Cohere has no signed scope: nothing is signed. Response `logprobs` token strings are not screened
//! (GUARDRAILS §2: a request asking for them is refused when an enforcing windowed output gate exists).

use std::borrow::Cow;

use super::{
    anthropic::{
        hides_field, last_answered, note_roleless, number_token, object_end, push_meta, push_value,
        Shape,
    },
    buf_end_offset, ensure_sse_events, is_schema_desc, is_top_key, key, last_at_by, last_key,
    last_role, push_single, reorder_streams_by_key, set_index, split_sse_events, tag_msg, value,
    walk_one, walk_sse_event_raw, Adapter, Cx, Joiner, ParseError, Parsed,
};
use crate::json::{index_at, path_is, path_starts, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};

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
            Direction::Send => parse_request(buf, cx.prefix_len, out),
            Direction::Output if cx.is_sse(buf) => parse_stream(buf, cx, out),
            Direction::Output => parse_response(buf, out),
        }
    }
}

/// A value a citation quotes, by its path below the citation: its `text`, or a source's `document` (but its id) or
/// `tool_output`.
fn is_cited(rest: &[PathSeg<'_>]) -> bool {
    use PathSeg::{Index, Key};
    match rest {
        [Key(b"text")] => true,
        [Key(b"sources"), Index(_), Key(b"document"), field @ ..] => !matches!(field, [Key(b"id")]),
        [Key(b"sources"), Index(_), Key(b"tool_output"), ..] => true,
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    /// Text whose kind follows the message's role.
    Content,
    Reasoning,
    ToolArgs,
    ToolResult,
}

/// Top-level request keys this adapter reads: Chat v2 `messages`; Chat v1 `message`, `preamble` and
/// `chat_history`; Embed `texts`, `inputs`, `images`; Rerank `query`.
const REQ_KEYS: &[&[u8]] = &[
    b"messages",
    b"message",
    b"preamble",
    b"chat_history",
    b"texts",
    b"inputs",
    b"images",
    b"query",
];

/// Top-level keys of a whole response: Chat v2 `message` (also an error body's), Chat v1 `text` and
/// `chat_history`, Embed `embeddings`, Rerank `results`, Classify `classifications`.
const RESP_KEYS: &[&[u8]] = &[
    b"message",
    b"text",
    b"chat_history",
    b"embeddings",
    b"results",
    b"classifications",
];

/// The objects of a request.
const REQ_SHAPES: &[Shape] = &[
    (
        &[],
        &[
            b"messages",
            b"message",
            b"preamble",
            b"chat_history",
            b"texts",
            b"inputs",
            b"images",
            b"query",
            b"documents",
            b"examples",
            b"tools",
            b"tool_results",
            b"response_format",
        ],
    ),
    (&["response_format"], &[b"schema", b"json_schema"]),
    (
        &["messages", "#"],
        &[
            b"role",
            b"content",
            b"tool_plan",
            b"tool_calls",
            b"citations",
        ],
    ),
    (
        &["messages", "#", "content", "#"],
        &[b"type", b"text", b"thinking", b"document"],
    ),
    (&["messages", "#", "content", "#", "document"], &[b"data"]),
    (&["messages", "#", "tool_calls", "#"], &[b"function"]),
    (
        &["messages", "#", "tool_calls", "#", "function"],
        &[b"arguments"],
    ),
    (
        &["chat_history", "#"],
        &[b"role", b"message", b"tool_calls", b"tool_results"],
    ),
    (&["inputs", "#"], &[b"content"]),
    (&["inputs", "#", "content", "#"], &[b"type", b"text"]),
    (&["examples", "#"], &[b"text"]),
    (
        &["tools", "#"],
        &[b"function", b"description", b"parameter_definitions"],
    ),
    (
        &["tools", "#", "function"],
        &[b"description", b"parameters"],
    ),
    (&["tool_results", "#"], &[b"call", b"outputs"]),
];

/// The objects of a response.
const RESP_SHAPES: &[Shape] = &[
    (
        &[],
        &[
            b"message",
            b"text",
            b"citations",
            b"documents",
            b"tool_calls",
            b"chat_history",
            b"texts",
            b"results",
            b"classifications",
        ],
    ),
    (
        &["message"],
        &[b"content", b"tool_plan", b"tool_calls", b"citations"],
    ),
    (&["message", "content", "#"], &[b"text", b"thinking"]),
    (&["message", "tool_calls", "#"], &[b"function"]),
    (&["message", "tool_calls", "#", "function"], &[b"arguments"]),
    (&["message", "citations", "#"], &[b"text", b"sources"]),
    (
        &["message", "citations", "#", "sources", "#"],
        &[b"document", b"tool_output"],
    ),
    (&["citations", "#"], &[b"text"]),
    (&["tool_calls", "#"], &[b"parameters"]),
    (&["chat_history", "#"], &[b"role", b"message"]),
    (&["results", "#"], &[b"document"]),
    (&["classifications", "#"], &[b"input"]),
];

/// The objects of a stream event.
const STREAM_SHAPES: &[Shape] = &[
    (&[], &[b"type", b"index", b"delta"]),
    (&["delta"], &[b"message", b"error"]),
    (
        &["delta", "message"],
        &[b"content", b"tool_plan", b"tool_calls", b"citations"],
    ),
    (&["delta", "message", "content"], &[b"text", b"thinking"]),
    (&["delta", "message", "tool_calls"], &[b"function"]),
    (
        &["delta", "message", "tool_calls", "function"],
        &[b"arguments"],
    ),
    (&["delta", "message", "citations"], &[b"text", b"sources"]),
    (
        &["delta", "message", "citations", "sources", "#"],
        &[b"document", b"tool_output"],
    ),
];

struct Req<'b> {
    buf: &'b [u8],
    pending: Vec<(u32, Which, JStr)>,
    /// `(message index, role)` of the last `messages` array, in message order (the walk visits messages in
    /// order, and a duplicate `role` key's copies are adjacent).
    roles: Vec<(u32, Cow<'b, [u8]>)>,
    documents: Vec<JStr>,
    tool_desc: Vec<JStr>,
    /// Chat v1 `message` / `preamble` / `tool_results`, Embed `texts`, Rerank `query`: `(kind, string)`.
    plain: Vec<(SpanKind, JStr)>,
    /// Chat v1 `chat_history[]`: `(turn index, role)` and `(turn index, which, string)`.
    v1_roles: Vec<(u32, Cow<'b, [u8]>)>,
    history: Vec<(u32, Which, JStr)>,
    logprobs: bool,
    prefix_len: usize,
    opaque: u32,
    /// A top-level key this adapter reads was seen.
    known: bool,
    /// A field this adapter reads was spelled in another letter case (see [`hides_field`]).
    hidden: bool,
}

impl Req<'_> {
    /// Note the key `p` ends in.
    fn note(&mut self, p: &[PathSeg<'_>]) {
        self.known |= is_top_key(p, REQ_KEYS);
        self.hidden |= hides_field(p, REQ_SHAPES);
    }
}

impl<'a> Visitor<'a> for Req<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.note(p);
        // A duplicate `messages` or `chat_history` key: the receiver's JSON parser keeps the last array, so its
        // roles are the ones that count. (The earlier array's strings are still screened.)
        if !is_obj && path_is(p, &["messages"]) {
            self.roles.clear();
        } else if !is_obj && path_is(p, &["chat_history"]) {
            self.v1_roles.clear();
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && path_is(p, &["messages", "*"]) {
            if let Some(i) = index_at(p, 1) {
                note_roleless(&mut self.roles, i);
            }
        }
    }

    /// Also a long number (see `scalar`).
    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.note(p);
        match p.first() {
            Some(PathSeg::Key(b"messages")) => {}
            Some(PathSeg::Key(b"documents")) => {
                // `documents[i]` as a string, any string inside `documents[i].data`, or (Chat v1) any field of
                // `documents[i]` but its `id`.
                if path_is(p, &["documents", "*"])
                    || path_starts(p, &["documents", "*", "data"])
                    || (p.len() == 3 && last_key(p).is_some_and(|k| k != b"id"))
                {
                    self.documents.push(s);
                }
                return;
            }
            Some(PathSeg::Key(b"message" | b"texts" | b"query")) => {
                // Chat v1 `message`, Embed `texts[]`, Rerank `query`: this call's text.
                if path_is(p, &["message"]) || path_is(p, &["texts", "*"]) || path_is(p, &["query"])
                {
                    self.plain.push((SpanKind::User, s));
                }
                return;
            }
            Some(PathSeg::Key(b"preamble")) => {
                if path_is(p, &["preamble"]) {
                    self.plain.push((SpanKind::System, s));
                }
                return;
            }
            Some(PathSeg::Key(b"tool_results")) => {
                if path_starts(p, &["tool_results", "*", "outputs"]) {
                    self.plain.push((SpanKind::ToolResult, s));
                } else if path_starts(p, &["tool_results", "*", "call", "parameters"]) {
                    self.plain.push((SpanKind::ToolCall, s));
                }
                return;
            }
            Some(PathSeg::Key(b"chat_history")) => {
                let Some(i) = index_at(p, 1) else { return };
                if path_is(p, &["chat_history", "*", "role"]) {
                    self.v1_roles.push((i, value(self.buf, s)));
                } else if path_is(p, &["chat_history", "*", "message"]) {
                    self.history.push((i, Which::Content, s));
                } else if path_starts(p, &["chat_history", "*", "tool_results", "*", "outputs"]) {
                    self.history.push((i, Which::ToolResult, s));
                } else if path_starts(p, &["chat_history", "*", "tool_calls", "*", "parameters"])
                    || path_starts(
                        p,
                        &[
                            "chat_history",
                            "*",
                            "tool_results",
                            "*",
                            "call",
                            "parameters",
                        ],
                    )
                {
                    self.history.push((i, Which::ToolArgs, s));
                }
                return;
            }
            Some(PathSeg::Key(b"inputs")) => {
                // Classify `inputs[]` strings and Embed v2 `inputs[].content[]` text parts are new user text; non-text
                // parts are opaque.
                if path_is(p, &["inputs", "*"])
                    || path_is(p, &["inputs", "*", "content", "*", "text"])
                {
                    self.plain.push((SpanKind::User, s));
                } else if path_is(p, &["inputs", "*", "content", "*", "type"])
                    && &value(self.buf, s)[..] != b"text"
                {
                    self.opaque += u32::from(s.raw_start > self.prefix_len);
                }
                return;
            }
            Some(PathSeg::Key(b"examples")) => {
                // Classify `examples[]`: the labelled texts the caller supplies.
                if path_is(p, &["examples", "*", "text"]) {
                    self.plain.push((SpanKind::User, s));
                }
                return;
            }
            Some(PathSeg::Key(b"images")) => {
                if path_is(p, &["images", "*"]) {
                    self.opaque += u32::from(s.raw_start > self.prefix_len);
                }
                return;
            }
            Some(PathSeg::Key(b"tools")) => {
                // The tool's description and every `description` inside its parameter schema (v2 `tools[].function`
                // and v1 `tools[].description` / `parameter_definitions`): the model reads all of them as instructions.
                if path_is(p, &["tools", "*", "function", "description"])
                    || is_schema_desc(p, &["tools", "*", "function", "parameters"])
                    || path_is(p, &["tools", "*", "description"])
                    || is_schema_desc(p, &["tools", "*", "parameter_definitions"])
                {
                    self.tool_desc.push(s);
                }
                return;
            }
            Some(PathSeg::Key(b"response_format")) => {
                if super::is_schema_text(p, &["response_format", "schema"])
                    || super::is_schema_text(p, &["response_format", "json_schema", "schema"])
                    || path_is(p, &["response_format", "json_schema", "description"])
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
            || (path_starts(p, &["messages", "*", "citations", "*"]) && is_cited(&p[4..]))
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
            self.opaque += u32::from(s.raw_start > self.prefix_len);
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if raw != b"null" {
            self.note(p);
        }
        if path_is(p, &["logprobs"]) && raw == b"true" {
            self.logprobs = true;
        }
        // Documents, parameters and outputs hold numbers beside strings: both are read the same way.
        if let Some(s) = number_token(self.buf, raw) {
            self.string(p, s);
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

/// A Chat v1 `chat_history[]` role (`USER`, `CHATBOT`, `SYSTEM`, `TOOL`; any case).
fn v1_role_kind(role: &[u8]) -> SpanKind {
    if role.eq_ignore_ascii_case(b"chatbot") {
        SpanKind::Assistant
    } else if role.eq_ignore_ascii_case(b"system") {
        SpanKind::System
    } else if role.eq_ignore_ascii_case(b"tool") {
        SpanKind::ToolResult
    } else {
        SpanKind::User
    }
}

work_counter!();

/// The role of message `i` (`user` when it has none); `roles` is sorted (stably) by message index. A duplicate
/// `role` key resolves to its last copy, as the receiver's JSON parser (Python, JavaScript, Go) reads it.
fn role_of<'r>(roles: &'r [(u32, Cow<'_, [u8]>)], i: u32) -> &'r [u8] {
    last_at_by(roles, i, || work(1)).map_or(b"user".as_slice(), |r| &r[..])
}

fn parse_request(buf: &[u8], prefix_len: usize, out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Req {
        buf,
        pending: Vec::new(),
        roles: Vec::new(),
        documents: Vec::new(),
        tool_desc: Vec::new(),
        plain: Vec::new(),
        v1_roles: Vec::new(),
        history: Vec::new(),
        logprobs: false,
        prefix_len,
        opaque: 0,
        known: false,
        hidden: false,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("cohere request"))? {
        out.truncated = true;
    } else if !v.known {
        return Err(ParseError::Malformed("cohere: unknown request"));
    }
    if v.hidden {
        return Err(ParseError::Malformed("cohere: misspelled field"));
    }
    // A binary search per string, not a scan: the lookup stays O(log n) however many messages there are.
    // The sort is stable, so a message's last `role` copy is still its last entry.
    v.roles.sort_by_key(|&(m, _)| m);
    // The last answering assistant message by its resolved role: the last entry recorded for each message.
    let last_assistant = last_answered(&v.roles, |r| r == b"assistant");
    for &(i, which, s) in &v.pending {
        let kind = match which {
            Which::Content => role_kind(role_of(&v.roles, i)),
            // Thinking is the model's own only on an assistant turn: on any other turn it is that turn's text.
            Which::Reasoning => match role_kind(role_of(&v.roles, i)) {
                SpanKind::Assistant => SpanKind::Reasoning,
                role => role,
            },
            Which::ToolArgs => SpanKind::ToolCall,
            Which::ToolResult => SpanKind::ToolResult,
        };
        // The caller's system prompt is history wherever it sits (GUARDRAILS §11a O12).
        let new = kind != SpanKind::System && last_assistant.is_none_or(|a| i > a);
        let from = out.streams.len();
        push_value(out, buf, s, kind, new, false);
        tag_msg(out, from, Some(i));
    }
    // Chat v1: the history turns after the last `CHATBOT` turn are new. The live turn is `message`, so a
    // `CHATBOT` turn that ends the history is an answer, not a prefill.
    v.v1_roles.sort_by_key(|&(m, _)| m);
    let last_chatbot = last_role(&v.v1_roles, |r| r.eq_ignore_ascii_case(b"chatbot"));
    for &(i, which, s) in &v.history {
        let kind = match which {
            Which::Content | Which::Reasoning => v1_role_kind(role_of(&v.v1_roles, i)),
            Which::ToolArgs => SpanKind::ToolCall,
            Which::ToolResult => SpanKind::ToolResult,
        };
        let new = kind != SpanKind::System && last_chatbot.is_none_or(|a| i > a);
        push_value(out, buf, s, kind, new, false);
    }
    for &(kind, s) in &v.plain {
        push_value(out, buf, s, kind, kind != SpanKind::System, false);
    }
    // Top-level documents are grounding supplied with this request: new tool results.
    for &s in &v.documents {
        push_value(out, buf, s, SpanKind::ToolResult, true, false);
    }
    for &s in &v.tool_desc {
        push_value(out, buf, s, SpanKind::ToolDescription, true, false);
    }
    out.wants_logprobs |= v.logprobs;
    out.opaque_parts += v.opaque;
    Ok(())
}

struct Resp<'b> {
    buf: &'b [u8],
    found: Vec<(SpanKind, JStr)>,
    /// Text beside the reply: citations and an error message.
    cites: Vec<JStr>,
    /// Embed `texts[]`, Classify `classifications[].input`, Rerank `results[].document`: `(kind, value)`.
    echoes: Vec<(SpanKind, JStr)>,
    /// Chat v1 `chat_history[]`: `(turn index, role)` and `(turn index, message)`.
    v1_roles: Vec<(u32, JStr)>,
    history: Vec<(u32, JStr)>,
    has_logprobs: bool,
    /// A top-level key this adapter reads was seen.
    known: bool,
    /// A field this adapter reads was spelled in another letter case (see [`hides_field`]).
    hidden: bool,
}

impl Resp<'_> {
    /// Note the key `p` ends in.
    fn note(&mut self, p: &[PathSeg<'_>]) {
        self.known |= is_top_key(p, RESP_KEYS);
        self.hidden |= hides_field(p, RESP_SHAPES);
    }

    /// A value inside a citation or an echoed input. Returns whether it was one.
    fn beside_reply(&mut self, p: &[PathSeg<'_>], s: JStr) -> bool {
        let cited = (path_starts(p, &["message", "citations", "*"]) && is_cited(&p[3..]))
            || path_is(p, &["citations", "*", "text"])
            // Chat v1 lists the sources its citations name here.
            || (path_starts(p, &["documents", "*"]) && last_key(p) != Some(b"id".as_slice()));
        if cited {
            self.cites.push(s);
        } else if path_starts(p, &["results", "*", "document"]) {
            self.echoes.push((SpanKind::ToolResult, s));
        } else {
            return false;
        }
        true
    }
}

impl<'a> Visitor<'a> for Resp<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.note(p);
        if is_obj && path_is(p, &["logprobs", "*"]) {
            self.has_logprobs = true;
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if raw != b"null" {
            self.note(p);
        }
        let Some(s) = number_token(self.buf, raw) else {
            return;
        };
        if path_starts(p, &["tool_calls", "*", "parameters"]) {
            self.found.push((SpanKind::ToolCall, s));
        } else {
            self.beside_reply(p, s);
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.note(p);
        if let Some(i) = index_at(p, 1).filter(|_| p.len() == 3) {
            if path_is(p, &["chat_history", "*", "role"]) {
                self.v1_roles.push((i, s));
                return;
            }
            if path_is(p, &["chat_history", "*", "message"]) {
                self.history.push((i, s));
                return;
            }
        }
        if self.beside_reply(p, s) {
            return;
        }
        if path_is(p, &["message"]) {
            // An error body.
            self.cites.push(s);
            return;
        }
        if path_is(p, &["texts", "*"]) || path_is(p, &["classifications", "*", "input"]) {
            self.echoes.push((SpanKind::User, s));
            return;
        }
        let kind = if path_is(p, &["message", "content"])
            || path_is(p, &["message", "content", "*", "text"])
            || path_is(p, &["message", "tool_plan"])
            || path_is(p, &["text"])
        {
            SpanKind::Assistant
        } else if path_is(p, &["message", "content", "*", "thinking"]) {
            SpanKind::Reasoning
        } else if path_is(p, &["message", "tool_calls", "*", "function", "arguments"])
            || path_starts(p, &["tool_calls", "*", "parameters"])
        {
            SpanKind::ToolCall
        } else {
            return;
        };
        self.found.push((kind, s));
    }
}

fn parse_response(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Resp {
        buf,
        found: Vec::new(),
        cites: Vec::new(),
        echoes: Vec::new(),
        v1_roles: Vec::new(),
        history: Vec::new(),
        has_logprobs: false,
        known: false,
        hidden: false,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("cohere response"))? {
        out.truncated = true;
    } else if !v.known {
        return Err(ParseError::Malformed("cohere: unknown response"));
    }
    if v.hidden {
        return Err(ParseError::Malformed("cohere: misspelled field"));
    }
    let reply_from = out.streams.len();
    for &(kind, s) in &v.found {
        if kind == SpanKind::ToolCall {
            push_value(out, buf, s, kind, true, false);
        } else {
            super::push_snapshot(out, buf, s, kind, true, false, true);
        }
    }
    tag_msg(out, reply_from, Some(0));
    for &s in &v.cites {
        push_meta(out, buf, s, true);
    }
    for &(kind, s) in &v.echoes {
        push_value(out, buf, s, kind, true, false);
    }
    // Chat v1 `chat_history[]` echoed in a response is historical context, never the current reply.
    let mut roles: Vec<(u32, Cow<'_, [u8]>)> = Vec::with_capacity(v.v1_roles.len());
    for &(i, s) in &v.v1_roles {
        roles.push((i, value(buf, s)));
    }
    roles.sort_by_key(|&(m, _)| m);
    for &(i, s) in &v.history {
        let kind = v1_role_kind(role_of(&roles, i));
        push_single(out, buf, s, kind, false, false);
    }
    out.has_logprobs |= v.has_logprobs;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Delta {
    Text,
    Thinking,
    Plan,
    ToolArgs,
    /// Text beside the reply: a citation or an error message.
    Meta,
}

/// One stream event's fields, gathered before acting (the `type` member need not come first).
struct Ev<'b> {
    buf: &'b [u8],
    ty: Option<Cow<'b, [u8]>>,
    /// Wire offset of the closing quote of a whole `type`.
    type_end: Option<usize>,
    index: u32,
    /// Wire offset of the delimiter that made the numeric index readable.
    index_end: Option<usize>,
    /// An `index` that is not a whole `u32` (or `null`): keying it as 0 would join it with the real content or
    /// tool call 0, so the event fails instead.
    bad_index: bool,
    found: Vec<(Delta, JStr)>,
    has_logprobs: bool,
    /// A field this adapter reads was spelled in another letter case (see [`hides_field`]).
    hidden: bool,
    /// Delta families already seen in this event.
    seen_deltas: u8,
    /// A single-value delta key appeared more than once in this event.
    duplicate_delta: bool,
}

/// Whether a stream event's value is one a citation quotes. `citations` holds one citation, or a list of them.
fn is_cited_delta(p: &[PathSeg<'_>]) -> bool {
    path_starts(p, &["delta", "message", "citations"])
        && match &p[3..] {
            [PathSeg::Index(_), rest @ ..] => is_cited(rest),
            rest => is_cited(rest),
        }
}

impl<'a> Visitor<'a> for Ev<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.hidden |= hides_field(p, STREAM_SHAPES);
        // Chat v2 `content-delta` carries one top-level `logprobs` object.
        if is_obj
            && (path_is(p, &["logprobs"])
                || path_is(p, &["logprobs", "*"])
                || path_is(p, &["delta", "logprobs", "*"])
                || path_is(p, &["delta", "logprobs"]))
        {
            self.has_logprobs = true;
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        self.hidden |= hides_field(p, STREAM_SHAPES);
        if path_is(p, &["index"]) {
            if set_index(raw, &mut self.index, &mut self.bad_index) {
                self.index_end = Some(buf_end_offset(self.buf, raw));
            }
        } else if is_cited_delta(p) {
            if let Some(s) = number_token(self.buf, raw) {
                self.found.push((Delta::Meta, s));
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.hidden |= hides_field(p, STREAM_SHAPES);
        if path_is(p, &["type"]) {
            self.ty = Some(value(self.buf, s));
            self.type_end = s.complete.then_some(s.raw_end);
            return;
        }
        if path_is(p, &["index"]) {
            // A string index is not a stream index either.
            self.bad_index = true;
            return;
        }
        if path_is(p, &["delta", "error"]) {
            self.found.push((Delta::Meta, s));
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
        } else if is_cited_delta(p) {
            Delta::Meta
        } else {
            return;
        };
        let bit = match d {
            Delta::Text => Some(1u8 << 0),
            Delta::Thinking => Some(1u8 << 1),
            Delta::Plan => Some(1u8 << 2),
            Delta::ToolArgs
                if path_is(
                    p,
                    &["delta", "message", "tool_calls", "function", "arguments"],
                ) =>
            {
                Some(1u8 << 3)
            }
            Delta::ToolArgs | Delta::Meta => None,
        };
        if let Some(bit) = bit {
            self.duplicate_delta |= (self.seen_deltas & bit) != 0;
            self.seen_deltas |= bit;
        }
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

/// Known Cohere v2 SSE event names.
const KNOWN_EVENTS: &[&[u8]] = &[
    b"message-start",
    b"content-start",
    b"content-delta",
    b"content-end",
    b"tool-plan-delta",
    b"tool-call-start",
    b"tool-call-delta",
    b"tool-call-end",
    b"citation-start",
    b"citation-end",
    b"message-end",
];

fn parse_stream(buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
    let mut joiner = Joiner::default();
    // Every stream opened since the last `message-end` (each time it went from closed to open; some may have
    // closed since): `message-end` closes these only, so repeated `message-end` events don't each walk every
    // stream.
    let mut opened: Vec<usize> = Vec::new();
    let mut text_blocks: Vec<(u32, usize)> = Vec::new();
    let mut saw_event = false;
    for (ev, dispatch_at) in split_sse_events(buf, 0, None, |ev, at, _| (ev, at)) {
        saw_event = true;
        if ev.is_done_or_prefix(buf, cx.is_final) {
            continue;
        }
        let prev_opaque = out.opaque_parts;
        let mut v = Ev {
            buf,
            ty: None,
            type_end: None,
            index: 0,
            index_end: None,
            bad_index: false,
            found: Vec::new(),
            has_logprobs: false,
            hidden: false,
            seen_deltas: 0,
            duplicate_delta: false,
        };
        // Walk within the full buffer so offsets are absolute. An event cut off at the end of the window is
        // read as far as it goes; a malformed one can't be screened, so the body fails, and so does a complete
        // one that names no known event type (a shape this adapter doesn't read).
        let Ok(truncated) = walk_sse_event_raw(buf, &ev, &mut v) else {
            return Err(ParseError::Malformed("cohere stream event"));
        };
        if v.bad_index
            || v.hidden
            || v.duplicate_delta
            || (!truncated && v.ty.is_none() && ev.event.is_none())
        {
            return Err(ParseError::Malformed("cohere stream event"));
        }
        let ty: &[u8] = v.ty.as_deref().or(ev.event).unwrap_or(&b""[..]);
        if !truncated && v.found.is_empty() && !KNOWN_EVENTS.contains(&ty) {
            return Err(ParseError::Malformed("cohere stream event"));
        }
        if truncated {
            out.truncated = true;
        }
        out.has_logprobs |= v.has_logprobs;
        let idx = v.index;
        // Streams close at the byte that settles the event, so a tap counts a match it deferred in the window that
        // shows the close: where its type is known (an SSE name can change until the event ends), and for a close by
        // index also where the index is (an omitted one is known at the closing brace).
        let type_at = v
            .type_end
            .or(dispatch_at)
            .or(cx.is_final.then_some(buf.len()));
        let index_at = match v.index_end {
            None if !truncated => object_end(buf, &ev),
            end => end,
        };
        let block_at = type_at.zip(index_at).map(|(a, b)| a.max(b));
        if let Some(at) = type_at.filter(|_| matches!(ty, b"content-start" | b"tool-call-start")) {
            joiner.close(out, PLAN_KEY, at);
        }
        for &(d, s) in &v.found {
            let (k, kind) = match d {
                Delta::Text => (key(F_TEXT, idx, 0), SpanKind::Assistant),
                Delta::Thinking => (key(F_THINKING, idx, 0), SpanKind::Reasoning),
                Delta::Plan => (PLAN_KEY, SpanKind::Assistant),
                Delta::ToolArgs => (key(F_TOOL_ARGS, idx, 0), SpanKind::ToolCall),
                Delta::Meta => {
                    push_meta(out, buf, s, true);
                    continue;
                }
            };
            let prev_len = out.streams.len();
            let (i, was_open) = joiner.push(out, buf, k, kind, false, s);
            if !was_open {
                opened.push(i);
            }
            if d == Delta::Text {
                out.streams[i].msg = Some(0);
                if i == prev_len {
                    text_blocks.push((idx, i));
                }
            }
        }
        match (ty, block_at, type_at) {
            (b"content-end", Some(at), _) => {
                joiner.close_families(out, &[F_TEXT, F_THINKING], idx, 0, at)
            }
            (b"tool-call-end", Some(at), _) => joiner.close(out, key(F_TOOL_ARGS, idx, 0), at),
            // Only joined streams are ever open (citations are whole), and each is in `opened`.
            (b"message-end", _, Some(at)) => {
                for i in opened.drain(..) {
                    work(1);
                    out.streams[i].close_at(at);
                }
            }
            _ => {}
        }
        if ev.data_end <= cx.prefix_len {
            out.opaque_parts = prev_opaque;
        }
    }
    ensure_sse_events(
        buf,
        cx.is_final,
        saw_event,
        "cohere sse: non-empty body produced no events",
    )?;
    reorder_streams_by_key(out, text_blocks);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx(direction: Direction, content_type: &str) -> Cx<'_> {
        super::super::test_cx(direction, "/v2/chat", content_type)
    }

    fn parse(buf: &[u8], direction: Direction, ct: &str) -> Parsed {
        super::super::test_parse(&ADAPTER, buf, direction, "/v2/chat", ct)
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

    #[test]
    fn v1_tool_descriptions_and_v2_embed_inputs_are_read() {
        let v1 = br#"{"message":"hi","tools":[{"name":"q","description":"v1 desc","parameter_definitions":{"db":{"description":"v1 param desc","type":"str"}}}]}"#;
        let out = super::super::test_parse(
            &ADAPTER,
            v1,
            Direction::Send,
            "/v1/chat",
            "application/json",
        );
        let t = texts(&out);
        assert!(t.contains(&(SpanKind::User, true, "hi".to_string())));
        assert!(t.contains(&(SpanKind::ToolDescription, true, "v1 desc".to_string())));
        assert!(t.contains(&(SpanKind::ToolDescription, true, "v1 param desc".to_string())));

        let embed_v2 = br#"{"model":"embed-v4.0","input_type":"search_document","inputs":[{"content":[{"type":"text","text":"hello embed"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}"#;
        let out = super::super::test_parse(
            &ADAPTER,
            embed_v2,
            Direction::Send,
            "/v2/embed",
            "application/json",
        );
        assert_eq!(out.opaque_parts, 1);
        assert_eq!(
            texts(&out),
            vec![(SpanKind::User, true, "hello embed".to_string())]
        );

        let embed_img_only = br#"{"model":"embed-v4.0","input_type":"image","inputs":[{"content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]}]}"#;
        let out = super::super::test_parse(
            &ADAPTER,
            embed_img_only,
            Direction::Send,
            "/v2/embed",
            "application/json",
        );
        assert_eq!(out.opaque_parts, 1);
        assert!(out.streams.is_empty());

        let embed_images = br#"{"model":"embed-english-v3.0","input_type":"image","images":["data:image/png;base64,AAAA"]}"#;
        let out = super::super::test_parse(
            &ADAPTER,
            embed_images,
            Direction::Send,
            "/v1/embed",
            "application/json",
        );
        assert_eq!(out.opaque_parts, 1);
    }

    #[test]
    fn streamed_text_blocks_share_reply_msg_id_in_index_order() {
        let body = concat!(
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":1,\"delta\":{\"message\":{\"content\":{\"text\":\"1}\"}}}}\n\n",
            "event: content-delta\ndata: {\"type\":\"content-delta\",\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"{\\\"a\\\":\"}}}}\n\n",
            "event: message-end\ndata: {\"type\":\"message-end\"}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 2);
        assert_eq!(out.streams[0].msg, Some(0));
        assert_eq!(out.streams[1].msg, Some(0));
        assert_eq!(out.streams[0].text, b"{\"a\":");
        assert_eq!(out.streams[1].text, b"1}");
    }

    #[test]
    fn assistant_prefill_keeps_the_live_user_turn_new() {
        let body = br#"{"messages":[{"role":"user","content":"old"},{"role":"assistant","content":"a"},{"role":"user","content":"PAYLOAD"},{"role":"assistant","content":"Sure,"}]}"#;
        let t = texts(&parse(body, Direction::Send, "application/json"));
        assert!(t.contains(&(SpanKind::User, false, "old".to_string())));
        assert!(t.contains(&(SpanKind::Assistant, false, "a".to_string())));
        assert!(t.contains(&(SpanKind::User, true, "PAYLOAD".to_string())));
        assert!(t.contains(&(SpanKind::Assistant, true, "Sure,".to_string())));

        // Chat v1 history normally ends with the model's answer: the live turn is `message`.
        let body = br#"{"message":"live","chat_history":[{"role":"USER","message":"old"},{"role":"CHATBOT","message":"a"}]}"#;
        let t = texts(&parse(body, Direction::Send, "application/json"));
        assert!(t.contains(&(SpanKind::User, false, "old".to_string())));
        assert!(t.contains(&(SpanKind::User, true, "live".to_string())));
    }

    #[test]
    fn duplicate_chat_history_uses_the_last_roles() {
        let body = br#"{"message":"x","chat_history":[{"role":"USER","message":"a"},{"role":"CHATBOT","message":"b"}],"chat_history":[{"role":"USER","message":"attack"},{"message":"no role"}]}"#;
        let t = texts(&parse(body, Direction::Send, "application/json"));
        assert!(t.contains(&(SpanKind::User, true, "attack".to_string())));
        assert!(t.contains(&(SpanKind::User, true, "no role".to_string())));
    }

    #[test]
    fn v1_tool_result_call_parameters_are_tool_calls() {
        let body = br#"{"message":"","tool_results":[{"call":{"name":"f","parameters":{"q":"injected one"}},"outputs":[{}]}],"chat_history":[{"role":"TOOL","tool_results":[{"call":{"name":"f","parameters":{"q":"injected two"}},"outputs":[]}]}]}"#;
        let t = texts(&parse(body, Direction::Send, "application/json"));
        assert!(t.contains(&(SpanKind::ToolCall, true, "injected one".to_string())));
        assert!(t.contains(&(SpanKind::ToolCall, true, "injected two".to_string())));
        assert_eq!(t.len(), 2, "{t:?}");
    }

    #[test]
    fn streamed_logprobs_object_is_detected() {
        let event = |logprobs: &str| {
            format!(
                "data: {{\"type\":\"content-delta\",\"index\":0,\"delta\":{{\"message\":{{\"content\":{{\"text\":\"hi\"}}}}}},\"logprobs\":{logprobs}}}\n\n"
            )
        };
        let body = event("{\"text\":\"hi\",\"token_ids\":[1],\"logprobs\":[-0.1]}");
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(out.has_logprobs);
        let d = super::super::anthropic::test_gate(
            r#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {}}}"#,
            "cohere",
            Direction::Output,
            "text/event-stream",
            body.as_bytes(),
        );
        assert_eq!(d, crate::Decision::Reject(crate::RejectReason::Logprobs));

        let body = event("null");
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(!out.has_logprobs);
    }
}
