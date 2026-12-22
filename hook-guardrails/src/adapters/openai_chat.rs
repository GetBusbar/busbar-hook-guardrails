// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OpenAI Chat Completions (and the many OpenAI-compatible APIs): request, response and SSE stream.
//!
//! New spans are the messages after the last answered turn: assistant messages that end the request are a
//! prefill, and leave the user turn before them new.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::{
    anthropic::{last_answered, note_roleless},
    ensure_sse_events, is_schema_desc, is_top_key, key, push_json, push_single, role_of, set_index,
    sse_events, tag_msg, value, walk_one, walk_sse_event_raw, Adapter, Cx, Joiner, ParseError,
    Parsed,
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
            Direction::Send => parse_request(buf, cx.prefix_len, out),
            Direction::Output if cx.is_sse(buf) => parse_stream(buf, cx, out),
            Direction::Output => parse_response(buf, cx.prefix_len, out),
        }
    }
}

/// Top-level request keys this adapter reads: Chat Completions `messages`, legacy Completions `prompt`,
/// Embeddings and Moderations `input`.
const REQ_KEYS: &[&[u8]] = &[b"messages", b"prompt", b"input"];

/// Top-level keys of a whole response: `choices` (Chat Completions, legacy Completions), `data` (Embeddings),
/// `results` (Moderations), `text` (audio transcription) and an `error` body.
const RESP_KEYS: &[&[u8]] = &[b"choices", b"data", b"results", b"text", b"error"];

/// Top-level keys of a stream event: `choices`, a usage-only chunk, or an `error`.
const EVENT_KEYS: &[&[u8]] = &[b"choices", b"usage", b"error"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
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
    tool_desc: Vec<JStr>,
    /// Predicted Outputs (`prediction.content`, a string or text parts): free text sent to the provider.
    prediction: Vec<JStr>,
    /// Legacy Completions `prompt` / `suffix` and Embeddings / Moderations `input`: new user text.
    input: Vec<JStr>,
    logprobs: bool,
    prefix_len: usize,
    opaque: u32,
    /// Last opaque token-ID array slot counted under `prompt`/`input`
    /// (`(is_input, outer_array_idx_or_none)`), counting consecutive numbers in each array once in O(1).
    last_opaque_token_array: Option<(bool, Option<u32>)>,
    /// A top-level key this adapter reads was seen.
    known: bool,
}

impl<'a> Visitor<'a> for Req<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.known |= is_top_key(p, REQ_KEYS);
        // A duplicate `messages` key: the receiver's JSON parser keeps the last array, so its roles are the
        // ones that count. (The earlier array's strings are still screened.)
        if !is_obj && path_is(p, &["messages"]) {
            self.roles.clear();
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj && path_is(p, &["messages", "*"]) {
            if let Some(i) = index_at(p, 1) {
                note_roleless(&mut self.roles, i);
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.known |= is_top_key(p, REQ_KEYS);
        // A tool's description, the legacy `functions[]` one, a structured output's, and every `description`
        // inside their schemas: the model reads all of them as instructions.
        if path_is(p, &["tools", "*", "function", "description"])
            || path_is(p, &["tools", "*", "custom", "description"])
            || path_is(p, &["functions", "*", "description"])
            || is_schema_desc(p, &["tools", "*", "function", "parameters"])
            || is_schema_desc(p, &["functions", "*", "parameters"])
            || path_is(p, &["response_format", "json_schema", "description"])
            || is_schema_desc(p, &["response_format", "json_schema", "schema"])
        {
            self.tool_desc.push(s);
            return;
        }
        if path_is(p, &["prediction", "content"])
            || path_is(p, &["prediction", "content", "*", "text"])
        {
            self.prediction.push(s);
            return;
        }
        // Legacy Completions `prompt` (a string or a list of strings) and `suffix`; Embeddings and Moderations
        // `input` (a string, a list of strings, or Moderations `{type: text, text}` parts).
        if path_is(p, &["prompt"])
            || path_is(p, &["prompt", "*"])
            || path_is(p, &["suffix"])
            || path_is(p, &["input"])
            || path_is(p, &["input", "*"])
            || path_is(p, &["input", "*", "text"])
        {
            self.input.push(s);
            return;
        }
        if path_is(p, &["input", "*", "type"]) {
            // A Moderations part that is not text (`image_url`) is unscreened: count it.
            if &value(self.buf, s)[..] != b"text" {
                self.opaque += u32::from(s.raw_start > self.prefix_len);
            }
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
                self.opaque += u32::from(s.raw_start > self.prefix_len);
            }
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        self.known |= is_top_key(p, REQ_KEYS);
        // Legacy Completions `logprobs` is a count, and 0 still returns the sampled tokens' logprobs.
        if (path_is(p, &["logprobs"]) && raw != b"false" && raw != b"null")
            || (path_is(p, &["top_logprobs"]) && raw != b"null" && raw != b"0")
        {
            self.logprobs = true;
        }
        // Completions/Embeddings token-ID arrays (`prompt: [1734, ...]` or `prompt: [[1734, ...]]`,
        // and the same under `input`) cannot be screened as text: count each array once as opaque.
        let is_number = raw
            .first()
            .is_some_and(|&b| b.is_ascii_digit() || b == b'-');
        if is_number {
            let slot = if path_is(p, &["prompt", "*"]) {
                Some((false, None))
            } else if path_is(p, &["prompt", "*", "*"]) {
                Some((false, index_at(p, 1)))
            } else if path_is(p, &["input", "*"]) {
                Some((true, None))
            } else if path_is(p, &["input", "*", "*"]) {
                Some((true, index_at(p, 1)))
            } else {
                None
            };
            if let Some(slot) = slot {
                if self.last_opaque_token_array != Some(slot) {
                    self.last_opaque_token_array = Some(slot);
                    // The walker reports the first ID once its delimiter is visible.
                    self.opaque +=
                        u32::from(super::buf_end_offset(self.buf, raw) >= self.prefix_len);
                }
            }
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

fn parse_request(buf: &[u8], prefix_len: usize, out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Req {
        buf,
        pending: Vec::new(),
        roles: Vec::new(),
        tool_desc: Vec::new(),
        prediction: Vec::new(),
        input: Vec::new(),
        logprobs: false,
        prefix_len,
        opaque: 0,
        last_opaque_token_array: None,
        known: false,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat request"))? {
        out.truncated = true;
    } else if !v.known {
        return Err(ParseError::Malformed("openai_chat: unknown request"));
    }
    let last_assistant = last_answered(&v.roles, |r| r == b"assistant");
    for &(i, which, s) in &v.pending {
        let role = role_kind(role_of(&v.roles, i));
        let kind = match which {
            Which::Content => role,
            // Reasoning is the model's own only on an assistant turn: on any other turn it is that turn's text.
            Which::Reasoning if role == SpanKind::Assistant => SpanKind::Reasoning,
            Which::Reasoning => role,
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
    for &s in &v.prediction {
        push_single(out, buf, s, SpanKind::User, true, false);
    }
    for &s in &v.input {
        push_single(out, buf, s, SpanKind::User, true, false);
    }
    out.wants_logprobs |= v.logprobs;
    out.opaque_parts += v.opaque;
    Ok(())
}

fn is_logprob_token(p: &[PathSeg<'_>]) -> bool {
    use PathSeg::Key;
    // Legacy Completions: `choices[].logprobs.tokens[]`.
    if path_is(p, &["choices", "*", "logprobs", "tokens", "*"]) {
        return true;
    }
    matches!(
        p,
        [
            Key(b"choices"),
            _,
            Key(b"logprobs"),
            Key(b"content" | b"refusal"),
            _,
            Key(b"token")
        ] | [
            Key(b"choices"),
            _,
            Key(b"logprobs"),
            Key(b"content" | b"refusal"),
            _,
            Key(b"top_logprobs"),
            _,
            Key(b"token")
        ]
    )
}

#[derive(Clone, Copy)]
enum ChoiceField {
    AudioData,
    Refusal,
    Transcript,
    Reasoning,
    ToolCall,
    FunctionCall,
}

fn choice_field(rest: &[PathSeg<'_>]) -> Option<ChoiceField> {
    use PathSeg::Key;
    Some(match rest {
        [Key(b"audio"), Key(b"data")] => ChoiceField::AudioData,
        [Key(b"refusal")] => ChoiceField::Refusal,
        [Key(b"audio"), Key(b"transcript")] => ChoiceField::Transcript,
        [Key(b"reasoning_content" | b"reasoning")]
        | [Key(b"content"), _, Key(b"thinking"), _, Key(b"text")] => ChoiceField::Reasoning,
        [Key(b"tool_calls"), _, Key(b"function"), Key(b"arguments")]
        | [Key(b"tool_calls"), _, Key(b"custom"), Key(b"input")] => ChoiceField::ToolCall,
        [Key(b"function_call"), Key(b"arguments")] => ChoiceField::FunctionCall,
        _ => return None,
    })
}

fn push_logprob_token(out: &mut Parsed, buf: &[u8], s: JStr) {
    out.has_logprobs = true;
    let mut st = Stream::new(SpanKind::Assistant, true, false);
    st.tap_only = true;
    push_json(&mut st, buf, s);
    if !st.text.is_empty() {
        out.streams.push(st);
    }
}

enum RespItem {
    /// Legacy Completions `choices[c].text`.
    LegacyText(JStr),
    /// `choices[c].message.content` or `choices[c].message.content[*].text`.
    ChoiceContent(u32, JStr),
    /// Explicit empty `choices[c].message.content: []`.
    EmptyChoiceContent(u32),
    /// Any other choice/message string (`refusal`, `audio.transcript`, `reasoning`, `tool_calls`).
    Other(SpanKind, JStr),
    /// Read-only logprob token string (`choices[].logprobs...token`) for tap scanning.
    LogprobToken(JStr),
}

struct Resp {
    found: Vec<RespItem>,
    /// Tracks an open `choices[c].message.content` array until any element is seen inside it.
    empty_content_arr: Option<u32>,
    /// Choices that have already seen a `message.content` member (any JSON value type).
    seen_content: HashSet<u32>,
    /// Choice whose single `message.content` array is currently open.
    in_content_arr: Option<u32>,
    /// `(choice, part)` indices that have already seen a `text` member inside `message.content[*]`.
    seen_part_text: HashSet<(u32, u32)>,
    /// A choice carried repeated `message.content` (or part `text`) members.
    duplicate_content: bool,
    prefix_len: usize,
    /// Audio output (`message.audio.data`): base64 audio that can't be screened.
    opaque: u32,
    /// Non-empty `choices[].logprobs.(content|refusal)` entry seen on this response.
    has_logprobs: bool,
    /// A top-level key this adapter reads was seen.
    known: bool,
}

impl Resp {
    fn note_content(&mut self, p: &[PathSeg<'_>]) -> Option<u32> {
        if !path_is(p, &["choices", "*", "message", "content"]) {
            return None;
        }
        let c = index_at(p, 1)?;
        if !self.seen_content.insert(c) {
            self.duplicate_content = true;
            return None;
        }
        Some(c)
    }
    fn clear_empty_content(&mut self, p: &[PathSeg<'_>]) {
        if self.empty_content_arr.is_some()
            && p.len() > 4
            && path_starts(p, &["choices", "*", "message", "content"])
        {
            self.empty_content_arr = None;
        }
    }
}

impl<'a> Visitor<'a> for Resp {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.known |= is_top_key(p, RESP_KEYS);
        self.clear_empty_content(p);
        if is_obj
            && (path_is(p, &["choices", "*", "logprobs", "content", "*"])
                || path_is(p, &["choices", "*", "logprobs", "refusal", "*"]))
        {
            self.has_logprobs = true;
        }
        if let Some(c) = self.note_content(p) {
            if !is_obj {
                self.in_content_arr = Some(c);
                self.empty_content_arr = Some(c);
            }
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if is_obj || !path_is(p, &["choices", "*", "message", "content"]) {
            return;
        }
        self.in_content_arr = None;
        if let Some(c) = self.empty_content_arr.take() {
            self.found.push(RespItem::EmptyChoiceContent(c));
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], _raw: &'a [u8]) {
        self.known |= is_top_key(p, RESP_KEYS);
        self.clear_empty_content(p);
        self.note_content(p);
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.known |= is_top_key(p, RESP_KEYS);
        self.clear_empty_content(p);
        if is_logprob_token(p) {
            self.found.push(RespItem::LogprobToken(s));
            return;
        }
        if path_is(p, &["choices", "*", "text"]) {
            self.found.push(RespItem::LegacyText(s));
            return;
        }
        if path_is(p, &["text"]) {
            // Audio transcription or translation (`response_format: json`).
            self.found.push(RespItem::Other(SpanKind::Transcript, s));
            return;
        }
        let [PathSeg::Key(b"choices"), _, PathSeg::Key(b"message"), rest @ ..] = p else {
            return;
        };
        match rest {
            [PathSeg::Key(b"content")] => {
                if let Some(c) = self.note_content(p) {
                    self.found.push(RespItem::ChoiceContent(c, s));
                }
            }
            // OpenAI-compatible servers (Mistral) may send `content` as a list of parts, as requests do.
            // Assemble parts only within a single `content` array and reject duplicate `text` keys.
            [PathSeg::Key(b"content"), _, PathSeg::Key(b"text")] => {
                if let (Some(c), Some(part)) = (index_at(p, 1), index_at(p, 4)) {
                    if self.in_content_arr == Some(c) {
                        if !self.seen_part_text.insert((c, part)) {
                            self.duplicate_content = true;
                        } else {
                            self.found.push(RespItem::ChoiceContent(c, s));
                        }
                    }
                }
            }
            _ => match choice_field(rest) {
                Some(ChoiceField::AudioData) => {
                    self.opaque += u32::from(s.raw_start > self.prefix_len)
                }
                Some(ChoiceField::Refusal) => {
                    self.found.push(RespItem::Other(SpanKind::Assistant, s))
                }
                Some(ChoiceField::Transcript) => {
                    self.found.push(RespItem::Other(SpanKind::Transcript, s))
                }
                Some(ChoiceField::Reasoning) => {
                    self.found.push(RespItem::Other(SpanKind::Reasoning, s))
                }
                Some(ChoiceField::ToolCall | ChoiceField::FunctionCall) => {
                    self.found.push(RespItem::Other(SpanKind::ToolCall, s))
                }
                None => {}
            },
        }
    }
}

fn parse_response(buf: &[u8], prefix_len: usize, out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Resp {
        found: Vec::new(),
        empty_content_arr: None,
        seen_content: HashSet::new(),
        in_content_arr: None,
        seen_part_text: HashSet::new(),
        duplicate_content: false,
        prefix_len,
        opaque: 0,
        has_logprobs: false,
        known: false,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat response"))? {
        out.truncated = true;
    } else if !v.known {
        return Err(ParseError::Malformed("openai_chat: unknown response"));
    }
    if v.duplicate_content {
        return Err(ParseError::Malformed("openai_chat duplicate content"));
    }
    let mut content_streams: HashMap<u32, usize> = HashMap::new();
    for item in &v.found {
        match *item {
            RespItem::LegacyText(s) => {
                super::push_snapshot(out, buf, s, SpanKind::Assistant, true, false, true)
            }
            RespItem::ChoiceContent(c, s) => {
                let i = *content_streams.entry(c).or_insert_with(|| {
                    out.streams
                        .push(Stream::new(SpanKind::Assistant, true, false));
                    out.streams.len() - 1
                });
                super::push_snapshot_text(&mut out.streams[i], buf, s);
            }
            RespItem::EmptyChoiceContent(c) => {
                content_streams.entry(c).or_insert_with(|| {
                    out.streams
                        .push(Stream::new(SpanKind::Assistant, true, false));
                    out.streams.len() - 1
                });
            }
            RespItem::Other(kind, s) => push_single(out, buf, s, kind, true, false),
            RespItem::LogprobToken(s) => push_logprob_token(out, buf, s),
        }
    }
    out.has_logprobs |= v.has_logprobs;
    out.opaque_parts += v.opaque;
    Ok(())
}

/// Joined-stream families of one choice: `key(family, choice, tool)`.
const K_CONTENT: u32 = 0;
const K_REFUSAL: u32 = 1;
const K_REASONING: u32 = 2;
const K_TOOL: u32 = 3;
const K_FUNCTION: u32 = 4;
const K_AUDIO: u32 = 5;
const SMALL_SET: usize = 64;

/// One SSE event. A choice's strings are keyed when its object closes (or the event ends), so a `choices[].index`
/// or `tool_calls[].index` member that follows `delta` still applies (JSON member order is not significant).
struct Ev<'j> {
    joiner: &'j mut Joiner,
    out: &'j mut Parsed,
    buf: &'j [u8],
    /// Tool-call streams opened in this parse, by choice, closed when their choice finishes. A map, not a
    /// list: the number of distinct tool indexes is the wire's to choose.
    tools: &'j mut HashMap<u32, HashSet<u128>>,
    /// Wire offset where this SSE event starts in `buf`.
    ev_at: usize,
    prefix_len: usize,
    choice: u32,
    tool: u32,
    finish: bool,
    /// An `index` that is not a whole `u32` (or `null`): keying it as 0 would join it with the real choice or
    /// tool call 0, so the event fails instead.
    bad_index: bool,
    /// Whether the current choice in this SSE event already carried a `delta.content` member.
    seen_delta_content: bool,
    /// Whether we are currently inside the current choice's single `delta.content` array.
    in_delta_content_arr: bool,
    /// Part indices that already carried a `text` member inside `delta.content[*]`.
    seen_delta_part_text: HashSet<u32>,
    /// Whether this SSE event already carried a `choices` array.
    seen_choices: bool,
    /// Whether the current choice already carried a legacy `text` member.
    seen_text: bool,
    /// The event repeated `choices`, or a choice its `delta.content`, part `text` or legacy `text`: a client keeps
    /// one copy, so joining them would screen text nobody reads.
    duplicate_content: bool,
    /// The current choice's strings: `(family, tool, string)`.
    pending: Vec<(u32, u32, JStr)>,
    /// The current tool call's argument strings.
    tool_pending: Vec<JStr>,
    /// Logprob token strings on this choice (read-only tap spans).
    logprob_tokens: Vec<JStr>,
    /// A top-level key this adapter reads was seen in this event.
    known: bool,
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
            self.joiner.push(self.out, self.buf, k, kind, false, s);
        }
        for s in self.logprob_tokens.drain(..) {
            push_logprob_token(self.out, self.buf, s);
        }
        if std::mem::take(&mut self.finish) {
            self.joiner.close_families(
                self.out,
                &[K_CONTENT, K_REFUSAL, K_REASONING, K_FUNCTION, K_AUDIO],
                c,
                0,
                self.ev_at,
            );
            if let Some(keys) = self.tools.remove(&c) {
                for k in keys {
                    self.joiner.close(self.out, k, self.ev_at);
                }
            }
        }
    }
}

impl<'a> Visitor<'a> for Ev<'_> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.known |= is_top_key(p, EVENT_KEYS);
        if is_obj
            && (path_is(p, &["choices", "*", "logprobs", "content", "*"])
                || path_is(p, &["choices", "*", "logprobs", "refusal", "*"]))
        {
            self.out.has_logprobs = true;
        }
        if !is_obj && path_is(p, &["choices"]) {
            self.duplicate_content |= std::mem::replace(&mut self.seen_choices, true);
        }
        if is_obj && path_is(p, &["choices", "*"]) {
            self.choice = index_at(p, 1).unwrap_or(0);
            self.tool = 0;
            self.finish = false;
            self.seen_text = false;
            self.seen_delta_content = false;
            self.in_delta_content_arr = false;
            if self.seen_delta_part_text.capacity() > SMALL_SET {
                self.seen_delta_part_text = HashSet::new();
            } else {
                self.seen_delta_part_text.clear();
            }
        }
        if is_obj && path_is(p, &["choices", "*", "delta", "tool_calls", "*"]) {
            self.tool = index_at(p, 4).unwrap_or(0);
        }
        if path_is(p, &["choices", "*", "delta", "content"]) {
            if self.seen_delta_content {
                self.duplicate_content = true;
            } else {
                self.seen_delta_content = true;
                if !is_obj {
                    self.in_delta_content_arr = true;
                }
            }
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if !is_obj && path_is(p, &["choices", "*", "delta", "content"]) {
            self.in_delta_content_arr = false;
        } else if is_obj && path_is(p, &["choices", "*", "delta", "tool_calls", "*"]) {
            self.flush_tool();
        } else if is_obj && path_is(p, &["choices", "*"]) {
            self.flush_choice();
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        self.known |= is_top_key(p, EVENT_KEYS);
        if path_is(p, &["choices", "*", "delta", "content"]) {
            if self.seen_delta_content {
                self.duplicate_content = true;
            } else {
                self.seen_delta_content = true;
            }
            return;
        }
        if path_is(p, &["choices", "*", "index"]) {
            set_index(raw, &mut self.choice, &mut self.bad_index);
        } else if path_is(p, &["choices", "*", "delta", "tool_calls", "*", "index"]) {
            set_index(raw, &mut self.tool, &mut self.bad_index);
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.known |= is_top_key(p, EVENT_KEYS);
        if is_logprob_token(p) {
            self.logprob_tokens.push(s);
            return;
        }
        if path_is(p, &["choices", "*", "finish_reason"]) {
            // Some servers send `""` on every chunk of a choice that is still going.
            self.finish = s.raw_end > s.raw_start;
            return;
        }
        if path_is(p, &["choices", "*", "index"])
            || path_is(p, &["choices", "*", "delta", "tool_calls", "*", "index"])
        {
            // A string index is not a stream index either.
            self.bad_index = true;
            return;
        }
        if path_is(p, &["choices", "*", "text"]) {
            // Legacy Completions: the choice's text delta.
            self.duplicate_content |= std::mem::replace(&mut self.seen_text, true);
            self.pending.push((K_CONTENT, 0, s));
            return;
        }
        let [PathSeg::Key(b"choices"), _, PathSeg::Key(b"delta"), rest @ ..] = p else {
            return;
        };
        match rest {
            [PathSeg::Key(b"content")] => {
                if self.seen_delta_content {
                    self.duplicate_content = true;
                } else {
                    self.seen_delta_content = true;
                    self.pending.push((K_CONTENT, 0, s));
                }
            }
            // `delta.content` may be a list of parts on OpenAI-compatible servers (Mistral), as in a whole response.
            [PathSeg::Key(b"content"), _, PathSeg::Key(b"text")] => {
                if self.in_delta_content_arr {
                    if let Some(part) = index_at(p, 4) {
                        if !self.seen_delta_part_text.insert(part) {
                            self.duplicate_content = true;
                        } else {
                            self.pending.push((K_CONTENT, 0, s));
                        }
                    }
                }
            }
            _ => match choice_field(rest) {
                Some(ChoiceField::AudioData) => {
                    self.out.opaque_parts += u32::from(s.raw_start > self.prefix_len)
                }
                Some(ChoiceField::Refusal) => self.pending.push((K_REFUSAL, 0, s)),
                Some(ChoiceField::Transcript) => self.pending.push((K_AUDIO, 0, s)),
                Some(ChoiceField::Reasoning) => self.pending.push((K_REASONING, 0, s)),
                Some(ChoiceField::ToolCall) => self.tool_pending.push(s),
                Some(ChoiceField::FunctionCall) => self.pending.push((K_FUNCTION, 0, s)),
                None => {}
            },
        }
    }
}

fn parse_stream(buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
    let mut joiner = Joiner::default();
    let mut tools: HashMap<u32, HashSet<u128>> = HashMap::new();
    let mut saw_event = false;
    for ev in sse_events(buf, 0) {
        saw_event = true;
        if ev.is_done_or_prefix(buf, cx.is_final) {
            continue;
        }
        let mut v = Ev {
            joiner: &mut joiner,
            out: &mut *out,
            buf,
            tools: &mut tools,
            ev_at: ev.data_start,
            prefix_len: cx.prefix_len,
            choice: 0,
            tool: 0,
            finish: false,
            bad_index: false,
            seen_delta_content: false,
            in_delta_content_arr: false,
            seen_delta_part_text: HashSet::new(),
            seen_choices: false,
            seen_text: false,
            duplicate_content: false,
            pending: Vec::new(),
            tool_pending: Vec::new(),
            logprob_tokens: Vec::new(),
            known: false,
        };
        // Walk within the full buffer so offsets are absolute. An event that is not JSON (or carries several
        // `data:` lines, or a second document after the first) can't be screened: fail rather than pass it.
        let Ok(truncated) = walk_sse_event_raw(buf, &ev, &mut v) else {
            return Err(ParseError::Malformed("openai_chat stream event"));
        };
        // A complete event with none of the keys a chunk carries is a shape this adapter doesn't read: fail it
        // rather than pass its text unscreened.
        if v.bad_index || v.duplicate_content || (!truncated && !v.known) {
            return Err(ParseError::Malformed("openai_chat stream event"));
        }
        if truncated {
            v.out.truncated = true;
        }
        // A truncated event never closed its choice.
        v.flush_choice();
    }
    ensure_sse_events(
        buf,
        cx.is_final,
        saw_event,
        "openai_chat sse: non-empty body produced no events",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::anthropic::{test_gate, test_span};
    use super::*;
    use crate::{Decision, FailReason, RejectReason};

    const JSON: &str = "application/json";
    const SSE: &str = "text/event-stream";
    const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;

    fn send(body: &str) -> Parsed {
        super::super::test_parse(
            &ADAPTER,
            body.as_bytes(),
            Direction::Send,
            "/v1/chat/completions",
            JSON,
        )
    }

    #[test]
    fn assistant_prefill_keeps_the_live_user_turn_new() {
        let out = send(
            r#"{"messages":[{"role":"user","content":"old"},{"role":"assistant","content":"a"},{"role":"user","content":"PAYLOAD"},{"role":"assistant","content":"Sure,"}]}"#,
        );
        assert!(!test_span(&out, "old").new);
        assert!(!test_span(&out, "a").new);
        assert!(test_span(&out, "PAYLOAD").new);
        assert!(test_span(&out, "Sure,").new);

        // A last turn without a `role` is a user turn, so the assistant turn before it is an answer.
        let out = send(
            r#"{"messages":[{"role":"user","content":"old"},{"role":"assistant","content":"a"},{"content":"PAYLOAD"}]}"#,
        );
        assert!(!test_span(&out, "old").new);
        assert!(test_span(&out, "PAYLOAD").new);

        let d = test_gate(
            ENFORCE_CARD,
            "openai_chat",
            Direction::Send,
            JSON,
            br#"{"messages":[{"role":"user","content":"card 4111111111111111"},{"role":"assistant","content":"Sure,"}]}"#,
        );
        assert!(
            matches!(d, Decision::Reject(RejectReason::Blocked(_))),
            "{d:?}"
        );
    }

    #[test]
    fn response_format_descriptions_are_tool_descriptions() {
        let out = send(
            r#"{"messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"r","description":"poison one","schema":{"type":"object","properties":{"a":{"type":"string","description":"poison two"}}}}}}"#,
        );
        for text in ["poison one", "poison two"] {
            let s = test_span(&out, text);
            assert_eq!((s.kind, s.new), (SpanKind::ToolDescription, true));
        }
        assert_eq!(out.streams.len(), 3);
    }

    #[test]
    fn legacy_integer_logprobs_are_a_logprobs_request() {
        for (value, asks) in [
            ("5", true),
            ("0", true),
            ("true", true),
            ("false", false),
            ("null", false),
        ] {
            let body = format!(r#"{{"prompt":"hi","logprobs":{value}}}"#);
            assert_eq!(send(&body).wants_logprobs, asks, "{value}");
            let d = test_gate(
                r#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {"mode": "enforce"}}}"#,
                "openai_chat",
                Direction::Send,
                JSON,
                body.as_bytes(),
            );
            let want = if asks {
                Decision::Reject(RejectReason::Logprobs)
            } else {
                Decision::Abstain
            };
            assert_eq!(d, want, "{value}");
        }
    }

    #[test]
    fn duplicate_choices_or_text_in_one_event_fail() {
        let gate = |body: &str| {
            test_gate(
                ENFORCE_CARD,
                "openai_chat",
                Direction::Output,
                SSE,
                body.as_bytes(),
            )
        };
        for event in [
            r#"{"choices":[{"index":0,"delta":{"content":"junk"}}],"choices":[{"index":0,"delta":{"content":"sec"}}]}"#,
            r#"{"choices":[{"index":0,"text":"a","text":"b"}]}"#,
        ] {
            let d = gate(&format!("data: {event}\n\n"));
            assert_eq!(d, Decision::Fail(FailReason::Malformed), "{event}");
        }
        // One text per choice and one `choices` per event are fine.
        let d = gate(concat!(
            "data: {\"choices\":[{\"index\":0,\"text\":\"a\"},{\"index\":1,\"text\":\"b\"}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"text\":\"c\"}]}\n\n",
        ));
        assert_eq!(d, Decision::Abstain);
    }

    #[test]
    fn empty_finish_reason_does_not_close_the_choice() {
        let cx = Cx {
            is_final: false,
            ..super::super::test_cx(Direction::Output, "/v1/chat/completions", SSE)
        };
        for (reason, open) in [("", true), ("stop", false)] {
            let body = format!(
                "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"abc\"}},\"finish_reason\":\"{reason}\"}}]}}\n\n"
            );
            let mut out = Parsed::default();
            ADAPTER
                .parse(body.as_bytes(), &cx, &mut out)
                .expect("parse");
            assert_eq!(out.streams[0].open, open, "{reason:?}");
        }
    }
}
