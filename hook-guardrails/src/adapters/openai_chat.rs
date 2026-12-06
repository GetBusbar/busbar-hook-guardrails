// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OpenAI Chat Completions (and the many OpenAI-compatible APIs): request, response and SSE stream.
//!
//! New spans are the messages after the last answered turn: assistant messages that end the request are a
//! prefill, and leave the user turn before them new.
//!
//! Text about a message rather than in it is screened as metadata (`Stream::meta`): the request's `user`,
//! `metadata` values and message `name`s, and the response's citations (`annotations`), `error` text and image
//! `revised_prompt`. Images and audio in a response are opaque.
//!
//! OpenRouter's `reasoning_details` repeat `reasoning` with the provider's `signature`, and a detail that carries
//! one is signed. Perplexity repeats the whole `message` beside each `delta`: every copy is screened as its own
//! span, and is the reply only when the choice streamed no `delta` text.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::{
    anthropic::{last_answered, note_roleless},
    ensure_sse_events, is_case_variant, is_error_text, is_schema_desc, is_top_key, key, mark_meta,
    push_json, push_single, role_of, set_index, sse_events, tag_msg, value, walk_one,
    walk_sse_event_raw, Adapter, Cx, Joiner, ParseError, Parsed,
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

/// Top-level keys of a whole response: `choices` (Chat Completions, legacy Completions), `data` (Embeddings,
/// Images), `results` (Moderations), `text` (audio transcription) and an `error` body.
const RESP_KEYS: &[&[u8]] = &[b"choices", b"data", b"results", b"text", b"error"];

/// Top-level keys of a stream event: `choices`, a usage-only chunk, or an `error`.
const EVENT_KEYS: &[&[u8]] = &[b"choices", b"usage", b"error"];

/// The keys read from the request object at `parent` (see [`is_case_variant`]).
fn request_keys(parent: &[PathSeg<'_>]) -> &'static [&'static [u8]] {
    use PathSeg::{Index, Key};
    match parent {
        [] => &[
            b"messages",
            b"prompt",
            b"suffix",
            b"input",
            b"instructions",
            b"tools",
            b"functions",
            b"prediction",
            b"response_format",
            b"user",
            b"metadata",
            b"logprobs",
            b"top_logprobs",
        ],
        [Key(b"messages"), Index(_), rest @ ..] => message_keys(rest),
        [Key(b"input"), Index(_)] => &[b"type", b"text"],
        [Key(b"tools"), Index(_)] => &[b"function", b"custom"],
        [Key(b"tools"), Index(_), Key(b"function" | b"custom")] | [Key(b"functions"), Index(_)] => {
            &[b"description", b"parameters"]
        }
        [Key(b"prediction")] => &[b"content"],
        [Key(b"prediction"), Key(b"content"), Index(_)] => &[b"text"],
        [Key(b"response_format")] => &[b"json_schema"],
        [Key(b"response_format"), Key(b"json_schema")] => &[b"description", b"schema"],
        _ => &[],
    }
}

/// The keys read from the response or stream event object at `parent`.
fn response_keys(parent: &[PathSeg<'_>]) -> &'static [&'static [u8]] {
    use PathSeg::{Index, Key};
    match parent {
        [] => &[
            b"choices",
            b"data",
            b"text",
            b"segments",
            b"words",
            b"error",
        ],
        [Key(b"choices"), Index(_)] => &[
            b"index",
            b"text",
            b"message",
            b"delta",
            b"logprobs",
            b"finish_reason",
        ],
        [Key(b"choices"), Index(_), Key(b"message" | b"delta"), rest @ ..] => message_keys(rest),
        [Key(b"data"), Index(_)] => &[b"b64_json", b"url", b"revised_prompt"],
        [Key(b"segments"), Index(_)] => &[b"text", b"words"],
        [Key(b"words"), Index(_)] | [Key(b"segments"), Index(_), Key(b"words"), Index(_)] => {
            &[b"word"]
        }
        [Key(b"error")] => &[b"message"],
        _ => &[],
    }
}

/// The keys read at `rest` inside a message: a request's, a response's, or a stream's `delta`.
fn message_keys(rest: &[PathSeg<'_>]) -> &'static [&'static [u8]] {
    use PathSeg::{Index, Key};
    match rest {
        [] => &[
            b"role",
            b"name",
            b"content",
            b"refusal",
            b"reasoning_content",
            b"reasoning",
            b"reasoning_details",
            b"tool_calls",
            b"function_call",
            b"audio",
            b"images",
            b"annotations",
        ],
        [Key(b"content"), Index(_)] => &[b"type", b"text", b"refusal", b"thinking"],
        [Key(b"content"), Index(_), Key(b"thinking"), Index(_)] => &[b"text"],
        [Key(b"reasoning_details"), Index(_)] => &[b"index", b"text", b"summary"],
        [Key(b"tool_calls"), Index(_)] => &[b"index", b"function", b"custom"],
        [Key(b"tool_calls"), Index(_), Key(b"function")] | [Key(b"function_call")] => {
            &[b"arguments"]
        }
        [Key(b"tool_calls"), Index(_), Key(b"custom")] => &[b"input"],
        [Key(b"audio")] => &[b"data", b"transcript"],
        [Key(b"annotations"), Index(_)] => &[b"url_citation"],
        [Key(b"annotations"), Index(_), Key(b"url_citation")] => &[b"url", b"title", b"content"],
        _ => &[],
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Content,
    Reasoning,
    /// `reasoning_details[d]`.
    Detail(u32),
    ToolArgs,
    /// The participant's `name`.
    Name,
}

struct Req<'b> {
    buf: &'b [u8],
    pending: Vec<(u32, Which, JStr)>,
    /// `(message index, role)` of the last `messages` array, in message order (the walk visits messages in
    /// order, and a duplicate `role` key's copies are adjacent).
    roles: Vec<(u32, Cow<'b, [u8]>)>,
    /// `(message, detail)` of each `reasoning_details` entry with a `signature`.
    signed_details: HashSet<(u32, u32)>,
    tool_desc: Vec<JStr>,
    /// Predicted Outputs (`prediction.content`, a string or text parts): free text sent to the provider.
    prediction: Vec<JStr>,
    /// Legacy Completions `prompt` / `suffix` and Embeddings / Moderations `input`: new user text.
    input: Vec<JStr>,
    /// Speech `instructions`: how the caller wants the text read, a system prompt.
    instructions: Vec<JStr>,
    /// `user`, `safety_identifier`, and `metadata` values: text about the request, not in it.
    about: Vec<JStr>,
    /// `messages[i].content[j]` file parts: `(msg, part) -> (start, file_data, filename)`.
    file_parts: HashMap<(u32, u32), FilePartEntry>,
    logprobs: bool,
    prefix_len: usize,
    opaque: u32,
    /// Last opaque token-ID array slot counted under `prompt`/`input`
    /// (`(is_input, outer_array_idx_or_none)`), counting consecutive numbers in each array once in O(1).
    last_opaque_token_array: Option<(bool, Option<u32>)>,
    /// A top-level key this adapter reads was seen.
    known: bool,
    /// A key this adapter reads was seen in another case.
    bad_key: bool,
}

type FilePartEntry = (Option<usize>, Option<JStr>, Option<Vec<u8>>);

impl Req<'_> {
    fn note_key(&mut self, p: &[PathSeg<'_>]) {
        self.known |= is_top_key(p, REQ_KEYS);
        self.bad_key |= is_case_variant(p, request_keys);
    }
}

impl<'a> Visitor<'a> for Req<'a> {
    fn enter(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        self.note_key(p);
        // A duplicate `messages` key: the receiver's JSON parser keeps the last array, so its roles are the
        // ones that count. (The earlier array's strings are still screened.)
        if !is_obj && path_is(p, &["messages"]) {
            self.roles.clear();
            self.signed_details.clear();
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
        self.note_key(p);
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
        if path_is(p, &["instructions"]) {
            self.instructions.push(s);
            return;
        }
        if path_is(p, &["user"])
            || path_is(p, &["safety_identifier"])
            || path_is(p, &["metadata", "*"])
        {
            self.about.push(s);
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
            || path_is(p, &["messages", "*", "content", "*"])
            || path_is(p, &["messages", "*", "content", "*", "text"])
            || path_is(p, &["messages", "*", "content", "*", "refusal"])
            || path_is(p, &["messages", "*", "refusal"])
        {
            self.pending.push((i, Which::Content, s));
        } else if path_is(p, &["messages", "*", "name"]) {
            self.pending.push((i, Which::Name, s));
        } else if path_is(p, &["messages", "*", "reasoning_content"])
            || path_is(p, &["messages", "*", "reasoning"])
        {
            self.pending.push((i, Which::Reasoning, s));
        } else if let [_, _, PathSeg::Key(b"reasoning_details"), PathSeg::Index(d), PathSeg::Key(k)] =
            p
        {
            match *k {
                b"text" | b"summary" => self.pending.push((i, Which::Detail(*d), s)),
                b"signature" if s.raw_end > s.raw_start => {
                    self.signed_details.insert((i, *d));
                }
                _ => {}
            }
        } else if path_is(
            p,
            &["messages", "*", "tool_calls", "*", "function", "arguments"],
        ) || path_is(p, &["messages", "*", "tool_calls", "*", "custom", "input"])
            || path_is(p, &["messages", "*", "function_call", "arguments"])
        {
            self.pending.push((i, Which::ToolArgs, s));
        } else if path_is(p, &["messages", "*", "content", "*", "type"]) {
            // `text` and `refusal` are read as text; `file` is resolved after the walk (base64 `text/*`
            // decoded, otherwise opaque); every other part (`image_url`, `input_audio`, `video_url`) is opaque.
            let t = value(self.buf, s);
            if &t[..] == b"file" {
                if let Some(j) = index_at(p, 3) {
                    let entry = self.file_parts.entry((i, j)).or_insert((None, None, None));
                    entry.0.get_or_insert(s.raw_start);
                }
            } else if !matches!(&t[..], b"text" | b"refusal") {
                self.opaque += u32::from(s.raw_start > self.prefix_len);
            }
        } else if path_is(p, &["messages", "*", "content", "*", "file", "file_data"]) {
            if let Some(j) = index_at(p, 3) {
                let entry = self.file_parts.entry((i, j)).or_insert((None, None, None));
                entry.0.get_or_insert(s.raw_start.saturating_sub(1));
                entry.1 = Some(s);
            }
        } else if path_is(p, &["messages", "*", "content", "*", "file", "filename"]) {
            if let Some(j) = index_at(p, 3) {
                let entry = self.file_parts.entry((i, j)).or_insert((None, None, None));
                entry.2 = Some(value(self.buf, s).into_owned());
            }
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if raw != b"null" {
            self.note_key(p);
        }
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
        signed_details: HashSet::new(),
        tool_desc: Vec::new(),
        prediction: Vec::new(),
        input: Vec::new(),
        instructions: Vec::new(),
        about: Vec::new(),
        file_parts: HashMap::new(),
        logprobs: false,
        prefix_len,
        opaque: 0,
        last_opaque_token_array: None,
        known: false,
        bad_key: false,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat request"))? {
        out.truncated = true;
    } else if !v.known {
        return Err(ParseError::Malformed("openai_chat: unknown request"));
    }
    if v.bad_key {
        return Err(ParseError::Malformed("openai_chat: key in another case"));
    }
    let last_assistant = last_answered(&v.roles, |r| r == b"assistant");
    for &(i, which, s) in &v.pending {
        let role = role_kind(role_of(&v.roles, i));
        let kind = match which {
            Which::Content | Which::Name => role,
            // Reasoning is the model's own only on an assistant turn: on any other turn it is that turn's text.
            Which::Reasoning | Which::Detail(_) if role == SpanKind::Assistant => {
                SpanKind::Reasoning
            }
            Which::Reasoning | Which::Detail(_) => role,
            Which::ToolArgs => SpanKind::ToolCall,
        };
        let signed = kind == SpanKind::Reasoning
            && matches!(which, Which::Detail(d) if v.signed_details.contains(&(i, d)));
        // The caller's system/developer prompt is history wherever it sits (GUARDRAILS §11a O12), as in the
        // Anthropic, Gemini and Bedrock adapters.
        let new = kind != SpanKind::System && last_assistant.is_none_or(|a| i > a);
        let from = out.streams.len();
        push_single(out, buf, s, kind, new, signed);
        tag_msg(out, from, Some(i));
        if which == Which::Name {
            mark_meta(out, from);
        }
    }
    for (&(i, _), &(start, data, ref filename)) in &v.file_parts {
        let role = role_kind(role_of(&v.roles, i));
        let new = role != SpanKind::System && last_assistant.is_none_or(|a| i > a);
        match data.and_then(|s| super::text_data_url(buf, s, filename.as_deref())) {
            Some(b64) if b64.complete => {
                let from = out.streams.len();
                super::push_base64_single(out, buf, b64, role, new, false, true);
                tag_msg(out, from, Some(i));
            }
            _ => {
                if start.is_some_and(|at| at >= prefix_len) {
                    v.opaque += 1;
                }
            }
        }
    }
    for &s in &v.instructions {
        push_single(out, buf, s, SpanKind::System, false, false);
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
    let from = out.streams.len();
    for &s in &v.about {
        push_single(out, buf, s, SpanKind::User, true, false);
    }
    mark_meta(out, from);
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

/// Families of one choice's text. In a stream each is joined on its own: `key(family, choice, sub-index)`.
const K_CONTENT: u32 = 0;
const K_REFUSAL: u32 = 1;
/// `reasoning_content`, and Mistral's `thinking` parts.
const K_REASONING: u32 = 2;
const K_TOOL: u32 = 3;
const K_FUNCTION: u32 = 4;
const K_AUDIO: u32 = 5;
/// `reasoning`: apart from `reasoning_content`, so a server that sends both doesn't interleave two copies.
const K_REASONING_ALIAS: u32 = 6;
/// `reasoning_details[].text` and `.summary`, by detail index.
const K_DETAIL_TEXT: u32 = 7;
const K_DETAIL_SUMMARY: u32 = 8;

fn family_kind(family: u32) -> SpanKind {
    match family {
        K_CONTENT | K_REFUSAL => SpanKind::Assistant,
        K_REASONING | K_REASONING_ALIAS | K_DETAIL_TEXT | K_DETAIL_SUMMARY => SpanKind::Reasoning,
        K_AUDIO => SpanKind::Transcript,
        _ => SpanKind::ToolCall,
    }
}

/// What a string inside a response's `message` or a stream's `delta` is, `content` text apart.
#[derive(Clone, Copy)]
enum ChoiceField {
    /// Text of a family.
    Text(u32),
    /// Text of a family in `reasoning_details[at]`.
    Detail(u32, u32),
    /// `reasoning_details[at].signature`.
    DetailSignature(u32),
    /// A citation's title, URL or excerpt.
    Annotation,
    /// The `type` of a `content` part.
    PartType,
    /// Audio or an image, inline or by URL: it can't be screened.
    Opaque,
}

fn choice_field(rest: &[PathSeg<'_>]) -> Option<ChoiceField> {
    use PathSeg::{Index, Key};
    Some(match rest {
        [Key(b"audio"), Key(b"data")] | [Key(b"images"), Index(_)] => ChoiceField::Opaque,
        [Key(b"content"), Index(_), Key(b"type")] => ChoiceField::PartType,
        [Key(b"refusal")] => ChoiceField::Text(K_REFUSAL),
        [Key(b"audio"), Key(b"transcript")] => ChoiceField::Text(K_AUDIO),
        [Key(b"reasoning_content")] | [Key(b"content"), _, Key(b"thinking"), _, Key(b"text")] => {
            ChoiceField::Text(K_REASONING)
        }
        [Key(b"reasoning")] => ChoiceField::Text(K_REASONING_ALIAS),
        [Key(b"reasoning_details"), Index(d), Key(b"text")] => {
            ChoiceField::Detail(K_DETAIL_TEXT, *d)
        }
        [Key(b"reasoning_details"), Index(d), Key(b"summary")] => {
            ChoiceField::Detail(K_DETAIL_SUMMARY, *d)
        }
        [Key(b"reasoning_details"), Index(d), Key(b"signature")] => {
            ChoiceField::DetailSignature(*d)
        }
        [Key(b"tool_calls"), _, Key(b"function"), Key(b"arguments")]
        | [Key(b"tool_calls"), _, Key(b"custom"), Key(b"input")] => ChoiceField::Text(K_TOOL),
        [Key(b"function_call"), Key(b"arguments")] => ChoiceField::Text(K_FUNCTION),
        [Key(b"annotations"), Index(_), Key(b"url" | b"title" | b"content" | b"text" | b"filename")]
        | [Key(b"annotations"), Index(_), Key(_), Key(b"url" | b"title" | b"content" | b"text" | b"filename")] => {
            ChoiceField::Annotation
        }
        _ => return None,
    })
}

/// Whether the response `content` part whose complete `type` is `s` can't be screened, and the previous window
/// didn't count it. (Mistral's `reference` parts hold only citation numbers.)
fn is_new_opaque_part(buf: &[u8], s: JStr, prefix_len: usize) -> bool {
    s.complete
        && s.raw_end >= prefix_len
        && !matches!(
            &value(buf, s)[..],
            b"text" | b"refusal" | b"thinking" | b"reference"
        )
}

/// Whether `p` names an entry of a message's `images[]` (OpenRouter's generated images).
fn is_image_entry(p: &[PathSeg<'_>]) -> bool {
    path_is(p, &["choices", "*", "message", "images", "*"])
        || path_is(p, &["choices", "*", "delta", "images", "*"])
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

/// Screen a transcription's `words[]`, which repeat its text one string per word, joined by spaces. The recogniser
/// may split a value in ways the join doesn't restore, so a value found in `text` can go unfound here: the copy is
/// also marked unmaskable.
fn push_words(out: &mut Parsed, buf: &[u8], words: &[JStr]) {
    if words.is_empty() {
        return;
    }
    out.unmaskable_copy = true;
    let mut st = Stream::new(SpanKind::Transcript, true, false);
    for &s in words {
        let spaced = buf[s.raw_start..s.raw_end].first() == Some(&b' ')
            || st.text.last().is_none_or(|&c| c == b' ');
        if !spaced {
            // No segment covers the space, so an edit never touches the wire between two words.
            st.text.push(b' ');
        }
        super::push_snapshot_text(&mut st, buf, s);
    }
    out.streams.push(st);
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
    /// `choices[c].message.reasoning_details[d]` text.
    Detail(u32, u32, JStr),
    /// Text about the reply: a citation, an error, an image's `revised_prompt`.
    Meta(JStr),
    /// Read-only logprob token string (`choices[].logprobs...token`) for tap scanning.
    LogprobToken(JStr),
}

struct Resp<'b> {
    buf: &'b [u8],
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
    /// `(choice, detail)` of each `reasoning_details` entry with a `signature`.
    signed_details: HashSet<(u32, u32)>,
    /// A transcription's `words[].word`, top level or inside a segment.
    words: Vec<JStr>,
    prefix_len: usize,
    /// Audio (`message.audio.data`) and images: they can't be screened.
    opaque: u32,
    /// Non-empty `choices[].logprobs.(content|refusal)` entry seen on this response.
    has_logprobs: bool,
    /// A top-level key this adapter reads was seen.
    known: bool,
    /// A key this adapter reads was seen in another case.
    bad_key: bool,
}

impl Resp<'_> {
    fn note_key(&mut self, p: &[PathSeg<'_>]) {
        self.known |= is_top_key(p, RESP_KEYS);
        self.bad_key |= is_case_variant(p, response_keys);
    }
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

impl<'a> Visitor<'a> for Resp<'_> {
    fn enter_at(&mut self, p: &[PathSeg<'a>], is_obj: bool, offset: usize) {
        self.note_key(p);
        self.clear_empty_content(p);
        if is_obj
            && (path_is(p, &["choices", "*", "logprobs", "content", "*"])
                || path_is(p, &["choices", "*", "logprobs", "refusal", "*"]))
        {
            self.has_logprobs = true;
        }
        if is_image_entry(p) {
            self.opaque += u32::from(offset >= self.prefix_len);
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

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if raw != b"null" {
            self.note_key(p);
        }
        self.clear_empty_content(p);
        self.note_content(p);
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.note_key(p);
        self.clear_empty_content(p);
        if is_logprob_token(p) {
            self.found.push(RespItem::LogprobToken(s));
            return;
        }
        if path_is(p, &["choices", "*", "text"]) {
            self.found.push(RespItem::LegacyText(s));
            return;
        }
        if path_is(p, &["text"]) || path_is(p, &["segments", "*", "text"]) {
            // Audio transcription or translation (`response_format: json` and `verbose_json`).
            self.found.push(RespItem::Other(SpanKind::Transcript, s));
            return;
        }
        if path_is(p, &["words", "*", "word"])
            || path_is(p, &["segments", "*", "words", "*", "word"])
        {
            self.words.push(s);
            return;
        }
        if is_error_text(p) || path_is(p, &["data", "*", "revised_prompt"]) {
            self.found.push(RespItem::Meta(s));
            return;
        }
        if path_is(p, &["data", "*", "b64_json"]) || path_is(p, &["data", "*", "url"]) {
            // A generated image, inline or by URL.
            self.opaque += u32::from(s.raw_start > self.prefix_len);
            return;
        }
        let [PathSeg::Key(b"choices"), PathSeg::Index(c), PathSeg::Key(b"message"), rest @ ..] = p
        else {
            return;
        };
        let c = *c;
        match rest {
            [PathSeg::Key(b"content")] => {
                if let Some(c) = self.note_content(p) {
                    self.found.push(RespItem::ChoiceContent(c, s));
                }
            }
            // OpenAI-compatible servers (Mistral) may send `content` as a list of parts, as requests do.
            // Assemble parts only within a single `content` array and reject duplicate `text` keys.
            [PathSeg::Key(b"content"), PathSeg::Index(part)]
            | [PathSeg::Key(b"content"), PathSeg::Index(part), PathSeg::Key(b"text")] => {
                if self.in_content_arr == Some(c) {
                    if !self.seen_part_text.insert((c, *part)) {
                        self.duplicate_content = true;
                    } else {
                        self.found.push(RespItem::ChoiceContent(c, s));
                    }
                }
            }
            _ => match choice_field(rest) {
                Some(ChoiceField::Text(family)) => {
                    self.found.push(RespItem::Other(family_kind(family), s))
                }
                Some(ChoiceField::Detail(_, d)) => self.found.push(RespItem::Detail(c, d, s)),
                Some(ChoiceField::DetailSignature(d)) => {
                    if s.raw_end > s.raw_start {
                        self.signed_details.insert((c, d));
                    }
                }
                Some(ChoiceField::Annotation) => self.found.push(RespItem::Meta(s)),
                Some(ChoiceField::PartType) => {
                    self.opaque += u32::from(is_new_opaque_part(self.buf, s, self.prefix_len))
                }
                Some(ChoiceField::Opaque) => {
                    self.opaque += u32::from(s.raw_start > self.prefix_len)
                }
                None => {}
            },
        }
    }
}

fn parse_response(buf: &[u8], prefix_len: usize, out: &mut Parsed) -> Result<(), ParseError> {
    let mut v = Resp {
        buf,
        found: Vec::new(),
        empty_content_arr: None,
        seen_content: HashSet::new(),
        in_content_arr: None,
        seen_part_text: HashSet::new(),
        duplicate_content: false,
        signed_details: HashSet::new(),
        words: Vec::new(),
        prefix_len,
        opaque: 0,
        has_logprobs: false,
        known: false,
        bad_key: false,
    };
    if walk_one(buf, 0, &mut v).map_err(|_| ParseError::Malformed("openai_chat response"))? {
        out.truncated = true;
    } else if !v.known {
        return Err(ParseError::Malformed("openai_chat: unknown response"));
    }
    if v.duplicate_content {
        return Err(ParseError::Malformed("openai_chat duplicate content"));
    }
    if v.bad_key {
        return Err(ParseError::Malformed("openai_chat: key in another case"));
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
            RespItem::Detail(c, d, s) => {
                let signed = v.signed_details.contains(&(c, d));
                push_single(out, buf, s, SpanKind::Reasoning, true, signed);
            }
            RespItem::Meta(s) => push_meta(out, buf, s, SpanKind::Assistant),
            RespItem::LogprobToken(s) => push_logprob_token(out, buf, s),
        }
    }
    push_words(out, buf, &v.words);
    out.has_logprobs |= v.has_logprobs;
    out.opaque_parts += v.opaque;
    Ok(())
}

/// Push a string that is not (or not known to be) the reply itself.
fn push_meta(out: &mut Parsed, buf: &[u8], s: JStr, kind: SpanKind) {
    let from = out.streams.len();
    push_single(out, buf, s, kind, true, false);
    mark_meta(out, from);
}

const SMALL_SET: usize = 64;

/// The `content` member of a choice's `delta` or `message` in one event. A client keeps one copy of a repeated
/// member, so joining them would screen text nobody reads.
#[derive(Default)]
struct ContentMember {
    /// The member was seen.
    seen: bool,
    /// The walk is inside its single array.
    in_arr: bool,
    /// Parts that already carried a `text`.
    parts: HashSet<u32>,
}

impl ContentMember {
    fn reset(&mut self) {
        self.seen = false;
        self.in_arr = false;
        if self.parts.capacity() > SMALL_SET {
            self.parts = HashSet::new();
        } else {
            self.parts.clear();
        }
    }

    /// Note the member; whether it repeats an earlier one.
    fn repeats(&mut self) -> bool {
        std::mem::replace(&mut self.seen, true)
    }
}

/// What the stream's events share.
#[derive(Default)]
struct StreamState {
    joiner: Joiner,
    /// Streams opened under a sub-index (tool calls, reasoning details), by choice, closed when their choice
    /// finishes. A map, not a list: the number of distinct indexes is the wire's to choose.
    subs: HashMap<u32, HashSet<u128>>,
    /// Joined streams of the reasoning details that carried a `signature`, which may follow the text.
    signed: Vec<u128>,
    /// The content streams of each choice's last whole `message`.
    messages: HashMap<u32, Vec<usize>>,
}

/// One SSE event. A choice's strings are keyed when its object closes (or the event ends), so a `choices[].index`
/// or `tool_calls[].index` member that follows `delta` still applies (JSON member order is not significant).
struct Ev<'j> {
    state: &'j mut StreamState,
    out: &'j mut Parsed,
    buf: &'j [u8],
    prefix_len: usize,
    choice: u32,
    tool: u32,
    detail: u32,
    /// Wire offset of the first byte of the current choice's `finish_reason`.
    finish_at: Option<usize>,
    /// Wire offset of the delimiter that made the current choice's `index` readable.
    index_at: Option<usize>,
    /// An `index` that is not a whole `u32` (or `null`): keying it as 0 would join it with the real choice or
    /// tool call 0, so the event fails instead.
    bad_index: bool,
    /// The current choice's `delta.content`.
    delta_content: ContentMember,
    /// The current choice's `message.content`.
    message_content: ContentMember,
    /// Whether this SSE event already carried a `choices` array.
    seen_choices: bool,
    /// Whether the current choice already carried a legacy `text` member.
    seen_text: bool,
    /// The event repeated `choices`, or a choice its `content`, part `text` or legacy `text`: a client keeps
    /// one copy, so joining them would screen text nobody reads.
    duplicate_content: bool,
    /// Single-slot delta families already seen in the current choice (bitmask by family id).
    seen_delta_families: u32,
    /// Reasoning detail families already seen in the current `reasoning_details[]` entry.
    seen_detail_families: u32,
    /// The current choice's strings: `(family, sub-index, string)`.
    pending: Vec<(u32, u32, JStr)>,
    /// The current tool call's argument strings.
    tool_pending: Vec<JStr>,
    /// The current reasoning detail's strings, by family.
    detail_pending: Vec<(u32, JStr)>,
    /// The current reasoning detail carried a `signature`.
    detail_signed: bool,
    /// The first stream pushed since the current reasoning detail opened.
    detail_from: usize,
    /// The current choice's signed reasoning details.
    signed_details: Vec<u32>,
    /// The current choice's `message.content` streams.
    message_streams: Vec<usize>,
    /// Logprob token strings on this choice (read-only tap spans).
    logprob_tokens: Vec<JStr>,
    /// A top-level key this adapter reads was seen in this event.
    known: bool,
    /// A key this adapter reads was seen in another case.
    bad_key: bool,
}

impl<'j> Ev<'j> {
    fn new(
        state: &'j mut StreamState,
        out: &'j mut Parsed,
        buf: &'j [u8],
        prefix_len: usize,
    ) -> Ev<'j> {
        Ev {
            state,
            out,
            buf,
            prefix_len,
            choice: 0,
            tool: 0,
            detail: 0,
            finish_at: None,
            index_at: None,
            bad_index: false,
            delta_content: ContentMember::default(),
            message_content: ContentMember::default(),
            seen_choices: false,
            seen_text: false,
            duplicate_content: false,
            seen_delta_families: 0,
            seen_detail_families: 0,
            pending: Vec::new(),
            tool_pending: Vec::new(),
            detail_pending: Vec::new(),
            detail_signed: false,
            detail_from: 0,
            signed_details: Vec::new(),
            message_streams: Vec::new(),
            logprob_tokens: Vec::new(),
            known: false,
            bad_key: false,
        }
    }

    fn note_key(&mut self, p: &[PathSeg<'_>]) {
        self.known |= is_top_key(p, EVENT_KEYS);
        self.bad_key |= is_case_variant(p, response_keys);
    }

    /// The `content` member `p` is, or is inside.
    fn content_member(&mut self, p: &[PathSeg<'_>]) -> Option<&mut ContentMember> {
        use PathSeg::Key;
        match p {
            [Key(b"choices"), _, Key(b"delta"), Key(b"content"), ..] => {
                Some(&mut self.delta_content)
            }
            [Key(b"choices"), _, Key(b"message"), Key(b"content"), ..] => {
                Some(&mut self.message_content)
            }
            _ => None,
        }
    }

    /// Note a `content` member when `p` names one, `is_arr` when it is a list of parts.
    fn note_content(&mut self, p: &[PathSeg<'_>], is_arr: bool) {
        if p.len() != 4 {
            return;
        }
        if let Some(member) = self.content_member(p) {
            let repeats = member.repeats();
            member.in_arr |= is_arr && !repeats;
            self.duplicate_content |= repeats;
        }
    }

    /// One `content` string: `delta` text joins, and a whole `message` is a snapshot. A snapshot is a copy of the
    /// joined text until the stream ends without any (see [`settle_messages`]).
    fn content(&mut self, whole: bool, s: JStr) {
        if !whole {
            self.pending.push((K_CONTENT, 0, s));
            return;
        }
        let at = self.out.streams.len();
        push_meta(self.out, self.buf, s, SpanKind::Assistant);
        if self.out.streams.len() > at {
            self.message_streams.push(at);
        }
    }

    fn flush_tool(&mut self) {
        let t = self.tool;
        for s in self.tool_pending.drain(..) {
            self.pending.push((K_TOOL, t, s));
        }
    }

    fn flush_detail(&mut self) {
        let d = self.detail;
        for (family, s) in self.detail_pending.drain(..) {
            self.pending.push((family, d, s));
        }
        if std::mem::take(&mut self.detail_signed) {
            self.signed_details.push(d);
        }
    }

    /// Key the current choice's strings. `end` is where its object closed, when it did.
    fn flush_choice(&mut self, end: Option<usize>) {
        self.flush_tool();
        self.flush_detail();
        // A truncated choice whose `index` has not arrived yet may belong to any choice (n > 1);
        // isolate its strings as standalone open streams rather than merging them into choice 0.
        if end.is_none() && self.index_at.is_none() {
            for (family, _, s) in self.pending.drain(..) {
                let mut st = Stream::new(family_kind(family), true, false);
                super::push_json(&mut st, self.buf, s);
                st.set_open(true, s.raw_start);
                self.out.streams.push(st);
            }
            self.signed_details.clear();
            for s in self.logprob_tokens.drain(..) {
                push_logprob_token(self.out, self.buf, s);
            }
            return;
        }
        let c = self.choice;
        for (family, sub, s) in self.pending.drain(..) {
            let k = key(family, c, sub);
            if matches!(family, K_TOOL | K_DETAIL_TEXT | K_DETAIL_SUMMARY) {
                self.state.subs.entry(c).or_default().insert(k);
            }
            self.state
                .joiner
                .push(self.out, self.buf, k, family_kind(family), false, s);
        }
        for d in self.signed_details.drain(..) {
            self.state
                .signed
                .extend([key(K_DETAIL_TEXT, c, d), key(K_DETAIL_SUMMARY, c, d)]);
        }
        if !self.message_streams.is_empty() {
            let streams = std::mem::take(&mut self.message_streams);
            self.state.messages.insert(c, streams);
        }
        for s in self.logprob_tokens.drain(..) {
            push_logprob_token(self.out, self.buf, s);
        }
        // Close at the byte that settles which choice finished: the later of its reason and its index, or the
        // closing brace when it has no index. A tap that deferred a finding counts it in the window with that byte,
        // so a choice cut off before it stays open.
        let settled_at = self
            .finish_at
            .zip(self.index_at.or(end))
            .map(|(finish, index)| finish.max(index));
        let Some(at) = settled_at else { return };
        self.finish_at = None;
        self.state.joiner.close_families(
            self.out,
            &[
                K_CONTENT,
                K_REFUSAL,
                K_REASONING,
                K_REASONING_ALIAS,
                K_FUNCTION,
                K_AUDIO,
            ],
            c,
            0,
            at,
        );
        for k in self.state.subs.remove(&c).unwrap_or_default() {
            self.state.joiner.close(self.out, k, at);
        }
    }
}

impl<'a> Visitor<'a> for Ev<'_> {
    fn enter_at(&mut self, p: &[PathSeg<'a>], is_obj: bool, offset: usize) {
        self.note_key(p);
        if is_obj
            && (path_is(p, &["choices", "*", "logprobs", "content", "*"])
                || path_is(p, &["choices", "*", "logprobs", "refusal", "*"]))
        {
            self.out.has_logprobs = true;
        }
        if is_image_entry(p) {
            self.out.opaque_parts += u32::from(offset >= self.prefix_len);
        }
        if !is_obj && path_is(p, &["choices"]) {
            self.duplicate_content |= std::mem::replace(&mut self.seen_choices, true);
        }
        if is_obj && path_is(p, &["choices", "*"]) {
            self.choice = index_at(p, 1).unwrap_or(0);
            self.tool = 0;
            self.finish_at = None;
            self.index_at = None;
            self.seen_text = false;
            self.seen_delta_families = 0;
            self.delta_content.reset();
            self.message_content.reset();
        }
        if is_obj && path_is(p, &["choices", "*", "delta", "tool_calls", "*"]) {
            self.tool = index_at(p, 4).unwrap_or(0);
        }
        if is_obj && is_reasoning_detail(p) {
            self.detail = index_at(p, 4).unwrap_or(0);
            self.detail_from = self.out.streams.len();
            self.seen_detail_families = 0;
        }
        self.note_content(p, !is_obj);
    }

    fn leave_at(&mut self, p: &[PathSeg<'a>], is_obj: bool, offset: usize) {
        if !is_obj {
            if p.len() == 4 {
                if let Some(member) = self.content_member(p) {
                    member.in_arr = false;
                }
            }
        } else if path_is(p, &["choices", "*", "delta", "tool_calls", "*"]) {
            self.flush_tool();
        } else if is_reasoning_detail(p) {
            if self.detail_signed {
                // A whole `message`'s details are pushed as they are read.
                for st in &mut self.out.streams[self.detail_from..] {
                    st.signed = true;
                }
            }
            self.flush_detail();
        } else if path_is(p, &["choices", "*"]) {
            self.flush_choice(Some(offset));
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if raw != b"null" {
            self.note_key(p);
        }
        self.note_content(p, false);
        if path_is(p, &["choices", "*", "index"]) {
            if set_index(raw, &mut self.choice, &mut self.bad_index) {
                self.index_at = Some(super::buf_end_offset(self.buf, raw));
            }
        } else if path_is(p, &["choices", "*", "delta", "tool_calls", "*", "index"]) {
            set_index(raw, &mut self.tool, &mut self.bad_index);
        } else if path_is(
            p,
            &["choices", "*", "delta", "reasoning_details", "*", "index"],
        ) {
            set_index(raw, &mut self.detail, &mut self.bad_index);
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.note_key(p);
        if is_logprob_token(p) {
            self.logprob_tokens.push(s);
            return;
        }
        if is_error_text(p) {
            push_meta(self.out, self.buf, s, SpanKind::Assistant);
            return;
        }
        if path_is(p, &["choices", "*", "finish_reason"]) {
            // Some servers send `""` on every chunk of a choice that is still going.
            self.finish_at = (s.raw_end > s.raw_start).then_some(s.raw_start);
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
        let [PathSeg::Key(b"choices"), _, PathSeg::Key(member), rest @ ..] = p else {
            return;
        };
        let whole = match *member {
            b"delta" => false,
            b"message" => true,
            _ => return,
        };
        match rest {
            [PathSeg::Key(b"content")] => {
                self.note_content(p, false);
                self.content(whole, s);
            }
            // `content` may be a list of parts on OpenAI-compatible servers (Mistral), as in a whole response.
            [PathSeg::Key(b"content"), PathSeg::Index(part)]
            | [PathSeg::Key(b"content"), PathSeg::Index(part), PathSeg::Key(b"text")] => {
                let Some(member) = self.content_member(p).filter(|m| m.in_arr) else {
                    return;
                };
                let repeats = !member.parts.insert(*part);
                self.duplicate_content |= repeats;
                self.content(whole, s);
            }
            _ => match choice_field(rest) {
                Some(ChoiceField::Text(family)) if whole => {
                    push_meta(self.out, self.buf, s, family_kind(family))
                }
                Some(ChoiceField::Detail(..)) if whole => {
                    push_meta(self.out, self.buf, s, SpanKind::Reasoning)
                }
                Some(ChoiceField::Text(K_TOOL)) => {
                    self.duplicate_content |= !self.tool_pending.is_empty();
                    self.tool_pending.push(s);
                }
                Some(ChoiceField::Text(family)) => {
                    let bit = 1u32 << family;
                    self.duplicate_content |= (self.seen_delta_families & bit) != 0;
                    self.seen_delta_families |= bit;
                    self.pending.push((family, 0, s));
                }
                Some(ChoiceField::Detail(family, _)) => {
                    let bit = 1u32 << family;
                    self.duplicate_content |= (self.seen_detail_families & bit) != 0;
                    self.seen_detail_families |= bit;
                    self.detail_pending.push((family, s));
                }
                Some(ChoiceField::DetailSignature(_)) => {
                    self.detail_signed |= s.raw_end > s.raw_start
                }
                Some(ChoiceField::Annotation) => {
                    push_meta(self.out, self.buf, s, SpanKind::Assistant)
                }
                Some(ChoiceField::PartType) => {
                    self.out.opaque_parts +=
                        u32::from(is_new_opaque_part(self.buf, s, self.prefix_len))
                }
                Some(ChoiceField::Opaque) => {
                    self.out.opaque_parts += u32::from(s.raw_start > self.prefix_len)
                }
                None => {}
            },
        }
    }
}

/// Whether `p` names an entry of a stream choice's `reasoning_details[]`.
fn is_reasoning_detail(p: &[PathSeg<'_>]) -> bool {
    path_is(p, &["choices", "*", "delta", "reasoning_details", "*"])
        || path_is(p, &["choices", "*", "message", "reasoning_details", "*"])
}

/// A choice that streamed no `delta` text has its last whole `message` as its reply.
fn settle_messages(out: &mut Parsed, state: &StreamState) {
    for (&c, streams) in &state.messages {
        if let Some(&i) = state.joiner.by_key.get(&key(K_CONTENT, c, 0)) {
            if !out.streams[i].text.is_empty() {
                continue;
            }
            // An empty delta is a placeholder.
            out.streams[i].meta = true;
        }
        for &i in streams {
            out.streams[i].meta = false;
            out.streams[i].msg = Some(c);
        }
    }
}

fn parse_stream(buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
    let mut state = StreamState::default();
    let mut saw_event = false;
    for ev in sse_events(buf, 0) {
        saw_event = true;
        if ev.is_done_or_prefix(buf, cx.is_final) {
            continue;
        }
        let mut v = Ev::new(&mut state, &mut *out, buf, cx.prefix_len);
        // Walk within the full buffer so offsets are absolute. An event that is not JSON (or carries several
        // `data:` lines, or a second document after the first) can't be screened: fail rather than pass it.
        let Ok(truncated) = walk_sse_event_raw(buf, &ev, &mut v) else {
            return Err(ParseError::Malformed("openai_chat stream event"));
        };
        // A complete event with none of the keys a chunk carries is a shape this adapter doesn't read: fail it
        // rather than pass its text unscreened.
        if v.bad_index || v.bad_key || v.duplicate_content || (!truncated && !v.known) {
            return Err(ParseError::Malformed("openai_chat stream event"));
        }
        if truncated {
            v.out.truncated = true;
        }
        // A truncated event never closed its choice.
        v.flush_choice(None);
    }
    ensure_sse_events(
        buf,
        cx.is_final,
        saw_event,
        "openai_chat sse: non-empty body produced no events",
    )?;
    for k in &state.signed {
        if let Some(&i) = state.joiner.by_key.get(k) {
            out.streams[i].signed = true;
        }
    }
    settle_messages(out, &state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::anthropic::{test_gate, test_span};
    use super::*;
    use crate::{Decision, FailReason, RejectReason};

    const JSON: &str = "application/json";
    const SSE: &str = "text/event-stream";
    const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"action": "block"}}}"#;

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
                r#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {}}}"#,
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
