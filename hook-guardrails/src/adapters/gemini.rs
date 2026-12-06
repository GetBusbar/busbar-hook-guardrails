// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Gemini generateContent / streamGenerateContent (JSON and SSE; also JSON-array streams). Vertex AI uses the
//! same bodies.
//!
//! Request: `contents[].parts[]` (role `user` / `model`; "new" is after the last answered turn: `model` contents
//! that end the request are a prefill, and leave the user turn before them new), `systemInstruction` (history,
//! GUARDRAILS §11a O12), `tools[].functionDeclarations[].description` and every `description` inside its
//! `parameters` / `parametersJsonSchema` (`tool_description`), and `generationConfig.responseLogprobs`
//! / `logprobs` (wants logprobs). Response: `candidates[].content.parts[]`, and as metadata the reply's sources
//! (grounding snippets, titles, URLs and rendered HTML, citation titles and URLs) and `error.message`. Streams:
//! `alt=sse` events and the JSON-array stream (`[{...},{...}`), each element a `GenerateContentResponse`; text
//! is joined per candidate index and stays open until `finishReason`. A candidate cut off by the end of the window before its `index`, in a stream of several, is its own stream until the next
//! window shows the index.
//! embedContent `content.parts[]` / batchEmbedContents `requests[].content.parts[]` and their `title` are new
//! `user` text. A complete body, stream event or array element with none of the top-level keys read here fails
//! (it would otherwise pass with nothing screened), and so does one with a field read here spelled in another
//! letter case (a receiver that ignores case would read it).
//!
//! Part fields: `text` (by role; `thought: true` → `reasoning`), `functionCall.args` strings → `tool_call`,
//! streamed arguments (Vertex AI `streamFunctionCallArguments`: `functionCall.partialArgs[].stringValue`) →
//! `tool_call`, joined per candidate and `jsonPath` across the chunks of one call (up to a `functionCall` without
//! `willContinue: true`, the next call's `name` or the `finishReason`),
//! `functionResponse.response` strings → `tool_result`, server-side `toolCall.args` strings → `tool_call` and
//! `toolResponse.response` strings → `tool_result`, `executableCode.code` → `tool_call`,
//! `codeExecutionResult.output` → `tool_result`, base64 `inlineData` with a `text/*` `mimeType` (any
//! case) → decoded; other `inlineData` and `fileData` → opaque. Keys are matched in camelCase or snake_case
//! (the REST API takes both). Long numbers in arguments and responses are read like their strings. `contents`,
//! `requests` and `parts` may each be a single object instead of an array (the API takes one where the schema
//! repeats a field).
//!
//! `thought` and `thoughtSignature` are honoured on model-role contents and candidates only: on a caller's
//! user, function or system part they are ignored, so the part is screened as that turn's text.
//!
//! Signed scope (GUARDRAILS §2, §11a O21): thought parts; any part carrying `thoughtSignature` (on a
//! `functionCall` part this covers its arguments); and, conservatively, all model text of a turn (content or
//! candidate) that has a thought part or a signature on a non-call part, because in streams the signature can
//! arrive on a later, empty part. In a continued stream window (`Cx::continued`: the unit's start is not in the
//! buffer) the thought part may lie before `PRIOR_TAIL`, so text is signed unless a whole `usageMetadata` in
//! the window shows no thinking (`thoughtsTokenCount` absent or 0). The same evidence settles a stream part cut off
//! by the end of the window: its `thought` / `thoughtSignature` may follow the text it qualifies, so unless the window
//! shows no thinking, it signs its candidate's model text and its own tool calls.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use super::{
    anthropic::{last_answered, note_roleless, number_token, push_meta, push_value},
    ensure_sse_events, index_num, is_text_media, last_at, push_base64_single, push_json,
    push_single, role_of, sse_events, tag_msg, value, walk_one, walk_sse_event_raw, Adapter, Cx,
    ParseError, Parsed,
};
use crate::json::{self, index_at, skip_ws, End, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::{Stream, SYSTEM_MSG};

/// The adapter.
pub struct Gemini;

/// The instance.
pub static ADAPTER: Gemini = Gemini;

work_counter!();

impl Adapter for Gemini {
    fn name(&self) -> &'static str {
        "gemini"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        match cx.direction {
            Direction::Send => parse_request(buf, cx.prefix_len, out),
            Direction::Output if cx.is_sse(buf) => parse_sse(buf, cx, out),
            Direction::Output => {
                let i = skip_ws(buf, 0);
                match buf.get(i) {
                    Some(&b'[') => parse_array(buf, i + 1, false, cx, out),
                    // A JSON-array stream resynced at an element boundary (GUARDRAILS §11a O22).
                    Some(&b',') if cx.continued => parse_array(buf, i, true, cx, out),
                    _ => parse_response(buf, cx.prefix_len, out),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Path matching (camelCase or snake_case keys).

/// Whether a raw key equals a camelCase name, also accepting its snake_case spelling.
fn key_eq(raw: &[u8], camel: &[u8]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    while i < raw.len() && j < camel.len() {
        if raw[i] == b'_'
            && i + 1 < raw.len()
            && raw[i + 1].is_ascii_lowercase()
            && camel[j] == raw[i + 1].to_ascii_uppercase()
        {
            i += 2;
            j += 1;
            continue;
        }
        if raw[i] != camel[j] {
            return false;
        }
        i += 1;
        j += 1;
    }
    i == raw.len() && j == camel.len()
}

fn seg_is(s: &PathSeg<'_>, pat: &str) -> bool {
    pat == "*"
        || match s {
            PathSeg::Key(k) => key_eq(k, pat.as_bytes()),
            PathSeg::Index(_) => false,
        }
}

/// `path_is` with snake_case tolerance.
fn at(p: &[PathSeg<'_>], pat: &[&str]) -> bool {
    p.len() == pat.len() && p.iter().zip(pat).all(|(s, q)| seg_is(s, q))
}

/// `path_starts` with snake_case tolerance.
fn starts(p: &[PathSeg<'_>], pat: &[&str]) -> bool {
    p.len() >= pat.len() && at(&p[..pat.len()], pat)
}

/// The objects this adapter reads, by the keys that lead to them (array positions left out: a repeated field may be
/// a single object), each with its fields.
type Shape = (&'static [&'static str], &'static [&'static str]);

/// The objects of a request outside its parts.
const REQ_SHAPES: &[Shape] = &[
    (
        &[],
        &[
            "contents",
            "systemInstruction",
            "content",
            "requests",
            "tools",
            "title",
            "generateContentRequest",
        ],
    ),
    (&["contents"], &["role", "parts"]),
    (&["systemInstruction"], &["parts", "text"]),
    (&["content"], &["parts"]),
    (&["requests"], &["content", "title"]),
    (&["requests", "content"], &["parts"]),
    (&["tools"], &["functionDeclarations"]),
    (
        &["tools", "functionDeclarations"],
        &["description", "parameters", "parametersJsonSchema"],
    ),
];

/// The objects of a response or chunk outside its parts.
const CHUNK_SHAPES: &[Shape] = &[
    (&[], &["candidates", "error"]),
    (
        &["candidates"],
        &["content", "index", "finishReason", "groundingMetadata"],
    ),
    (&["candidates", "content"], &["parts"]),
    (&["error"], &["message"]),
];

/// The objects of a part, below the part.
const PART_SHAPES: &[Shape] = &[
    (
        &[],
        &[
            "text",
            "thought",
            "thoughtSignature",
            "functionCall",
            "functionResponse",
            "toolCall",
            "toolResponse",
            "inlineData",
            "fileData",
            "executableCode",
            "codeExecutionResult",
        ],
    ),
    (&["functionCall"], &["args", "partialArgs"]),
    (
        &["functionCall", "partialArgs"],
        &["stringValue", "numberValue", "jsonPath"],
    ),
    (&["functionResponse"], &["response", "parts"]),
    (&["toolCall"], &["args"]),
    (&["toolResponse"], &["response"]),
    (&["inlineData"], &["data"]),
    (&["executableCode"], &["code"]),
    (&["codeExecutionResult"], &["output"]),
];

/// Whether `p` ends in a field of `shapes` in neither spelling [`key_eq`] takes, but the same name when letter case
/// is ignored: a receiver that ignores case would read the text this adapter misses.
fn hides_field(p: &[PathSeg<'_>], shapes: &[Shape]) -> bool {
    let Some((PathSeg::Key(k), parent)) = p.split_last() else {
        return false;
    };
    shapes.iter().any(|(object, fields)| {
        let mut keys = parent.iter().filter(|s| matches!(s, PathSeg::Key(_)));
        object
            .iter()
            .all(|q| keys.next().is_some_and(|s| seg_is(s, q)))
            && keys.next().is_none()
            && !fields.iter().any(|f| key_eq(k, f.as_bytes()))
            && fields.iter().any(|f| same_letters(k, f.as_bytes()))
    })
}

/// Whether a raw key is a camelCase name or its snake_case spelling when letter case is ignored.
fn same_letters(raw: &[u8], camel: &[u8]) -> bool {
    !raw.starts_with(b"_")
        && raw
            .iter()
            .filter(|c| **c != b'_')
            .map(u8::to_ascii_lowercase)
            .eq(camel.iter().map(u8::to_ascii_lowercase))
}

/// A string that names or quotes a source of a candidate's reply: grounding chunks (web pages, retrieved documents,
/// places), the text they support, the queries behind them, the search suggestions' HTML, citations and fetched
/// URLs. All of it reaches the caller beside the reply.
fn is_source_text(p: &[PathSeg<'_>]) -> bool {
    let [c, PathSeg::Index(_), rest @ ..] = p else {
        return false;
    };
    if !seg_is(c, "candidates") {
        return false;
    }
    let ends_in = |fields: &[&str]| {
        rest.last()
            .is_some_and(|s| fields.iter().any(|f| seg_is(s, f)))
    };
    (starts(rest, &["groundingMetadata", "groundingChunks"])
        && ends_in(&["uri", "title", "domain", "text"]))
        || at(
            rest,
            &[
                "groundingMetadata",
                "groundingSupports",
                "*",
                "segment",
                "text",
            ],
        )
        || at(
            rest,
            &["groundingMetadata", "searchEntryPoint", "renderedContent"],
        )
        || at(rest, &["groundingMetadata", "webSearchQueries", "*"])
        || (starts(rest, &["citationMetadata"]) && ends_in(&["uri", "title"]))
        || at(
            rest,
            &["urlContextMetadata", "urlMetadata", "*", "retrievedUrl"],
        )
}

/// The depth of the part object when `p[i]` is a `parts` key: past its index, or right after the key when
/// `parts` is a single object.
fn part_depth(p: &[PathSeg<'_>], i: usize) -> Option<usize> {
    if !p.get(i).is_some_and(|s| seg_is(s, "parts")) {
        return None;
    }
    match p.get(i + 1) {
        Some(PathSeg::Index(_)) => Some(i + 2),
        _ => Some(i + 1),
    }
}

/// The tail inside a tool's `functionDeclarations` entry, tolerating a single object in place of an array
/// for either `tools` or `functionDeclarations` (in camelCase or snake_case).
fn tool_decl_tail<'p, 'a>(p: &'p [PathSeg<'a>]) -> Option<&'p [PathSeg<'a>]> {
    if !p.first().is_some_and(|s| seg_is(s, "tools")) {
        return None;
    }
    let i = match p.get(1) {
        Some(PathSeg::Index(_)) => 2,
        _ => 1,
    };
    if !p.get(i).is_some_and(|s| seg_is(s, "functionDeclarations")) {
        return None;
    }
    let j = match p.get(i + 1) {
        Some(PathSeg::Index(_)) => i + 2,
        _ => i + 1,
    };
    Some(&p[j..])
}

/// A string in a streamed function-call argument fragment (`functionCall.partialArgs[i]`, or a single object
/// as fragment 0; Vertex AI `streamFunctionCallArguments`): the fragment's position and the string's key.
fn partial_arg<'a>(rest: &[PathSeg<'a>]) -> Option<(u32, &'a [u8])> {
    match rest {
        [f, a, PathSeg::Index(n), PathSeg::Key(k)]
            if seg_is(f, "functionCall") && seg_is(a, "partialArgs") =>
        {
            Some((*n, *k))
        }
        [f, a, PathSeg::Key(k)] if seg_is(f, "functionCall") && seg_is(a, "partialArgs") => {
            Some((0, *k))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------------------
// One walk over a request body or one response chunk.

/// Who a part belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// `systemInstruction.parts[]`.
    System,
    /// `contents[i].parts[]`.
    Msg(u32),
    /// `candidates[i].content.parts[]` (array position).
    Cand(u32),
    /// embedContent `content.parts[]` and batchEmbedContents `requests[].content.parts[]`: the caller's text.
    Embed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Text,
    Args,
    FnResponse,
    Code,
    CodeOutput,
    Data,
    /// A streamed function-call argument fragment's `stringValue` (`functionCall.partialArgs[i]`, by `i`).
    PartialArg(u32),
}

/// A part's strings, held until the part is complete (key order is free: `thought`, `thoughtSignature` and
/// `mimeType` can follow the text they qualify).
struct Part {
    owner: Owner,
    thought: bool,
    sig: bool,
    call: bool,
    /// Has a `functionCall`.
    fn_call: bool,
    /// Its `functionCall` has a `name`: in a stream, a new call starts here.
    named: bool,
    /// Its `functionCall` says `willContinue: true`: more of the call's arguments follow in later parts.
    continues: bool,
    file_start: Option<usize>,
    /// Cut off by the end of the buffer: `thought` / `thoughtSignature` may still follow.
    cut: bool,
    nested_opaque: u32,
    mime: Vec<u8>,
    texts: Vec<(Field, JStr)>,
    /// `functionCall.partialArgs[i].jsonPath` (decoded), by `i`.
    arg_paths: Vec<(u32, Vec<u8>)>,
    /// Nested `functionResponse.parts[]` `(mimeType, data)` pairs for decoding `text/*` parts.
    nested_mimes: Vec<(u32, Vec<u8>)>,
    nested_data: Vec<(u32, JStr)>,
}

impl Part {
    fn new(owner: Owner) -> Part {
        Part {
            owner,
            thought: false,
            sig: false,
            call: false,
            fn_call: false,
            named: false,
            continues: false,
            file_start: None,
            cut: false,
            nested_opaque: 0,
            mime: Vec::new(),
            texts: Vec::new(),
            arg_paths: Vec::new(),
            nested_mimes: Vec::new(),
            nested_data: Vec::new(),
        }
    }

    /// The `jsonPath` of streamed argument fragment `n` (empty when it has none; the last entry for `n` wins).
    /// `arg_paths` is pushed in document order, so for a well-formed part `n` is non-decreasing and a binary search
    /// finds it (a malformed part, such as a repeated `partialArgs` key, may get another path for `n` or none; never
    /// a panic).
    fn arg_path(&self, n: u32) -> &[u8] {
        last_at(&self.arg_paths, n).map_or(&[], |p| &p[..])
    }

    /// Whether this part signs its turn's model text.
    fn signs_text(&self) -> bool {
        self.thought || (self.sig && !self.call)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Request,
    Chunk,
}

/// Top-level request keys this adapter reads: generateContent / countTokens `contents` and
/// `systemInstruction`, Interactions `input`, embedContent `content`, batchEmbedContents `requests`.
const REQ_KEYS: &[&str] = &[
    "contents",
    "systemInstruction",
    "content",
    "requests",
    "input",
    "generateContentRequest",
];

/// Top-level keys of a response or stream chunk: generateContent `candidates`, `promptFeedback` and
/// `usageMetadata`, embedContent `embedding`, batchEmbedContents `embeddings`, countTokens `totalTokens`, and
/// an `error` body.
const CHUNK_KEYS: &[&str] = &[
    "candidates",
    "promptFeedback",
    "usageMetadata",
    "embedding",
    "embeddings",
    "totalTokens",
    "error",
];

/// Top-level keys a chunk may carry beside those, with nothing to screen in them. They show no more than that an
/// object can be a chunk.
const CHUNK_META_KEYS: &[&str] = &["modelVersion", "modelStatus", "responseId", "createTime"];

struct Walk<'b> {
    buf: &'b [u8],
    mode: Mode,
    /// Count each opaque value in the window containing its opening delimiter, even
    /// when the rest of the candidate arrives in a later window.
    prefix_len: usize,
    parts: Vec<Part>,
    cur: Option<Part>,
    // Request.
    roles: Vec<(u32, Cow<'b, [u8]>)>,
    system_plain: Vec<JStr>,
    /// embedContent / batchEmbedContents `title` and Interactions `input`: the caller's text.
    user_plain: Vec<JStr>,
    /// Request `labels` metadata strings.
    about: Vec<JStr>,
    tool_desc: Vec<JStr>,
    logprobs: bool,
    // Response chunk.
    cand_index: Vec<(u32, u32)>,
    /// A candidate `index` that is not a whole `u32` (or `null`): keyed by its array position it could join
    /// another candidate's stream, so a stream event with one fails instead.
    bad_index: bool,
    /// The array position of the candidate being read. After the walk, the one cut off by the end of the buffer.
    open_cand: Option<u32>,
    finished: Vec<u32>,
    /// Text beside the reply: its sources and an error message.
    extra: Vec<JStr>,
    /// A whole `usageMetadata` was seen (cut off, its `thoughtsTokenCount` may still follow).
    usage_seen: bool,
    thoughts: bool,
    has_logprobs: bool,
    /// A top-level key this adapter reads was seen.
    known: bool,
    /// A top-level key that no chunk carries was seen.
    foreign: bool,
    /// A field read here was spelled in another letter case (see [`hides_field`]).
    hidden: bool,
    /// A stream part repeated `text` or a `partialArgs[]` entry repeated `stringValue`.
    duplicate_text: bool,
}

impl<'b> Walk<'b> {
    fn new(buf: &'b [u8], mode: Mode, prefix_len: usize) -> Walk<'b> {
        Walk {
            buf,
            mode,
            prefix_len,
            parts: Vec::new(),
            cur: None,
            roles: Vec::new(),
            system_plain: Vec::new(),
            user_plain: Vec::new(),
            about: Vec::new(),
            tool_desc: Vec::new(),
            logprobs: false,
            cand_index: Vec::new(),
            bad_index: false,
            open_cand: None,
            finished: Vec::new(),
            extra: Vec::new(),
            usage_seen: false,
            thoughts: false,
            has_logprobs: false,
            known: false,
            foreign: false,
            hidden: false,
            duplicate_text: false,
        }
    }

    /// Unwrap a leading `generateContentRequest` envelope on `countTokens` requests.
    fn req_path<'s>(&self, p: &'s [PathSeg<'s>]) -> &'s [PathSeg<'s>] {
        if self.mode == Mode::Request
            && p.first()
                .is_some_and(|s| seg_is(s, "generateContentRequest"))
        {
            &p[1..]
        } else {
            p
        }
    }

    /// Note the key `p` ends in: a top-level one this adapter reads (camelCase or snake_case), one no chunk
    /// carries, or a misspelled field.
    fn note(&mut self, p: &[PathSeg<'_>]) {
        let shapes = match self.mode {
            Mode::Request => REQ_SHAPES,
            Mode::Chunk => CHUNK_SHAPES,
        };
        let eff = self.req_path(p);
        self.hidden |= hides_field(p, shapes)
            || (eff.len() < p.len() && hides_field(eff, shapes))
            || self
                .part_at(eff)
                .is_some_and(|(_, d)| hides_field(&eff[d..], PART_SHAPES));
        if let [PathSeg::Key(k)] = p {
            let is_in = |keys: &[&str]| keys.iter().any(|c| key_eq(k, c.as_bytes()));
            match self.mode {
                Mode::Request => self.known |= is_in(REQ_KEYS),
                Mode::Chunk if is_in(CHUNK_KEYS) => self.known = true,
                Mode::Chunk => self.foreign |= !is_in(CHUNK_META_KEYS),
            }
        }
    }

    /// The part a path is inside, and the depth of the part object. `contents`, `requests` and `parts` may each be
    /// a single object instead of an array (the REST API takes one where the schema repeats a field).
    fn part_at(&self, p: &[PathSeg<'_>]) -> Option<(Owner, usize)> {
        match self.mode {
            Mode::Request => {
                if p.first().is_some_and(|s| seg_is(s, "contents")) {
                    let (m, parts) = match p.get(1) {
                        Some(PathSeg::Index(m)) => (*m, 2),
                        _ => (0, 1),
                    };
                    Some((Owner::Msg(m), part_depth(p, parts)?))
                } else if p.first().is_some_and(|s| seg_is(s, "systemInstruction")) {
                    Some((Owner::System, part_depth(p, 1)?))
                } else if p.first().is_some_and(|s| seg_is(s, "content")) {
                    Some((Owner::Embed, part_depth(p, 1)?))
                } else if p.first().is_some_and(|s| seg_is(s, "requests")) {
                    let content = match p.get(1) {
                        Some(PathSeg::Index(_)) => 2,
                        _ => 1,
                    };
                    if !p.get(content).is_some_and(|s| seg_is(s, "content")) {
                        return None;
                    }
                    Some((Owner::Embed, part_depth(p, content + 1)?))
                } else {
                    None
                }
            }
            Mode::Chunk => {
                if starts(p, &["candidates", "*", "content"]) {
                    let c = index_at(p, 1)?;
                    Some((Owner::Cand(c), part_depth(p, 3)?))
                } else {
                    None
                }
            }
        }
    }

    /// Keep a part cut off by the end of the buffer.
    fn finish(&mut self) {
        if let Some(mut part) = self.cur.take() {
            part.cut = true;
            self.parts.push(part);
        }
    }

    /// The candidate index of array position `pos` (`cand_index` is in walk order, so sorted by position). A
    /// duplicate `index` key resolves to its last copy, as the receiver's JSON parser (Python, JavaScript, Go)
    /// reads it.
    fn cand_of(&self, pos: u32) -> u32 {
        last_at(&self.cand_index, pos).copied().unwrap_or(pos)
    }
}

impl<'a> Visitor<'a> for Walk<'a> {
    fn enter_at(&mut self, p: &[PathSeg<'a>], is_obj: bool, offset: usize) {
        self.note(p);
        let p = self.req_path(p);
        // A duplicate `contents` key: the receiver's JSON parser keeps the last one, so its roles are the ones
        // that count. (The earlier one's strings are still screened.)
        if self.mode == Mode::Request && at(p, &["contents"]) {
            self.roles.clear();
        }
        if !is_obj {
            return;
        }
        if let Some((owner, d)) = self.part_at(p) {
            if p.len() == d {
                self.cur = Some(Part::new(owner));
                return;
            }
            let Some(cur) = self.cur.as_mut() else { return };
            let rest = &p[d..];
            if at(rest, &["functionCall"]) {
                cur.call = true;
                cur.fn_call = true;
            } else if at(rest, &["toolCall"]) {
                cur.call = true;
            } else if at(rest, &["fileData"]) {
                cur.file_start.get_or_insert(offset);
            }
            return;
        }
        if self.mode == Mode::Chunk && at(p, &["candidates", "*"]) {
            self.open_cand = index_at(p, 1);
        }
        if self.mode == Mode::Chunk
            && (at(
                p,
                &["candidates", "*", "logprobsResult", "chosenCandidates", "*"],
            ) || at(
                p,
                &["candidates", "*", "logprobsResult", "topCandidates", "*"],
            ))
        {
            self.has_logprobs = true;
        }
        if self.mode == Mode::Chunk
            && (at(p, &["logprobsResult", "chosenCandidates", "*"])
                || at(p, &["logprobsResult", "topCandidates", "*"]))
        {
            self.has_logprobs = true;
        }
    }

    fn leave(&mut self, p: &[PathSeg<'a>], is_obj: bool) {
        if !is_obj {
            return;
        }
        let p = self.req_path(p);
        if let Some((_, d)) = self.part_at(p) {
            if p.len() == d {
                if let Some(part) = self.cur.take() {
                    self.parts.push(part);
                }
            }
            return;
        }
        match self.mode {
            Mode::Request => {
                if at(p, &["contents"]) {
                    // `contents` as a single object: content 0.
                    note_roleless(&mut self.roles, 0);
                } else if at(p, &["contents", "*"]) {
                    if let Some(i) = index_at(p, 1) {
                        note_roleless(&mut self.roles, i);
                    }
                }
            }
            Mode::Chunk => {
                if at(p, &["usageMetadata"]) {
                    self.usage_seen = true;
                } else if at(p, &["candidates", "*"]) {
                    self.open_cand = None;
                }
            }
        }
    }

    fn string(&mut self, p: &[PathSeg<'a>], s: JStr) {
        self.note(p);
        let p = self.req_path(p);
        if self.mode == Mode::Chunk && at(p, &["candidates", "*", "index"]) {
            // A string index is not a candidate index either.
            self.bad_index = true;
            return;
        }
        if let Some((_, d)) = self.part_at(p) {
            if p.len() <= d {
                return;
            }
            let buf = self.buf;
            let is_chunk = self.mode == Mode::Chunk;
            let Some(cur) = self.cur.as_mut() else { return };
            let rest = &p[d..];
            if at(rest, &["text"]) {
                if is_chunk && cur.texts.iter().any(|&(f, _)| f == Field::Text) {
                    self.duplicate_text = true;
                }
                cur.texts.push((Field::Text, s));
            } else if at(rest, &["thoughtSignature"]) {
                cur.sig = true;
            } else if at(rest, &["functionCall", "name"]) {
                cur.named = s.raw_end > s.raw_start;
            } else if let Some((n, k)) = partial_arg(rest) {
                // Streamed arguments: each fragment's string value, joined per `jsonPath` in a stream.
                if key_eq(k, b"stringValue") {
                    cur.call = true;
                    cur.texts.push((Field::PartialArg(n), s));
                } else if key_eq(k, b"jsonPath") {
                    cur.arg_paths.push((n, value(buf, s).into_owned()));
                }
            } else if starts(rest, &["functionCall", "args"]) || starts(rest, &["toolCall", "args"])
            {
                // `toolCall` / `toolResponse`: a server-side (built-in) tool's call and its result.
                cur.call = true;
                cur.texts.push((Field::Args, s));
            } else if starts(rest, &["functionResponse", "response"])
                || starts(rest, &["toolResponse", "response"])
            {
                cur.texts.push((Field::FnResponse, s));
            } else if starts(rest, &["functionResponse", "parts"]) {
                // Multimodal function responses: decode nested `text/*` data as ToolResult, count other media opaque.
                let nested_idx = match rest.get(2) {
                    Some(PathSeg::Index(idx)) => *idx,
                    _ => 0,
                };
                if matches!(rest.last(), Some(PathSeg::Key(k)) if key_eq(k, b"mimeType")) {
                    cur.nested_mimes
                        .push((nested_idx, value(buf, s).into_owned()));
                } else if matches!(rest.last(), Some(PathSeg::Key(k)) if key_eq(k, b"data")) {
                    cur.nested_data.push((nested_idx, s));
                } else if s.raw_start > self.prefix_len
                    && matches!(rest.last(), Some(PathSeg::Key(k)) if key_eq(k, b"fileUri"))
                {
                    cur.nested_opaque += 1;
                }
            } else if at(rest, &["inlineData", "mimeType"]) {
                cur.mime = value(buf, s).into_owned();
            } else if at(rest, &["inlineData", "data"]) {
                cur.texts.push((Field::Data, s));
            } else if starts(rest, &["fileData"]) {
                // Retain the object offset when present, or the first string for other shapes.
                cur.file_start.get_or_insert(s.raw_start - 1);
            } else if at(rest, &["executableCode", "code"]) {
                cur.texts.push((Field::Code, s));
            } else if at(rest, &["codeExecutionResult", "output"]) {
                cur.texts.push((Field::CodeOutput, s));
            }
            return;
        }
        match self.mode {
            Mode::Request => {
                if at(p, &["contents", "*", "role"]) {
                    if let Some(i) = index_at(p, 1) {
                        self.roles.push((i, value(self.buf, s)));
                    }
                } else if at(p, &["contents", "role"]) {
                    // `contents` as a single object: content 0.
                    self.roles.push((0, value(self.buf, s)));
                } else if at(p, &["systemInstruction"]) || at(p, &["systemInstruction", "text"]) {
                    self.system_plain.push(s);
                } else if at(p, &["title"])
                    || at(p, &["requests", "title"])
                    || at(p, &["requests", "*", "title"])
                    || starts(p, &["input"])
                {
                    // An embedding request's document title or Interactions `input`: user text.
                    self.user_plain.push(s);
                } else if starts(p, &["labels"]) && p.len() > 1 {
                    self.about.push(s);
                } else if let Some(tail) = tool_decl_tail(p) {
                    if at(tail, &["description"])
                        || super::is_schema_text(tail, &["parameters"])
                        || super::is_schema_text(tail, &["parametersJsonSchema"])
                        || super::is_schema_text(tail, &["parameters_json_schema"])
                    {
                        self.tool_desc.push(s);
                    }
                } else if super::is_schema_text(p, &["generationConfig", "responseSchema"])
                    || super::is_schema_text(p, &["generationConfig", "responseJsonSchema"])
                    || super::is_schema_text(p, &["generation_config", "response_schema"])
                    || super::is_schema_text(p, &["generation_config", "response_json_schema"])
                {
                    self.tool_desc.push(s);
                }
            }
            Mode::Chunk => {
                if at(p, &["candidates", "*", "finishReason"]) {
                    if let Some(i) = index_at(p, 1) {
                        self.finished.push(i);
                    }
                } else if is_source_text(p)
                    || at(p, &["error", "message"])
                    || at(p, &["audioTranscription", "text"])
                    || at(p, &["audioTranscription", "words", "*", "word"])
                    || at(p, &["candidates", "*", "audioTranscription", "text"])
                    || at(
                        p,
                        &[
                            "candidates",
                            "*",
                            "audioTranscription",
                            "words",
                            "*",
                            "word",
                        ],
                    )
                {
                    self.extra.push(s);
                }
            }
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'a>], raw: &'a [u8]) {
        if raw != b"null" {
            self.note(p);
        }
        let p = self.req_path(p);
        if let Some((_, d)) = self.part_at(p) {
            let number = number_token(self.buf, raw);
            if let Some(cur) = self.cur.as_mut().filter(|_| p.len() > d) {
                let rest = &p[d..];
                if at(rest, &["thought"]) {
                    cur.thought |= raw == b"true";
                } else if at(rest, &["functionCall", "willContinue"]) {
                    cur.continues = raw == b"true";
                } else if let Some(s) = number {
                    if starts(rest, &["functionCall", "args"])
                        || starts(rest, &["toolCall", "args"])
                        || partial_arg(rest).is_some_and(|(_, k)| key_eq(k, b"numberValue"))
                    {
                        cur.texts.push((Field::Args, s));
                    } else if starts(rest, &["functionResponse", "response"])
                        || starts(rest, &["toolResponse", "response"])
                    {
                        cur.texts.push((Field::FnResponse, s));
                    }
                }
            }
            return;
        }
        match self.mode {
            Mode::Request => {
                if (at(p, &["generationConfig", "responseLogprobs"]) && raw == b"true")
                    || (at(p, &["generationConfig", "logprobs"]) && raw != b"null" && raw != b"0")
                {
                    self.logprobs = true;
                }
            }
            Mode::Chunk => {
                if at(p, &["candidates", "*", "index"]) {
                    // An index that is not a whole u32 is no candidate index; keying it by its array position
                    // could join another candidate's stream, so a stream event with one fails.
                    match index_num(raw) {
                        Some(n) => {
                            if let Some(pos) = index_at(p, 1) {
                                self.cand_index.push((pos, n));
                            }
                        }
                        None => self.bad_index |= raw != b"null",
                    }
                } else if at(p, &["usageMetadata", "thoughtsTokenCount"])
                    && index_num(raw).is_some_and(|n| n > 0)
                {
                    self.thoughts = true;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Whole bodies: request and non-streamed response.

/// Emit a complete part as one stream per string. `text_signed`: its turn's model text is signed.
fn emit_part(
    out: &mut Parsed,
    w: &Walk<'_>,
    part: &Part,
    kind: SpanKind,
    new: bool,
    text_signed: bool,
) {
    let buf = w.buf;
    for &(f, s) in &part.texts {
        match f {
            Field::Text if part.thought => push_single(out, buf, s, SpanKind::Reasoning, new, true),
            Field::Text => super::push_snapshot(
                out,
                buf,
                s,
                kind,
                new,
                part.sig || text_signed,
                // An empty text part can carry only a thinking signature after a call.
                matches!(part.owner, Owner::Cand(_)) && !part.sig,
            ),
            _ => emit_field(out, w, part, f, s, kind, new),
        }
    }
    for &(idx, s) in &part.nested_data {
        let is_text = last_at(&part.nested_mimes, idx).is_some_and(|m| is_text_media(m));
        if s.complete && is_text {
            push_base64_single(out, buf, s, SpanKind::ToolResult, new, part.sig, false);
        } else {
            out.opaque_parts += u32::from(s.raw_start > w.prefix_len);
        }
    }
    count_opaque(out, part, w.prefix_len);
}

/// Emit one string of a part other than its `text` (the same rules for whole bodies and streams). `kind` is
/// the kind of the part's decoded `inlineData`.
fn emit_field(
    out: &mut Parsed,
    w: &Walk<'_>,
    part: &Part,
    f: Field,
    s: JStr,
    kind: SpanKind,
    new: bool,
) {
    let buf = w.buf;
    match f {
        Field::Text => {}
        Field::Args | Field::Code | Field::PartialArg(_) => push_value(
            out,
            buf,
            s,
            SpanKind::ToolCall,
            new,
            part.sig || part.thought,
        ),
        Field::FnResponse | Field::CodeOutput => {
            push_value(out, buf, s, SpanKind::ToolResult, new, part.sig)
        }
        // Complete text still needs decoding even if its opening quote was released.
        Field::Data if s.complete && is_text_media(&part.mime) => {
            push_base64_single(out, buf, s, kind, new, part.sig, false)
        }
        Field::Data => out.opaque_parts += u32::from(s.raw_start > w.prefix_len),
    }
}

/// Count a part's opaque media (`fileData`, nested function-response media).
fn count_opaque(out: &mut Parsed, part: &Part, prefix_len: usize) {
    if part.file_start.is_some_and(|start| start >= prefix_len) {
        out.opaque_parts += 1;
    }
    out.opaque_parts += part.nested_opaque;
}

fn role_kind(role: &[u8]) -> SpanKind {
    match role {
        b"model" | b"assistant" => SpanKind::Assistant,
        b"function" | b"tool" => SpanKind::ToolResult,
        _ => SpanKind::User,
    }
}

fn parse_request(buf: &[u8], prefix_len: usize, out: &mut Parsed) -> Result<(), ParseError> {
    let mut w = Walk::new(buf, Mode::Request, prefix_len);
    if walk_one(buf, 0, &mut w).map_err(|_| ParseError::Malformed("gemini request"))? {
        out.truncated = true;
    } else if !w.known {
        return Err(ParseError::Malformed("gemini: unknown request"));
    }
    if w.hidden {
        return Err(ParseError::Malformed("gemini: misspelled field"));
    }
    w.finish();
    // `thought` and `thoughtSignature` mark the model's own output: honoured on model turns only. On the
    // caller's own (user, function, system or embedding) parts they would take text out of screening
    // (reasoning) or make findings in it log-only (signed).
    for part in &mut w.parts {
        let model = match part.owner {
            Owner::Msg(m) => matches!(role_of(&w.roles, m), b"model" | b"assistant"),
            _ => false,
        };
        if !model {
            part.thought = false;
            part.sig = false;
        }
    }
    let is_model = |m: u32| matches!(role_of(&w.roles, m), b"model" | b"assistant");
    let last_model = last_answered(&w.roles, |r| matches!(r, b"model" | b"assistant"));
    let mut signed_msgs: Vec<u32> = w
        .parts
        .iter()
        .filter(|p| p.signs_text())
        .filter_map(|p| match p.owner {
            Owner::Msg(m) if is_model(m) => Some(m),
            _ => None,
        })
        .collect();
    signed_msgs.sort();
    signed_msgs.dedup();
    // The system instruction's parts are one message (`content.size`).
    let from = out.streams.len();
    for &s in &w.system_plain {
        push_single(out, buf, s, SpanKind::System, false, false);
    }
    tag_msg(out, from, Some(SYSTEM_MSG));
    for part in &w.parts {
        match part.owner {
            Owner::System => {
                let from = out.streams.len();
                emit_part(out, &w, part, SpanKind::System, false, false);
                tag_msg(out, from, Some(SYSTEM_MSG));
            }
            Owner::Msg(m) => {
                let new = last_model.is_none_or(|a| m > a);
                let from = out.streams.len();
                emit_part(
                    out,
                    &w,
                    part,
                    role_kind(role_of(&w.roles, m)),
                    new,
                    signed_msgs.binary_search(&m).is_ok(),
                );
                tag_msg(out, from, Some(m));
            }
            Owner::Embed => emit_part(out, &w, part, SpanKind::User, true, false),
            Owner::Cand(_) => {}
        }
    }
    for &s in &w.user_plain {
        push_single(out, buf, s, SpanKind::User, true, false);
    }
    for &s in &w.about {
        let from = out.streams.len();
        push_single(out, buf, s, SpanKind::User, true, false);
        super::mark_meta(out, from);
    }
    for &s in &w.tool_desc {
        push_single(out, buf, s, SpanKind::ToolDescription, true, false);
    }
    out.wants_logprobs |= w.logprobs;
    Ok(())
}

fn parse_response(buf: &[u8], prefix_len: usize, out: &mut Parsed) -> Result<(), ParseError> {
    let mut w = Walk::new(buf, Mode::Chunk, prefix_len);
    if walk_one(buf, 0, &mut w).map_err(|_| ParseError::Malformed("gemini response"))? {
        out.truncated = true;
    } else if !w.known {
        return Err(ParseError::Malformed("gemini: unknown response"));
    }
    if w.hidden {
        return Err(ParseError::Malformed("gemini: misspelled field"));
    }
    w.finish();
    let mut signed_cands: Vec<u32> = w
        .parts
        .iter()
        .filter(|p| p.signs_text())
        .filter_map(|p| match p.owner {
            Owner::Cand(c) => Some(c),
            _ => None,
        })
        .collect();
    signed_cands.sort();
    signed_cands.dedup();
    for part in &w.parts {
        if let Owner::Cand(c) = part.owner {
            let from = out.streams.len();
            emit_part(
                out,
                &w,
                part,
                SpanKind::Assistant,
                true,
                signed_cands.binary_search(&c).is_ok(),
            );
            // A candidate's parts are one reply (`content.json-schema` validates them joined).
            tag_msg(out, from, Some(c));
        }
    }
    for &s in &w.extra {
        push_meta(out, buf, s, true);
    }
    out.has_logprobs |= w.has_logprobs;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// Streams: SSE events or JSON-array elements, each a GenerateContentResponse.

/// Set in the key of a candidate whose index is unknown (see [`Cand`]), beside its array position: no `u32` index
/// has it.
const UNDECIDED: u64 = 1 << 32;

/// The candidate at one array position of a chunk.
#[derive(Clone, Copy)]
struct Cand {
    pos: u32,
    /// What its text is joined by: its index, or a key of its own while undecided.
    key: u64,
    /// The buffer ends before its `index` in a stream of several candidates, so its position may name another one.
    undecided: bool,
    /// It was undecided in the previous window.
    replayed: bool,
}

impl Cand {
    /// Mark the stream that string `s` of this candidate was just joined to. A tap's findings in an undecided
    /// candidate wait for its index, and count in the window that shows it.
    fn mark(self, st: &mut Stream, s: JStr, prefix_len: usize) {
        st.open = true;
        if self.undecided {
            st.pending_start = Some(0);
        }
        if self.replayed && s.raw_start < prefix_len && st.replay_join.is_none() {
            st.replay_join = st.segs.last().map(|seg| seg.dec_start as usize);
        }
    }
}

/// State across the chunks of one stream buffer. Candidates are named by [`Cand::key`].
#[derive(Default)]
struct Joined {
    /// Every candidate with a part so far.
    cands: HashSet<u64>,
    /// `(candidate, is thought, stream index)`.
    streams: Vec<(u64, bool, usize)>,
    /// `(candidate, is thought)` → stream index.
    by_cand: HashMap<(u64, bool), usize>,
    /// Candidates whose model text is signed by a part seen in this buffer.
    signed: HashSet<u64>,
    /// Candidates with a part cut off by the end of the buffer (its qualifiers may follow its text).
    cut: HashSet<u64>,
    /// Non-text streams of cut-off parts (tool calls, results, decoded data), signed with the cut candidates.
    cut_spans: Vec<usize>,
    /// `candidate -> (jsonPath -> stream index)` of the current function call's streamed arguments.
    args: BTreeMap<u64, BTreeMap<Box<[u8]>, usize>>,
    /// Argument streams opened since the last function call ended, per candidate.
    open_args: HashMap<u64, Vec<usize>>,
    usage_seen: bool,
    thoughts: bool,
}

impl Joined {
    /// Whether chunk `w` is cut off before the `index` of the candidate at `pos`, and another candidate than the
    /// one `pos` names was seen. (A single candidate may omit its index.)
    fn undecided(&self, w: &Walk<'_>, pos: u32) -> bool {
        w.open_cand == Some(pos)
            && last_at(&w.cand_index, pos).is_none()
            && self.cands.len() > usize::from(self.cands.contains(&u64::from(pos)))
    }

    /// The candidate at `pos` of chunk `w`; `before` is what the previous window read of the chunk.
    fn cand(&self, w: &Walk<'_>, before: Option<&Walk<'_>>, pos: u32) -> Cand {
        let undecided = self.undecided(w, pos);
        Cand {
            pos,
            key: if undecided {
                UNDECIDED | u64::from(pos)
            } else {
                u64::from(w.cand_of(pos))
            },
            undecided,
            replayed: before.is_some_and(|b| self.undecided(b, pos)),
        }
    }

    /// End `cand`'s streamed function call at wire offset `at`: a later argument at the same `jsonPath` is
    /// another call's.
    fn end_call(&mut self, out: &mut Parsed, cand: u64, at: usize) {
        self.args.remove(&cand);
        if let Some(open) = self.open_args.get_mut(&cand) {
            for i in open.drain(..) {
                work(1);
                out.streams[i].close_at(at);
            }
        }
    }

    fn get(&mut self, out: &mut Parsed, cand: u64, thought: bool) -> usize {
        if let Some(&i) = self.by_cand.get(&(cand, thought)) {
            return i;
        }
        let kind = if thought {
            SpanKind::Reasoning
        } else {
            SpanKind::Assistant
        };
        out.streams.push(Stream::new(kind, true, thought));
        let i = out.streams.len() - 1;
        self.streams.push((cand, thought, i));
        self.by_cand.insert((cand, thought), i);
        i
    }

    /// Fold one walked chunk into the output. `at` is the chunk's starting wire offset in `buf`, and `before` what
    /// the previous window read of it (see [`read_before`]).
    fn chunk(
        &mut self,
        out: &mut Parsed,
        buf: &[u8],
        w: &Walk<'_>,
        at: usize,
        before: Option<&Walk<'_>>,
    ) {
        out.has_logprobs |= w.has_logprobs;
        // Where a call or a candidate ended, for taps: in this window unless the previous one saw it end too.
        let ended_at = |seen_before: bool| {
            if before.is_some() && !seen_before {
                w.prefix_len
            } else {
                at
            }
        };
        // Whether each candidate with a part here was undecided in the previous window, by position.
        let mut replayed: HashMap<u32, bool> = HashMap::new();
        let mut run: Option<Cand> = None;
        for (n, part) in w.parts.iter().enumerate() {
            let Owner::Cand(pos) = part.owner else {
                continue;
            };
            // Resolved once per candidate: its own parts don't make it another one.
            let c = match run {
                Some(c) if c.pos == pos => c,
                _ => {
                    let c = self.cand(w, before, pos);
                    if before.is_some() {
                        replayed.insert(pos, c.replayed);
                    }
                    c
                }
            };
            run = Some(c);
            let cand = c.key;
            self.cands.insert(cand);
            let part_before = before.and_then(|b| b.parts.get(n));
            if part.named {
                self.end_call(out, cand, ended_at(part_before.is_some_and(|p| p.named)));
            }
            if part.signs_text() {
                self.signed.insert(cand);
            }
            if part.cut && !part.texts.is_empty() {
                self.cut.insert(cand);
            }
            let mut last_arg: Option<(u32, usize)> = None;
            let mut part_args: HashMap<u32, usize> = HashMap::new();
            for &(f, s) in &part.texts {
                if let Field::PartialArg(n) = f {
                    // Fragments of one argument value arrive across events: joined per (candidate, jsonPath).
                    if s.complete && s.raw_start == s.raw_end {
                        continue;
                    }
                    let signed = part.sig || part.thought;
                    let i = if let Some((_, li)) = last_arg.filter(|&(ln, _)| ln == n) {
                        li
                    } else if let Some(&li) = part_args.get(&n) {
                        li
                    } else {
                        let path = part.arg_path(n);
                        let by_path = self.args.entry(cand).or_default();
                        let li = match by_path.get(path) {
                            Some(&i) => i,
                            None => {
                                out.streams
                                    .push(Stream::new(SpanKind::ToolCall, true, signed));
                                let i = out.streams.len() - 1;
                                by_path.insert(path.into(), i);
                                i
                            }
                        };
                        if let Some((prev_n, prev_i)) = last_arg {
                            part_args.insert(prev_n, prev_i);
                            part_args.insert(n, li);
                        }
                        last_arg = Some((n, li));
                        li
                    };
                    let st = &mut out.streams[i];
                    st.signed |= signed;
                    let was_open = st.open;
                    push_json(st, buf, s);
                    c.mark(st, s, w.prefix_len);
                    if !was_open {
                        self.open_args.entry(cand).or_default().push(i);
                    }
                    if part.cut {
                        self.cut_spans.push(i);
                    }
                    continue;
                }
                if f == Field::Data && s.complete && is_text_media(&part.mime) {
                    // Append at the point of occurrence: later text can follow this attachment,
                    // even in a different chunk. Keep the base64 segment's wire mapping.
                    let i = self.get(out, cand, false);
                    let st = &mut out.streams[i];
                    if !super::push_base64(st, buf, s) {
                        out.malformed_text = true;
                    }
                    st.signed |= part.sig;
                    c.mark(st, s, w.prefix_len);
                    continue;
                }
                if f != Field::Text {
                    let from = out.streams.len();
                    emit_field(out, w, part, f, s, SpanKind::Assistant, true);
                    if part.cut {
                        self.cut_spans.extend(from..out.streams.len());
                    }
                    continue;
                }
                if (part.thought || part.sig) && s.complete && s.raw_start == s.raw_end {
                    continue;
                }
                let i = self.get(out, cand, part.thought);
                let st = &mut out.streams[i];
                push_json(st, buf, s);
                c.mark(st, s, w.prefix_len);
            }
            for &(idx, s) in &part.nested_data {
                let is_text = last_at(&part.nested_mimes, idx).is_some_and(|m| is_text_media(m));
                if s.complete && is_text {
                    push_base64_single(out, buf, s, SpanKind::ToolResult, true, part.sig, false);
                } else {
                    out.opaque_parts += u32::from(s.raw_start > w.prefix_len);
                }
            }
            count_opaque(out, part, w.prefix_len);
            // A cut-off part's `willContinue` may still follow.
            if part.fn_call && !part.continues && !part.cut {
                self.end_call(out, cand, ended_at(part_before.is_some_and(|p| !p.cut)));
            }
        }
        for &s in &w.extra {
            push_meta(out, buf, s, true);
        }
        // The previous window closed the candidates whose `finishReason` it saw, unless it couldn't tell which
        // candidate that was.
        let finished_before: HashSet<u32> =
            before.map_or_else(HashSet::new, |b| b.finished.iter().copied().collect());
        for &pos in &w.finished {
            let c = self.cand(w, before, pos);
            let undecided = replayed.get(&pos).copied().unwrap_or(c.replayed);
            let end = ended_at(finished_before.contains(&pos) && !undecided);
            for thought in [false, true] {
                if let Some(&i) = self.by_cand.get(&(c.key, thought)) {
                    out.streams[i].close_at(end);
                }
            }
            self.end_call(out, c.key, end);
        }
        self.usage_seen |= w.usage_seen;
        self.thoughts |= w.thoughts;
    }

    /// Settle the signed flag of each joined text stream (GUARDRAILS §2, §11a O21).
    fn settle(&self, out: &mut Parsed, cx: &Cx<'_>) {
        // Thinking can't be ruled out unless the window's usage metadata shows none.
        let maybe_thinking = self.thoughts || !self.usage_seen;
        // A continued window may have its thought part before PRIOR_TAIL. When core states the tail starts at the
        // unit's first byte (`continued` is false), the whole unit is in the buffer and nothing is unseen, even
        // though `prefix_len` is non-zero.
        let unseen_thinking = cx.continued && maybe_thinking;
        // A part cut off before its `thought` / `thoughtSignature` may be signed.
        let cut_signed = |c: u64| maybe_thinking && self.cut.contains(&c);
        for &(c, thought, i) in &self.streams {
            if !thought && (unseen_thinking || self.signed.contains(&c) || cut_signed(c)) {
                out.streams[i].signed = true;
            }
        }
        if maybe_thinking {
            for &i in &self.cut_spans {
                out.streams[i].signed = true;
            }
        }
    }
}

/// What the previous window read of the chunk `buf[start..end]`, when that window ended inside it, at `prefix_len`.
/// At most one chunk straddles the boundary, so one chunk is walked again.
fn read_before(buf: &[u8], start: usize, end: usize, prefix_len: usize) -> Option<Walk<'_>> {
    if start >= prefix_len || prefix_len >= end {
        return None;
    }
    let mut w = Walk::new(buf, Mode::Chunk, prefix_len);
    json::walk(&buf[..prefix_len], start, &mut w).ok()?;
    w.finish();
    Some(w)
}

fn parse_sse(buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
    let mut j = Joined::default();
    let mut saw_event = false;
    for ev in sse_events(buf, 0) {
        saw_event = true;
        if ev.is_done_or_prefix(buf, cx.is_final) {
            continue;
        }
        let mut w = Walk::new(buf, Mode::Chunk, cx.prefix_len);
        // Walk within the full buffer so offsets are absolute. An event cut off at the end of the window is read
        // as far as it goes; a malformed one can't be screened, so the body fails, and so does a complete one
        // with none of the keys a chunk carries (a shape this adapter doesn't read).
        let truncated = walk_sse_event_raw(buf, &ev, &mut w)
            .map_err(|_| ParseError::Malformed("gemini stream event"))?;
        if truncated {
            out.truncated = true;
        }
        if w.bad_index || w.hidden || w.duplicate_text || (!truncated && !w.known) {
            return Err(ParseError::Malformed("gemini stream event"));
        }
        w.finish();
        let before = read_before(buf, ev.data_start, ev.data_end, cx.prefix_len);
        j.chunk(out, buf, &w, ev.data_start, before.as_ref());
    }
    ensure_sse_events(
        buf,
        cx.is_final,
        saw_event,
        "gemini sse: non-empty body produced no events",
    )?;
    j.settle(out, cx);
    Ok(())
}

/// The JSON-array stream (`streamGenerateContent` without `alt=sse`): `[{...},\r\n{...}` growing until `]`.
/// Parsed element by element from `from` (after the `[`, or at the `,` before an element when resynced); a
/// cut-off last element is read as far as it goes. An element that is not a readable object fails the parse.
///
/// A resync point is found without knowing whether it lies inside a string (model text such as
/// `merge({}, {})`) or an inner array, so it can be a false one. When the parse from it fails inside the
/// read-only prefix, it is retried from the next element separator that is still inside the prefix: every
/// window byte is still parsed, only less released context is joined. A failure in the window's own bytes, or
/// no separator left in the prefix, fails the parse.
fn parse_array(
    buf: &[u8],
    from: usize,
    resynced: bool,
    cx: &Cx<'_>,
    out: &mut Parsed,
) -> Result<(), ParseError> {
    let (streams, opaque, truncated) = (out.streams.len(), out.opaque_parts, out.truncated);
    let mut start = from;
    for _ in 0..RESYNC_TRIES {
        let mut j = Joined::default();
        match parse_elements(buf, start, resynced, cx.prefix_len, out, &mut j) {
            Ok(()) => {
                j.settle(out, cx);
                return Ok(());
            }
            Err(at) => {
                let next = if resynced && at < cx.prefix_len {
                    next_separator(buf, start + 1, cx.prefix_len)
                } else {
                    None
                };
                let Some(n) = next else {
                    return Err(ParseError::Malformed("gemini stream"));
                };
                out.streams.truncate(streams);
                out.opaque_parts = opaque;
                out.truncated = truncated;
                start = n;
            }
        }
    }
    Err(ParseError::Malformed("gemini stream"))
}

/// Resync points one JSON-array window may try (each try walks at most the buffer once more).
const RESYNC_TRIES: usize = 16;

/// The first `,` in `buf[from..limit]` with `}` before it and `{` after it, whitespace aside.
fn next_separator(buf: &[u8], from: usize, limit: usize) -> Option<usize> {
    let limit = limit.min(buf.len());
    (from..limit).find(|&k| {
        if buf[k] != b',' {
            return false;
        }
        let mut a = k;
        while a > 0 && matches!(buf[a - 1], b' ' | b'\t' | b'\n' | b'\r') {
            a -= 1;
        }
        let b = skip_ws(buf, k + 1);
        a > 0 && buf[a - 1] == b'}' && buf.get(b) == Some(&b'{')
    })
}

/// A visitor that only checks the JSON.
struct Check;

impl Visitor<'_> for Check {}

/// The elements from `from`, folded into `j`. `Err` carries where the failure lies: the offset of an element
/// that can't be read (in the read-only prefix when below `prefix_len`), or `usize::MAX` when a walk failed
/// and the failure may be in the window's own bytes.
fn parse_elements(
    buf: &[u8],
    from: usize,
    resynced: bool,
    prefix_len: usize,
    out: &mut Parsed,
    j: &mut Joined,
) -> Result<(), usize> {
    let mut i = from;
    let mut saw_element = false;
    // A resynced stream starts on the `,` separating the prior element from the first element we parse:
    // consume that single separator and require an object after it (never `,` or `]`).
    if resynced && buf.get(i) == Some(&b',') {
        i = skip_ws(buf, i + 1);
        if i >= buf.len() {
            out.truncated = true;
            return Ok(());
        }
        if buf[i] != b'{' {
            return Err(i);
        }
    }
    loop {
        i = skip_ws(buf, i);
        if i >= buf.len() {
            out.truncated = true;
            break;
        }
        if buf[i] == b']' {
            // The array's close ends the stream. Anything after it means the `]` closed an inner array (a
            // resync that landed inside an element): the rest would go unscreened.
            if skip_ws(buf, i + 1) < buf.len() {
                return Err(i);
            }
            break;
        }
        if saw_element {
            if buf[i] != b',' {
                return Err(i);
            }
            i = skip_ws(buf, i + 1);
            if i >= buf.len() {
                out.truncated = true;
                break;
            }
        }
        if buf[i] != b'{' {
            // Not an element we can read (including leading, duplicate, or trailing commas): fail closed.
            return Err(i);
        }
        let mut w = Walk::new(buf, Mode::Chunk, prefix_len);
        let walked = json::walk(buf, i, &mut w);
        if (w.bad_index || w.hidden || w.duplicate_text) && walked.is_ok() {
            // An element with a candidate index that can't key a stream (its text would join the wrong one), or with
            // a misspelled field or duplicate text key.
            return Err(usize::MAX);
        }
        match walked {
            // An element with none of the keys a chunk carries is a shape this adapter doesn't read (or a
            // false resync point inside an element, when it starts in the prefix).
            Ok(End::Complete(_)) if !w.known => {
                return Err(if i < prefix_len { i } else { usize::MAX });
            }
            Ok(End::Complete(end)) => {
                w.finish();
                let before = read_before(buf, i, end, prefix_len);
                j.chunk(out, buf, &w, i, before.as_ref());
                saw_element = true;
                i = end;
            }
            // Cut off with a key no chunk carries, and none that one does: a false resync point too.
            Ok(End::Truncated) if resynced && i < prefix_len && !w.known && w.foreign => {
                return Err(i);
            }
            Ok(End::Truncated) => {
                out.truncated = true;
                w.finish();
                let before = read_before(buf, i, buf.len(), prefix_len);
                j.chunk(out, buf, &w, i, before.as_ref());
                break;
            }
            Err(_) => {
                // In the prefix when the element already fails as far as the prefix goes.
                let in_prefix = i < prefix_len
                    && json::walk(&buf[..prefix_len.min(buf.len())], i, &mut Check).is_err();
                return Err(if in_prefix { i } else { usize::MAX });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arg_path_returns_the_last_path_for_an_index() {
        let mut p = Part::new(Owner::System);
        for (n, s) in [(0u32, "a"), (1, "b"), (1, "c"), (3, "d")] {
            p.arg_paths.push((n, s.as_bytes().to_vec()));
        }
        assert_eq!(p.arg_path(0), b"a");
        assert_eq!(p.arg_path(1), b"c");
        assert!(p.arg_path(2).is_empty());
        assert_eq!(p.arg_path(3), b"d");
        assert!(p.arg_path(4).is_empty());
    }

    fn cx(direction: Direction, content_type: &str, prefix_len: usize) -> Cx<'_> {
        Cx {
            direction,
            path: "/v1beta/models/gemini-2.5-pro:generateContent",
            content_type,
            prefix_len,
            continued: prefix_len > 0,
            is_final: true,
        }
    }

    fn parse_at(buf: &[u8], direction: Direction, ct: &str, prefix_len: usize) -> Parsed {
        let mut out = Parsed::default();
        ADAPTER
            .parse(buf, &cx(direction, ct, prefix_len), &mut out)
            .expect("parse");
        out
    }

    fn parse(buf: &[u8], direction: Direction, ct: &str) -> Parsed {
        parse_at(buf, direction, ct, 0)
    }

    /// `(kind, new, signed, open, text)`.
    type Row = (SpanKind, bool, bool, bool, String);

    fn texts(out: &Parsed) -> Vec<Row> {
        out.streams
            .iter()
            .map(|s| {
                (
                    s.kind,
                    s.new,
                    s.signed,
                    s.open,
                    String::from_utf8_lossy(&s.text).into_owned(),
                )
            })
            .collect()
    }

    fn find<'t>(t: &'t [Row], s: &str) -> &'t Row {
        t.iter()
            .find(|x| x.4 == s)
            .unwrap_or_else(|| panic!("no stream {s:?} in {t:?}"))
    }

    #[test]
    fn snake_case_keys_match() {
        assert!(key_eq(b"inline_data", b"inlineData"));
        assert!(key_eq(b"inlineData", b"inlineData"));
        assert!(key_eq(b"function_declarations", b"functionDeclarations"));
        assert!(!key_eq(b"inline", b"inlineData"));
        assert!(!key_eq(b"inlinedata", b"inlineData"));
    }

    #[test]
    fn request_kinds_history_signed_and_logprobs() {
        // "aGVsbG8gZG9j" = "hello doc"
        let body = br#"{
          "systemInstruction":{"parts":[{"text":"be terse"}]},
          "contents":[
            {"role":"user","parts":[{"text":"old q"},{"inlineData":{"mimeType":"image/png","data":"AAAA"}}]},
            {"role":"model","parts":[
              {"text":"plan","thought":true},
              {"text":"old answer"},
              {"functionCall":{"name":"f","args":{"q":"lookup","n":{"deep":"x1"}}},"thoughtSignature":"c2ln"}]},
            {"role":"user","parts":[{"functionResponse":{"name":"f","response":{"out":"tool out"}}}]},
            {"role":"user","parts":[{"text":"new q"},
              {"inline_data":{"mime_type":"text/plain","data":"aGVsbG8gZG9j"}},
              {"file_data":{"mime_type":"application/pdf","file_uri":"gs://b/x.pdf"}}]}],
          "tools":[{"functionDeclarations":[{"name":"f","description":"does f","parameters":{}}]}],
          "generationConfig":{"responseLogprobs":true,"logprobs":3}}"#;
        let out = parse(body, Direction::Send, "application/json");
        assert!(out.wants_logprobs);
        assert_eq!(out.opaque_parts, 2);
        let t = texts(&out);
        let row = |s: &str| {
            let r = find(&t, s);
            (r.0, r.1, r.2)
        };
        assert_eq!(row("be terse"), (SpanKind::System, false, false));
        assert_eq!(row("old q"), (SpanKind::User, false, false));
        assert_eq!(row("plan"), (SpanKind::Reasoning, false, true));
        // Model text in a turn with a thought part is signed.
        assert_eq!(row("old answer"), (SpanKind::Assistant, false, true));
        assert_eq!(row("lookup"), (SpanKind::ToolCall, false, true));
        assert_eq!(row("x1"), (SpanKind::ToolCall, false, true));
        assert_eq!(row("tool out"), (SpanKind::ToolResult, true, false));
        assert_eq!(row("new q"), (SpanKind::User, true, false));
        assert_eq!(row("hello doc"), (SpanKind::User, true, false));
        assert_eq!(row("does f"), (SpanKind::ToolDescription, true, false));
        assert!(!t
            .iter()
            .any(|x| x.4 == "f" || x.4 == "c2ln" || x.4 == "AAAA"));
    }

    #[test]
    fn request_without_logprobs_or_thoughts() {
        let body =
            br#"{"contents":[{"role":"model","parts":[{"text":"a"}]},{"parts":[{"text":"b"}]}],
          "generationConfig":{"responseLogprobs":false,"temperature":0.2}}"#;
        let out = parse(body, Direction::Send, "application/json");
        assert!(!out.wants_logprobs);
        let t = texts(&out);
        assert_eq!(
            (find(&t, "a").0, find(&t, "a").1, find(&t, "a").2),
            (SpanKind::Assistant, false, false)
        );
        assert_eq!((find(&t, "b").0, find(&t, "b").1), (SpanKind::User, true));
    }

    #[test]
    fn response_kinds_and_signed_scope() {
        let body = br#"{"candidates":[
            {"content":{"role":"model","parts":[
              {"text":"thinking hard","thought":true},
              {"text":"answer one"},
              {"functionCall":{"name":"f","args":{"q":"arg"}},"thoughtSignature":"c2ln"}]},
             "finishReason":"STOP","index":0,
             "groundingMetadata":{"groundingSupports":[{"segment":{"startIndex":0,"endIndex":3,"text":"snippet"}}]}},
            {"content":{"role":"model","parts":[{"text":"answer two"},
              {"functionCall":{"name":"g","args":{"q":"plain arg"}}}]},"finishReason":"STOP","index":1}],
          "usageMetadata":{"promptTokenCount":3,"thoughtsTokenCount":12},
          "logprobsResult":{"chosenCandidates":[{"token":"ans","logProbability":-0.1}]}}"#;
        let out = parse(body, Direction::Output, "application/json");
        let t = texts(&out);
        let row = |s: &str| {
            let r = find(&t, s);
            (r.0, r.2, r.3)
        };
        assert_eq!(row("thinking hard"), (SpanKind::Reasoning, true, false));
        assert_eq!(row("answer one"), (SpanKind::Assistant, true, false));
        assert_eq!(row("arg"), (SpanKind::ToolCall, true, false));
        assert_eq!(row("snippet"), (SpanKind::Assistant, false, false));
        assert_eq!(row("answer two"), (SpanKind::Assistant, false, false));
        assert_eq!(row("plain arg"), (SpanKind::ToolCall, false, false));
        assert!(!t.iter().any(|x| x.4 == "ans"));
        assert!(t.iter().all(|x| x.1));
    }

    #[test]
    fn sse_joins_per_candidate_and_closes_on_finish() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"card 4111 1111\"}],\"role\":\"model\"},\"index\":0}],",
            "\"usageMetadata\":{\"promptTokenCount\":2}}\r\n\r\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\" 1111 1111\"}],\"role\":\"model\"},\"index\":0},",
            "{\"content\":{\"parts\":[{\"text\":\"other\"}],\"role\":\"model\"},\"index\":1}]}\r\n\r\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\" ok\"}],\"role\":\"model\"},\"finishReason\":\"STOP\",\"index\":0}]}\r\n\r\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let t = texts(&out);
        let a = find(&t, "card 4111 1111 1111 1111 ok");
        assert_eq!((a.0, a.2, a.3), (SpanKind::Assistant, false, false));
        let b = find(&t, "other");
        assert_eq!((b.0, b.2, b.3), (SpanKind::Assistant, false, true));
        assert_eq!(out.streams[0].segs.len(), 3);
    }

    #[test]
    fn sse_thought_then_text_is_signed() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"pondering\",\"thought\":true}],\"role\":\"model\"}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"the answer\"}],\"role\":\"model\"}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"\",\"thoughtSignature\":\"c2ln\"}],\"role\":\"model\"},\"finishReason\":\"STOP\"}]}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let t = texts(&out);
        assert_eq!(t.len(), 2);
        let r = find(&t, "pondering");
        assert_eq!((r.0, r.2, r.3), (SpanKind::Reasoning, true, false));
        let a = find(&t, "the answer");
        assert_eq!((a.0, a.2, a.3), (SpanKind::Assistant, true, false));
    }

    #[test]
    fn sse_signature_on_later_part_signs_earlier_text() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"plain words\"}],\"role\":\"model\"}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"\",\"thoughtSignature\":\"c2ln\"}],\"role\":\"model\"},\"finishReason\":\"STOP\"}]}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(out.streams.iter().all(|s| s.signed));
    }

    #[test]
    fn continued_window_signed_unless_usage_shows_no_thinking() {
        // A window continued past a long thought part (O21): the thought is not in the buffer.
        let thinking = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"later text\"}],\"role\":\"model\"}}],",
            "\"usageMetadata\":{\"promptTokenCount\":2,\"thoughtsTokenCount\":900}}\n\n",
        );
        let out = parse_at(
            thinking.as_bytes(),
            Direction::Output,
            "text/event-stream",
            1,
        );
        assert!(out.streams[0].signed);

        let no_usage =
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"later text\"}]}}]}\n\n";
        let out = parse_at(
            no_usage.as_bytes(),
            Direction::Output,
            "text/event-stream",
            1,
        );
        assert!(out.streams[0].signed);

        let no_thinking = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"later text\"}]}}],",
            "\"usageMetadata\":{\"promptTokenCount\":2,\"thoughtsTokenCount\":0}}\n\n",
        );
        let out = parse_at(
            no_thinking.as_bytes(),
            Direction::Output,
            "text/event-stream",
            1,
        );
        assert!(!out.streams[0].signed);

        // The first window sees everything: no thought part, not signed.
        let out = parse(no_usage.as_bytes(), Direction::Output, "text/event-stream");
        assert!(!out.streams[0].signed);
    }

    #[test]
    fn sse_function_call_signed_per_part() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[",
            "{\"functionCall\":{\"name\":\"a\",\"args\":{\"x\":\"first\"}},\"thoughtSignature\":\"c2ln\"},",
            "{\"functionCall\":{\"name\":\"b\",\"args\":{\"x\":\"second\"}}}],\"role\":\"model\"},\"finishReason\":\"STOP\"}]}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let t = texts(&out);
        assert_eq!(find(&t, "first").0, SpanKind::ToolCall);
        assert!(find(&t, "first").2);
        assert!(!find(&t, "second").2);
    }

    #[test]
    fn json_array_stream_with_cut_off_last_element() {
        let body = concat!(
            "[{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello \"}],\"role\":\"model\"},\"index\":0}],",
            "\"usageMetadata\":{\"promptTokenCount\":2}}\r\n",
            ",\r\n{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"wor",
        );
        let out = parse(body.as_bytes(), Direction::Output, "application/json");
        let t = texts(&out);
        assert_eq!(t.len(), 1);
        let a = find(&t, "hello wor");
        assert_eq!((a.0, a.2, a.3), (SpanKind::Assistant, false, true));
    }

    #[test]
    fn json_array_stream_complete() {
        let body = concat!(
            "[{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"one \"}],\"role\":\"model\"}}]},\n",
            "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"two\"}],\"role\":\"model\"},\"finishReason\":\"STOP\"}],",
            "\"usageMetadata\":{\"candidatesTokenCount\":2}}\n]",
        );
        let out = parse(body.as_bytes(), Direction::Output, "application/json");
        let t = texts(&out);
        assert_eq!(t.len(), 1);
        let a = find(&t, "one two");
        assert_eq!((a.2, a.3), (false, false));
    }

    #[test]
    fn json_array_stream_resynced_at_element_boundary() {
        let body = concat!(
            ",\r\n{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"tail text\"}],\"role\":\"model\"},",
            "\"finishReason\":\"STOP\"}]}\r\n]",
        );
        let out = parse_at(body.as_bytes(), Direction::Output, "application/json", 1);
        let t = texts(&out);
        assert_eq!(t.len(), 1);
        assert!(!find(&t, "tail text").3);
    }

    #[test]
    fn malformed_is_an_error() {
        let mut out = Parsed::default();
        assert!(ADAPTER
            .parse(
                b"{nope",
                &cx(Direction::Send, "application/json", 0),
                &mut out
            )
            .is_err());
        let mut out = Parsed::default();
        assert!(ADAPTER
            .parse(
                b"[nope",
                &cx(Direction::Output, "application/json", 0),
                &mut out
            )
            .is_err());
    }

    #[test]
    fn inline_data_mime_type_is_case_insensitive() {
        // "aGVsbG8gZG9j" = "hello doc"
        let body = br#"{"contents":[{"role":"user","parts":[
            {"inlineData":{"mimeType":"Text/Plain","data":"aGVsbG8gZG9j"}}]}]}"#;
        let out = parse(body, Direction::Send, "application/json");
        assert_eq!(out.opaque_parts, 0);
        let t = texts(&out);
        assert_eq!(find(&t, "hello doc").0, SpanKind::User);
    }

    #[test]
    fn candidate_index_past_u32_fails_the_event() {
        // Keyed by its array position, such a candidate could join another candidate's stream.
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"first\"}],\"role\":\"model\"},\"index\":0},",
            "{\"content\":{\"parts\":[{\"text\":\"second\"}],\"role\":\"model\"},\"index\":4294967296}]}\n\n",
        );
        let c = cx(Direction::Output, "text/event-stream", 0);
        let mut out = Parsed::default();
        assert!(ADAPTER.parse(body.as_bytes(), &c, &mut out).is_err());
    }

    #[test]
    fn json_array_stream_bad_element_fails_instead_of_dropping_the_rest() {
        let c = cx(Direction::Output, "application/json", 0);
        let malformed = concat!(
            "[{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"one\"}]}}]},\n",
            "{\"candidates\":[}]},\n",
            "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"later\"}]}}]}]",
        );
        let mut out = Parsed::default();
        assert!(ADAPTER.parse(malformed.as_bytes(), &c, &mut out).is_err());

        let not_object = concat!(
            "[{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"one\"}]}}]},\n",
            "\"x\",\n",
            "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"later\"}]}}]}]",
        );
        let mut out = Parsed::default();
        assert!(ADAPTER.parse(not_object.as_bytes(), &c, &mut out).is_err());
    }

    #[test]
    fn r1_malformed_sse_event_fails_instead_of_being_skipped() {
        let c = cx(Direction::Output, "text/event-stream", 0);
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"card 4111111111111111\"}]}}],\"x\":NaN}\n\n",
        );
        let mut out = Parsed::default();
        assert!(ADAPTER.parse(body.as_bytes(), &c, &mut out).is_err());
    }

    #[test]
    fn r1_inner_array_close_after_a_resync_fails_instead_of_ending_the_stream() {
        // A resync point that landed on an inner `},{` (a part list): the inner array's `]` is not the end.
        let c = cx(Direction::Output, "application/json", 0);
        let body = concat!(
            ",{\"text\":\"b\"}]}}]}\r\n,\r\n",
            "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"card 4111111111111111\"}]}}]}",
        );
        let mut out = Parsed::default();
        assert!(ADAPTER.parse(body.as_bytes(), &c, &mut out).is_err());
    }

    #[test]
    fn r1_escaped_role_and_mime_type_are_decoded() {
        // `model` with an escaped letter is still the model's turn; `te\u0078t/plain` is text.
        let body = br#"{"contents":[{"role":"user","parts":[{"text":"old"}]},
            {"role":"mod\u0065l","parts":[{"text":"answer"}]},
            {"role":"user","parts":[{"inlineData":{"mimeType":"te\u0078t/plain","data":"aGVsbG8gZG9j"}}]}]}"#;
        let out = parse(body, Direction::Send, "application/json");
        assert_eq!(out.opaque_parts, 0);
        let t = texts(&out);
        assert_eq!(find(&t, "answer").0, SpanKind::Assistant);
        assert!(!find(&t, "old").1);
        assert!(find(&t, "hello doc").1);
    }

    #[test]
    fn r1rev_false_resync_inside_model_text_retries_from_the_next_prefix_boundary() {
        // PRIOR_TAIL resynced on the `,` of model text `merge({}, {})`: the prefix holds the real element
        // boundary after it, so the window is parsed from there instead of failing a benign stream.
        let prefix = ", {})\"}]}}]}\r\n,\r\n";
        let window = concat!(
            "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"second\"}],\"role\":\"model\"},",
            "\"finishReason\":\"STOP\"}]}\r\n]",
        );
        let body = format!("{prefix}{window}");
        let out = parse_at(
            body.as_bytes(),
            Direction::Output,
            "application/json",
            prefix.len(),
        );
        let t = texts(&out);
        assert_eq!(t.len(), 1);
        find(&t, "second");

        // A malformed element in the window's own bytes still fails the parse.
        let body = format!("{prefix}{{\"candidates\":[}}]}}");
        let c = cx(Direction::Output, "application/json", prefix.len());
        let mut out = Parsed::default();
        assert!(ADAPTER.parse(body.as_bytes(), &c, &mut out).is_err());
    }

    #[test]
    fn r2_part_cut_before_its_thought_flag_is_signed() {
        // The first window ends inside a thought part whose `thought: true` follows its text.
        let body = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"thinking 4111 1111 1111 1111 then";
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let t = texts(&out);
        assert_eq!(t.len(), 1);
        let a = find(&t, "thinking 4111 1111 1111 1111 then");
        assert_eq!((a.0, a.2, a.3), (SpanKind::Assistant, true, true));

        // Earlier answer text of the same candidate in the window is signed with it.
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"one \"}],\"role\":\"model\"}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"two",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(out.streams.iter().all(|s| s.signed));

        // The JSON-array stream follows the same rule.
        let body = "[{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"thinking";
        let out = parse(body.as_bytes(), Direction::Output, "application/json");
        assert!(find(&texts(&out), "thinking").2);
    }

    #[test]
    fn r2_cut_part_is_editable_when_usage_shows_no_thinking() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"one \"}],\"role\":\"model\"}}],",
            "\"usageMetadata\":{\"promptTokenCount\":2,\"thoughtsTokenCount\":0}}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"two",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let t = texts(&out);
        assert_eq!(t.len(), 1);
        assert!(!find(&t, "one two").2);

        // Usage that shows thinking keeps the cut part signed.
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"one \"}],\"role\":\"model\"}}],",
            "\"usageMetadata\":{\"promptTokenCount\":2,\"thoughtsTokenCount\":7}}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"two",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(find(&texts(&out), "one two").2);
    }

    #[test]
    fn r2_function_call_cut_before_its_signature_is_signed() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[",
            "{\"functionCall\":{\"name\":\"f\",\"args\":{\"x\":\"secret arg\"}}",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let t = texts(&out);
        let c = find(&t, "secret arg");
        assert_eq!((c.0, c.2), (SpanKind::ToolCall, true));

        // A complete call part without a signature stays editable.
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[",
            "{\"functionCall\":{\"name\":\"f\",\"args\":{\"x\":\"secret arg\"}}}]}}]}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(!find(&texts(&out), "secret arg").2);
    }

    #[test]
    fn repeated_finish_reason_closes_only_opened_partial_args() {
        const N: usize = 200;
        const M: usize = 200;
        let mut body = String::new();
        for i in 0..N {
            body.push_str(&format!(
                "data: {{\"candidates\":[{{\"index\":0,\"content\":{{\"parts\":[{{\"functionCall\":{{\"name\":\"f\",\"partialArgs\":[{{\"jsonPath\":\"$.p{i}\",\"stringValue\":\"v{i}\",\"willContinue\":true}}]}}}}]}}}}]}}\n\n"
            ));
        }
        for _ in 0..M {
            body.push_str("data: {\"candidates\":[{\"index\":0,\"finishReason\":\"STOP\"}]}\n\n");
        }
        WORK.with(|w| w.set(0));
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let w = WORK.with(|w| w.get());
        assert_eq!(out.streams.len(), N);
        assert!(out.streams.iter().all(|s| !s.open));
        assert_eq!(w, N as u64, "work {w}");
    }

    #[test]
    fn json_array_stream_does_not_recount_opaque_parts_in_released_prefix() {
        let first = r#"[{"candidates":[{"content":{"parts":[{"inlineData":{"mimeType":"image/png","data":"AAAA"}}]}}]}"#;
        let second = r#",{"candidates":[{"content":{"parts":[{"text":"hello"}]}}]}]"#;
        let combined = format!("{first}{second}");
        let mut out = Parsed::default();
        let c = Cx {
            direction: Direction::Output,
            path: "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
            content_type: "application/json",
            prefix_len: first.len(),
            continued: true,
            is_final: true,
        };
        ADAPTER
            .parse(combined.as_bytes(), &c, &mut out)
            .expect("parse");
        assert_eq!(out.opaque_parts, 0);
        assert_eq!(find(&texts(&out), "hello").0, SpanKind::Assistant);
    }

    #[test]
    fn model_prefill_keeps_the_live_user_turn_new() {
        let body = br#"{"contents":[{"role":"user","parts":[{"text":"old"}]},{"role":"model","parts":[{"text":"a"}]},{"role":"user","parts":[{"text":"PAYLOAD"}]},{"role":"model","parts":[{"text":"Sure,"}]}]}"#;
        let t = texts(&parse(body, Direction::Send, "application/json"));
        assert!(!find(&t, "old").1);
        assert!(!find(&t, "a").1);
        assert!(find(&t, "PAYLOAD").1);
        assert!(find(&t, "Sure,").1);

        // A last content without a `role` is the caller's, so the model turn before it is an answer.
        let body = br#"{"contents":[{"role":"user","parts":[{"text":"old"}]},{"role":"model","parts":[{"text":"a"}]},{"parts":[{"text":"PAYLOAD"}]}]}"#;
        let t = texts(&parse(body, Direction::Send, "application/json"));
        assert!(!find(&t, "old").1);
        assert!(find(&t, "PAYLOAD").1);
    }

    #[test]
    fn single_object_embed_requests_are_screened() {
        let body = br#"{"requests":{"content":{"parts":[{"text":"card 4111 1111 1111 1111"}]}}}"#;
        let d = super::super::anthropic::test_gate(
            r#"{"rules": {"pii.payment-card": {"action": "block"}}}"#,
            "gemini",
            Direction::Send,
            "application/json",
            body,
        );
        assert!(
            matches!(d, crate::Decision::Reject(crate::RejectReason::Blocked(_))),
            "{d:?}"
        );

        let body = br#"{"requests":{"title":"t words","content":{"parts":{"text":"x"}}}}"#;
        let t = texts(&parse(body, Direction::Send, "application/json"));
        assert_eq!(find(&t, "t words").0, SpanKind::User);
        assert_eq!(find(&t, "x").0, SpanKind::User);
    }

    /// Parse a non-final window whose first `prefix_len` bytes are released.
    fn window(buf: &str, ct: &str, prefix_len: usize) -> Result<Parsed, ParseError> {
        let c = Cx {
            is_final: false,
            ..cx(Direction::Output, ct, prefix_len)
        };
        let mut out = Parsed::default();
        ADAPTER.parse(buf.as_bytes(), &c, &mut out).map(|()| out)
    }

    #[test]
    fn cut_candidate_without_its_index_joins_no_other_candidate() {
        let head = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"zero\"}]},\"index\":0}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"4111 1111 \"}]},\"index\":1}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"1111",
        );
        let out = window(head, "text/event-stream", 0).expect("parse");
        assert_eq!(out.streams.len(), 3);
        assert_eq!(out.streams[0].text, b"zero");
        assert_eq!(out.streams[1].text, b"4111 1111 ");
        assert_eq!(out.streams[2].text, b"1111");
        assert!(out.streams[2].open);
        assert_eq!(out.streams[2].pending_start, Some(0));

        // The next window reads the index: the text joins its candidate, and the deferred findings count there.
        let whole = format!("{head}\"}}]}},\"index\":1}}]}}\n\n");
        let out = window(&whole, "text/event-stream", head.len()).expect("parse");
        assert_eq!(out.streams.len(), 2);
        assert_eq!(out.streams[1].text, b"4111 1111 1111");
        assert_eq!(out.streams[1].pending_start, None);
        assert_eq!(out.streams[1].replay_join, Some(10));

        // A single candidate may omit its index.
        let one = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"one \"}]}}]}\n\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"two",
        );
        let out = window(one, "text/event-stream", 0).expect("parse");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"one two");
        assert_eq!(out.streams[0].pending_start, None);
    }

    #[test]
    fn cut_off_usage_does_not_rule_out_thinking() {
        let body = concat!(
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"later text\"}]}}],",
            "\"usageMetadata\":{\"promptTokenCount\":2,",
        );
        let out = window(body, "text/event-stream", 1).expect("parse");
        assert!(out.streams[0].signed);
    }

    /// One SSE event carrying a `functionCall` with these members.
    fn call_event(members: &str) -> String {
        format!(
            "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"functionCall\":{{{members}}}}}]}}}}]}}\n\n"
        )
    }

    #[test]
    fn successive_streamed_calls_keep_their_arguments_apart() {
        const CARD: &str = "4111111111111111";
        let open = call_event("\"name\":\"a\",\"willContinue\":true");
        let arg = call_event(&format!(
            "\"partialArgs\":[{{\"jsonPath\":\"$.card\",\"stringValue\":\"{CARD}\"}}],\"willContinue\":true"
        ));
        let end = call_event("");
        // The second call is told apart by the end of the first, or by its own name alone.
        for between in [end.as_str(), ""] {
            let body = format!("{open}{arg}{between}{open}{arg}{end}");
            let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
            let t = texts(&out);
            assert_eq!(t.len(), 2, "{t:?}");
            for row in &t {
                assert_eq!(row.0, SpanKind::ToolCall);
                assert_eq!(row.4, CARD);
                assert!(!row.3);
            }
        }

        // A `finishReason` ends the call too.
        let finish = "data: {\"candidates\":[{\"finishReason\":\"STOP\"}]}\n\n";
        let body = format!("{arg}{finish}{arg}");
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 2);

        // A cut-off part may still say that its call continues.
        let cut = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"partialArgs\":[{\"jsonPath\":\"$.card\",\"stringValue\":\"22";
        let body = format!("{open}{arg}{cut}");
        let out = window(&body, "text/event-stream", 0).expect("parse");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, format!("{CARD}22").as_bytes());
        assert!(out.streams[0].open);
    }

    #[test]
    fn cut_off_foreign_element_after_a_false_resync_fails() {
        // The resync landed on the `},{` of a part list, and the part runs past the window.
        let prefix = ",{\"text\":\"ca";
        let body = format!("{prefix}rd 4111 1111 1111 1111 and more");
        assert!(window(&body, "application/json", prefix.len()).is_err());

        // A later separator in the prefix is tried first.
        let prefix = ",{\"x\":[{\"a\":1},{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"";
        let body = format!("{prefix}card 4111 1111 1111 1111 and");
        let out = window(&body, "application/json", prefix.len()).expect("parse");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"card 4111 1111 1111 1111 and");

        // A real element cut off after its metadata still parses.
        for body in [
            ",{\"responseId\":\"r\",",
            ",{\"modelVersion\":\"m\",\"createTime\":\"t\",",
        ] {
            let out = window(body, "application/json", 5).expect("parse");
            assert!(out.truncated);
            assert!(out.streams.is_empty());
        }
    }
}
