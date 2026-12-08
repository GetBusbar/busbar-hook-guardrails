// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP JSON-RPC (tools/call, tools/list, resources/read, prompts/get, sampling and elicitation, inputRequests).
//!
//! A body is one JSON-RPC message, a batch array of them, or an SSE stream whose every `data:` is one (or a
//! batch). The kind of a message is read from its shape, never correlated with an earlier request: requests and
//! notifications carry `params`, responses `result` or `error` (GUARDRAILS §2, "Response-side kinds").
//!
//! At **send** (client → server):
//! - `params.arguments` (`tools/call`, `prompts/get`), `params.argument.value` and
//!   `params.context.arguments` (`completion/complete`): every string and long number is `tool_args`;
//! - `params.uri` (`resources/read`, `resources/subscribe`): `url`;
//! - `params.inputResponses` (an MRTR retry), `result` (an elicitation or sampling answer) and the client's
//!   `error.message`/`error.data`: `user`. An
//!   elicitation answer (`action` present) has every string under `content` read; a sampling answer has its
//!   content blocks' text, tool-use `input` and tool-result content read, not their structural fields.
//!
//! At **output** (server → caller):
//! - `result.content[]` (text, resource-link titles, names and descriptions, embedded resources; a resource link's
//!   `uri` is `url`), `result.structuredContent` (every string and long number, so a value masked in `content[]` is
//!   found and masked there too), `resources/read` `result.contents[]`, `prompts/get` `result.description` and
//!   `result.messages[].content`,
//!   `completion/complete` values and `error.message`/`error.data`: `tool_result`;
//! - `tools/list` descriptions (the tool's and every `description` inside `inputSchema`/`outputSchema`),
//!   `resources/list`, `resources/templates/list` and `prompts/list` descriptions (and prompt argument
//!   descriptions), and `initialize` `result.instructions`: `tool_description`;
//! - relayed `result.inputRequests[*].params` and server-initiated requests' `params` (elicitation `message`
//!   and `requestedSchema` descriptions, sampling `messages[].content` text and `systemPrompt`):
//!   `agent_message`; an elicitation `url`: `url`; a sampling request's `tools[]` descriptions (the tool's and
//!   every `description` inside its `inputSchema`/`outputSchema`): `tool_description`.
//!
//! Base64 blobs (`resource.blob`, in sampling content too, and `contents[].blob`) with a `text/*` `mimeType` are
//! decoded and screened, as the kind of the text around them; other blobs, images and audio are opaque. MCP has
//! no history: every span is new, none is signed.
//!
//! A complete message with none of the JSON-RPC keys fails (it would otherwise pass with nothing screened), and so
//! does one with a field read here spelled in another letter case (a receiver that ignores case would read it).

use std::collections::HashSet;

use super::{
    anthropic::{hides_field, number_token, push_value, Shape},
    ensure_sse_events, is_text_media, last_key, push_base64_single, sse_events, tag_msg, value,
    Adapter, Cx, ParseError, Parsed,
};
use crate::json::{path_is, path_starts, skip_ws, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};

/// The adapter.
pub struct Mcp;

/// The instance.
pub static ADAPTER: Mcp = Mcp;

impl Adapter for Mcp {
    fn name(&self) -> &'static str {
        "mcp"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        let send = cx.direction == Direction::Send;
        if !send && cx.is_sse(buf) {
            let mut saw_event = false;
            for ev in sse_events(buf, 0) {
                saw_event = true;
                // An event whose data is not JSON (the legacy SSE transport's `endpoint` URI) carries no message
                // and is skipped. A JSON event that is malformed can't be screened, so the body fails; one cut
                // off at the end of the window is read as far as it goes. Only the first `data:` line decides:
                // past its line break the span holds the next line's `data:` prefix, so an empty first line
                // followed by a JSON line (which a client joins into JSON) is walked, and fails as malformed,
                // instead of being skipped unscreened.
                let data = &buf[ev.data_start..ev.data_end];
                let line = match memchr::memchr2(b'\n', b'\r', data) {
                    Some(e) => &data[..e],
                    None => data,
                };
                let line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
                let first: Option<u8> = line.iter().copied().find(|&c| !matches!(c, b' ' | b'\t'));
                if !matches!(first, None | Some(b'{') | Some(b'[')) {
                    continue;
                }
                parse_body(buf, ev.data_start, ev.data_end, cx, ev.complete, out)?;
            }
            ensure_sse_events(
                buf,
                cx.is_final,
                saw_event,
                "mcp sse: non-empty body produced no events",
            )?;
            return Ok(());
        }
        parse_body(buf, 0, buf.len(), cx, false, out)
    }
}

/// Parse one JSON-RPC message or batch in `buf[start..end]`.
fn parse_body(
    buf: &[u8],
    start: usize,
    end: usize,
    cx: &Cx<'_>,
    complete_event: bool,
    out: &mut Parsed,
) -> Result<(), ParseError> {
    let b = &buf[..end];
    let start = if b.get(start..start + 3) == Some(b"\xEF\xBB\xBF") {
        start + 3
    } else {
        start
    };
    let i = skip_ws(b, start);
    let base = match b.get(i) {
        // An empty body (a `202 Accepted`, a notification's answer) carries nothing.
        None => return Ok(()),
        Some(b'{') => 0,
        Some(b'[') => 1,
        Some(_) => return Err(ParseError::Malformed("mcp: not a JSON-RPC message")),
    };
    let mut v = Msg {
        buf: b,
        out,
        send: cx.direction == Direction::Send,
        prefix_len: cx.prefix_len,
        base,
        stack: Vec::with_capacity(16),
        next_id: 0,
        next_msg: 0,
        in_msg: false,
        answers: Vec::new(),
        accepted: HashSet::new(),
        last_action: None,
        blobs: Vec::new(),
        text_owners: HashSet::new(),
        keys: Keys::default(),
    };
    let r = super::walk_one(b, i, &mut v);
    // A message cut off at the end of the window still yields what was read.
    if v.in_msg {
        v.flush();
    }
    if v.keys.refused() {
        return Err(ParseError::Malformed("mcp: not a JSON-RPC message"));
    }
    match r {
        Ok(false) => Ok(()),
        Ok(true) if complete_event => Err(ParseError::Malformed("mcp: truncated SSE event")),
        Ok(true) => {
            out.truncated = true;
            Ok(())
        }
        Err(_) => Err(ParseError::Malformed("mcp: malformed JSON")),
    }
}

/// What the keys of a JSON-RPC body showed, one message at a time (shared with the A2A adapter). A body that would
/// pass with text unread is refused.
#[derive(Default)]
pub(crate) struct Keys {
    /// The open message has a key.
    any: bool,
    /// The open message has a key the adapter reads.
    known: bool,
    refused: bool,
}

impl Keys {
    /// A message opens.
    pub(crate) fn open(&mut self) {
        self.any = false;
        self.known = false;
    }

    /// A key of the open message.
    pub(crate) fn see(&mut self, known: bool) {
        self.any = true;
        self.known |= known;
    }

    /// The message is complete: one with keys but none that is read is another format's. (An empty one hides
    /// nothing.)
    pub(crate) fn close(&mut self) {
        self.refused |= self.any && !self.known;
    }

    /// Refuse the body.
    pub(crate) fn refuse(&mut self) {
        self.refused = true;
    }

    /// Whether the body is refused.
    pub(crate) fn refused(&self) -> bool {
        self.refused
    }
}

/// The members of a JSON-RPC message.
const RPC_KEYS: &[&[u8]] = &[b"jsonrpc", b"method", b"params", b"result", b"error"];

/// The text-bearing fields of a content block and of an embedded resource.
const BLOCK_FIELDS: &[&[u8]] = &[
    b"text",
    b"data",
    b"resource",
    b"uri",
    b"title",
    b"name",
    b"description",
];
const RESOURCE_FIELDS: &[&[u8]] = &[b"text", b"blob"];

/// The fields of an ask's `params`, and of a tool in a list.
const ASK_FIELDS: &[&[u8]] = &[
    b"message",
    b"systemPrompt",
    b"url",
    b"data",
    b"messages",
    b"tools",
    b"requestedSchema",
];
const TOOL_FIELDS: &[&[u8]] = &[b"description", b"inputSchema", b"outputSchema"];

/// The objects of a client's message. (An elicitation answer's `content` is free-form.)
const SEND_SHAPES: &[Shape] = &[
    (&[], &[b"params", b"result", b"error"]),
    (
        &["params"],
        &[
            b"arguments",
            b"argument",
            b"context",
            b"uri",
            b"inputResponses",
        ],
    ),
    (&["params", "argument"], &[b"value"]),
    (&["params", "context"], &[b"arguments"]),
    (&["params", "inputResponses", "*"], &[b"action", b"content"]),
    (&["result"], &[b"action", b"content"]),
    (&["error"], &[b"message", b"data"]),
];

/// The objects of a server's message.
const OUTPUT_SHAPES: &[Shape] = &[
    (&[], &[b"params", b"result", b"error"]),
    (&["error"], &[b"message", b"data"]),
    (
        &["result"],
        &[
            b"content",
            b"structuredContent",
            b"contents",
            b"description",
            b"messages",
            b"completion",
            b"tools",
            b"resources",
            b"resourceTemplates",
            b"prompts",
            b"instructions",
            b"inputRequests",
            b"statusMessage",
            b"task",
            b"tasks",
        ],
    ),
    (&["result", "task"], &[b"statusMessage"]),
    (&["result", "tasks", "#"], &[b"statusMessage"]),
    (&["result", "content", "#"], BLOCK_FIELDS),
    (&["result", "content", "#", "resource"], RESOURCE_FIELDS),
    (&["result", "contents", "#"], RESOURCE_FIELDS),
    (&["result", "messages", "#"], &[b"content"]),
    (&["result", "messages", "#", "content"], BLOCK_FIELDS),
    (
        &["result", "messages", "#", "content", "resource"],
        RESOURCE_FIELDS,
    ),
    (&["result", "completion"], &[b"values"]),
    (&["result", "tools", "#"], TOOL_FIELDS),
    (&["result", "resources", "#"], &[b"description"]),
    (&["result", "resourceTemplates", "#"], &[b"description"]),
    (&["result", "prompts", "#"], &[b"description", b"arguments"]),
    (
        &["result", "prompts", "#", "arguments", "#"],
        &[b"description"],
    ),
    (&["result", "inputRequests", "*"], &[b"params"]),
    (&["result", "inputRequests", "*", "params"], ASK_FIELDS),
    (
        &["result", "inputRequests", "*", "params", "messages", "#"],
        &[b"content"],
    ),
    (&["params"], ASK_FIELDS),
    (&["params", "messages", "#"], &[b"content"]),
    (&["params", "messages", "#", "content"], BLOCK_FIELDS),
    (&["params", "messages", "#", "content", "#"], BLOCK_FIELDS),
    (&["params", "tools", "#"], TOOL_FIELDS),
];

/// A string inside a content block, by its path below the block.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece {
    Text,
    Url,
    Opaque,
    Blob,
    Mime,
    /// A tool description offered to a model: `tool_description`.
    Desc,
    Skip,
}

/// How far below `content` a sampling block's `input`/`structuredContent` key is looked for. In a block it sits
/// at `content.input` or `content[i].input` (position 0 or 1); the window is a little wider than that, so an
/// `input` key at position 2 or 3 is read as free-form too (over-screening, never under). Scanning the whole
/// path would make a deeply nested value cost depth x depth (one scan of the growing path per string).
const SAMPLING_SCAN: usize = 4;

/// The capacity above which `flush` drops a per-message set rather than clearing it (see there).
const SMALL_SET: usize = 64;

/// A string inside a sampling content value (`content` is one block or an array of blocks); `rest` is the
/// path below `content`. Tool-use `input` and tool-result `structuredContent` are free-form: every string.
fn sampling_piece(rest: &[PathSeg<'_>]) -> Piece {
    let scan = &rest[..rest.len().min(SAMPLING_SCAN)];
    work(scan.len() as u64);
    if scan.iter().any(|s| {
        matches!(
            s,
            PathSeg::Key(b"input") | PathSeg::Key(b"structuredContent")
        )
    }) {
        return Piece::Text;
    }
    // A resource embedded in a block or in a tool result's content, or linked from the latter. (A block's own
    // `name` is a tool's.)
    match rest {
        [.., PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"uri")] => {
            return Piece::Url
        }
        [.., PathSeg::Key(b"content"), PathSeg::Index(_), PathSeg::Key(b"title" | b"name")] => {
            return Piece::Text
        }
        [.., PathSeg::Key(b"resource"), PathSeg::Key(b"blob")] => return Piece::Blob,
        [.., PathSeg::Key(b"resource"), PathSeg::Key(b"mimeType")] => return Piece::Mime,
        _ => {}
    }
    match last_key(rest) {
        Some(b"text") | Some(b"description") => Piece::Text,
        Some(b"data") | Some(b"blob") => Piece::Opaque,
        _ => Piece::Skip,
    }
}

/// A string inside one MCP content block (`ContentBlock`), `rest` being the path below the block.
fn block_piece(rest: &[PathSeg<'_>]) -> Piece {
    match rest {
        // `uri`, `title` and `name`: a resource link's.
        [PathSeg::Key(b"text" | b"description" | b"title" | b"name")] => Piece::Text,
        [PathSeg::Key(b"uri")] => Piece::Url,
        [PathSeg::Key(b"data")] => Piece::Opaque,
        [PathSeg::Key(b"resource"), PathSeg::Key(b"text")] => Piece::Text,
        [PathSeg::Key(b"resource"), PathSeg::Key(b"blob")] => Piece::Blob,
        [PathSeg::Key(b"resource"), PathSeg::Key(b"mimeType")] => Piece::Mime,
        _ => Piece::Skip,
    }
}

/// A string inside an ask's `params` (elicitation or sampling, relayed or server-initiated).
fn ask_piece(rest: &[PathSeg<'_>]) -> Piece {
    match rest {
        [PathSeg::Key(b"message")] | [PathSeg::Key(b"systemPrompt")] => Piece::Text,
        [PathSeg::Key(b"url")] => Piece::Url,
        [PathSeg::Key(b"data"), ..] => Piece::Text,
        [PathSeg::Key(b"messages"), _, PathSeg::Key(b"content"), tail @ ..] => sampling_piece(tail),
        // Tools offered to the client's model in a sampling request (2025-11-25), read as in `tools/list`.
        [PathSeg::Key(b"tools"), _, PathSeg::Key(b"description")] => Piece::Desc,
        [PathSeg::Key(b"tools"), _, PathSeg::Key(b"inputSchema" | b"outputSchema"), ..]
            if matches!(last_key(rest), Some(b"description")) =>
        {
            Piece::Desc
        }
        [PathSeg::Key(b"requestedSchema"), ..] => match last_key(rest) {
            Some(b"description") | Some(b"title") => Piece::Text,
            _ => Piece::Skip,
        },
        _ => Piece::Skip,
    }
}

/// The same `inputResponses` key occurrence (both `None`: the message's own `result`). Keys are slices of the
/// body, so this compares position and length in O(1), never the key bytes; equal names at different places
/// just miss and are looked up by value.
fn same_entry(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => std::ptr::eq(x, y),
        _ => false,
    }
}

/// An answer string held until its answer's shape (elicitation or sampling) is known.
struct Answer<'b> {
    /// The `inputResponses` key, or `None` for the message's own `result`.
    entry: Option<&'b [u8]>,
    /// How a sampling answer reads it.
    sampling: Piece,
    /// The id of the object holding it.
    owner: u32,
    s: JStr,
}

/// A base64 blob held until its object's `mimeType` is known.
struct Blob {
    /// The id of the object holding it.
    owner: u32,
    /// What its text is.
    kind: SpanKind,
    /// The sampling answer it belongs to.
    msg: Option<u32>,
    s: JStr,
}

struct Msg<'b, 'o> {
    buf: &'b [u8],
    out: &'o mut Parsed,
    send: bool,
    prefix_len: usize,
    /// Path depth of a message: 0 for a single message, 1 inside a batch.
    base: usize,
    /// Ids of the open containers.
    stack: Vec<u32>,
    next_id: u32,
    /// Distinct message IDs assigned to sampling answers across batch entries and `inputResponses`.
    next_msg: u32,
    in_msg: bool,
    answers: Vec<Answer<'b>>,
    /// Answers that carry `action` (elicitation results).
    accepted: HashSet<Option<&'b [u8]>>,
    /// The entry the last `action` was recorded for (see [`same_entry`]).
    last_action: Option<Option<&'b [u8]>>,
    /// The message's base64 blobs.
    blobs: Vec<Blob>,
    /// Ids of the objects whose `mimeType` is `text/*`.
    text_owners: HashSet<u32>,
    keys: Keys,
}

impl<'b> Msg<'b, '_> {
    fn push(&mut self, s: JStr, kind: SpanKind) {
        push_value(self.out, self.buf, s, kind, true, false);
    }

    /// Note the key `p` ends in, or an element of a batch that is no message.
    fn note(&mut self, p: &[PathSeg<'b>], is_obj: bool) {
        if self.base == 1 && p.len() == 1 && !is_obj {
            self.keys.refuse();
        }
        let Some(p) = p.get(self.base..) else { return };
        if let [PathSeg::Key(k)] = p {
            self.keys.see(RPC_KEYS.contains(k));
        }
        let shapes = if self.send {
            SEND_SHAPES
        } else {
            OUTPUT_SHAPES
        };
        if hides_field(p, shapes) {
            self.keys.refuse();
        }
    }

    fn piece(&mut self, piece: Piece, s: JStr, kind: SpanKind, owner: u32) {
        match piece {
            Piece::Text => self.push(s, kind),
            Piece::Url => self.push(s, SpanKind::Url),
            Piece::Desc => self.push(s, SpanKind::ToolDescription),
            Piece::Opaque => self.out.opaque_parts += u32::from(s.raw_start > self.prefix_len),
            Piece::Blob => self.blobs.push(Blob {
                owner,
                kind,
                msg: None,
                s,
            }),
            Piece::Mime => {
                if is_text_media(&value(self.buf, s)) {
                    self.text_owners.insert(owner);
                }
            }
            Piece::Skip => {}
        }
    }

    /// A string under `params`, `rest` being the path below it.
    fn params(&mut self, rest: &[PathSeg<'b>], s: JStr, owner: u32) {
        if !self.send {
            let piece = ask_piece(rest);
            self.piece(piece, s, SpanKind::AgentMessage, owner);
            return;
        }
        if path_starts(rest, &["arguments"])
            || path_is(rest, &["argument", "value"])
            || path_starts(rest, &["context", "arguments"])
        {
            self.push(s, SpanKind::ToolArgs);
        } else if path_is(rest, &["uri"]) {
            self.push(s, SpanKind::Url);
        } else if let [PathSeg::Key(b"inputResponses"), PathSeg::Key(k), tail @ ..] = rest {
            self.answer(Some(*k), tail, s, owner);
        }
    }

    /// A string in an answer (an elicitation or sampling result), `rest` being the path below the answer.
    fn answer(&mut self, entry: Option<&'b [u8]>, rest: &[PathSeg<'b>], s: JStr, owner: u32) {
        match rest {
            [PathSeg::Key(b"action")] => {
                // Repeated `action` keys of one entry insert (and hash the entry key) once.
                if !matches!(self.last_action, Some(e) if same_entry(e, entry)) {
                    work(1);
                    self.accepted.insert(entry);
                    self.last_action = Some(entry);
                }
            }
            [PathSeg::Key(b"content"), tail @ ..] => self.answers.push(Answer {
                entry,
                sampling: sampling_piece(tail),
                owner,
                s,
            }),
            _ => {}
        }
    }

    /// A string under `result` at output, `rest` being the path below it.
    fn result(&mut self, rest: &[PathSeg<'b>], s: JStr, owner: u32) {
        use SpanKind::{ToolDescription as Desc, ToolResult as Res};
        if rest.iter().any(|seg| matches!(seg, PathSeg::Key(b"_meta"))) {
            self.push(s, Res);
            return;
        }
        let rest = match rest {
            [PathSeg::Key(b"result"), inner @ ..] if !inner.is_empty() => inner,
            [PathSeg::Key(b"error"), PathSeg::Key(b"message")]
            | [PathSeg::Key(b"error"), PathSeg::Key(b"data"), ..] => {
                self.push(s, Res);
                return;
            }
            r => r,
        };
        match rest {
            [PathSeg::Key(b"content"), PathSeg::Index(_), tail @ ..] => {
                let piece = block_piece(tail);
                self.piece(piece, s, Res, owner);
            }
            [PathSeg::Key(b"structuredContent"), ..] => self.push(s, Res),
            [PathSeg::Key(b"contents"), PathSeg::Index(_), PathSeg::Key(k)] => {
                let piece = match *k {
                    b"text" => Piece::Text,
                    b"blob" => Piece::Blob,
                    b"mimeType" => Piece::Mime,
                    _ => Piece::Skip,
                };
                self.piece(piece, s, Res, owner);
            }
            [PathSeg::Key(b"description")] => self.push(s, Res),
            [PathSeg::Key(b"messages"), PathSeg::Index(_), PathSeg::Key(b"content"), tail @ ..] => {
                // One block per prompt message; tolerate an array of them.
                let tail = match tail {
                    [PathSeg::Index(_), t @ ..] => t,
                    t => t,
                };
                let piece = block_piece(tail);
                self.piece(piece, s, Res, owner);
            }
            [PathSeg::Key(b"completion"), PathSeg::Key(b"values"), PathSeg::Index(_)] => {
                self.push(s, Res)
            }
            [PathSeg::Key(b"tools"), PathSeg::Index(_), PathSeg::Key(b"description")] => {
                self.push(s, Desc)
            }
            [PathSeg::Key(b"tools"), PathSeg::Index(_), PathSeg::Key(b"inputSchema" | b"outputSchema"), ..]
                if matches!(last_key(rest), Some(b"description")) =>
            {
                self.push(s, Desc)
            }
            [PathSeg::Key(b"resources" | b"resourceTemplates" | b"prompts"), PathSeg::Index(_), PathSeg::Key(b"description")]
            | [PathSeg::Key(b"prompts"), PathSeg::Index(_), PathSeg::Key(b"arguments"), PathSeg::Index(_), PathSeg::Key(b"description")]
            | [PathSeg::Key(b"instructions")] => self.push(s, Desc),
            [PathSeg::Key(b"inputRequests"), _, PathSeg::Key(b"params"), tail @ ..] => {
                let piece = ask_piece(tail);
                self.piece(piece, s, SpanKind::AgentMessage, owner);
            }
            [PathSeg::Key(b"statusMessage")]
            | [PathSeg::Key(b"task"), PathSeg::Key(b"statusMessage")]
            | [PathSeg::Key(b"tasks"), PathSeg::Index(_), PathSeg::Key(b"statusMessage")] => {
                self.push(s, Res)
            }
            _ => {}
        }
    }

    /// The end of a message: resolve held answers and blobs, reset.
    fn flush(&mut self) {
        let answers = std::mem::take(&mut self.answers);
        // An entry's strings are contiguous, so its key is hashed once per run, not once per string.
        let mut last: Option<(Option<&'b [u8]>, bool)> = None;
        // The last sampling answer's message id, reused for the rest of its run.
        let mut last_sampling: Option<(Option<&'b [u8]>, u32)> = None;
        for a in &answers {
            let cached = last.and_then(|(e, hit)| same_entry(e, a.entry).then_some(hit));
            let accepted = match cached {
                Some(hit) => hit,
                None => {
                    work(1);
                    let hit = self.accepted.contains(&a.entry);
                    last = Some((a.entry, hit));
                    hit
                }
            };
            if accepted {
                // An elicitation answer: every value the user typed or chose.
                self.push(a.s, SpanKind::User);
            } else {
                let msg_id = match last_sampling {
                    Some((entry, id)) if same_entry(entry, a.entry) => id,
                    _ => {
                        let id = self.next_msg;
                        self.next_msg = self.next_msg.wrapping_add(1);
                        last_sampling = Some((a.entry, id));
                        id
                    }
                };
                let (from, held) = (self.out.streams.len(), self.blobs.len());
                self.piece(a.sampling, a.s, SpanKind::User, a.owner);
                tag_msg(self.out, from, Some(msg_id));
                for blob in &mut self.blobs[held..] {
                    blob.msg = Some(msg_id);
                }
            }
        }
        let blobs = std::mem::take(&mut self.blobs);
        for blob in &blobs {
            let s = blob.s;
            work(1);
            // Only the first window containing the opening quote counts a blob.
            // A complete text blob still needs decoding, including on replay.
            if !s.complete || !self.text_owners.contains(&blob.owner) {
                self.out.opaque_parts += u32::from(s.raw_start > self.prefix_len);
                continue;
            }
            let from = self.out.streams.len();
            push_base64_single(self.out, self.buf, s, blob.kind, true, false, true);
            tag_msg(self.out, from, blob.msg);
        }
        // Clearing a non-empty set walks its whole capacity, which never shrinks: after one big message every
        // later message of the batch would pay for it. A grown set is dropped instead.
        if self.accepted.capacity() > SMALL_SET {
            self.accepted = HashSet::new();
        } else {
            self.accepted.clear();
        }
        self.last_action = None;
        if self.text_owners.capacity() > SMALL_SET {
            self.text_owners = HashSet::new();
        } else {
            self.text_owners.clear();
        }
        self.in_msg = false;
    }
}

impl<'b> Visitor<'b> for Msg<'b, '_> {
    fn enter(&mut self, p: &[PathSeg<'b>], is_obj: bool) {
        self.note(p, is_obj);
        self.stack.push(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        if is_obj && p.len() == self.base {
            self.keys.open();
            if self.in_msg {
                self.flush();
            }
            self.in_msg = true;
        }
    }

    fn leave(&mut self, p: &[PathSeg<'b>], is_obj: bool) {
        self.stack.pop();
        if is_obj && p.len() == self.base && self.in_msg {
            self.keys.close();
            self.flush();
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'b>], raw: &'b [u8]) {
        if raw != b"null" {
            self.note(p, false);
        }
        // Free-form values hold numbers beside strings: both are read the same way. (Base64 is never a number.)
        if last_key(p) != Some(b"blob".as_slice()) {
            if let Some(s) = number_token(self.buf, raw) {
                self.string(p, s);
            }
        }
    }

    /// Also a long number (see `scalar`).
    fn string(&mut self, p: &[PathSeg<'b>], s: JStr) {
        self.note(p, false);
        if !self.in_msg || p.len() <= self.base {
            return;
        }
        let p = &p[self.base..];
        let owner = self.stack.last().copied().unwrap_or(0);
        match p {
            [PathSeg::Key(b"params"), PathSeg::Key(b"statusMessage")] if !self.send => {
                self.push(s, SpanKind::ToolResult)
            }
            [PathSeg::Key(b"params"), rest @ ..] => self.params(rest, s, owner),
            [PathSeg::Key(b"result"), rest @ ..] if self.send => self.answer(None, rest, s, owner),
            [PathSeg::Key(b"result"), rest @ ..] => self.result(rest, s, owner),
            // Not only a server's: a client's error answer goes upstream like its results. (`error` as a string is an
            // HTTP error body's, such as OAuth's.)
            [PathSeg::Key(b"error")]
            | [PathSeg::Key(b"error"), PathSeg::Key(b"message")]
            | [PathSeg::Key(b"error"), PathSeg::Key(b"data"), ..] => {
                let kind = if self.send {
                    SpanKind::User
                } else {
                    SpanKind::ToolResult
                };
                self.push(s, kind)
            }
            _ => {}
        }
    }
}

work_counter!();

#[cfg(test)]
mod tests {
    use super::*;

    /// The parse's result and the lookups it counted.
    fn measured(buf: &[u8], direction: Direction) -> (Parsed, u64) {
        WORK.with(|w| w.set(0));
        let out = super::super::test_parse(&ADAPTER, buf, direction, "/mcp", "application/json");
        (out, WORK.with(|w| w.get()))
    }

    fn texts(p: &Parsed) -> Vec<(SpanKind, Vec<u8>)> {
        p.streams.iter().map(|s| (s.kind, s.text.clone())).collect()
    }

    #[test]
    fn elicitation_answers_one_lookup_per_string() {
        // F271 (deterministic): one hashed accepted-answer lookup per answer string, however many answers.
        const N: usize = 2000;
        let mut body = String::from(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"inputResponses\":{",
        );
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            let v = if i.is_multiple_of(500) {
                format!("e{i}")
            } else {
                String::new()
            };
            body.push_str(&format!(
                "\"k{i:05}\":{{\"content\":{{\"v\":\"{v}\"}},\"action\":\"accept\"}}"
            ));
        }
        // A sampling answer: only the block's text, not its `type`.
        body.push_str(
            ",\"s\":{\"role\":\"assistant\",\"content\":{\"type\":\"text\",\"text\":\"sampled\"}}}}}",
        );
        let (p, w) = measured(body.as_bytes(), Direction::Send);
        // Per elicitation entry: one `action` insert, one one-segment content scan and one lookup. The sampling
        // answer: two one-segment scans (`type`, `text`) and one lookup for its run.
        assert_eq!(w, 3 * N as u64 + 3, "work {w}");
        let t = texts(&p);
        assert_eq!(t.len(), N / 500 + 1);
        assert!(t.contains(&(SpanKind::User, b"e0".to_vec())));
        assert!(t.contains(&(SpanKind::User, b"e1500".to_vec())));
        assert!(t.contains(&(SpanKind::User, b"sampled".to_vec())));
    }

    #[test]
    fn blob_media_types_one_lookup_per_blob() {
        // F320 (deterministic): one hashed media-type lookup per blob, however many blobs share the message.
        const N: usize = 2000;
        let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"contents\":[");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            // `dGV4dA==` is "text".
            let mime = if i.is_multiple_of(500) {
                "text/plain"
            } else {
                "image/png"
            };
            body.push_str(&format!(
                "{{\"uri\":\"f{i}\",\"blob\":\"dGV4dA==\",\"mimeType\":\"{mime}\"}}"
            ));
        }
        body.push_str("]}}");
        let (p, w) = measured(body.as_bytes(), Direction::Output);
        assert_eq!(w, N as u64, "work {w}");
        assert_eq!(p.streams.len(), N / 500);
        assert!(p
            .streams
            .iter()
            .all(|s| s.kind == SpanKind::ToolResult && s.text == b"text"));
        assert_eq!(p.opaque_parts as usize, N - N / 500);
    }

    #[test]
    fn deep_sampling_content_scans_a_bounded_prefix() {
        // R90: every string under a sampling answer's `content` scanned its whole path for `input`, so a value
        // nested D deep with a string at every level cost D x D. Now each string scans at most SAMPLING_SCAN.
        // Stay within `json::MAX_JSON_DEPTH` (128) while still >> `SAMPLING_SCAN` (4).
        const D: usize = 100;
        let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":");
        for _ in 0..D {
            body.push_str("{\"s\":\"x\",\"n\":");
        }
        body.push_str("{\"s\":\"x\"}");
        for _ in 0..D {
            body.push('}');
        }
        body.push_str("}}");
        let (p, w) = measured(body.as_bytes(), Direction::Send);
        // D + 1 strings, each at most SAMPLING_SCAN segments, and one lookup for the run.
        assert!(w <= (SAMPLING_SCAN * (D + 1) + 1) as u64, "work {w}");
        assert!(p.streams.is_empty());

        // Tool-use `input` is still read however deep its strings sit.
        let mut body = String::from(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"f\",\"input\":",
        );
        for _ in 0..20 {
            body.push_str("{\"a\":");
        }
        body.push_str("\"deep\"");
        for _ in 0..20 {
            body.push('}');
        }
        body.push_str("}]}}");
        let (p, _) = measured(body.as_bytes(), Direction::Send);
        assert_eq!(texts(&p), vec![(SpanKind::User, b"deep".to_vec())]);
    }

    #[test]
    fn flush_drops_grown_sets() {
        // R32: flush cleared `accepted`/`text_owners` in place, and clearing a non-empty set walks its whole
        // (never shrinking) capacity, so one big message made every later message of a batch cost as much.
        let keys: Vec<Vec<u8>> = (0..4096u32).map(|i| i.to_string().into_bytes()).collect();
        let buf: &[u8] = b"[]";
        let mut out = Parsed::default();
        let mut v = Msg {
            buf,
            out: &mut out,
            send: true,
            prefix_len: 0,
            base: 1,
            stack: Vec::new(),
            next_id: 0,
            next_msg: 0,
            in_msg: true,
            answers: Vec::new(),
            accepted: HashSet::new(),
            last_action: None,
            blobs: Vec::new(),
            text_owners: HashSet::new(),
            keys: Keys::default(),
        };
        for (i, k) in keys.iter().enumerate() {
            v.accepted.insert(Some(k.as_slice()));
            v.text_owners.insert(i as u32);
        }
        v.flush();
        // A later one-entry message clears a small set, not the big message's capacity.
        v.in_msg = true;
        v.accepted.insert(None);
        v.text_owners.insert(0);
        v.flush();
        assert!(v.accepted.is_empty() && v.text_owners.is_empty());
        assert!(
            v.accepted.capacity() <= SMALL_SET,
            "{}",
            v.accepted.capacity()
        );
        assert!(
            v.text_owners.capacity() <= SMALL_SET,
            "{}",
            v.text_owners.capacity()
        );
    }

    #[test]
    fn long_entry_key_is_hashed_once_per_run() {
        // R91: flush hashed the `inputResponses` key once per held answer string (strings x key length), and
        // every repeated `action` hashed it again. Now one insert per entry and one lookup per run of strings.
        const M: usize = 200;
        let key = "k".repeat(4096);
        let mut body = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"t\",\"inputResponses\":{{\"{key}\":{{"
        );
        for _ in 0..50 {
            body.push_str("\"action\":\"accept\",");
        }
        body.push_str("\"content\":{");
        for i in 0..M {
            if i > 0 {
                body.push(',');
            }
            let v = if i == 0 { "e0" } else { "" };
            body.push_str(&format!("\"v{i}\":\"{v}\""));
        }
        body.push_str("}}}}}");
        let (p, w) = measured(body.as_bytes(), Direction::Send);
        // One insert, M one-segment content scans, one lookup.
        assert_eq!(w, M as u64 + 2, "work {w}");
        assert_eq!(texts(&p), vec![(SpanKind::User, b"e0".to_vec())]);
    }

    #[test]
    fn text_blobs_in_sampling_content_are_decoded() {
        // The blob is "card 4111 1111 1111 1111".
        let content = |mime: &str| {
            format!(
                "[{{\"type\":\"tool_result\",\"toolUseId\":\"t\",\"content\":[{{\"type\":\"resource\",\"resource\":{{\"uri\":\"u\",\"mimeType\":\"{mime}\",\"blob\":\"Y2FyZCA0MTExIDExMTEgMTExMSAxMTEx\"}}}}]}}]"
            )
        };
        let answer = |mime: &str| {
            let content = content(mime);
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"role\":\"user\",\"content\":{content}}}}}"
            )
        };
        let ask = |mime: &str| {
            let content = content(mime);
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sampling/createMessage\",\"params\":{{\"messages\":[{{\"role\":\"user\",\"content\":{content}}}],\"maxTokens\":5}}}}"
            )
        };
        let card = b"card 4111 1111 1111 1111".to_vec();

        let (p, _) = measured(answer("text/plain").as_bytes(), Direction::Send);
        assert_eq!(texts(&p), vec![(SpanKind::User, card.clone())]);
        assert!(p.streams[0].msg.is_some());
        assert_eq!(p.opaque_parts, 0);

        let (p, _) = measured(ask("text/plain").as_bytes(), Direction::Output);
        assert_eq!(texts(&p), vec![(SpanKind::AgentMessage, card)]);
        assert_eq!(p.opaque_parts, 0);

        for (body, direction) in [
            (answer("image/png"), Direction::Send),
            (ask("image/png"), Direction::Output),
        ] {
            let (p, _) = measured(body.as_bytes(), direction);
            assert!(p.streams.is_empty());
            assert_eq!(p.opaque_parts, 1);
        }
    }

    #[test]
    fn sampling_answer_ids_cost_linear_work() {
        // Every string of an answer without `action` compared its entry with all the entries before it (N x N).
        const N: usize = 2000;
        let mut body = String::from(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"inputResponses\":{",
        );
        for i in 0..N {
            body.push_str(&format!(
                "\"k{i}\":{{\"content\":{{\"type\":\"text\",\"text\":\"x\"}}}},"
            ));
        }
        // Many strings in the last entry, after all the others.
        body.push_str("\"last\":{\"content\":[");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            body.push_str("{\"text\":\"y\"}");
        }
        body.push_str("]}}}}");
        let (p, w) = measured(body.as_bytes(), Direction::Send);
        assert_eq!(p.streams.len(), 2 * N);
        assert_eq!(p.streams[0].msg, Some(0));
        assert_eq!(p.streams[N - 1].msg, Some(N as u32 - 1));
        assert!(p.streams[N..].iter().all(|s| s.msg == Some(N as u32)));
        assert!(w <= 7 * N as u64, "work {w}");
    }
}
