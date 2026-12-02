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
//!   `params.context.arguments` (`completion/complete`): every string is `tool_args`;
//! - `params.uri` (`resources/read`, `resources/subscribe`): `url`;
//! - `params.inputResponses` (an MRTR retry) and `result` (an elicitation or sampling answer): `user`. An
//!   elicitation answer (`action` present) has every string under `content` read; a sampling answer has its
//!   content blocks' text, tool-use `input` and tool-result content read, not their structural fields.
//!
//! At **output** (server → caller):
//! - `result.content[]` (text, resource-link descriptions, embedded resources), `result.structuredContent`
//!   (every string, so a value masked in `content[]` is found and masked there too), `resources/read`
//!   `result.contents[]`, `prompts/get` `result.description` and `result.messages[].content`,
//!   `completion/complete` values and `error.message`/`error.data`: `tool_result`;
//! - `tools/list` descriptions (the tool's and every `description` inside `inputSchema`/`outputSchema`),
//!   `resources/list`, `resources/templates/list` and `prompts/list` descriptions (and prompt argument
//!   descriptions), and `initialize` `result.instructions`: `tool_description`;
//! - relayed `result.inputRequests[*].params` and server-initiated requests' `params` (elicitation `message`
//!   and `requestedSchema` descriptions, sampling `messages[].content` text and `systemPrompt`):
//!   `agent_message`; an elicitation `url`: `url`.
//!
//! Base64 blobs (`resource.blob`, `contents[].blob`) with a `text/*` `mimeType` are decoded and screened;
//! other blobs, images and audio are opaque. MCP has no history: every span is new, none is signed.

use std::collections::HashSet;

use super::{
    is_text_media, push_base64, push_single, sse_events, value, Adapter, Cx, ParseError, Parsed,
};
use crate::json::{self, path_is, path_starts, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::Stream;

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
        if cx.is_sse(buf) {
            for ev in sse_events(buf, 0) {
                // An event whose data is not JSON (the legacy SSE transport's `endpoint` URI) carries no message
                // and is skipped. A JSON event that is malformed can't be screened, so the body fails; one cut
                // off at the end of the window is read as far as it goes.
                let first: Option<u8> = buf[ev.data_start..ev.data_end]
                    .iter()
                    .copied()
                    .find(|&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'));
                if !matches!(first, None | Some(b'{') | Some(b'[')) {
                    continue;
                }
                parse_body(buf, ev.data_start, ev.data_end, send, out)?;
            }
            return Ok(());
        }
        parse_body(buf, 0, buf.len(), send, out)
    }
}

/// Parse one JSON-RPC message or batch in `buf[start..end]`.
fn parse_body(
    buf: &[u8],
    start: usize,
    end: usize,
    send: bool,
    out: &mut Parsed,
) -> Result<(), ParseError> {
    let b = &buf[..end];
    let mut i = start;
    while i < end && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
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
        send,
        base,
        stack: Vec::with_capacity(16),
        next_id: 0,
        in_msg: false,
        answers: Vec::new(),
        accepted: HashSet::new(),
        blobs: Vec::new(),
        text_owners: HashSet::new(),
    };
    let r = json::walk(b, i, &mut v);
    // A message cut off at the end of the window still yields what was read.
    if v.in_msg {
        v.flush();
    }
    r.map(|_| ())
        .map_err(|_| ParseError::Malformed("mcp: malformed JSON"))
}

/// A string inside a content block, by its path below the block.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece {
    Text,
    Url,
    Opaque,
    Blob,
    Mime,
    Skip,
}

fn last_key<'b>(p: &[PathSeg<'b>]) -> Option<&'b [u8]> {
    match p.last() {
        Some(PathSeg::Key(k)) => Some(*k),
        _ => None,
    }
}

/// A string inside a sampling content value (`content` is one block or an array of blocks); `rest` is the
/// path below `content`. Tool-use `input` and tool-result `structuredContent` are free-form: every string.
fn sampling_piece(rest: &[PathSeg<'_>]) -> Piece {
    if rest.iter().any(|s| {
        matches!(
            s,
            PathSeg::Key(b"input") | PathSeg::Key(b"structuredContent")
        )
    }) {
        return Piece::Text;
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
        [PathSeg::Key(b"text")] | [PathSeg::Key(b"description")] => Piece::Text,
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
        [PathSeg::Key(b"messages"), _, PathSeg::Key(b"content"), tail @ ..] => sampling_piece(tail),
        [PathSeg::Key(b"requestedSchema"), ..] => match last_key(rest) {
            Some(b"description") | Some(b"title") => Piece::Text,
            _ => Piece::Skip,
        },
        _ => Piece::Skip,
    }
}

/// An answer string held until its answer's shape (elicitation or sampling) is known.
struct Answer<'b> {
    /// The `inputResponses` key, or `None` for the message's own `result`.
    entry: Option<&'b [u8]>,
    /// How a sampling answer reads it.
    sampling: Piece,
    s: JStr,
}

struct Msg<'b, 'o> {
    buf: &'b [u8],
    out: &'o mut Parsed,
    send: bool,
    /// Path depth of a message: 0 for a single message, 1 inside a batch.
    base: usize,
    /// Ids of the open containers.
    stack: Vec<u32>,
    next_id: u32,
    in_msg: bool,
    answers: Vec<Answer<'b>>,
    /// Answers that carry `action` (elicitation results).
    accepted: HashSet<Option<&'b [u8]>>,
    /// Base64 blobs, by the id of the object holding them.
    blobs: Vec<(u32, JStr)>,
    /// Ids of the objects whose `mimeType` is `text/*`.
    text_owners: HashSet<u32>,
}

impl<'b> Msg<'b, '_> {
    fn push(&mut self, s: JStr, kind: SpanKind) {
        push_single(self.out, self.buf, s, kind, true, false);
    }

    fn piece(&mut self, piece: Piece, s: JStr, kind: SpanKind, owner: u32) {
        match piece {
            Piece::Text => self.push(s, kind),
            Piece::Url => self.push(s, SpanKind::Url),
            Piece::Opaque => self.out.opaque_parts += 1,
            Piece::Blob => self.blobs.push((owner, s)),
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
            self.answer(Some(*k), tail, s);
        }
    }

    /// A string in an answer (an elicitation or sampling result), `rest` being the path below the answer.
    fn answer(&mut self, entry: Option<&'b [u8]>, rest: &[PathSeg<'b>], s: JStr) {
        match rest {
            [PathSeg::Key(b"action")] => {
                self.accepted.insert(entry);
            }
            [PathSeg::Key(b"content"), tail @ ..] => self.answers.push(Answer {
                entry,
                sampling: sampling_piece(tail),
                s,
            }),
            _ => {}
        }
    }

    /// A string under `result` at output, `rest` being the path below it.
    fn result(&mut self, rest: &[PathSeg<'b>], s: JStr, owner: u32) {
        use SpanKind::{ToolDescription as Desc, ToolResult as Res};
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
            _ => {}
        }
    }

    /// The end of a message: resolve held answers and blobs, reset.
    fn flush(&mut self) {
        let answers = std::mem::take(&mut self.answers);
        for a in &answers {
            if self.accepted.contains(&a.entry) {
                // An elicitation answer: every value the user typed or chose.
                self.push(a.s, SpanKind::User);
            } else {
                self.piece(a.sampling, a.s, SpanKind::User, 0);
            }
        }
        let blobs = std::mem::take(&mut self.blobs);
        for &(owner, s) in &blobs {
            if !self.text_owners.contains(&owner) {
                self.out.opaque_parts += 1;
                continue;
            }
            let mut st = Stream::new(SpanKind::ToolResult, true, false);
            if push_base64(&mut st, self.buf, s) {
                if !st.text.is_empty() {
                    self.out.streams.push(st);
                }
            } else {
                self.out.opaque_parts += 1;
            }
        }
        self.accepted.clear();
        self.text_owners.clear();
        self.in_msg = false;
    }
}

impl<'b> Visitor<'b> for Msg<'b, '_> {
    fn enter(&mut self, p: &[PathSeg<'b>], is_obj: bool) {
        self.stack.push(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        if is_obj && p.len() == self.base {
            if self.in_msg {
                self.flush();
            }
            self.in_msg = true;
        }
    }

    fn leave(&mut self, p: &[PathSeg<'b>], is_obj: bool) {
        self.stack.pop();
        if is_obj && p.len() == self.base && self.in_msg {
            self.flush();
        }
    }

    fn string(&mut self, p: &[PathSeg<'b>], s: JStr) {
        if !self.in_msg || p.len() <= self.base {
            return;
        }
        let p = &p[self.base..];
        let owner = self.stack.last().copied().unwrap_or(0);
        match p {
            [PathSeg::Key(b"params"), rest @ ..] => self.params(rest, s, owner),
            [PathSeg::Key(b"result"), rest @ ..] if self.send => self.answer(None, rest, s),
            [PathSeg::Key(b"result"), rest @ ..] => self.result(rest, s, owner),
            [PathSeg::Key(b"error"), PathSeg::Key(b"message")]
            | [PathSeg::Key(b"error"), PathSeg::Key(b"data"), ..]
                if !self.send =>
            {
                self.push(s, SpanKind::ToolResult)
            }
            _ => {}
        }
    }
}
