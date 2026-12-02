// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A (Agent2Agent): JSON-RPC and HTTP+JSON bodies, and their SSE streams.
//!
//! Three wire generations are read:
//! - **v0.1** (`tasks/send`, `tasks/sendSubscribe`, `tasks/resubscribe`): parts carry a `type` discriminator;
//!   artifacts carry `index`, `append` and `lastChunk` themselves.
//! - **v0.2/v0.3** (`message/send`, `message/stream`, `tasks/resubscribe`): parts carry `kind`; file parts are
//!   `{file: {bytes | uri, mimeType}}`; artifact updates carry `append`/`lastChunk` beside `artifact.artifactId`;
//!   a status update with `final: true` ends the stream.
//! - **v1.0** (`SendMessage`, `SendStreamingMessage`, `SubscribeToTask`): no discriminator (a part is `text`,
//!   `raw` + `mediaType`, `url` or `data`); roles are `ROLE_USER`/`ROLE_AGENT`; results are wrapped as
//!   `{task}`, `{message}`, `{statusUpdate}` or `{artifactUpdate}`.
//!
//! Responses are recognised by shape (GUARDRAILS §2), not by method: a result is a Message (`parts`), a Task
//! (`status.message.parts`, `history[].parts`, `artifacts[].parts`), a status update (`status.message.parts`),
//! an artifact update (`artifact.parts`) or a task list (`tasks[]`). The JSON-RPC `result` wrapper is optional,
//! so the HTTP+JSON binding reads the same way; a JSON-RPC batch (top-level array) is read element by element.
//!
//! Kinds: a message with role user is `user`, role agent is `agent_message`; artifacts are `agent_message`.
//! New: at send, the submitted message; at output, everything except `Task.history`. Text parts and the strings
//! inside data parts are screened; base64 file parts with a `text/*` media type are decoded and screened;
//! other files (bytes or URI) are opaque. Nothing in A2A is signed.
//!
//! In a stream, the text parts of one artifact (by `artifactId`, or `index` in v0.1) are joined into one stream
//! across `append: true` chunks; `lastChunk: true` or a `final: true` status update closes it.

use std::borrow::Cow;
use std::collections::HashMap;

use super::{
    is_text_media, push_base64, push_json, push_single, sse_events, tag_msg, value, Adapter, Cx,
    ParseError, Parsed,
};
use crate::json::{self, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::Stream;

/// The adapter.
pub struct A2a;

/// The instance.
pub static ADAPTER: A2a = A2a;

impl Adapter for A2a {
    fn name(&self) -> &'static str {
        "a2a"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        match cx.direction {
            Direction::Send => parse_doc(buf, out, true),
            Direction::Output if cx.is_sse(buf) => parse_stream(buf, out),
            Direction::Output => parse_doc(buf, out, false),
        }
    }
}

/// Where a message or artifact sits inside a result object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Slot {
    /// The object itself is a Message (or the request's message).
    Root,
    /// `status.message` (Task or status update).
    Status,
    /// `history[i]` (Task): history, not new.
    History,
    /// `artifacts[i]` (Task).
    Artifacts,
    /// `artifact` (artifact update event).
    ArtifactUpdate,
}

/// A message or artifact: batch element, `tasks[]` position (0 when not a list, else index + 1), slot, and the
/// position within `history[]`/`artifacts[]`.
type HKey = (u32, u32, Slot, u32);

/// One part's strings, held until the whole document is read (the discriminator can come last).
struct Part<'b> {
    holder: HKey,
    idx: u32,
    /// Every `kind`/`type` value, duplicates included: the part is read as each of them, so a second `kind` (or a
    /// `type` beside `kind`) can't switch off screening of what a keep-first receiver reads.
    disc: Vec<Cow<'b, [u8]>>,
    /// Every `text` value: a duplicate key is screened too, whichever copy the receiver keeps.
    text: Vec<JStr>,
    data: Vec<JStr>,
    /// Every `bytes`/`raw` value, for the same reason.
    bytes: Vec<JStr>,
    /// Any `mimeType`/`mediaType` copy is `text/*` (a duplicate can't turn decoding off).
    text_media: bool,
    uri: bool,
}

impl Part<'_> {
    fn new(holder: HKey, idx: u32) -> Self {
        Part {
            holder,
            idx,
            disc: Vec::new(),
            text: Vec::new(),
            data: Vec::new(),
            bytes: Vec::new(),
            text_media: false,
            uri: false,
        }
    }

    /// The part is of type `d` (by any of its discriminator copies), or carries no discriminator (v1.0).
    fn is(&self, d: &[u8]) -> bool {
        self.disc.is_empty() || self.disc.iter().any(|x| &x[..] == d)
    }
}

/// One JSON document (a body, or one SSE event's data).
struct Doc<'b> {
    buf: &'b [u8],
    request: bool,
    /// Each message's role (which may come after its parts), by holder.
    holders: HashMap<HKey, Cow<'b, [u8]>>,
    parts: Vec<Part<'b>>,
    append: bool,
    last_chunk: bool,
    final_: bool,
    artifact_id: Option<&'b [u8]>,
    artifact_index: Option<u32>,
}

impl<'b> Doc<'b> {
    fn new(buf: &'b [u8], request: bool) -> Self {
        Doc {
            buf,
            request,
            holders: HashMap::new(),
            parts: Vec::new(),
            append: false,
            last_chunk: false,
            final_: false,
            artifact_id: None,
            artifact_index: None,
        }
    }

    /// The part being read (a part's strings are contiguous in the document).
    fn part(&mut self, holder: HKey, idx: u32) -> &mut Part<'b> {
        let hit = matches!(self.parts.last(), Some(x) if x.holder == holder && x.idx == idx);
        if !hit {
            self.parts.push(Part::new(holder, idx));
        }
        let n = self.parts.len() - 1;
        &mut self.parts[n]
    }

    fn set_role(&mut self, key: HKey, role: Cow<'b, [u8]>) {
        self.holders.insert(key, role);
    }

    fn kind_of(&self, key: HKey) -> SpanKind {
        if matches!(key.2, Slot::Artifacts | Slot::ArtifactUpdate) {
            return SpanKind::AgentMessage;
        }
        let role = self.holders.get(&key).map(|r| &r[..]);
        match role {
            Some(b"user" | b"ROLE_USER") => SpanKind::User,
            Some(b"agent" | b"ROLE_AGENT") => SpanKind::AgentMessage,
            _ if self.request => SpanKind::User,
            _ => SpanKind::AgentMessage,
        }
    }

    fn is_new(&self, key: HKey) -> bool {
        self.request || key.2 != Slot::History
    }

    /// The identity artifact chunks are joined by.
    fn artifact_ident(&self) -> Vec<u8> {
        match (self.artifact_id, self.artifact_index) {
            (Some(id), _) => id.to_vec(),
            (None, Some(n)) => format!("#{n}").into_bytes(),
            (None, None) => Vec::new(),
        }
    }
}

/// Strip the envelope: `(batch element, tasks[] slot, path relative to the A2A object)`.
fn strip_root<'p, 'b>(
    p: &'p [PathSeg<'b>],
    request: bool,
) -> Option<(u32, u32, &'p [PathSeg<'b>])> {
    let (batch, p) = match p {
        [PathSeg::Index(n), rest @ ..] => (*n, rest),
        _ => (0, p),
    };
    if request {
        return match p {
            [PathSeg::Key(b"params"), PathSeg::Key(b"message"), rest @ ..] => {
                Some((batch, 0, rest))
            }
            // HTTP+JSON: the body is the SendMessageRequest.
            [PathSeg::Key(b"message"), rest @ ..] => Some((batch, 0, rest)),
            _ => None,
        };
    }
    let p = match p {
        [PathSeg::Key(b"result"), rest @ ..] => rest,
        _ => p,
    };
    Some(match p {
        [PathSeg::Key(b"task" | b"message" | b"statusUpdate" | b"artifactUpdate"), rest @ ..] => {
            (batch, 0, rest)
        }
        [PathSeg::Key(b"tasks"), PathSeg::Index(t), rest @ ..] => {
            (batch, t.saturating_add(1), rest)
        }
        _ => (batch, 0, p),
    })
}

/// Which message or artifact a path (relative to the A2A object) is in, and the path inside it.
fn classify<'p, 'b>(rest: &'p [PathSeg<'b>]) -> (Slot, u32, &'p [PathSeg<'b>]) {
    match rest {
        [PathSeg::Key(b"status"), PathSeg::Key(b"message"), r @ ..] => (Slot::Status, 0, r),
        [PathSeg::Key(b"history"), PathSeg::Index(i), r @ ..] => (Slot::History, *i, r),
        [PathSeg::Key(b"artifacts"), PathSeg::Index(i), r @ ..] => (Slot::Artifacts, *i, r),
        [PathSeg::Key(b"artifact"), r @ ..] => (Slot::ArtifactUpdate, 0, r),
        r => (Slot::Root, 0, r),
    }
}

impl<'b> Visitor<'b> for Doc<'b> {
    fn string(&mut self, p: &[PathSeg<'b>], s: JStr) {
        let Some((batch, task, rest)) = strip_root(p, self.request) else {
            return;
        };
        let (slot, item, r) = classify(rest);
        let key = (batch, task, slot, item);
        let buf = self.buf;
        match r {
            [PathSeg::Key(b"role")] => self.set_role(key, value(buf, s)),
            [PathSeg::Key(b"artifactId")] if slot == Slot::ArtifactUpdate => {
                self.artifact_id = Some(json::str_value(buf, s));
            }
            [PathSeg::Key(b"parts"), PathSeg::Index(j), tail @ ..] => {
                let part = self.part(key, *j);
                match tail {
                    [PathSeg::Key(b"kind" | b"type")] => part.disc.push(value(buf, s)),
                    [PathSeg::Key(b"text")] => part.text.push(s),
                    [PathSeg::Key(b"data"), ..] => part.data.push(s),
                    [PathSeg::Key(b"file"), PathSeg::Key(b"bytes")]
                    | [PathSeg::Key(b"raw" | b"bytes")] => part.bytes.push(s),
                    [PathSeg::Key(b"file"), PathSeg::Key(b"mimeType" | b"mediaType")]
                    | [PathSeg::Key(b"mimeType" | b"mediaType")] => {
                        part.text_media |= is_text_media(&value(buf, s))
                    }
                    [PathSeg::Key(b"file"), PathSeg::Key(b"uri" | b"url")]
                    | [PathSeg::Key(b"url" | b"uri")] => part.uri = true,
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'b>], raw: &'b [u8]) {
        if self.request {
            return;
        }
        let Some((_, _, rest)) = strip_root(p, false) else {
            return;
        };
        let on = raw == b"true";
        match rest {
            // v0.2+: beside the artifact; v0.1: inside it.
            [PathSeg::Key(b"append")] | [PathSeg::Key(b"artifact"), PathSeg::Key(b"append")] => {
                self.append |= on
            }
            [PathSeg::Key(b"lastChunk")]
            | [PathSeg::Key(b"artifact"), PathSeg::Key(b"lastChunk")] => self.last_chunk |= on,
            [PathSeg::Key(b"final")] => self.final_ |= on,
            [PathSeg::Key(b"artifact"), PathSeg::Key(b"index")] => {
                self.artifact_index = std::str::from_utf8(raw).ok().and_then(|x| x.parse().ok());
            }
            _ => {}
        }
    }
}

/// Artifact streams joined across `append` chunks of one SSE body.
#[derive(Default)]
struct ArtJoin {
    by_id: HashMap<Vec<u8>, usize>,
}

impl ArtJoin {
    /// The stream for artifact `id`: the existing one when `append`, otherwise a fresh one (the old one closes).
    fn stream(&mut self, out: &mut Parsed, id: &[u8], append: bool) -> usize {
        let fresh = |out: &mut Parsed| {
            out.streams
                .push(Stream::new(SpanKind::AgentMessage, true, false));
            out.streams.len() - 1
        };
        match self.by_id.get_mut(id) {
            Some(i) if append => *i,
            Some(i) => {
                out.streams[*i].open = false;
                let n = fresh(out);
                *i = n;
                n
            }
            None => {
                let n = fresh(out);
                self.by_id.insert(id.to_vec(), n);
                n
            }
        }
    }

    fn close_all(&self, out: &mut Parsed) {
        for &i in self.by_id.values() {
            out.streams[i].open = false;
        }
    }
}

/// Turn a read document into streams. `arts` joins artifact-update text (streams only).
fn emit(d: &Doc<'_>, buf: &[u8], out: &mut Parsed, mut arts: Option<&mut ArtJoin>) {
    let ident = d.artifact_ident();
    // The first text part of an artifact update starts or continues the artifact; later ones in the same event
    // continue it.
    let mut append = d.append;
    for part in &d.parts {
        let kind = d.kind_of(part.holder);
        let new = d.is_new(part.holder);
        let from = out.streams.len();
        if part.is(b"text") {
            for &s in &part.text {
                match (part.holder.2, arts.as_deref_mut()) {
                    (Slot::ArtifactUpdate, Some(j)) => {
                        let i = j.stream(out, &ident, append);
                        append = true;
                        let st = &mut out.streams[i];
                        st.open = !d.last_chunk;
                        push_json(st, buf, s);
                    }
                    _ => push_single(out, buf, s, kind, new, false),
                }
            }
        }
        if part.is(b"data") {
            for &s in &part.data {
                push_single(out, buf, s, kind, new, false);
            }
        }
        if part.is(b"file") {
            let text = part.text_media;
            for &s in &part.bytes {
                let mut st = Stream::new(kind, new, false);
                if text && push_base64(&mut st, buf, s) {
                    out.streams.push(st);
                } else {
                    out.opaque_parts += 1;
                }
            }
            if part.bytes.is_empty() && part.uri {
                out.opaque_parts += 1;
            }
        }
        // A request carries one message per (batch) element: its parts count as one message.
        if d.request {
            tag_msg(out, from, Some(part.holder.0));
        }
    }
}

fn parse_doc(buf: &[u8], out: &mut Parsed, request: bool) -> Result<(), ParseError> {
    let mut d = Doc::new(buf, request);
    json::walk(buf, 0, &mut d).map_err(|_| ParseError::Malformed("a2a body"))?;
    emit(&d, buf, out, None);
    Ok(())
}

fn parse_stream(buf: &[u8], out: &mut Parsed) -> Result<(), ParseError> {
    let mut arts = ArtJoin::default();
    for ev in sse_events(buf, 0) {
        let mut d = Doc::new(buf, false);
        // Walk within the full buffer so offsets are absolute. An event cut off at the end of the window is
        // read as far as it goes; a malformed one can't be screened, so the body fails.
        json::walk(&buf[..ev.data_end], ev.data_start, &mut d)
            .map_err(|_| ParseError::Malformed("a2a stream event"))?;
        emit(&d, buf, out, Some(&mut arts));
        if d.final_ {
            arts.close_all(out);
        }
    }
    Ok(())
}
