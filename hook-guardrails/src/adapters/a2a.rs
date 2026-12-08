// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A (Agent2Agent): JSON-RPC and HTTP+JSON bodies, and their SSE streams.
//!
//! Three wire generations are read:
//! - **v0.1** (`tasks/send`, `tasks/sendSubscribe`, `tasks/resubscribe`): parts carry a `type` discriminator;
//!   artifacts carry `index`, `append` and `lastChunk` themselves.
//! - **v0.2/v0.3** (`message/send`, `message/stream`, `tasks/resubscribe`): parts carry `kind`; file parts are
//!   `{file: {bytes | uri, mimeType}}`; artifact updates carry `append`/`lastChunk` beside `artifact.artifactId`;
//!   a status update with `final: true` ends the stream. The v0.3 HTTP+JSON binding may send the protobuf JSON
//!   mapping of `a2a.proto` instead: a message's parts are `content[]` and a file part is
//!   `{file: {fileWithBytes | fileWithUri, mimeType}}` (protobuf parsers also take `file_with_bytes`,
//!   `file_with_uri`, `mime_type`); both spellings are read.
//! - **v1.0** (`SendMessage`, `SendStreamingMessage`, `SubscribeToTask`): no discriminator (a part is `text`,
//!   `raw` + `mediaType`, `url` or `data`); roles are `ROLE_USER`/`ROLE_AGENT`; results are wrapped as
//!   `{task}`, `{message}`, `{statusUpdate}` or `{artifactUpdate}`.
//!
//! Every protobuf JSON parser also accepts a field's original proto name, so those are read wherever the
//! adapter reads a field: `request` (v0.3 SendMessageRequest), `msg` (v0.3 responses), `update` (v0.3
//! TaskStatus), `status_update`, `artifact_update`, `artifact_id`, `last_chunk` and `media_type`.
//!
//! Responses are recognised by shape (GUARDRAILS §2), not by method: a result is a Message (`parts`), a Task
//! (`status.message.parts`, `history[].parts`, `artifacts[].parts`), a status update (`status.message.parts`),
//! an artifact update (`artifact.parts`) or a task list (`tasks[]`). The JSON-RPC `result` wrapper is optional,
//! so the HTTP+JSON binding reads the same way; a JSON-RPC batch (top-level array) is read element by element.
//!
//! Kinds: a message with role user is `user`, role agent is `agent_message`; artifacts are `agent_message`.
//! An agent card's `name`, `description` and its skills' names, descriptions and examples are `tool_description`
//! (the calling agent's model reads them to choose an agent). Error messages (JSON-RPC, or an HTTP problem's `title`
//! and `detail`) are `agent_message`.
//! New: at send, the submitted message; at output, everything except `Task.history`. Text parts and the strings
//! and long numbers inside data parts are screened; base64 file parts with a `text/*` media type are decoded and
//! screened; other files (bytes or URI) are opaque. Every payload field of a part is read, whatever its `kind` or `type`
//! says. Nothing in A2A is signed.
//!
//! A complete body, batch element or stream event with none of the top-level keys of these shapes fails (it would
//! otherwise pass with nothing screened), and so does one with a field read here spelled in another letter case (a
//! receiver that ignores case would read it).
//!
//! In a stream, the text parts of one artifact (by `artifactId`, or `index` in v0.1) are joined into one stream
//! across `append: true` chunks; `lastChunk: true` or a `final: true` status update closes it. An update cut off
//! by the end of the window before its `append` is joined too, until the next window shows the flag.

use std::borrow::Cow;
use std::collections::HashMap;

use super::{
    anthropic::{hides_field, number_token, push_value, Shape},
    buf_end_offset, ensure_sse_events, is_text_media,
    mcp::Keys,
    push_base64_single, push_json, push_single, sse_events, tag_msg, value, Adapter, Cx,
    ParseError, Parsed,
};
use crate::json::{JStr, PathSeg, Visitor};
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
            Direction::Output if cx.is_sse(buf) => parse_stream(buf, cx, out),
            _ => parse_doc(buf, cx, out),
        }
    }
}

/// Top-level keys of a request: a JSON-RPC envelope, a SendMessage body, and the bodies of the HTTP+JSON binding's
/// other calls (cancel, push notification settings).
const REQ_KEYS: &[&[u8]] = &[
    b"jsonrpc",
    b"method",
    b"params",
    b"message",
    b"request",
    b"configuration",
    b"metadata",
    b"tenant",
    b"id",
    b"name",
    b"parent",
    b"taskId",
    b"task_id",
    b"config",
    b"configId",
    b"config_id",
    b"pushNotificationConfig",
    b"push_notification_config",
    b"url",
    b"token",
    b"authentication",
];

/// Top-level keys of a response or stream event: a JSON-RPC envelope or error, a Task, Message, update or list (bare
/// or wrapped), push notification settings, an agent card, and an HTTP problem.
const RESP_KEYS: &[&[u8]] = &[
    b"jsonrpc",
    b"result",
    b"error",
    b"task",
    b"tasks",
    b"message",
    b"msg",
    b"statusUpdate",
    b"status_update",
    b"artifactUpdate",
    b"artifact_update",
    b"status",
    b"history",
    b"artifacts",
    b"artifact",
    b"parts",
    b"content",
    b"kind",
    b"role",
    b"taskId",
    b"task_id",
    b"configs",
    b"pushNotificationConfig",
    b"push_notification_config",
    b"nextPageToken",
    b"next_page_token",
    b"skills",
    b"capabilities",
    b"protocolVersion",
    b"protocol_version",
    b"supportedInterfaces",
    b"supported_interfaces",
    b"title",
    b"detail",
];

/// The objects around a request's message.
const REQ_SHAPES: &[Shape] = &[
    (&[], &[b"params", b"message", b"request"]),
    (&["params"], &[b"message"]),
];

/// The objects around a response's Task, Message or update. (The fields of those are in `BODY_SHAPES`.)
const RESP_SHAPES: &[Shape] = &[
    (
        &[],
        &[
            b"result",
            b"error",
            b"task",
            b"tasks",
            b"message",
            b"msg",
            b"statusUpdate",
            b"status_update",
            b"artifactUpdate",
            b"artifact_update",
            b"detail",
        ],
    ),
    (
        &["result"],
        &[
            b"task",
            b"tasks",
            b"message",
            b"msg",
            b"statusUpdate",
            b"artifactUpdate",
        ],
    ),
    (&["error"], &[b"message", b"data"]),
];

/// The objects of a Task, Message, update or agent card, below it or below a message or artifact in it.
const BODY_SHAPES: &[Shape] = &[
    (
        &[],
        &[
            b"role",
            b"parts",
            b"content",
            b"status",
            b"history",
            b"artifacts",
            b"artifact",
            b"skills",
            b"description",
        ],
    ),
    (&["status"], &[b"message", b"update"]),
    (&["skills", "#"], &[b"name", b"description", b"examples"]),
    (&["parts", "#"], PART_FIELDS),
    (&["content", "#"], PART_FIELDS),
    (&["parts", "#", "file"], FILE_FIELDS),
    (&["content", "#", "file"], FILE_FIELDS),
];

/// The payload fields of a part and of its file.
const PART_FIELDS: &[&[u8]] = &[b"text", b"data", b"file", b"raw", b"bytes", b"url", b"uri"];
const FILE_FIELDS: &[&[u8]] = &[
    b"bytes",
    b"fileWithBytes",
    b"file_with_bytes",
    b"uri",
    b"url",
    b"fileWithUri",
    b"file_with_uri",
];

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

/// One event or task entry within a JSON document: `(batch element, tasks[] position)`.
type EvKey = (u32, u32);

/// The artifact update of an event, as a holder.
fn update_key(ev: EvKey) -> HKey {
    (ev.0, ev.1, Slot::ArtifactUpdate, 0)
}

/// The batch element (0 when not a batch) whose object `p` names.
fn item_of(p: &[PathSeg<'_>]) -> Option<u32> {
    match p {
        [] => Some(0),
        [PathSeg::Index(n)] => Some(*n),
        _ => None,
    }
}

/// One part's strings, held until the whole document is read (the media type can come last). A `kind` or `type`
/// is not consulted: v1.0 and protobuf JSON receivers select the payload by the field that is present, so every
/// payload field is read whatever the discriminator says.
struct Part {
    holder: HKey,
    idx: u32,
    /// Path depth of the part object until its closing brace is seen.
    open_depth: Option<usize>,
    /// Every `text` value: a duplicate key is screened too, whichever copy the receiver keeps.
    text: Vec<JStr>,
    data: Vec<JStr>,
    /// Every `bytes`/`raw` value, for the same reason.
    bytes: Vec<JStr>,
    /// Any `mimeType`/`mediaType` copy is `text/*` (a duplicate can't turn decoding off).
    text_media: bool,
    uri_start: Option<usize>,
}

impl Part {
    fn new(holder: HKey, idx: u32) -> Self {
        Part {
            holder,
            idx,
            open_depth: None,
            text: Vec::new(),
            data: Vec::new(),
            bytes: Vec::new(),
            text_media: false,
            uri_start: None,
        }
    }
}

/// Per-holder metadata for an artifact update (`artifactId`/`index`, `append`, `lastChunk`).
#[derive(Default)]
struct ArtifactMeta<'b> {
    /// `append`, once seen (any `true` copy wins). A complete event without it starts the artifact anew.
    append: Option<bool>,
    last_chunk: bool,
    /// Wire end offset of the `lastChunk: true` token in the parse buffer.
    last_chunk_at: Option<usize>,
    /// The `artifactId`, escapes decoded: a receiver joins `ab` and `a\u0062` as one artifact.
    id: Option<Cow<'b, [u8]>>,
    index: Option<u32>,
}

impl ArtifactMeta<'_> {
    /// The identity artifact chunks are joined by.
    fn ident(&self) -> Cow<'_, [u8]> {
        match (&self.id, self.index) {
            (Some(id), _) => Cow::Borrowed(id.as_ref()),
            (None, Some(n)) => Cow::Owned(format!("#{n}").into_bytes()),
            (None, None) => Cow::Borrowed(&[]),
        }
    }
}

/// Per-event task identity and `final` status flag.
#[derive(Default)]
struct EventMeta<'b> {
    /// Explicit `taskId` / `task_id` (v0.2/v0.3/v1.0).
    task_id: Option<Cow<'b, [u8]>>,
    /// `id` inside `result` / `tasks[]` / wrapper (v0.1 task id).
    result_id: Option<Cow<'b, [u8]>>,
    /// Top-level `id` when there is no JSON-RPC envelope (v0.1 HTTP+JSON).
    root_id: Option<Cow<'b, [u8]>>,
    /// The batch item carries a JSON-RPC envelope (`jsonrpc` or `result`), so top-level `id` is the RPC id.
    has_envelope: bool,
    /// Wire end offset of `final: true` in the parse buffer, when present.
    final_at: Option<usize>,
}

impl EventMeta<'_> {
    fn task_ident(&self) -> &[u8] {
        self.task_id
            .as_deref()
            .or(self.result_id.as_deref())
            .or_else(|| {
                (!self.has_envelope)
                    .then_some(self.root_id.as_deref())
                    .flatten()
            })
            .unwrap_or(&[])
    }
}

/// One JSON document (a body, or one SSE event's data).
struct Doc<'b> {
    buf: &'b [u8],
    request: bool,
    prefix_len: usize,
    /// Each message's role (which may come after its parts), by holder.
    holders: HashMap<HKey, Cow<'b, [u8]>>,
    parts: Vec<Part>,
    /// Each artifact update's identity and append/close flags, by holder.
    artifacts: HashMap<HKey, ArtifactMeta<'b>>,
    /// Per-event task identity and `final` flag.
    events: HashMap<EvKey, EventMeta<'b>>,
    /// Distinct events seen, in visit order (for single-event fast path and deterministic batch emission).
    event_order: Vec<EvKey>,
    /// Output-side error text at the root envelope: JSON-RPC `error.message` and `error.data..`, an HTTP problem's
    /// `title` and `detail`.
    errors: Vec<JStr>,
    /// Output side: an agent card's names, descriptions and examples.
    card: Vec<JStr>,
    keys: Keys,
    /// Output side: the batch element (0 when not a batch) whose object is open. After the walk, the one cut off.
    open_item: Option<u32>,
    /// The artifact update the previous window joined to an earlier stream before its `append` was seen
    /// (see [`undecided_before`]).
    replayed: Option<EvKey>,
}

impl<'b> Doc<'b> {
    fn new(buf: &'b [u8], cx: &Cx<'_>) -> Self {
        Doc {
            buf,
            request: cx.direction == Direction::Send,
            prefix_len: cx.prefix_len,
            holders: HashMap::new(),
            parts: Vec::new(),
            artifacts: HashMap::new(),
            events: HashMap::new(),
            event_order: Vec::new(),
            errors: Vec::new(),
            card: Vec::new(),
            keys: Keys::default(),
            open_item: None,
            replayed: None,
        }
    }

    /// Note the key `p` ends in.
    fn note(&mut self, p: &[PathSeg<'b>]) {
        let item = match p {
            [PathSeg::Index(_), rest @ ..] => rest,
            _ => p,
        };
        let (keys, shapes) = if self.request {
            (REQ_KEYS, REQ_SHAPES)
        } else {
            (RESP_KEYS, RESP_SHAPES)
        };
        if let [PathSeg::Key(k)] = item {
            self.keys.see(keys.contains(k));
        }
        let body = strip_root(p, self.request).map(|root| classify(root.rest).2);
        if hides_field(item, shapes) || body.is_some_and(|r| hides_field(r, BODY_SHAPES)) {
            self.keys.refuse();
        }
    }

    /// Whether `ev`'s artifact update was cut off before its `append`: its text may continue the artifact.
    fn undecided(&self, ev: EvKey) -> bool {
        self.open_item == Some(ev.0)
            && self
                .artifacts
                .get(&update_key(ev))
                .is_some_and(|m| m.append.is_none())
    }

    fn note_event(&mut self, ev: EvKey) {
        if self.event_order.last() != Some(&ev) {
            self.event_order.push(ev);
        }
    }

    fn task_ident(&self, ev: EvKey) -> &[u8] {
        self.events.get(&ev).map_or(&[], EventMeta::task_ident)
    }

    fn final_at(&self, ev: EvKey) -> Option<usize> {
        self.events.get(&ev).and_then(|e| e.final_at)
    }

    /// The part being read (a part's strings are contiguous in the document). A closed part is never reused: the
    /// same index in `parts` and `content`, or in a repeated array, is another object.
    fn part(&mut self, holder: HKey, idx: u32) -> &mut Part {
        self.note_event((holder.0, holder.1));
        let hit = matches!(
            self.parts.last(),
            Some(x) if x.open_depth.is_some() && x.holder == holder && x.idx == idx
        );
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
        work(1);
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
}

/// Result of stripping the JSON-RPC / wrapper envelope from a path.
struct RootPath<'p, 'b> {
    batch: u32,
    task: u32,
    in_body: bool,
    has_result: bool,
    rest: &'p [PathSeg<'b>],
}

/// Strip the envelope to locate the A2A object and its batch/task slot.
fn strip_root<'p, 'b>(p: &'p [PathSeg<'b>], request: bool) -> Option<RootPath<'p, 'b>> {
    let (batch, p) = match p {
        [PathSeg::Index(n), rest @ ..] => (*n, rest),
        _ => (0, p),
    };
    if request {
        return match p {
            [PathSeg::Key(b"params"), PathSeg::Key(b"message"), rest @ ..]
            | [PathSeg::Key(b"message" | b"request"), rest @ ..] => Some(RootPath {
                batch,
                task: 0,
                in_body: true,
                has_result: false,
                rest,
            }),
            _ => None,
        };
    }
    let (has_result, p) = match p {
        [PathSeg::Key(b"result"), rest @ ..] => (true, rest),
        _ => (false, p),
    };
    Some(match p {
        // Protobuf field names too: `msg` (v0.3), `status_update`, `artifact_update`.
        [PathSeg::Key(
            b"task" | b"message" | b"msg" | b"statusUpdate" | b"status_update" | b"artifactUpdate"
            | b"artifact_update",
        ), rest @ ..] => RootPath {
            batch,
            task: 0,
            in_body: true,
            has_result,
            rest,
        },
        [PathSeg::Key(b"tasks"), PathSeg::Index(t), rest @ ..] => RootPath {
            batch,
            task: t.saturating_add(1),
            in_body: true,
            has_result,
            rest,
        },
        _ => RootPath {
            batch,
            task: 0,
            in_body: has_result,
            has_result,
            rest: p,
        },
    })
}

/// Which message or artifact a path (relative to the A2A object) is in, and the path inside it.
fn classify<'p, 'b>(rest: &'p [PathSeg<'b>]) -> (Slot, u32, &'p [PathSeg<'b>]) {
    match rest {
        [PathSeg::Key(b"status"), PathSeg::Key(b"message" | b"update"), r @ ..] => {
            (Slot::Status, 0, r)
        }
        [PathSeg::Key(b"history"), PathSeg::Index(i), r @ ..] => (Slot::History, *i, r),
        [PathSeg::Key(b"artifacts"), PathSeg::Index(i), r @ ..] => (Slot::Artifacts, *i, r),
        [PathSeg::Key(b"artifact"), r @ ..] => (Slot::ArtifactUpdate, 0, r),
        r => (Slot::Root, 0, r),
    }
}

impl<'b> Visitor<'b> for Doc<'b> {
    fn leave(&mut self, p: &[PathSeg<'b>], is_obj: bool) {
        if !is_obj {
            return;
        }
        if item_of(p).is_some() {
            self.open_item = None;
            self.keys.close();
        }
        let Some(part) = self.parts.last_mut() else {
            return;
        };
        if part.open_depth == Some(p.len()) {
            part.open_depth = None;
        }
    }

    fn enter(&mut self, p: &[PathSeg<'b>], is_obj: bool) {
        self.note(p);
        match p {
            [] | [PathSeg::Index(_)] if is_obj => self.keys.open(),
            // A list inside a batch is no message.
            [PathSeg::Index(_)] => self.keys.refuse(),
            _ => {}
        }
        if self.request {
            return;
        }
        if let Some(item) = item_of(p).filter(|_| is_obj) {
            self.open_item = Some(item);
        }
        let Some(RootPath {
            batch,
            task,
            has_result,
            rest,
            ..
        }) = strip_root(p, false)
        else {
            return;
        };
        if has_result {
            self.events.entry((batch, task)).or_default().has_envelope = true;
        }
        if is_obj && matches!(rest, [PathSeg::Key(b"artifact")]) {
            self.note_event((batch, task));
            self.artifacts
                .entry((batch, task, Slot::ArtifactUpdate, 0))
                .or_default();
        }
    }

    fn string(&mut self, p: &[PathSeg<'b>], s: JStr) {
        self.note(p);
        if item_of(p).is_some() {
            self.keys.refuse();
        }
        let Some(RootPath {
            batch,
            task,
            in_body,
            has_result,
            rest,
        }) = strip_root(p, self.request)
        else {
            return;
        };
        let (slot, item, r) = classify(rest);
        let key = (batch, task, slot, item);
        let buf = self.buf;
        if !self.request && has_result {
            self.events.entry((batch, task)).or_default().has_envelope = true;
        }
        match r {
            [PathSeg::Key(b"jsonrpc")] if !self.request && !in_body && slot == Slot::Root => {
                self.events.entry((batch, task)).or_default().has_envelope = true;
            }
            [PathSeg::Key(b"taskId" | b"task_id")] if !self.request && slot == Slot::Root => {
                self.note_event((batch, task));
                self.events.entry((batch, task)).or_default().task_id = Some(value(buf, s));
            }
            [PathSeg::Key(b"id")] if !self.request && slot == Slot::Root => {
                let ev = self.events.entry((batch, task)).or_default();
                if in_body {
                    ev.result_id = Some(value(buf, s));
                } else {
                    ev.root_id = Some(value(buf, s));
                }
            }
            [PathSeg::Key(b"role")] => self.set_role(key, value(buf, s)),
            [PathSeg::Key(b"artifactId" | b"artifact_id")] if slot == Slot::ArtifactUpdate => {
                self.note_event((batch, task));
                self.artifacts.entry(key).or_default().id = Some(value(buf, s));
            }
            // `content[]`: a v0.3 protobuf-JSON message's parts.
            [PathSeg::Key(b"parts" | b"content"), PathSeg::Index(j), tail @ ..] => {
                let part = self.part(key, *j);
                part.open_depth = Some(p.len() - tail.len());
                match tail {
                    [PathSeg::Key(b"text")] => part.text.push(s),
                    [PathSeg::Key(b"data"), ..] => part.data.push(s),
                    [PathSeg::Key(b"file"), PathSeg::Key(b"bytes" | b"fileWithBytes" | b"file_with_bytes")]
                    | [PathSeg::Key(b"raw" | b"bytes")] => part.bytes.push(s),
                    [PathSeg::Key(b"file"), PathSeg::Key(b"mimeType" | b"mediaType" | b"mime_type" | b"media_type")]
                    | [PathSeg::Key(b"mimeType" | b"mediaType" | b"mime_type" | b"media_type")] => {
                        part.text_media |= is_text_media(&value(buf, s))
                    }
                    [PathSeg::Key(b"file"), PathSeg::Key(b"uri" | b"url" | b"fileWithUri" | b"file_with_uri")]
                    | [PathSeg::Key(b"url" | b"uri")] => {
                        part.uri_start.get_or_insert(s.raw_start);
                    }
                    [PathSeg::Key(b"metadata"), ..] => part.data.push(s),
                    _ => {}
                }
            }
            [PathSeg::Key(b"name" | b"description")]
                if matches!(slot, Slot::Artifacts | Slot::ArtifactUpdate) =>
            {
                self.part(key, u32::MAX).text.push(s);
            }
            _ if r.iter().any(|seg| matches!(seg, PathSeg::Key(b"metadata"))) => {
                self.part(key, u32::MAX).data.push(s);
            }
            [PathSeg::Key(b"error" | b"title")]
            | [PathSeg::Key(b"error"), PathSeg::Key(b"message")]
            | [PathSeg::Key(b"error"), PathSeg::Key(b"data"), ..]
            | [PathSeg::Key(b"detail"), ..]
                if !self.request && !in_body && slot == Slot::Root =>
            {
                self.errors.push(s);
            }
            // An agent card, bare or as the result of `agent/getAuthenticatedExtendedCard`. No Task, Message or
            // update has these fields.
            [PathSeg::Key(b"name" | b"description")]
            | [PathSeg::Key(b"skills"), PathSeg::Index(_), PathSeg::Key(b"name" | b"description")]
            | [PathSeg::Key(b"skills"), PathSeg::Index(_), PathSeg::Key(b"examples"), PathSeg::Index(_)]
                if !self.request && slot == Slot::Root =>
            {
                self.card.push(s);
            }
            _ => {}
        }
    }

    fn scalar(&mut self, p: &[PathSeg<'b>], raw: &'b [u8]) {
        if raw != b"null" {
            self.note(p);
        }
        if let Some(s) = number_token(self.buf, raw) {
            let rest = strip_root(p, self.request).map(|root| classify(root.rest).2);
            // A data part and error data hold numbers beside strings: both are read the same way.
            if matches!(
                rest,
                Some(
                    [
                        PathSeg::Key(b"parts" | b"content"),
                        PathSeg::Index(_),
                        PathSeg::Key(b"data"),
                        ..
                    ] | [PathSeg::Key(b"error"), PathSeg::Key(b"data"), ..]
                )
            ) {
                self.string(p, s);
            }
        }
        if self.request {
            return;
        }
        let Some(RootPath {
            batch,
            task,
            has_result,
            rest,
            ..
        }) = strip_root(p, false)
        else {
            return;
        };
        if has_result {
            self.events.entry((batch, task)).or_default().has_envelope = true;
        }
        let on = raw == b"true";
        let holder = update_key((batch, task));
        match rest {
            // v0.2+: beside the artifact; v0.1: inside it.
            [PathSeg::Key(b"append")] | [PathSeg::Key(b"artifact"), PathSeg::Key(b"append")] => {
                self.note_event((batch, task));
                let meta = self.artifacts.entry(holder).or_default();
                meta.append = Some(on || meta.append == Some(true));
            }
            [PathSeg::Key(b"lastChunk" | b"last_chunk")]
            | [PathSeg::Key(b"artifact"), PathSeg::Key(b"lastChunk" | b"last_chunk")] => {
                self.note_event((batch, task));
                let meta = self.artifacts.entry(holder).or_default();
                if on {
                    meta.last_chunk = true;
                    meta.last_chunk_at = Some(buf_end_offset(self.buf, raw));
                }
            }
            [PathSeg::Key(b"final")] => {
                if on {
                    self.note_event((batch, task));
                    self.events.entry((batch, task)).or_default().final_at =
                        Some(buf_end_offset(self.buf, raw));
                }
            }
            [PathSeg::Key(b"artifact"), PathSeg::Key(b"index")] => {
                self.note_event((batch, task));
                self.artifacts.entry(holder).or_default().index = super::index_num(raw);
            }
            _ => {}
        }
    }
}

/// Per-task artifact stream state within one SSE body.
#[derive(Default)]
struct TaskStreams {
    by_id: HashMap<Vec<u8>, usize>,
    /// Every stream opened for this task since its last `final: true` (each time it went from closed to open;
    /// some may have closed since). A `final` closes these only, so repeated `final` events don't each walk
    /// every artifact.
    opened: Vec<usize>,
}

/// Artifact streams joined across `append` chunks of one SSE body, isolated by task identity.
#[derive(Default)]
struct ArtJoin {
    by_task: HashMap<Vec<u8>, TaskStreams>,
}

impl ArtJoin {
    fn task_mut(&mut self, task_id: &[u8]) -> &mut TaskStreams {
        if !self.by_task.contains_key(task_id) {
            self.by_task
                .insert(task_id.to_vec(), TaskStreams::default());
        }
        self.by_task.get_mut(task_id).expect("task entry inserted")
    }

    /// Whether `(task_id, id)` has a stream with text, for more text to join.
    fn has_text(&self, out: &Parsed, task_id: &[u8], id: &[u8]) -> bool {
        self.by_task
            .get(task_id)
            .and_then(|ts| ts.by_id.get(id))
            .is_some_and(|&i| !out.streams[i].text.is_empty())
    }

    /// The stream for `(task_id, id)`: the existing one when `append`, otherwise a fresh one (the old one closes).
    fn stream(
        &mut self,
        out: &mut Parsed,
        task_id: &[u8],
        id: &[u8],
        append: bool,
        close_at: usize,
    ) -> usize {
        let fresh = |out: &mut Parsed| {
            out.streams
                .push(Stream::new(SpanKind::AgentMessage, true, false));
            out.streams.len() - 1
        };
        work(1);
        let ts = self.task_mut(task_id);
        match ts.by_id.get_mut(id) {
            Some(i) if append => *i,
            Some(i) => {
                out.streams[*i].close_at(close_at);
                let n = fresh(out);
                *i = n;
                n
            }
            None => {
                let n = fresh(out);
                ts.by_id.insert(id.to_vec(), n);
                n
            }
        }
    }

    /// Set stream `i` open or closed for `task_id`, remembering it when it opens.
    fn set_open(
        &mut self,
        out: &mut Parsed,
        task_id: &[u8],
        i: usize,
        open: bool,
        close_at: usize,
    ) {
        let st = &mut out.streams[i];
        if open && !st.open {
            self.task_mut(task_id).opened.push(i);
        }
        st.set_open(open, close_at);
    }

    /// Apply artifact lifecycle flags when an artifact update carries no text parts.
    fn apply_no_text(
        &mut self,
        out: &mut Parsed,
        task_id: &[u8],
        meta: &ArtifactMeta<'_>,
        close_at: usize,
    ) {
        let Some(ts) = self.by_task.get_mut(task_id) else {
            return;
        };
        let id = meta.ident();
        if meta.append != Some(true) {
            if let Some(i) = ts.by_id.remove(id.as_ref()) {
                out.streams[i].close_at(close_at);
            }
        } else if let Some(&i) = meta.last_chunk.then(|| ts.by_id.get(id.as_ref())).flatten() {
            out.streams[i].close_at(close_at);
        }
    }

    /// Close every open artifact stream belonging to `task_id` (a `final: true` status update). Only streams
    /// opened since that task's last `final` can be open, so the work is one step per opening.
    fn close_task(&mut self, out: &mut Parsed, task_id: &[u8], close_at: usize) {
        if let Some(ts) = self.by_task.get_mut(task_id) {
            for i in ts.opened.drain(..) {
                work(1);
                out.streams[i].close_at(close_at);
            }
        }
    }
}

work_counter!();

#[cfg(test)]
thread_local! {
    /// Parts visited during multi-event batch emission (tests only), to verify linear O(N) grouping.
    static BATCH_PART_VISITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_batch_part_visit() {
    BATCH_PART_VISITS.with(|v| v.set(v.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
fn note_batch_part_visit() {}

fn emit_part(
    d: &Doc<'_>,
    part: &Part,
    out: &mut Parsed,
    arts: &mut Option<&mut ArtJoin>,
    art_stream: &mut Option<(usize, bool, bool)>,
    ev_close_at: usize,
) {
    let buf = d.buf;
    let kind = d.kind_of(part.holder);
    let new = d.is_new(part.holder);
    let from = out.streams.len();
    let ev = (part.holder.0, part.holder.1);
    let duplicate_art_text =
        part.holder.2 == Slot::ArtifactUpdate && arts.is_some() && part.text.len() > 1;
    for (ti, &s) in part.text.iter().enumerate() {
        match (part.holder.2, arts.as_deref_mut()) {
            (Slot::ArtifactUpdate, Some(j)) => {
                // When an artifact update repeats `text` in one part, screen every copy standalone
                // and only append the last (client last-wins) to the joined stream so earlier copies
                // cannot glue onto the last and hide a finding.
                if duplicate_art_text {
                    push_single(out, buf, s, kind, new, false);
                    if ti + 1 < part.text.len() {
                        continue;
                    }
                }
                let (i, _, truncated) = art_stream.get_or_insert_with(|| {
                    let task_id = d.task_ident(ev);
                    let meta = d.artifacts.get(&part.holder);
                    let ident = meta.map_or(Cow::Borrowed(&[][..]), ArtifactMeta::ident);
                    // Cut off before `append`: the text may continue the earlier one, so it is screened with it. A
                    // tap's finding there waits for the flag.
                    let undecided = d.undecided(ev);
                    let append = undecided || meta.is_some_and(|m| m.append == Some(true));
                    let i = j.stream(out, task_id, &ident, append, ev_close_at);
                    let st = &mut out.streams[i];
                    if undecided && !st.text.is_empty() {
                        st.pending_start.get_or_insert(st.text.len());
                    }
                    (i, st.open, false)
                });
                *truncated |= !s.complete;
                let st = &mut out.streams[*i];
                push_json(st, buf, s);
                if d.replayed == Some(ev) && s.raw_start < d.prefix_len && st.replay_join.is_none()
                {
                    st.replay_join = st.segs.last().map(|seg| seg.dec_start as usize);
                }
            }
            _ => push_single(out, buf, s, kind, new, false),
        }
    }
    for &s in &part.data {
        push_value(out, buf, s, kind, new, false);
    }
    for &s in &part.bytes {
        if part.text_media && s.complete {
            push_base64_single(out, buf, s, kind, new, false, false);
        } else {
            out.opaque_parts += u32::from(s.raw_start > d.prefix_len);
        }
    }
    if part.bytes.is_empty() && part.uri_start.is_some_and(|start| start > d.prefix_len) {
        out.opaque_parts += 1;
    }
    // A request carries one message per (batch) element: its parts count as one message.
    if d.request {
        tag_msg(out, from, Some(part.holder.0));
    }
}

fn finish_event(
    d: &Doc<'_>,
    ev: EvKey,
    out: &mut Parsed,
    arts: &mut Option<&mut ArtJoin>,
    art_stream: Option<(usize, bool, bool)>,
    ev_close_at: usize,
) {
    let Some(j) = arts.as_deref_mut() else {
        return;
    };
    let task_id = d.task_ident(ev);
    let meta = d.artifacts.get(&update_key(ev));
    let undecided = d.undecided(ev);
    if let Some((i, was_open, truncated)) = art_stream {
        let last_chunk = meta.is_some_and(|m| m.last_chunk);
        let close_at = meta.and_then(|m| m.last_chunk_at).unwrap_or(ev_close_at);
        out.streams[i].open = was_open;
        let open = !last_chunk || truncated || undecided;
        j.set_open(out, task_id, i, open, close_at);
    } else if let Some(meta) = meta.filter(|_| !undecided) {
        let close_at = meta.last_chunk_at.unwrap_or(ev_close_at);
        j.apply_no_text(out, task_id, meta, close_at);
    }
    if let Some(final_at) = d.final_at(ev) {
        j.close_task(out, task_id, final_at);
    }
}

/// Turn a read document into streams. `arts` joins artifact-update text and applies task/artifact lifecycle (streams only).
fn emit(d: &Doc<'_>, out: &mut Parsed, mut arts: Option<&mut ArtJoin>, ev_close_at: usize) {
    for &s in &d.errors {
        push_value(out, d.buf, s, SpanKind::AgentMessage, true, false);
    }
    for &s in &d.card {
        push_single(out, d.buf, s, SpanKind::ToolDescription, true, false);
    }
    if d.event_order.len() <= 1 {
        let ev = d.event_order.first().copied().unwrap_or((0, 0));
        let mut art_stream = None;
        for part in &d.parts {
            emit_part(d, part, out, &mut arts, &mut art_stream, ev_close_at);
        }
        finish_event(d, ev, out, &mut arts, art_stream, ev_close_at);
        return;
    }

    let mut ev_keys = d.event_order.clone();
    ev_keys.sort();
    ev_keys.dedup();
    let mut by_event: HashMap<EvKey, Vec<usize>> = HashMap::with_capacity(ev_keys.len());
    for (idx, part) in d.parts.iter().enumerate() {
        by_event
            .entry((part.holder.0, part.holder.1))
            .or_default()
            .push(idx);
    }
    for ev in ev_keys {
        let mut art_stream = None;
        if let Some(part_indices) = by_event.get(&ev) {
            for &idx in part_indices {
                note_batch_part_visit();
                emit_part(
                    d,
                    &d.parts[idx],
                    out,
                    &mut arts,
                    &mut art_stream,
                    ev_close_at,
                );
            }
        }
        finish_event(d, ev, out, &mut arts, art_stream, ev_close_at);
    }
}

fn parse_doc(buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
    let mut d = Doc::new(buf, cx);
    if super::walk_one(buf, 0, &mut d).map_err(|_| ParseError::Malformed("a2a body"))? {
        out.truncated = true;
    }
    if d.keys.refused() {
        return Err(ParseError::Malformed("a2a: unknown body"));
    }
    emit(&d, out, None, 0);
    Ok(())
}

/// The artifact update that the previous window, which ended at `cx.prefix_len` inside the event at `start`, joined
/// to an earlier stream of `arts` without knowing its `append`. That window's taps deferred the findings from
/// there on, so this one counts them. At most one event straddles the boundary, so one event is walked again.
fn undecided_before(
    buf: &[u8],
    start: usize,
    cx: &Cx<'_>,
    arts: &ArtJoin,
    out: &Parsed,
) -> Option<EvKey> {
    let mut d = Doc::new(buf, cx);
    super::walk_one(&buf[..cx.prefix_len], start, &mut d).ok()?;
    let ev = (d.open_item?, 0);
    let ident = d.artifacts.get(&update_key(ev))?.ident();
    (d.undecided(ev) && arts.has_text(out, d.task_ident(ev), &ident)).then_some(ev)
}

fn parse_stream(buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
    let mut arts = ArtJoin::default();
    let mut saw_event = false;
    for ev in sse_events(buf, 0) {
        saw_event = true;
        let mut d = Doc::new(buf, cx);
        // Walk within the full buffer so offsets are absolute. An event cut off at the end of the window is
        // read as far as it goes; a malformed one can't be screened, so the body fails.
        super::walk_sse_event(buf, &ev, &mut d, out)
            .map_err(|_| ParseError::Malformed("a2a stream event"))?;
        if d.keys.refused() {
            return Err(ParseError::Malformed("a2a: unknown stream event"));
        }
        if ev.data_start < cx.prefix_len && cx.prefix_len < ev.data_end {
            d.replayed = undecided_before(buf, ev.data_start, cx, &arts, out);
        }
        emit(&d, out, Some(&mut arts), ev.data_end.saturating_sub(1));
    }
    ensure_sse_events(
        buf,
        cx.is_final,
        saw_event,
        "a2a sse: non-empty body produced no events",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(buf: &[u8], direction: Direction, content_type: &str) -> Parsed {
        super::super::test_parse(&ADAPTER, buf, direction, "/a2a", content_type)
    }

    /// The parse's result and the work it counted.
    fn measured(buf: &[u8], direction: Direction, content_type: &str) -> (Parsed, u64) {
        WORK.with(|w| w.set(0));
        let out = parse(buf, direction, content_type);
        (out, WORK.with(|w| w.get()))
    }

    fn artifact(id: usize, text: &str, append: bool) -> String {
        format!(
            "data: {{\"result\":{{\"artifact\":{{\"artifactId\":\"a{id}\",\"parts\":[{{\"text\":\"{text}\"}}]}},\"append\":{append}}}}}\n\n"
        )
    }

    const FINAL: &str = "data: {\"result\":{\"kind\":\"status-update\",\"status\":{\"state\":\"working\"},\"final\":true}}\n\n";

    #[test]
    fn repeated_final_closes_each_stream_once() {
        // R156: every `final: true` walked every artifact joined so far (N x M). Now a `final` closes only what
        // opened since the last one: one id lookup per artifact chunk and one close per opening.
        const N: usize = 200;
        const M: usize = 200;
        let mut body = String::new();
        for i in 0..N {
            body.push_str(&artifact(i, "x", false));
        }
        for _ in 0..M {
            body.push_str(FINAL);
        }
        let (out, w) = measured(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), N);
        assert!(out.streams.iter().all(|s| !s.open));
        assert_eq!(w, 2 * N as u64, "work {w}");

        // An `append` after a `final` still joins its artifact and reopens it; the next `final` closes it.
        let mut body = String::new();
        body.push_str(&artifact(1, "AKIA", false));
        body.push_str(FINAL);
        body.push_str(&artifact(1, "1234", true));
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"AKIA1234");
        assert!(out.streams[0].open);
        body.push_str(FINAL);
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert!(!out.streams[0].open);
    }

    #[test]
    fn artifact_join_one_lookup_per_chunk() {
        // F319 (deterministic): one artifact-id lookup per chunk, however many artifacts.
        const N: usize = 2000;
        let mut body = String::new();
        for i in 0..N {
            body.push_str(&artifact(i, "", false));
        }
        body.push_str(&artifact(7, "tail", true));
        let (out, w) = measured(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), N);
        assert_eq!(out.streams[7].text, b"tail");
        assert!(out.streams.iter().all(|s| s.open));
        assert_eq!(w, N as u64 + 1, "work {w}");
    }

    #[test]
    fn escaped_artifact_id_joins_its_artifact() {
        // R7: the join key was the raw, still-escaped id, so `a\u0062` (which every receiver reads as `ab`)
        // opened a second stream and the two halves were screened apart.
        let body = concat!(
            "data: {\"result\":{\"artifact\":{\"artifactId\":\"ab\",\"parts\":[{\"text\":\"left\"}]},\"append\":false}}\n\n",
            "data: {\"result\":{\"artifact\":{\"artifactId\":\"a\\u0062\",\"parts\":[{\"text\":\"right\"}]},\"append\":true}}\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"leftright");
    }

    #[test]
    fn artifact_event_one_lookup_for_all_its_texts() {
        // R33: every text part of one artifact-update event looked the (long) artifact id up again. Now the
        // event's stream is resolved once.
        const T: usize = 500;
        let id = "i".repeat(1024);
        let mut parts = String::new();
        for i in 0..T {
            if i > 0 {
                parts.push(',');
            }
            let text = match i {
                0 => "ab",
                1 => "cd",
                _ => "",
            };
            parts.push_str(&format!("{{\"text\":\"{text}\"}}"));
        }
        let body = format!(
            "data: {{\"result\":{{\"artifact\":{{\"artifactId\":\"{id}\",\"parts\":[{parts}]}}}}}}\n\n"
        );
        let (out, w) = measured(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"abcd");
        assert_eq!(w, 1, "work {w}");
    }

    #[test]
    fn history_roles_one_lookup_per_part() {
        // F270/F318/F356 (deterministic): one role lookup per part, with the role before or after the parts.
        const N: usize = 2000;
        let mut body =
            String::from("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"task\",\"id\":\"t\",\"history\":[");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            let text = if i % 500 < 2 {
                format!("h{i}")
            } else {
                String::new()
            };
            if i.is_multiple_of(2) {
                body.push_str(&format!(
                    "{{\"role\":\"user\",\"parts\":[{{\"kind\":\"text\",\"text\":\"{text}\"}}]}}"
                ));
            } else {
                body.push_str(&format!(
                    "{{\"parts\":[{{\"kind\":\"text\",\"text\":\"{text}\"}}],\"role\":\"agent\"}}"
                ));
            }
        }
        body.push_str("]}}");
        let (out, w) = measured(body.as_bytes(), Direction::Output, "application/json");
        assert_eq!(w, N as u64, "work {w}");
        let t: Vec<(SpanKind, bool, Vec<u8>)> = out
            .streams
            .iter()
            .map(|s| (s.kind, s.new, s.text.clone()))
            .collect();
        assert_eq!(t.len(), 2 * N / 500);
        assert!(t.contains(&(SpanKind::User, false, b"h0".to_vec())));
        assert!(t.contains(&(SpanKind::AgentMessage, false, b"h1".to_vec())));
        assert!(t.contains(&(SpanKind::User, false, b"h1500".to_vec())));
        assert!(t.contains(&(SpanKind::AgentMessage, false, b"h1501".to_vec())));
    }

    #[test]
    fn batched_sse_artifacts_keep_distinct_streams_and_flags() {
        let body = concat!(
            "data: [",
            "{\"result\":{\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"text\":\"one\"}]},\"append\":false,\"lastChunk\":true}},",
            "{\"result\":{\"artifact\":{\"artifactId\":\"a2\",\"parts\":[{\"text\":\"two\"}]},\"append\":false,\"lastChunk\":false}}",
            "]\n\n",
            "data: [",
            "{\"result\":{\"artifact\":{\"artifactId\":\"a2\",\"parts\":[{\"text\":\"-more\"}]},\"append\":true,\"lastChunk\":false}},",
            "{\"result\":{\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"text\":\"-fresh\"}]},\"append\":false,\"lastChunk\":true}}",
            "]\n\n",
        );
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 3);
        assert_eq!(out.streams[0].text, b"one");
        assert!(!out.streams[0].open);
        assert_eq!(out.streams[1].text, b"two-more");
        assert!(out.streams[1].open);
        assert_eq!(out.streams[2].text, b"-fresh");
        assert!(!out.streams[2].open);

        let v01 = concat!(
            "data: [",
            "{\"result\":{\"artifact\":{\"index\":0,\"append\":false,\"lastChunk\":true,\"parts\":[{\"text\":\"alpha\"}]}}},",
            "{\"result\":{\"artifact\":{\"index\":1,\"append\":false,\"lastChunk\":false,\"parts\":[{\"text\":\"beta\"}]}}},",
            "{\"result\":{\"artifact\":{\"index\":1,\"append\":true,\"lastChunk\":true,\"parts\":[{\"text\":\"-end\"}]}}}",
            "]\n\n",
        );
        let out = parse(v01.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 2);
        assert_eq!(out.streams[0].text, b"alpha");
        assert!(!out.streams[0].open);
        assert_eq!(out.streams[1].text, b"beta-end");
        assert!(!out.streams[1].open);
    }

    #[test]
    fn batched_tasks_isolate_artifact_join_and_final_close() {
        // Two tasks in one batched SSE stream reusing artifact index 0 must keep separate streams,
        // and a final status update for one task must close only that task's open artifacts.
        let v03 = concat!(
            "data: [",
            "{\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"index\":0,\"parts\":[{\"text\":\"t1-a\"}]},\"append\":false,\"lastChunk\":false}},",
            "{\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t2\",\"artifact\":{\"index\":0,\"parts\":[{\"text\":\"t2-a\"}]},\"append\":false,\"lastChunk\":false}}",
            "]\n\n",
            "data: [",
            "{\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"index\":0,\"parts\":[{\"text\":\"-b\"}]},\"append\":true,\"lastChunk\":false}},",
            "{\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t2\",\"artifact\":{\"index\":0,\"parts\":[{\"text\":\"-b\"}]},\"append\":true,\"lastChunk\":false}},",
            "{\"result\":{\"kind\":\"status-update\",\"taskId\":\"t1\",\"status\":{\"state\":\"completed\"},\"final\":true}}",
            "]\n\n",
        );
        let out = parse(v03.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 2);
        assert_eq!(out.streams[0].text, b"t1-a-b");
        assert!(!out.streams[0].open, "t1 final status must close t1 stream");
        assert_eq!(out.streams[1].text, b"t2-a-b");
        assert!(
            out.streams[1].open,
            "t1 final status must not close t2 stream"
        );

        // v0.1 uses result.id for task identity and artifact.index inside artifact.
        let v01 = concat!(
            "data: [",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"id\":\"task-1\",\"artifact\":{\"index\":0,\"parts\":[{\"type\":\"text\",\"text\":\"left\"}]}}},",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"id\":\"task-2\",\"artifact\":{\"index\":0,\"parts\":[{\"type\":\"text\",\"text\":\"other\"}]}}}",
            "]\n\n",
            "data: [",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"id\":\"task-1\",\"artifact\":{\"index\":0,\"append\":true,\"parts\":[{\"type\":\"text\",\"text\":\"-right\"}]}}},",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"id\":\"task-1\",\"status\":{\"state\":\"completed\"},\"final\":true}}",
            "]\n\n",
        );
        let out = parse(v01.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 2);
        assert_eq!(out.streams[0].text, b"left-right");
        assert!(!out.streams[0].open);
        assert_eq!(out.streams[1].text, b"other");
        assert!(out.streams[1].open);
    }

    #[test]
    fn non_text_last_chunk_closes_earlier_artifact_stream() {
        // A final artifact chunk carrying only a file or data part must still close earlier text.
        let with_data = concat!(
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"part1\"}]},\"append\":false,\"lastChunk\":false}}\n\n",
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"data\",\"data\":{\"done\":\"yes\"}}]},\"append\":true,\"lastChunk\":true}}\n\n",
        );
        let out = parse(with_data.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 2);
        assert_eq!(out.streams[0].text, b"part1");
        assert!(
            !out.streams[0].open,
            "data-only lastChunk must close earlier text stream"
        );

        let with_file = concat!(
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"part1\"}]},\"append\":false,\"lastChunk\":false}}\n\n",
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"file\",\"file\":{\"mimeType\":\"image/png\",\"bytes\":\"iVBORw0KGgo=\"}}]},\"append\":true,\"lastChunk\":true}}\n\n",
        );
        let out = parse(with_file.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"part1");
        assert!(
            !out.streams[0].open,
            "file-only lastChunk must close earlier text stream"
        );
        assert_eq!(out.opaque_parts, 1);

        // Non-append replacement without text closes the earlier text stream too.
        let replaced = concat!(
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"old\"}]},\"append\":false,\"lastChunk\":false}}\n\n",
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[]},\"append\":false,\"lastChunk\":false}}\n\n",
        );
        let out = parse(replaced.as_bytes(), Direction::Output, "text/event-stream");
        assert_eq!(out.streams.len(), 1);
        assert!(!out.streams[0].open);
        assert!(out.streams[0].closed_at.is_some());
    }

    #[test]
    fn batched_events_group_parts_linearly() {
        const N: usize = 2000;
        let mut body = String::from("data: [");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"result\":{{\"kind\":\"artifact-update\",\"taskId\":\"t{i}\",\"artifact\":{{\"artifactId\":\"a{i}\",\"parts\":[{{\"kind\":\"text\",\"text\":\"p{i}\"}}]}},\"append\":false,\"lastChunk\":true}}}}"
            ));
        }
        body.push_str("]\n\n");

        BATCH_PART_VISITS.with(|v| v.set(0));
        let out = parse(body.as_bytes(), Direction::Output, "text/event-stream");
        let visits = BATCH_PART_VISITS.with(|v| v.get());
        assert_eq!(out.streams.len(), N);
        assert_eq!(out.streams[0].text, b"p0");
        assert_eq!(out.streams[N - 1].text, format!("p{}", N - 1).as_bytes());
        assert_eq!(
            visits, N as u64,
            "batch emission must visit each part once, got {visits}"
        );
    }

    /// Parse a non-final window whose first `prefix_len` bytes are released.
    fn parse_window(buf: &str, prefix_len: usize) -> Parsed {
        let cx = Cx {
            prefix_len,
            is_final: false,
            ..super::super::test_cx(Direction::Output, "/a2a", "text/event-stream")
        };
        let mut out = Parsed::default();
        ADAPTER.parse(buf.as_bytes(), &cx, &mut out).expect("parse");
        out
    }

    const FIRST_CHUNK: &str = "data: {\"result\":{\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"text\":\"4111 1111\"}]}}}\n\n";
    const CUT_CHUNK: &str =
        "data: {\"result\":{\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"text\":\" 1111 11";

    #[test]
    fn cut_artifact_event_keeps_the_earlier_stream_open() {
        // `append` may still follow: the cut event's text joins the artifact it may belong to.
        let out = parse_window(&format!("{FIRST_CHUNK}{CUT_CHUNK}"), 0);
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"4111 1111 1111 11");
        assert!(out.streams[0].open);
        assert_eq!(out.streams[0].pending_start, Some(9));

        // Cut off before any part.
        let out = parse_window(
            &format!("{FIRST_CHUNK}data: {{\"result\":{{\"artifact\":{{\"artifactId\":\"a1\","),
            0,
        );
        assert_eq!(out.streams.len(), 1);
        assert!(out.streams[0].open);

        // A complete batch element without `append` still replaces the artifact, whatever is cut off after it.
        let out = parse_window(
            &format!("{FIRST_CHUNK}data: [{{\"result\":{{\"artifact\":{{\"artifactId\":\"a1\",\"parts\":[{{\"text\":\"new\"}}]}}}}}},{{\"result\":"),
            0,
        );
        assert_eq!(out.streams.len(), 2);
        assert!(!out.streams[0].open);
        assert!(out.streams[1].open);
    }

    #[test]
    fn replayed_artifact_event_marks_where_its_text_was_undecided() {
        // The window before deferred every finding from the undecided text on: this one settles and counts them.
        let head = format!("{FIRST_CHUNK}{CUT_CHUNK}");
        let out = parse_window(
            &format!("{head}11\"}}]}},\"append\":true}}}}\n\n"),
            head.len(),
        );
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"4111 1111 1111 1111");
        assert_eq!(out.streams[0].pending_start, None);
        assert_eq!(out.streams[0].replay_join, Some(9));

        // It ends without `append`: a new artifact, whose text was undecided from its start.
        let out = parse_window(&format!("{head}11\"}}]}}}}}}\n\n"), head.len());
        assert_eq!(out.streams.len(), 2);
        assert!(!out.streams[0].open);
        assert_eq!(out.streams[1].text, b" 1111 1111");
        assert_eq!(out.streams[1].replay_join, Some(0));

        // Nothing to join in the window before: nothing was deferred.
        let out = parse_window(&format!("{CUT_CHUNK}11\"}}]}}}}}}\n\n"), CUT_CHUNK.len());
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].replay_join, None);
    }

    #[test]
    fn part_payloads_are_read_whatever_the_discriminator_says() {
        let parts = concat!(
            "{\"kind\":\"data\",\"text\":\"card 4111 1111 1111 1111\"},",
            "{\"kind\":\"x\",\"text\":\"leak\"},",
            "{\"kind\":\"text\",\"data\":{\"k\":\"leak2\"}},",
            "{\"kind\":\"text\",\"raw\":\"AAAA\",\"mediaType\":\"image/png\"}",
        );
        for (direction, kind, body) in [
            (
                Direction::Send,
                SpanKind::User,
                format!("{{\"params\":{{\"message\":{{\"role\":\"user\",\"parts\":[{parts}]}}}}}}"),
            ),
            (
                Direction::Output,
                SpanKind::AgentMessage,
                format!("{{\"result\":{{\"role\":\"agent\",\"parts\":[{parts}]}}}}"),
            ),
        ] {
            let out = parse(body.as_bytes(), direction, "application/json");
            let got: Vec<(SpanKind, &[u8])> = out
                .streams
                .iter()
                .map(|s| (s.kind, s.text.as_slice()))
                .collect();
            assert_eq!(
                got,
                vec![
                    (kind, b"card 4111 1111 1111 1111".as_slice()),
                    (kind, b"leak".as_slice()),
                    (kind, b"leak2".as_slice()),
                ]
            );
            assert_eq!(out.opaque_parts, 1);
        }
    }
}
