// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generic JSON adapter: screens every JSON string value in documents or SSE streams for planes
//! without a dedicated wire-format dialect (e.g. Decisions, AG-UI, Realtime text frames), and every number long
//! enough to be an identifier.

use std::collections::HashMap;
use std::ops::Range;

use super::{
    ensure_sse_events, last_key, push_json, push_number, push_snapshot_text, sse_events, Adapter,
    Cx, ParseError, Parsed,
};
use crate::json::{self, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::Stream;

/// Generic JSON adapter for plane-agnostic JSON payloads.
pub struct JsonGeneric;

/// The instance.
pub static ADAPTER: JsonGeneric = JsonGeneric;

/// One step from a node of [`SseState::nodes`] to a child.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Step<'a> {
    /// The document itself.
    Root,
    Key(&'a [u8]),
    Index(u32),
    /// An object's identifier member and its raw value (see [`is_id_key`]).
    Id(&'a [u8], &'a [u8]),
}

impl<'a> Step<'a> {
    /// The last step of `path`.
    fn last(path: &[PathSeg<'a>]) -> Step<'a> {
        match path.last() {
            None => Step::Root,
            Some(&PathSeg::Key(k)) => Step::Key(k),
            Some(&PathSeg::Index(i)) => Step::Index(i),
        }
    }
}

/// Members that say which message, call or choice an object's text belongs to (AG-UI, Realtime, and the chat
/// formats). A plain `id` is not one: it often numbers the event itself.
fn is_id_key(key: &[u8]) -> bool {
    matches!(
        key,
        b"messageId"
            | b"message_id"
            | b"itemId"
            | b"item_id"
            | b"toolCallId"
            | b"tool_call_id"
            | b"callId"
            | b"call_id"
            | b"index"
            | b"outputIndex"
            | b"output_index"
            | b"contentIndex"
            | b"content_index"
    )
}

fn is_logprobs_key(key: &[u8]) -> bool {
    matches!(
        key,
        b"logprobs" | b"top_logprobs" | b"responseLogprobs" | b"logprobsResult"
    )
}

fn path_in_logprobs(path: &[PathSeg<'_>]) -> bool {
    path.iter()
        .any(|seg| matches!(seg, PathSeg::Key(k) if is_logprobs_key(k)))
}

/// Whether `path` holds tool-call argument text in AG-UI, UI Message Stream, OpenAI Realtime,
/// or Gemini Live JSON payloads.
fn is_tool_call_arg_path(path: &[PathSeg<'_>]) -> bool {
    let Some(last) = last_key(path) else {
        return false;
    };
    if matches!(last, b"arguments" | b"args" | b"input" | b"delta") {
        if matches!(last, b"arguments" | b"args") {
            return true;
        }
        return path.iter().any(|seg| {
            matches!(
                seg,
                PathSeg::Key(
                    b"tool_calls"
                        | b"functionCalls"
                        | b"function_calls"
                        | b"toolCall"
                        | b"tool_call"
                        | b"functionCall"
                        | b"function_call"
                        | b"item"
                )
            )
        });
    }
    path.iter().any(|seg| {
        matches!(
            seg,
            PathSeg::Key(b"arguments" | b"args" | b"functionCalls" | b"tool_calls")
        )
    })
}

/// Whether a string value at `path` carries an opaque binary media payload (image, audio, video, PDF).
fn is_opaque_media(path: &[PathSeg<'_>], raw: &[u8]) -> bool {
    if raw.len() >= 11 {
        if let Some(rest) = raw.strip_prefix(b"data:") {
            let is_media = rest.get(..6).is_some_and(|p| {
                p.eq_ignore_ascii_case(b"image/")
                    || p.eq_ignore_ascii_case(b"audio/")
                    || p.eq_ignore_ascii_case(b"video/")
            }) || rest
                .get(..15)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"application/pdf"));
            if is_media {
                return true;
            }
        }
    }
    let Some(last) = last_key(path) else {
        return false;
    };
    if last == b"audio" && raw.len() >= 16 {
        return true;
    }
    if last == b"data" && raw.len() >= 16 {
        return path.iter().any(|seg| {
            matches!(
                seg,
                PathSeg::Key(
                    b"inlineData"
                        | b"inline_data"
                        | b"audio"
                        | b"input_audio"
                        | b"image"
                        | b"video"
                        | b"file"
                )
            )
        });
    }
    false
}

/// An object or array of the event being walked.
struct Container<'a> {
    parent: usize,
    step: Step<'a>,
    /// Its node by path.
    path: u32,
    /// Its identifier members.
    ids: Vec<(&'a [u8], &'a [u8])>,
}

/// The strings at one path, across events.
struct PathStream {
    /// The joined stream.
    stream: usize,
    /// Its non-empty strings.
    strings: Vec<JStr>,
}

/// The strings at one path of one message, call or choice, across events.
struct IdStream {
    /// The [`PathStream`] of the first string.
    first: usize,
    /// A string came from another one (the object moved within its array).
    moved: bool,
    strings: Vec<JStr>,
}

/// Maximum streams emitted by the generic JSON adapter per call to bound working memory.
const MAX_GENERIC_STREAMS: usize = 16_384;

/// Joins strings across events, by path and by identity. A path alone splices interleaved messages together,
/// and an identity alone would split text whose events merely count up an `index`, so both are screened.
#[derive(Default)]
struct SseState<'a> {
    /// Interned paths: `(parent node, step)` to node, so a string costs one lookup whatever its depth.
    nodes: HashMap<(u32, Step<'a>), u32>,
    by_path: HashMap<u32, usize>,
    paths: Vec<PathStream>,
    by_id: HashMap<u32, usize>,
    ids: Vec<IdStream>,
    /// Joined streams opened since the last `[DONE]`.
    open: Vec<usize>,
    /// The event's containers, outermost first, and the ones the walk is inside.
    containers: Vec<Container<'a>>,
    inside: Vec<usize>,
    /// The event's non-empty strings: `(container, last step, path stream, string)`.
    strings: Vec<(Option<usize>, Step<'a>, usize, JStr)>,
    /// The event has an identifier member.
    has_ids: bool,
    /// Set when the stream cap is exceeded.
    too_many_streams: bool,
}

impl<'a> SseState<'a> {
    fn node(&mut self, parent: u32, step: Step<'a>) -> u32 {
        // Node 0 is the parent of every document.
        let next = self.nodes.len() as u32 + 1;
        *self.nodes.entry((parent, step)).or_insert(next)
    }

    /// The path node of the container the walk is inside.
    fn here(&self) -> u32 {
        self.inside.last().map_or(0, |&c| self.containers[c].path)
    }

    fn enter(&mut self, path: &[PathSeg<'a>]) {
        let step = Step::last(path);
        let node = self.node(self.here(), step);
        self.containers.push(Container {
            // The document's own container is its own parent, and is never looked up.
            parent: self.inside.last().copied().unwrap_or(0),
            step,
            path: node,
            ids: Vec::new(),
        });
        self.inside.push(self.containers.len() - 1);
    }

    /// Note member `path` with raw value `raw` when it identifies its object.
    fn note_id(&mut self, path: &[PathSeg<'a>], raw: &'a [u8]) {
        let Some(key) = last_key(path).filter(|k| is_id_key(k)) else {
            return;
        };
        if let Some(&c) = self.inside.last() {
            self.containers[c].ids.push((key, raw));
            self.has_ids = true;
        }
    }

    fn string(
        &mut self,
        out: &mut Parsed,
        buf: &'a [u8],
        kind: SpanKind,
        path: &[PathSeg<'a>],
        s: JStr,
    ) {
        let step = Step::last(path);
        let node = self.node(self.here(), step);
        let paths = &mut self.paths;
        let slot = match self.by_path.get(&node) {
            Some(&slot) => slot,
            None => {
                if out.streams.len() >= MAX_GENERIC_STREAMS {
                    self.too_many_streams = true;
                    return;
                }
                out.streams.push(Stream::new(kind, true, false));
                paths.push(PathStream {
                    stream: out.streams.len() - 1,
                    strings: Vec::new(),
                });
                let slot = paths.len() - 1;
                self.by_path.insert(node, slot);
                slot
            }
        };
        let joined = &mut self.paths[slot];
        let st = &mut out.streams[joined.stream];
        if !st.open {
            self.open.push(joined.stream);
        }
        push_json(st, buf, s);
        st.set_open(true, s.raw_start);
        if s.raw_end > s.raw_start {
            joined.strings.push(s);
            let raw = &buf[s.raw_start..s.raw_end];
            if last_key(path).is_some_and(is_id_key) {
                self.note_id(path, raw);
            } else {
                self.strings
                    .push((self.inside.last().copied(), step, slot, s));
            }
        }
    }

    /// End an event: its identifiers are all known now, wherever they were among its members.
    fn end_event(&mut self) {
        let mut containers = std::mem::take(&mut self.containers);
        let mut strings = std::mem::take(&mut self.strings);
        if std::mem::take(&mut self.has_ids) {
            // Each container's node by identity. Parents come first.
            let mut by_id: Vec<u32> = Vec::with_capacity(containers.len());
            for c in &mut containers {
                let parent = by_id.get(c.parent).copied().unwrap_or(0);
                let node = if c.ids.is_empty() {
                    self.node(parent, c.step)
                } else {
                    // An identified array entry is the same one at any position.
                    let step = match c.step {
                        Step::Index(_) => Step::Index(0),
                        step => step,
                    };
                    c.ids.sort_unstable();
                    let node = self.node(parent, step);
                    c.ids
                        .iter()
                        .fold(node, |node, &(k, v)| self.node(node, Step::Id(k, v)))
                };
                by_id.push(node);
            }
            for &(c, step, slot, s) in &strings {
                let Some(c) = c else { continue };
                if by_id[c] == containers[c].path {
                    continue;
                }
                let node = self.node(by_id[c], step);
                let ids = &mut self.ids;
                let i = *self.by_id.entry(node).or_insert_with(|| {
                    ids.push(IdStream {
                        first: slot,
                        moved: false,
                        strings: Vec::new(),
                    });
                    ids.len() - 1
                });
                let joined = &mut self.ids[i];
                joined.moved |= joined.first != slot;
                joined.strings.push(s);
            }
        }
        containers.clear();
        strings.clear();
        self.inside.clear();
        self.containers = containers;
        self.strings = strings;
    }

    /// `[DONE]` at wire offset `at` ends every joined stream.
    fn done(&mut self, out: &mut Parsed, at: usize) {
        for i in self.open.drain(..) {
            out.streams[i].close_at(at);
        }
    }
}

struct LeafCollector<'a, 'o, 's> {
    buf: &'a [u8],
    direction: Direction,
    kind: SpanKind,
    prefix_len: usize,
    out: &'o mut Parsed,
    sse: Option<&'s mut SseState<'a>>,
    too_many_streams: bool,
}

impl<'a> Visitor<'a> for LeafCollector<'a, '_, '_> {
    fn enter(&mut self, path: &[PathSeg<'a>], _is_obj: bool) {
        if let Some(sse) = &mut self.sse {
            sse.enter(path);
        }
    }

    fn leave(&mut self, _path: &[PathSeg<'a>], _is_obj: bool) {
        if let Some(sse) = &mut self.sse {
            sse.inside.pop();
        }
    }

    fn scalar(&mut self, path: &[PathSeg<'a>], raw: &'a [u8]) {
        if raw == b"null" || raw == b"false" {
            return;
        }
        if let Some(sse) = &mut self.sse {
            sse.note_id(path, raw);
        }
        push_number(self.out, self.buf, raw, self.kind, true);
        if !path_in_logprobs(path)
            || (matches!(path.last(), Some(PathSeg::Key(b"top_logprobs"))) && raw == b"0")
        {
            return;
        }
        match self.direction {
            Direction::Send => self.out.wants_logprobs = true,
            Direction::Output => self.out.has_logprobs = true,
        }
    }

    fn string(&mut self, path: &[PathSeg<'a>], s: JStr) {
        if self.direction == Direction::Output && path_in_logprobs(path) && s.raw_end > s.raw_start
        {
            self.out.has_logprobs = true;
        }
        if s.raw_end > s.raw_start
            && s.raw_start > self.prefix_len
            && is_opaque_media(path, &self.buf[s.raw_start..s.raw_end])
        {
            self.out.opaque_parts += 1;
        }
        if let Some(sse) = &mut self.sse {
            sse.string(self.out, self.buf, self.kind, path, s);
            if sse.too_many_streams {
                self.too_many_streams = true;
                return;
            }
            if s.raw_end > s.raw_start && is_tool_call_arg_path(path) {
                if self.out.streams.len() >= MAX_GENERIC_STREAMS {
                    self.too_many_streams = true;
                    return;
                }
                let mut st = Stream::new(SpanKind::ToolCall, true, false);
                push_snapshot_text(&mut st, self.buf, s);
                self.out.streams.push(st);
            }
        } else {
            if s.raw_end == s.raw_start {
                return;
            }
            if self.out.streams.len() >= MAX_GENERIC_STREAMS {
                self.too_many_streams = true;
                return;
            }
            let mut st = Stream::new(self.kind, true, false);
            push_snapshot_text(&mut st, self.buf, s);
            self.out.streams.push(st);
            if is_tool_call_arg_path(path) {
                if self.out.streams.len() >= MAX_GENERIC_STREAMS {
                    self.too_many_streams = true;
                    return;
                }
                let mut tc = Stream::new(SpanKind::ToolCall, true, false);
                push_snapshot_text(&mut tc, self.buf, s);
                self.out.streams.push(tc);
            }
        }
    }
}

fn parse_slice<'a>(
    buf: &'a [u8],
    range: Range<usize>,
    direction: Direction,
    prefix_len: usize,
    complete_event: bool,
    out: &mut Parsed,
    sse: Option<&mut SseState<'a>>,
) -> Result<(), ParseError> {
    let slice = &buf[..range.end];
    let ws = json::skip_ws(slice, range.start);
    if ws >= slice.len() {
        return Ok(());
    }
    let kind = match direction {
        Direction::Send => SpanKind::User,
        Direction::Output => SpanKind::Assistant,
    };
    let mut visitor = LeafCollector {
        buf: slice,
        direction,
        kind,
        prefix_len,
        out,
        sse,
        too_many_streams: false,
    };
    match json::walk(slice, ws, &mut visitor) {
        Ok(json::End::Complete(done)) => {
            if visitor.too_many_streams {
                return Err(ParseError::Malformed("json: too many streams"));
            }
            if json::skip_ws(slice, done) < slice.len() {
                return Err(ParseError::Malformed("trailing bytes after JSON value"));
            }
            Ok(())
        }
        Ok(json::End::Truncated) => {
            if visitor.too_many_streams {
                return Err(ParseError::Malformed("json: too many streams"));
            }
            if complete_event {
                return Err(ParseError::Malformed("truncated JSON event"));
            }
            visitor.out.truncated = true;
            Ok(())
        }
        Err(_) => Err(ParseError::Malformed("malformed JSON payload")),
    }
}

/// Push each of `strings` as its own stream. One settles when the next event at its path arrives, or at the first
/// `[DONE]` after it, matching deferral on the trailing event across streaming tap windows.
fn push_events(
    out: &mut Parsed,
    buf: &[u8],
    strings: &[JStr],
    dones: &[usize],
) -> Result<(), ParseError> {
    for (idx, &s) in strings.iter().enumerate() {
        if out.streams.len() >= MAX_GENERIC_STREAMS {
            return Err(ParseError::Malformed("json: too many streams"));
        }
        let mut st = Stream::new(SpanKind::Assistant, true, false);
        push_json(&mut st, buf, s);
        let settled = strings
            .get(idx + 1)
            .map(|next| next.raw_start)
            .or_else(|| done_after(dones, s));
        match settled {
            Some(at) => {
                st.open = false;
                st.closed_at = Some(at);
            }
            None => st.set_open(true, s.raw_start),
        }
        out.streams.push(st);
    }
    Ok(())
}

/// The first `[DONE]` after `s`, of the ascending offsets `dones`.
fn done_after(dones: &[usize], s: JStr) -> Option<usize> {
    dones
        .get(dones.partition_point(|&at| at < s.raw_end))
        .copied()
}

impl Adapter for JsonGeneric {
    fn name(&self) -> &'static str {
        "json"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        if cx.direction == Direction::Output && cx.is_sse(buf) {
            let mut sse = SseState::default();
            let mut saw_event = false;
            let mut dones: Vec<usize> = Vec::new();
            for ev in sse_events(buf, 0) {
                saw_event = true;
                if ev.is_done_or_prefix(buf, cx.is_final) {
                    if buf[ev.data_start..ev.data_end].trim_ascii() == b"[DONE]" {
                        dones.push(ev.data_end);
                        sse.done(out, ev.data_end);
                    }
                    continue;
                }
                let data = buf[ev.data_start..ev.data_end].trim_ascii();
                if data.is_empty() {
                    continue;
                }
                parse_slice(
                    buf,
                    ev.data_start..ev.data_end,
                    cx.direction,
                    cx.prefix_len,
                    ev.complete,
                    out,
                    Some(&mut sse),
                )?;
                sse.end_event();
            }
            ensure_sse_events(
                buf,
                cx.is_final,
                saw_event,
                "json sse: non-empty body produced no events",
            )?;
            // Emit independent per-event snapshot streams alongside any multi-event joined stream
            // so consecutive complete values at the same path (e.g. two 16-digit PANs) remain
            // detectable even if their concatenation breaks token boundaries.
            for joined in &sse.paths {
                if joined.strings.len() >= 2 {
                    push_events(out, buf, &joined.strings, &dones)?;
                }
            }
            // One message's text on its own, where its path also carried another's.
            for joined in &sse.ids {
                let whole_path =
                    !joined.moved && joined.strings.len() == sse.paths[joined.first].strings.len();
                let Some(&last) = joined.strings.last().filter(|_| !whole_path) else {
                    continue;
                };
                if joined.strings.len() < 2 {
                    continue;
                }
                if out.streams.len() >= MAX_GENERIC_STREAMS {
                    return Err(ParseError::Malformed("json: too many streams"));
                }
                let mut st = Stream::new(SpanKind::Assistant, true, false);
                for &s in &joined.strings {
                    push_json(&mut st, buf, s);
                }
                st.set_open(true, last.raw_start);
                if let Some(at) = done_after(&dones, last) {
                    st.close_at(at);
                }
                out.streams.push(st);
            }
            return Ok(());
        }
        parse_slice(
            buf,
            0..buf.len(),
            cx.direction,
            cx.prefix_len,
            false,
            out,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sse_cx(is_final: bool) -> Cx<'static> {
        Cx {
            direction: Direction::Output,
            path: "/v1/decisions",
            content_type: "text/event-stream",
            prefix_len: 0,
            continued: false,
            is_final,
        }
    }

    #[test]
    fn mislabelled_sse_without_data_lines_fails_closed() {
        let raw_json = br#"{"decision":"allow","card":"4111 1111 1111 1111"}"#;
        for is_final in [false, true] {
            let mut out = Parsed::default();
            let err = ADAPTER.parse(raw_json, &sse_cx(is_final), &mut out);
            assert!(
                err.is_err(),
                "expected malformed SSE error for mislabelled JSON (is_final={is_final})"
            );
        }

        // Valid SSE comment-only keepalive without data lines remains accepted.
        let mut out = Parsed::default();
        assert!(ADAPTER
            .parse(b": keep-alive\n\n", &sse_cx(true), &mut out)
            .is_ok());
        assert!(out.streams.is_empty());
    }

    #[test]
    fn split_done_marker_is_accepted_on_non_final_window_and_rejected_on_final() {
        // Non-final SSE window ending mid-[DONE] must not fail closed as malformed JSON.
        let mut out = Parsed::default();
        assert!(ADAPTER
            .parse(
                b"data: {\"msg\":\"ok\"}\n\ndata: [DO",
                &sse_cx(false),
                &mut out
            )
            .is_ok());
        assert_eq!(out.streams.len(), 1);
        assert_eq!(out.streams[0].text, b"ok");

        // Final window ending mid-[DONE] fails closed.
        let mut out_final = Parsed::default();
        assert!(ADAPTER
            .parse(b"data: [DO", &sse_cx(true), &mut out_final)
            .is_err());

        // Complete [DONE] marker is accepted on final window.
        let mut out_done = Parsed::default();
        assert!(ADAPTER
            .parse(
                b"data: {\"msg\":\"ok\"}\n\ndata: [DONE]\n\n",
                &sse_cx(true),
                &mut out_done
            )
            .is_ok());
        assert_eq!(out_done.streams.len(), 1);

        // Smuggled JSON after [DONE] fails closed.
        let mut out_smuggled = Parsed::default();
        assert!(ADAPTER
            .parse(
                b"data: [DONE]{\"card\":\"4111 1111 1111 1111\"}\n\n",
                &sse_cx(true),
                &mut out_smuggled,
            )
            .is_err());
    }

    fn json_cx(direction: Direction) -> Cx<'static> {
        Cx {
            direction,
            path: "/v1/custom",
            content_type: "application/json",
            prefix_len: 0,
            continued: false,
            is_final: true,
        }
    }

    #[test]
    fn sse_deltas_join_by_path_across_events() {
        let body = concat!(
            "data: {\"type\":\"delta\",\"id\":\"1\",\"delta\":\"card 4111 1111\"}\n\n",
            "data: {\"type\":\"delta\",\"id\":\"2\",\"delta\":\" 1111 1111 ok\"}\n\n",
        );
        let mut out = Parsed::default();
        assert!(ADAPTER
            .parse(body.as_bytes(), &sse_cx(false), &mut out)
            .is_ok());
        let delta_stream = out
            .streams
            .iter()
            .find(|s| s.text == b"card 4111 1111 1111 1111 ok")
            .expect("delta stream joined across SSE events");
        assert!(delta_stream.new);
        assert!(delta_stream.open);
        assert_eq!(delta_stream.segs.len(), 2);

        let closed_body = format!("{body}data: [DONE]\n\n");
        let mut out_done = Parsed::default();
        assert!(ADAPTER
            .parse(closed_body.as_bytes(), &sse_cx(true), &mut out_done)
            .is_ok());
        let closed_delta = out_done
            .streams
            .iter()
            .find(|s| s.text == b"card 4111 1111 1111 1111 ok")
            .expect("delta stream present after [DONE]");
        assert!(!closed_delta.open);
        assert!(closed_delta.closed_at.is_some());

        // Consecutive independent snapshot events at the same path also emit per-event streams;
        // earlier snapshots close at the next event's start so cross-window taps settle them.
        let ev1 = "data: {\"card\":\"4111111111111111\"}\n\n";
        let ev2 = "data: {\"card\":\"4111111111111111\"}\n\n";
        let snapshots = format!("{ev1}{ev2}");
        let mut out_snap = Parsed::default();
        assert!(ADAPTER
            .parse(snapshots.as_bytes(), &sse_cx(false), &mut out_snap)
            .is_ok());
        let snaps: Vec<&Stream> = out_snap
            .streams
            .iter()
            .filter(|s| s.text == b"4111111111111111")
            .collect();
        assert_eq!(snaps.len(), 2);
        assert!(!snaps[0].open);
        assert!(snaps[0].closed_at.is_some_and(|at| at >= ev1.len()));
        assert!(snaps[1].open);
    }

    #[test]
    fn detects_logprobs_keys_on_send_and_output() {
        for body in [
            br#"{"prompt":"hi","logprobs":true}"#.as_slice(),
            br#"{"prompt":"hi","logprobs":0}"#.as_slice(),
            br#"{"prompt":"hi","top_logprobs":5}"#.as_slice(),
            br#"{"parameters":{"logprobs":true}}"#.as_slice(),
        ] {
            let mut out = Parsed::default();
            assert!(ADAPTER
                .parse(body, &json_cx(Direction::Send), &mut out)
                .is_ok());
            assert!(
                out.wants_logprobs,
                "expected wants_logprobs for {:?}",
                std::str::from_utf8(body)
            );
            assert!(!out.has_logprobs);
        }

        for body in [
            br#"{"prompt":"hi","logprobs":false,"top_logprobs":0}"#.as_slice(),
            br#"{"prompt":"hi","logprobs":null,"top_logprobs":null}"#.as_slice(),
        ] {
            let mut out = Parsed::default();
            assert!(ADAPTER
                .parse(body, &json_cx(Direction::Send), &mut out)
                .is_ok());
            assert!(
                !out.wants_logprobs,
                "unexpected wants_logprobs for {:?}",
                std::str::from_utf8(body)
            );
        }

        for body in [
            br#"{"choices":[{"message":{"content":"hi"},"logprobs":{"content":[{"token":"hi","logprob":-0.1}]}}]}"#.as_slice(),
            br#"{"top_logprobs":[{"hi":-0.1}]}"#.as_slice(),
        ] {
            let mut out = Parsed::default();
            assert!(ADAPTER.parse(body, &json_cx(Direction::Output), &mut out).is_ok());
            assert!(out.has_logprobs, "expected has_logprobs for {:?}", std::str::from_utf8(body));
            assert!(!out.wants_logprobs);
        }

        for body in [
            br#"{"choices":[{"message":{"content":"hi"},"logprobs":null}]}"#.as_slice(),
            br#"{"choices":[{"message":{"content":"hi"},"logprobs":{"content":[]}}]}"#.as_slice(),
        ] {
            let mut out = Parsed::default();
            assert!(ADAPTER
                .parse(body, &json_cx(Direction::Output), &mut out)
                .is_ok());
            assert!(
                !out.has_logprobs,
                "unexpected has_logprobs for {:?}",
                std::str::from_utf8(body)
            );
        }

        let sse = b"data: {\"delta\":\"hi\",\"top_logprobs\":[{\"hi\":-0.1}]}\n\n";
        let mut out_sse = Parsed::default();
        assert!(ADAPTER.parse(sse, &sse_cx(true), &mut out_sse).is_ok());
        assert!(out_sse.has_logprobs);
    }
}
