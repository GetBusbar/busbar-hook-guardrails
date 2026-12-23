// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generic JSON adapter: screens every JSON string value in documents or SSE streams for planes
//! without a dedicated wire-format dialect (e.g. Decisions, AG-UI, Realtime text frames).

use std::collections::HashMap;
use std::ops::Range;

use super::{
    ensure_sse_events, push_json, push_snapshot_text, sse_events, Adapter, Cx, ParseError, Parsed,
};
use crate::json::{self, JStr, PathSeg, Visitor};
use crate::types::{Direction, SpanKind};
use crate::view::Stream;

/// Generic JSON adapter for plane-agnostic JSON payloads.
pub struct JsonGeneric;

/// The instance.
pub static ADAPTER: JsonGeneric = JsonGeneric;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum KeySeg<'a> {
    Key(&'a [u8]),
    Index(u32),
}

fn path_key<'a>(path: &[PathSeg<'a>]) -> Vec<KeySeg<'a>> {
    path.iter()
        .map(|&seg| match seg {
            PathSeg::Key(k) => KeySeg::Key(k),
            PathSeg::Index(i) => KeySeg::Index(i),
        })
        .collect()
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

struct SseState<'a> {
    by_path: HashMap<Vec<KeySeg<'a>>, (usize, usize)>,
    per_stream_events: Vec<Vec<JStr>>,
}

struct LeafCollector<'a, 'o, 's> {
    buf: &'a [u8],
    direction: Direction,
    kind: SpanKind,
    out: &'o mut Parsed,
    sse: Option<&'s mut SseState<'a>>,
}

impl<'a> Visitor<'a> for LeafCollector<'a, '_, '_> {
    fn scalar(&mut self, path: &[PathSeg<'a>], raw: &'a [u8]) {
        if !path_in_logprobs(path) || raw == b"null" || raw == b"false" {
            return;
        }
        if matches!(path.last(), Some(PathSeg::Key(b"top_logprobs"))) && raw == b"0" {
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
        if let Some(sse) = &mut self.sse {
            let key = path_key(path);
            let (stream_idx, slot) = *sse.by_path.entry(key).or_insert_with(|| {
                let stream_idx = self.out.streams.len();
                self.out.streams.push(Stream::new(self.kind, true, false));
                let slot = sse.per_stream_events.len();
                sse.per_stream_events.push(Vec::new());
                (stream_idx, slot)
            });
            let st = &mut self.out.streams[stream_idx];
            push_json(st, self.buf, s);
            st.set_open(true, s.raw_start);
            if s.raw_end > s.raw_start {
                sse.per_stream_events[slot].push(s);
            }
        } else {
            let mut st = Stream::new(self.kind, true, false);
            push_snapshot_text(&mut st, self.buf, s);
            self.out.streams.push(st);
        }
    }
}

fn parse_slice<'a>(
    buf: &'a [u8],
    range: Range<usize>,
    direction: Direction,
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
        out,
        sse,
    };
    match json::walk(slice, ws, &mut visitor) {
        Ok(json::End::Complete(done)) => {
            if json::skip_ws(slice, done) < slice.len() {
                return Err(ParseError::Malformed("trailing bytes after JSON value"));
            }
            Ok(())
        }
        Ok(json::End::Truncated) => {
            if complete_event {
                return Err(ParseError::Malformed("truncated JSON event"));
            }
            visitor.out.truncated = true;
            Ok(())
        }
        Err(_) => Err(ParseError::Malformed("malformed JSON payload")),
    }
}

impl Adapter for JsonGeneric {
    fn name(&self) -> &'static str {
        "json"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        if cx.direction == Direction::Output && cx.is_sse(buf) {
            let mut sse = SseState {
                by_path: HashMap::new(),
                per_stream_events: Vec::new(),
            };
            let mut saw_event = false;
            let mut done_at: Option<usize> = None;
            for ev in sse_events(buf, 0) {
                saw_event = true;
                if ev.is_done_or_prefix(buf, cx.is_final) {
                    if buf[ev.data_start..ev.data_end].trim_ascii() == b"[DONE]" {
                        done_at = Some(ev.data_start);
                        for st in &mut out.streams {
                            st.close_at(ev.data_start);
                        }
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
                    ev.complete,
                    out,
                    Some(&mut sse),
                )?;
            }
            ensure_sse_events(
                buf,
                cx.is_final,
                saw_event,
                "json sse: non-empty body produced no events",
            )?;
            // Emit independent per-event snapshot streams alongside any multi-event joined stream
            // so consecutive complete values at the same path (e.g. two 16-digit PANs) remain
            // detectable even if their concatenation breaks token boundaries. Each snapshot settles
            // when the next event on the same path arrives (or at `[DONE]`), matching deferral on
            // the trailing event across streaming tap windows.
            for events in sse.per_stream_events {
                if events.len() < 2 {
                    continue;
                }
                for (idx, &s) in events.iter().enumerate() {
                    let mut st = Stream::new(SpanKind::Assistant, true, false);
                    push_json(&mut st, buf, s);
                    if let Some(next) = events.get(idx + 1) {
                        st.open = false;
                        st.closed_at = Some(next.raw_start);
                    } else if let Some(at) = done_at.filter(|&at| at >= s.raw_end) {
                        st.open = false;
                        st.closed_at = Some(at);
                    } else {
                        st.set_open(true, s.raw_start);
                    }
                    out.streams.push(st);
                }
            }
            return Ok(());
        }
        parse_slice(buf, 0..buf.len(), cx.direction, false, out, None)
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
