// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! How a body is framed, and what that means across windows and after a rewrite.
//!
//! A streamed answer reaches a gate in windows. Each window after the first starts wherever the previous
//! window's release ended, often mid-event. To parse it structurally, `PRIOR_TAIL` from its first clean event
//! start is prepended as read-only context (`prefix_len`), so a value split across earlier events of the tail is
//! joined and seen whole (GUARDRAILS §2, §5):
//!
//! * **SSE** (`text/event-stream`): from the first blank line in the tail (LF, CRLF or bare CR line ends).
//! * **JSON-array streams** (Gemini `streamGenerateContent` not served as `text/event-stream`): from the first
//!   top-level element boundary (`}` `,` `{`) in the tail; the Gemini adapter accepts a buffer starting at that
//!   `,`.
//! * A stated content type decides; the first bytes (`data:`, `event:`) mark SSE only when there is none.
//! * When core states that the tail starts at the unit's first byte, SSE and JSON-array streams are reparsed
//!   from the start of the tail.
//! * When the tail holds no boundary but visibly opens an event or the array (the stream's first release was a
//!   piece of its first event), a gate parses from the start of the tail.
//! * Otherwise the start of the event the window continues is lost: there is no resync point, and the engine counts
//!   `short_tail`. A gate reads the rest of that event as raw JSON text, and the events after it as usual.
//! * **AWS event streams** (`application/vnd.amazon.eventstream`): the whole tail, because a frame start
//!   can't be found scanning backwards; the Bedrock adapter skips forward to the first whole frame.
//! * **Documents** (one JSON body): no resync is possible; a continued window is scanned as raw text.
//!
//! AWS event-stream frames carry their own length and two CRC32s, so after a rewrite every edited frame is
//! rebuilt ([`rebuild_event_stream`]): new total length, prelude CRC and message CRC.

use crate::rewrite::Edit;

/// A body's framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// Server-sent events.
    Sse,
    /// A JSON array streamed element by element.
    JsonArray,
    /// AWS `application/vnd.amazon.eventstream` binary frames.
    EventStream,
    /// A single document.
    Document,
}

/// Extract the media type before the first `;` parameter separator, trimmed of whitespace.
#[inline]
pub(crate) fn media_type(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or("").trim()
}

impl Framing {
    /// Detect from the content type, the path and the first bytes seen.
    pub fn detect(content_type: &str, path: &str, bytes: &[u8], tail: &[u8]) -> Framing {
        let mt = media_type(content_type);
        let starts_sse = |b: &[u8]| {
            let body = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
            body.starts_with(b"data:") || body.starts_with(b"event:")
        };
        if mt.eq_ignore_ascii_case("application/vnd.amazon.eventstream") {
            return Framing::EventStream;
        }
        if mt.eq_ignore_ascii_case("text/event-stream") {
            return Framing::Sse;
        }
        // The first bytes decide only when no content type is known: a stated type is authoritative (every
        // window carries the response head's), and text or a JSON string that happens to start a window with
        // `data:` is not an SSE stream.
        if mt.is_empty()
            && (starts_sse(bytes)
                || starts_sse(tail)
                || sse_boundary(tail).is_some_and(|at| starts_sse(&tail[at..])))
        {
            return Framing::Sse;
        }
        // The path fact carries no query, so `alt=sse` is not visible here: a Gemini SSE stream is told apart
        // by its content type (or, with none, its first bytes) above.
        if path.contains("streamGenerateContent") {
            return Framing::JsonArray;
        }
        Framing::Document
    }

    /// Whether a continued window can be resynced and parsed structurally.
    pub fn resyncs(self) -> bool {
        !matches!(self, Framing::Document)
    }

    /// Where, in `tail`, the context to prepend starts. `at_start`: the tail starts at the unit's first byte.
    /// `None` when a continued stream can't be resynced: the tail holds no event (element) boundary, so the start
    /// of the event the window continues is lost.
    pub fn resync_point(self, tail: &[u8], at_start: bool) -> Option<usize> {
        match self {
            Framing::Sse | Framing::JsonArray if at_start => Some(0),
            Framing::Sse => sse_boundary(tail),
            Framing::JsonArray => array_boundary(tail),
            Framing::EventStream => Some(0),
            Framing::Document => Some(tail.len()),
        }
    }

    /// Whether `buf` (tail and window) visibly opens an event or the array, for a tail that holds no boundary: a
    /// stream's first release is usually a piece of its first event, and core does not state where a tail starts.
    /// A fragment that only looks like an opening must not pass: whatever is taken for a comment or an event name
    /// would be released unread, so lines the adapters skip are held to the shape of a real field.
    pub(crate) fn opens(self, buf: &[u8]) -> bool {
        let buf = buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(buf);
        match self {
            Framing::Sse => sse_opens(buf),
            Framing::JsonArray => array_opens(buf),
            Framing::EventStream | Framing::Document => false,
        }
    }

    /// The first event or element boundary of `buf` at or after `from` (the end of `buf` when there is none):
    /// where a leading fragment whose start is lost ends.
    pub(crate) fn boundary_after(self, buf: &[u8], from: usize) -> usize {
        let found = match self {
            Framing::Sse => sse_boundary(buf),
            Framing::JsonArray => array_boundary(buf),
            Framing::EventStream | Framing::Document => None,
        };
        found.filter(|&b| b >= from).unwrap_or(buf.len())
    }
}

/// The longest `event`, `id` or `retry` line [`sse_opens`] reads as a field.
const MAX_FIELD_LINE: usize = 256;

/// Whether `buf` starts with a `data` field, after any short `event`, `id` or `retry` lines. A `data` line that is
/// really text cut out of a JSON string is not JSON itself, so its adapter fails the parse. The other lines are
/// skipped unread, so one holding JSON punctuation is not taken for a field.
fn sse_opens(buf: &[u8]) -> bool {
    let mut rest = buf;
    loop {
        if rest.starts_with(b"data:") {
            return true;
        }
        let names: [&[u8]; 3] = [b"event", b"id", b"retry"];
        let Some(name) = names.into_iter().find(|n| rest.starts_with(n)) else {
            return false;
        };
        let head = &rest[..rest.len().min(MAX_FIELD_LINE)];
        let Some(end) = memchr::memchr2(b'\n', b'\r', head) else {
            return false;
        };
        let value = &rest[name.len()..end];
        if !matches!(value.first(), None | Some(b':'))
            || value
                .iter()
                .any(|b| matches!(b, b'"' | b'\\' | b'{' | b'}'))
        {
            return false;
        }
        let crlf = rest[end] == b'\r' && rest.get(end + 1) == Some(&b'\n');
        rest = &rest[end + 1 + usize::from(crlf)..];
    }
}

/// Whether `buf` starts with `[{"key"` where the key is one a `GenerateContentResponse` has and no object nested in
/// one does: `[{` alone also opens the arrays inside an element (`parts`, `safetyRatings`).
fn array_opens(buf: &[u8]) -> bool {
    const KEYS: [&[u8]; 6] = [
        b"candidates\"",
        b"usageMetadata\"",
        b"modelVersion\"",
        b"responseId\"",
        b"promptFeedback\"",
        b"createTime\"",
    ];
    b"[{\""
        .iter()
        .try_fold(buf, |rest, &open| {
            let at = rest.iter().position(|&b| !is_ws(b))?;
            (rest[at] == open).then(|| &rest[at + 1..])
        })
        .is_some_and(|key| KEYS.iter().any(|k| key.starts_with(k)))
}

/// The end of the first blank line in an SSE tail: an empty line after a line end, with LF, CRLF or bare CR line
/// ends (WHATWG SSE, as `adapters::sse_events` reads them). The tail may start mid-line, so its first line end
/// only establishes a line start; a CR at its very start may be the second half of a CRLF and is skipped the same
/// way.
fn sse_boundary(tail: &[u8]) -> Option<usize> {
    let mut i = 0;
    let mut at_line_start = false;
    while let Some(off) = memchr::memchr2(b'\n', b'\r', &tail[i..]) {
        let e = i + off;
        let next = if tail[e] == b'\r' && tail.get(e + 1) == Some(&b'\n') {
            e + 2
        } else {
            e + 1
        };
        if at_line_start && e == i {
            return Some(next);
        }
        at_line_start = true;
        i = next;
    }
    None
}

/// The offset of the first top-level element separator in a JSON-array stream tail: a `,` preceded (after
/// whitespace) by `}` and followed (after whitespace) by `{`, at the outermost depth the tail reaches.
///
/// An element holds arrays of objects of its own (`parts`, `safetyRatings`), whose `},{` look the same. From
/// the first candidate the tail is lexed forward (strings and escapes skipped), tracking the depth relative to
/// that candidate: the top-level array is the outermost structure, so its separators are the candidates at the
/// lowest depth reached. When the tail never leaves the structure it starts in, the candidates found there may
/// still be inner ones; the Gemini adapter then fails the parse closed (an inner array's `]` is not the end of
/// the stream).
///
/// The first candidate may itself sit inside a string (a `},{` in a model's text, such as code): lexed as
/// structure, every later string would read inverted. Outside strings valid JSON holds only structure,
/// whitespace, numbers and literals, so when that lex meets anything else the tail is lexed again with the
/// candidate taken as string content.
fn array_boundary(tail: &[u8]) -> Option<usize> {
    let first = (0..tail.len()).find(|&i| is_separator(tail, i))?;
    let (best, valid) = lex_from(tail, first, false);
    if valid {
        return best;
    }
    match lex_from(tail, first, true) {
        (inner, true) => inner,
        _ => best,
    }
}

/// Lex `tail` after the candidate separator at `first`, as [`array_boundary`] describes. `in_string`: the
/// candidate is inside a string. Returns the boundary, and whether every byte outside strings could be JSON.
fn lex_from(tail: &[u8], first: usize, in_string: bool) -> (Option<usize>, bool) {
    // The last non-whitespace byte: a close before it is not the end of the stream.
    let last = tail.iter().rposition(|c| !is_ws(*c)).unwrap_or(0);
    let mut depth = 0i64;
    let mut lowest = 0i64;
    let mut best = if in_string { None } else { Some(first) };
    let mut valid = true;
    let mut in_str = in_string;
    let mut esc = false;
    for (k, &b) in tail.iter().enumerate().skip(first + 1) {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                // The top-level array's own `]` ends the stream: only whitespace may follow it.
                if depth < lowest && k < last {
                    lowest = depth;
                    best = None;
                }
            }
            b',' if depth == lowest && best.is_none() && is_separator(tail, k) => best = Some(k),
            // Separators, numbers, and the letters of `true`, `false` and `null`.
            b',' | b':' | b'0'..=b'9' | b'-' | b'+' | b'.' | b'E' => {}
            b'a' | b'e' | b'f' | b'l' | b'n' | b'r' | b's' | b't' | b'u' => {}
            b if is_ws(b) => {}
            _ => valid = false,
        }
    }
    (best, valid)
}

#[inline]
fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Whether `tail[i]` is a `,` with `}` before it and `{` (or the end of the tail) after it, whitespace aside.
fn is_separator(tail: &[u8], i: usize) -> bool {
    if tail[i] != b',' {
        return false;
    }
    let mut a = i;
    while a > 0 && is_ws(tail[a - 1]) {
        a -= 1;
    }
    let mut b = i + 1;
    while b < tail.len() && is_ws(tail[b]) {
        b += 1;
    }
    a > 0 && tail[a - 1] == b'}' && (b >= tail.len() || tail[b] == b'{')
}

/// CRC-32 (IEEE 802.3, reflected, as AWS event streams use).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// A whole frame found in `buf` at `start`: (start, end), or `None` if the bytes there don't hold one.
fn frame_at(buf: &[u8], start: usize) -> Option<(usize, usize)> {
    let remaining = buf.len().checked_sub(start)?;
    if remaining < 16 {
        return None;
    }
    let total = u32::from_be_bytes(buf[start..start + 4].try_into().ok()?) as usize;
    let headers = u32::from_be_bytes(buf[start + 4..start + 8].try_into().ok()?) as usize;
    if total < 16 || headers > total - 16 || total > remaining {
        return None;
    }
    let prelude_crc = u32::from_be_bytes(buf[start + 8..start + 12].try_into().ok()?);
    if crc32(&buf[start..start + 8]) != prelude_crc {
        return None;
    }
    Some((start, start + total))
}

/// The first whole frame at or after `from`.
pub fn first_frame(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len().saturating_sub(15)).find(|&s| frame_at(buf, s).is_some())
}

/// The end of the run of whole frames starting at `from` (`from` when none starts there): where a trailing frame
/// cut off by the end of the buffer, or bytes that aren't a frame, begin. [`rebuild_event_stream`] can't edit
/// anything from there on.
pub fn whole_frames_end(buf: &[u8], from: usize) -> usize {
    let mut pos = from;
    while let Some((_, e)) = frame_at(buf, pos) {
        pos = e;
    }
    pos
}

/// Why a rebuilt event stream can't be produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unframeable;

/// Apply `edits` (sorted, non-overlapping, absolute offsets into `buf`, all at or after `from`) to the
/// event-stream frames of `buf[from..]`, rebuilding each edited frame's total length and both CRCs.
/// Bytes before the first whole frame (the rest of a frame already released) are copied unchanged and may
/// not be edited. An edit outside a whole frame, one that touches a frame's prelude or CRCs, or one in a frame
/// whose message CRC does not match its bytes is refused. Unedited frames are copied byte for byte, corrupt or not.
pub fn rebuild_event_stream(
    buf: &[u8],
    from: usize,
    edits: &[Edit],
) -> Result<Vec<u8>, Unframeable> {
    let mut out = Vec::with_capacity(buf.len().checked_sub(from).ok_or(Unframeable)?);
    let mut pos = from;
    let mut ei = 0;
    // Bytes before the first whole frame.
    let first = first_frame(buf, from).unwrap_or(buf.len());
    if edits.iter().any(|e| e.start < first) {
        return Err(Unframeable);
    }
    out.extend_from_slice(&buf[pos..first]);
    pos = first;
    while pos < buf.len() {
        let Some((s, e)) = frame_at(buf, pos) else {
            // A trailing partial frame: copy it unchanged; it must not be edited.
            out.extend_from_slice(&buf[pos..]);
            break;
        };
        let headers =
            u32::from_be_bytes(buf[s + 4..s + 8].try_into().map_err(|_| Unframeable)?) as usize;
        let body_start = s + 12 + headers;
        let body_end = e - 4;
        let mine: Vec<&Edit> = edits[ei..].iter().take_while(|x| x.start < e).collect();
        ei += mine.len();
        if mine.is_empty() {
            out.extend_from_slice(&buf[s..e]);
            pos = e;
            continue;
        }
        // Rebuilding writes a fresh message CRC, which would vouch for a payload that arrived corrupt.
        let message_crc = u32::from_be_bytes(buf[body_end..e].try_into().map_err(|_| Unframeable)?);
        if crc32(&buf[s..body_end]) != message_crc {
            return Err(Unframeable);
        }
        if mine
            .iter()
            .any(|x| x.start < body_start || x.end > body_end)
        {
            return Err(Unframeable);
        }
        let mut frame = Vec::with_capacity(e - s + 64);
        frame.extend_from_slice(&buf[s..body_start]);
        let mut p = body_start;
        for x in mine {
            if x.start < p || x.end < x.start {
                return Err(Unframeable);
            }
            frame.extend_from_slice(&buf[p..x.start]);
            frame.extend_from_slice(&x.with);
            p = x.end;
        }
        frame.extend_from_slice(&buf[p..body_end]);
        let total = frame.len() + 4;
        let total32 = u32::try_from(total).map_err(|_| Unframeable)?;
        frame[0..4].copy_from_slice(&total32.to_be_bytes());
        let pc = crc32(&frame[0..8]);
        frame[8..12].copy_from_slice(&pc.to_be_bytes());
        let mc = crc32(&frame);
        frame.extend_from_slice(&mc.to_be_bytes());
        out.extend_from_slice(&frame);
        pos = e;
    }
    if ei != edits.len() {
        return Err(Unframeable);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(start: usize, end: usize, with: &[u8]) -> Edit {
        Edit {
            start,
            end,
            with: with.to_vec(),
        }
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let total = (16 + payload.len()) as u32;
        let mut f = Vec::new();
        f.extend_from_slice(&total.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        let pc = crc32(&f);
        f.extend_from_slice(&pc.to_be_bytes());
        f.extend_from_slice(payload);
        let mc = crc32(&f);
        f.extend_from_slice(&mc.to_be_bytes());
        f
    }

    #[test]
    fn crc32_check_value() {
        // The standard check value for CRC-32/ISO-HDLC.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn rebuilds_an_edited_frame() {
        let a = frame(br#"{"t":"card 4111111111111111"}"#);
        let b = frame(br#"{"t":"ok"}"#);
        let buf = [a.clone(), b.clone()].concat();
        let s = 12 + br#"{"t":"card "#.len();
        let out = rebuild_event_stream(&buf, 0, &[edit(s, s + 16, b"[CARD]")]).expect("rebuild");
        let want = [frame(br#"{"t":"card [CARD]"}"#), b].concat();
        assert_eq!(out, want);
    }

    #[test]
    fn refuses_an_edit_in_a_partial_frame() {
        let a = frame(br#"{"t":"x"}"#);
        let cut = &a[..a.len() - 3];
        assert_eq!(
            rebuild_event_stream(cut, 0, &[edit(13, 14, b"y")]),
            Err(Unframeable)
        );
    }

    #[test]
    fn array_boundary_found() {
        let t = b"[{\"a\":1}\n,\r\n{\"b\":";
        assert_eq!(Framing::JsonArray.resync_point(t, false), Some(9));
    }

    #[test]
    fn array_resync_at_the_first_top_level_boundary() {
        // The tail starts inside an element's `safetyRatings`: its `},{` is inner. The first top-level
        // separator follows the element's close; the later one is not chosen.
        let t = br#"x","probability":"LOW"},{"category":"y"}]}]}
,
{"candidates":[{"content":{"parts":[{"text":"a"}]}}]}
,
{"candidates":[{"content":{"parts":[{"text":"b"#;
        let s = std::str::from_utf8(t).expect("utf8");
        let want = s.find("}]}]}\n,").expect("element end") + "}]}]}\n".len();
        assert_eq!(Framing::JsonArray.resync_point(t, false), Some(want));
        // A `},{` inside a string is skipped by the lexer: after leaving the inner array there is no top-level
        // separator, so there is nothing to resync from.
        let t = br#"{"p":1},{"q":2}]},"s":"},{x","r":{"a":1}"#;
        assert_eq!(Framing::JsonArray.resync_point(t, false), None);
        // No boundary: nothing to resync from, unless the tail starts the unit.
        let t = br#"[{"candidates":[{"content":{"parts":[{"text":"a"#;
        assert_eq!(Framing::JsonArray.resync_point(t, false), None);
        assert_eq!(Framing::JsonArray.resync_point(t, true), Some(0));
    }

    #[test]
    fn array_resync_when_the_tail_starts_inside_text_holding_a_separator() {
        // The tail starts inside a model's text that holds code with a raw `},{`. Lexed as structure, that
        // candidate inverts every later string; the real separator follows the element's close.
        let t = br#"code: [{a:1},{b:2}] ok"}],"role":"model"}}]}
,
{"candidates":[{"content":{"parts":[{"text":"x"#;
        let s = std::str::from_utf8(t).expect("utf8");
        let want = s.find("\n,\n").expect("separator") + 1;
        assert_eq!(Framing::JsonArray.resync_point(t, false), Some(want));
    }

    #[test]
    fn sse_resync_on_crlf_and_lf() {
        let crlf = b"data: {}\r\n\r\ndata: {\"a\":\"x";
        assert_eq!(Framing::Sse.resync_point(crlf, false), Some(12));
        let lf = b"data: {}\n\ndata: {\"a\":\"x";
        assert_eq!(Framing::Sse.resync_point(lf, false), Some(10));
        let cr = b"data: {}\r\rdata: {\"a\":\"x";
        assert_eq!(Framing::Sse.resync_point(cr, false), Some(10));
        let none = b"data: {\"a\":\"x";
        assert_eq!(Framing::Sse.resync_point(none, false), None);
        assert_eq!(Framing::Sse.resync_point(none, true), Some(0));
    }

    #[test]
    fn sse_resync_at_the_first_event_boundary() {
        // The whole tail from its first clean event start is context, so deltas in earlier events join.
        let t = b"\"}}]}\n\ndata: {\"a\":\"4111 1111\"}\n\ndata: {\"a\":\"1111 11";
        assert_eq!(Framing::Sse.resync_point(t, false), Some(7));
        // A tail starting right after a line end: its first LF only marks a line start.
        let t = b"\ndata: {}\r\n\r\ndata: {";
        assert_eq!(Framing::Sse.resync_point(t, false), Some(13));
        // A tail starting on an empty line after a cut line end is a boundary.
        assert_eq!(Framing::Sse.resync_point(b"\n\ndata: {", false), Some(2));
    }

    #[test]
    fn leading_data_marks_sse_only_without_a_content_type() {
        // R109: a stated non-SSE content type is authoritative; text starting `data:` is not SSE.
        let p = "/v1/chat/completions";
        assert_eq!(
            Framing::detect("text/plain", p, b"data: x", b"data: y"),
            Framing::Document
        );
        assert_eq!(
            Framing::detect("application/json", p, b"event: x", b""),
            Framing::Document
        );
        assert_eq!(Framing::detect("", p, b"data: x", b""), Framing::Sse);
        assert_eq!(Framing::detect("", p, b"", b"event: y"), Framing::Sse);
        assert_eq!(
            Framing::detect(" Text/Event-Stream", p, b"{", b""),
            Framing::Sse
        );
        assert_eq!(
            Framing::detect("text/event-stream; charset=utf-8", p, b"{", b""),
            Framing::Sse
        );
        assert_eq!(
            Framing::detect("text/event-stream-extra", p, b"{", b""),
            Framing::Document
        );
        assert_eq!(
            Framing::detect(
                "application/vnd.amazon.eventstream; charset=utf-8",
                p,
                b"{",
                b""
            ),
            Framing::EventStream
        );
        assert_eq!(
            Framing::detect("application/vnd.amazon.eventstream-extra", p, b"{", b""),
            Framing::Document
        );
    }

    #[test]
    fn gemini_stream_path_framing_follows_the_content_type() {
        // R8: the path fact carries no query; an SSE stream is told apart by its content type.
        let p = "/v1beta/models/gemini-2.0-flash:streamGenerateContent";
        assert_eq!(
            Framing::detect("application/json", p, b"[{", b""),
            Framing::JsonArray
        );
        assert_eq!(
            Framing::detect("text/event-stream", p, b"\"x\"}", b""),
            Framing::Sse
        );
    }

    #[test]
    fn a_corrupt_frame_is_copied_unchanged_but_never_edited() {
        let payload = br#"{"t":"abc"}"#;
        let mut corrupt = frame(payload);
        // One payload byte outside the edited range changes; the message CRC is left as it was.
        corrupt[12 + 2] ^= 1;
        let s = 12 + br#"{"t":""#.len();
        assert_eq!(
            rebuild_event_stream(&corrupt, 0, &[edit(s, s + 3, b"x")]),
            Err(Unframeable)
        );
        assert_eq!(
            rebuild_event_stream(&corrupt, 0, &[]),
            Ok(corrupt.clone()),
            "an unedited frame is copied byte for byte"
        );
        // An intact frame before the corrupt one is still editable.
        let buf = [frame(payload), corrupt.clone()].concat();
        let want = [frame(br#"{"t":"x"}"#), corrupt].concat();
        assert_eq!(
            rebuild_event_stream(&buf, 0, &[edit(s, s + 3, b"x")]),
            Ok(want)
        );
    }
}
