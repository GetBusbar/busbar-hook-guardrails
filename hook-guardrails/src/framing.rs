// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! How a body is framed, and what that means across windows and after a rewrite.
//!
//! A streamed answer reaches a gate in windows. Each window after the first starts wherever the previous
//! window's release ended, often mid-event. To parse it structurally, the start of the current event is
//! taken from `PRIOR_TAIL` and prepended as read-only context (`prefix_len`):
//!
//! * **SSE** (`text/event-stream`): from the last blank line in the tail (LF or CRLF line ends).
//! * **JSON-array streams** (Gemini `streamGenerateContent` without `alt=sse`): from the last element
//!   boundary (`}` `,` `{`) in the tail; the Gemini adapter accepts a buffer starting at that `,`.
//! * **AWS event streams** (`application/vnd.amazon.eventstream`): the whole tail, because a frame start
//!   can't be found scanning backwards; the Bedrock adapter skips forward to the first whole frame.
//! * **Documents** (one JSON body): no resync is possible; a continued window is scanned as raw text.
//!
//! AWS event-stream frames carry their own length and two CRC32s, so after a rewrite every edited frame is
//! rebuilt ([`rebuild_event_stream`]): new total length, prelude CRC and message CRC.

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

impl Framing {
    /// Detect from the content type, the path and the first bytes seen.
    pub fn detect(content_type: &str, path: &str, bytes: &[u8], tail: &[u8]) -> Framing {
        let ct = content_type.trim().to_ascii_lowercase();
        let starts = |b: &[u8], p: &[u8]| b.starts_with(p);
        if ct.starts_with("application/vnd.amazon.eventstream") {
            return Framing::EventStream;
        }
        if ct.starts_with("text/event-stream")
            || starts(bytes, b"data:")
            || starts(bytes, b"event:")
            || starts(tail, b"data:")
            || starts(tail, b"event:")
        {
            return Framing::Sse;
        }
        if path.contains("streamGenerateContent") && !path.contains("alt=sse") {
            return Framing::JsonArray;
        }
        Framing::Document
    }

    /// Whether a continued window can be resynced and parsed structurally.
    pub fn resyncs(self) -> bool {
        !matches!(self, Framing::Document)
    }

    /// Where, in `tail`, the context to prepend starts.
    pub fn resync_point(self, tail: &[u8]) -> usize {
        match self {
            Framing::Sse => sse_boundary(tail).unwrap_or(tail.len()),
            Framing::JsonArray => array_boundary(tail).unwrap_or(tail.len()),
            Framing::EventStream => 0,
            Framing::Document => tail.len(),
        }
    }
}

/// The end of the last blank line in an SSE tail: a line end followed by an empty line, with LF or CRLF line
/// ends (`\n\n`, and `\n\r\n`, which also covers `\r\n\r\n`).
fn sse_boundary(tail: &[u8]) -> Option<usize> {
    let lf = memchr::memmem::rfind(tail, b"\n\n").map(|i| i + 2);
    let crlf = memchr::memmem::rfind(tail, b"\n\r\n").map(|i| i + 3);
    lf.max(crlf)
}

/// The offset of the last top-level element separator in a JSON-array stream tail: a `,` preceded (after
/// whitespace) by `}` and followed (after whitespace) by `{`.
fn array_boundary(tail: &[u8]) -> Option<usize> {
    let ws = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let mut i = tail.len();
    while i > 0 {
        i -= 1;
        if tail[i] != b',' {
            continue;
        }
        let mut a = i;
        while a > 0 && ws(tail[a - 1]) {
            a -= 1;
        }
        let mut b = i + 1;
        while b < tail.len() && ws(tail[b]) {
            b += 1;
        }
        let before = a > 0 && tail[a - 1] == b'}';
        let after = b >= tail.len() || tail[b] == b'{';
        if before && after {
            return Some(i);
        }
    }
    None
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
    if start + 16 > buf.len() {
        return None;
    }
    let total = u32::from_be_bytes(buf[start..start + 4].try_into().ok()?) as usize;
    let headers = u32::from_be_bytes(buf[start + 4..start + 8].try_into().ok()?) as usize;
    if total < 16 || headers > total - 16 || start + total > buf.len() {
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

/// Why a rebuilt event stream can't be produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unframeable;

/// Apply `edits` (sorted, non-overlapping, absolute offsets into `buf`, all at or after `from`) to the
/// event-stream frames of `buf[from..]`, rebuilding each edited frame's total length and both CRCs.
/// Bytes before the first whole frame (the rest of a frame already released) are copied unchanged and may
/// not be edited. An edit outside a whole frame, or one that touches a frame's prelude or CRCs, is refused.
pub fn rebuild_event_stream(
    buf: &[u8],
    from: usize,
    edits: &[(usize, usize, Vec<u8>)],
) -> Result<Vec<u8>, Unframeable> {
    let mut out = Vec::with_capacity(buf.len() - from);
    let mut pos = from;
    let mut ei = 0;
    // Bytes before the first whole frame.
    let first = first_frame(buf, from).unwrap_or(buf.len());
    if edits.iter().any(|e| e.0 < first) {
        return Err(Unframeable);
    }
    out.extend_from_slice(&buf[pos..first]);
    pos = first;
    while pos < buf.len() {
        let Some((s, e)) = frame_at(buf, pos) else {
            // A trailing partial frame: copy it unchanged; it must not be edited.
            if edits[ei..].iter().any(|x| x.0 >= pos) {
                return Err(Unframeable);
            }
            out.extend_from_slice(&buf[pos..]);
            break;
        };
        let headers =
            u32::from_be_bytes(buf[s + 4..s + 8].try_into().map_err(|_| Unframeable)?) as usize;
        let body_start = s + 12 + headers;
        let body_end = e - 4;
        let mine: Vec<&(usize, usize, Vec<u8>)> =
            edits[ei..].iter().take_while(|x| x.0 < e).collect();
        ei += mine.len();
        if mine.is_empty() {
            out.extend_from_slice(&buf[s..e]);
            pos = e;
            continue;
        }
        if mine.iter().any(|x| x.0 < body_start || x.1 > body_end) {
            return Err(Unframeable);
        }
        let mut frame = Vec::with_capacity(e - s + 64);
        frame.extend_from_slice(&buf[s..body_start]);
        let mut p = body_start;
        for (a, b, with) in mine {
            frame.extend_from_slice(&buf[p..*a]);
            frame.extend_from_slice(with);
            p = *b;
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
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let out =
            rebuild_event_stream(&buf, 0, &[(s, s + 16, b"[CARD]".to_vec())]).expect("rebuild");
        let want = [frame(br#"{"t":"card [CARD]"}"#), b].concat();
        assert_eq!(out, want);
    }

    #[test]
    fn refuses_an_edit_in_a_partial_frame() {
        let a = frame(br#"{"t":"x"}"#);
        let cut = &a[..a.len() - 3];
        assert_eq!(
            rebuild_event_stream(cut, 0, &[(13, 14, b"y".to_vec())]),
            Err(Unframeable)
        );
    }

    #[test]
    fn array_boundary_found() {
        let t = b"[{\"a\":1}\n,\r\n{\"b\":";
        assert_eq!(Framing::JsonArray.resync_point(t), 9);
    }

    #[test]
    fn sse_resync_on_crlf_and_lf() {
        let crlf = b"data: {}\r\n\r\ndata: {\"a\":\"x";
        assert_eq!(Framing::Sse.resync_point(crlf), 12);
        let lf = b"data: {}\n\ndata: {\"a\":\"x";
        assert_eq!(Framing::Sse.resync_point(lf), 10);
        let none = b"data: {\"a\":\"x";
        assert_eq!(Framing::Sse.resync_point(none), none.len());
    }
}
