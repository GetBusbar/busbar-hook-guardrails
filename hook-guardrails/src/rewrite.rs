// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Turning masks and strips into wire edits, and applying them.
//!
//! Replacements are the definition's placeholder (printable ASCII without `"` or `\`, safe inside any JSON
//! string), copies of the original raw bytes of kept characters (partial masks), fill characters, or nothing
//! (strip). So no re-escaping is ever needed. Base64 segments are the exception: their decoded text is edited
//! and the whole segment re-encoded. An edited bare JSON number becomes a quoted string.
//!
//! A value split across segments (SSE deltas) gets its placeholder in the first editable piece and the other
//! pieces emptied, so each event stays valid JSON and the joined text reads `…[CARD]…`.

use std::collections::BTreeMap;
use std::ops::Range;

use base64::Engine;

use crate::def::MaskDef;
use crate::view::{Enc, Seg, Stream};

/// One wire edit in parse-buffer coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edit {
    /// Start (inclusive).
    pub start: usize,
    /// End (exclusive).
    pub end: usize,
    /// Replacement bytes.
    pub with: Vec<u8>,
}

/// Collects edits for one call.
#[derive(Default)]
pub struct Edits {
    /// Raw edits.
    pub raw: Vec<Edit>,
    /// Edits of segments rewritten whole (base64, JSON numbers): (stream, seg) → its edits.
    pub whole: BTreeMap<(u32, u32), Vec<WholeEdit>>,
}

/// One edit of a segment rewritten whole: decoded `(start, end, replacement)` relative to the segment.
pub type WholeEdit = (usize, usize, Vec<u8>);

/// A partial mask's plan for one range: byte-exact character spans in the decoded text, which are kept, and
/// the fill for the rest.
struct PartialPlan {
    spans: Vec<(usize, usize)>,
    kept: Vec<bool>,
    fill: char,
}

impl Edits {
    /// No edits.
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty() && self.whole.is_empty()
    }
}

/// What to do to a range.
#[derive(Clone, Copy, Debug)]
pub enum Op<'a> {
    /// Mask with the definition's rules.
    Mask(&'a MaskDef),
    /// Replace the whole range with this text, already escaped for the wire string it lands in.
    Text(&'a str),
    /// Remove.
    Strip,
}

/// Add the edits for decoded range `decoded` of stream `si`. Pieces before `editable.start` (released context)
/// or ending after `editable.end` (an AWS event-stream frame cut off by the end of the window) are left alone; a
/// piece that starts before `editable.start` is edited from there on.
/// Returns whether any piece was edited (`false`: nothing in the range was editable).
pub fn add(
    edits: &mut Edits,
    buf: &[u8],
    st: &Stream,
    si: u32,
    decoded: Range<usize>,
    op: Op<'_>,
    editable: Range<usize>,
) -> bool {
    let (ds, de) = (decoded.start, decoded.end);
    let (editable_from, editable_to) = (editable.start, editable.end);
    let pieces = st.raw_pieces(ds, de);
    // Partial masks: which decoded characters are kept.
    let keep = match op {
        Op::Mask(m) => m.partial.map(|p| {
            // Spans in real byte offsets: each valid character at its UTF-8 length, each invalid byte alone.
            let mut spans: Vec<(usize, usize, char)> = Vec::new();
            let mut o = ds;
            for chunk in st.text[ds..de].utf8_chunks() {
                for c in chunk.valid().chars() {
                    spans.push((o, o + c.len_utf8(), c));
                    o += c.len_utf8();
                }
                for _ in chunk.invalid() {
                    spans.push((o, o + 1, char::REPLACEMENT_CHARACTER));
                    o += 1;
                }
            }
            let n = spans.len();
            let kept = spans
                .iter()
                .enumerate()
                .map(|(k, &(_, _, c))| n - k <= p.keep_last || c == ' ' || c == '-')
                .collect();
            PartialPlan {
                spans: spans.into_iter().map(|(s, e, _)| (s, e)).collect(),
                kept,
                fill: p.fill,
            }
        }),
        Op::Text(_) | Op::Strip => None,
    };
    let text = match op {
        Op::Mask(m) => m.placeholder.as_str(),
        Op::Text(t) => t,
        Op::Strip => "",
    };
    let mut edited = false;
    let mut placed = false;
    let mut fbuf = [0u8; 4];
    for &(seg_i, rs, re, a, b) in &pieces {
        let seg = &st.segs[seg_i];
        if (re as usize) > editable_to {
            continue;
        }
        // The start of this piece is already released: edit the rest of it.
        let (rs, a) = if (rs as usize) < editable_from {
            match clip(st, seg, a, b, editable_from) {
                Some(a) => (seg.raw_at(a), a),
                None => continue,
            }
        } else {
            (rs, a)
        };
        let (ps, pe) = ((seg.dec_start + a) as usize, (seg.dec_start + b) as usize);
        let whole = seg.enc.rewrites_whole();
        let with: Vec<u8> = match &keep {
            None if placed => Vec::new(),
            None => {
                placed = true;
                text.as_bytes().to_vec()
            }
            Some(plan) => {
                let mut out = Vec::new();
                // The characters this piece touches (spans are in order).
                let first = plan.spans.partition_point(|&(_, ce)| ce <= ps);
                for (k, &(cs, ce)) in plan.spans.iter().enumerate().skip(first) {
                    if cs >= pe {
                        break;
                    }
                    // A character whose bytes are split across two segments is copied part by part, and
                    // filled once, in the piece where it starts.
                    let (s, e) = (cs.max(ps), ce.min(pe));
                    if plan.kept[k] {
                        if whole {
                            out.extend_from_slice(&st.text[s..e]);
                        } else {
                            let r0 = seg.raw_at((s - seg.dec_start as usize) as u32) as usize;
                            let r1 = seg.raw_at((e - seg.dec_start as usize) as u32) as usize;
                            out.extend_from_slice(&buf[r0..r1]);
                        }
                    } else if cs >= ps {
                        out.extend_from_slice(plan.fill.encode_utf8(&mut fbuf).as_bytes());
                    }
                }
                out
            }
        };
        if whole {
            edits
                .whole
                .entry((si, seg_i as u32))
                .or_default()
                .push((a as usize, b as usize, with));
        } else {
            edits.raw.push(Edit {
                start: rs as usize,
                end: re as usize,
                with,
            });
        }
        edited = true;
    }
    edited
}

/// The first decoded offset in `a..b` of `seg` whose wire bytes, and those of the character it starts, are all at
/// or after `from`. `None` when there is none, or when the segment can only be rewritten whole.
fn clip(st: &Stream, seg: &Seg, a: u32, b: u32, from: usize) -> Option<u32> {
    if seg.enc.rewrites_whole() {
        return None;
    }
    let (mut lo, mut hi) = (a, b);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if (seg.raw_at(mid) as usize) < from {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    // The rest of a character whose first byte is released stays, so the text remains valid UTF-8.
    while lo < b && st.text[(seg.dec_start + lo) as usize] & 0xC0 == 0x80 {
        lo += 1;
    }
    (lo < b).then_some(lo)
}

/// Resolve edits into one sorted, non-overlapping list of raw edits at or after `from` (base64 and number segments
/// are rewritten whole; everything before `from` is released context and is never edited).
pub fn collect(from: usize, edits: Edits, streams: &[Stream]) -> Vec<Edit> {
    let mut raw = edits.raw;
    for ((si, seg_i), mut list) in edits.whole {
        let st = &streams[si as usize];
        let seg = &st.segs[seg_i as usize];
        let s = seg.dec_start as usize;
        let src = &st.text[s..s + seg.dec_len as usize];
        // One forward pass over the sorted edits (they are disjoint: findings are grouped first), so the cost
        // is linear in the segment, not one shift of the remainder per edit.
        list.sort_by_key(|e| (e.0, e.1));
        let mut text = Vec::with_capacity(src.len());
        let mut pos = 0;
        for (a, b, with) in list {
            if a < pos {
                continue;
            }
            text.extend_from_slice(&src[pos..a]);
            text.extend_from_slice(&with);
            pos = b;
        }
        text.extend_from_slice(&src[pos..]);
        let with = if seg.enc == Enc::JsonNumber {
            // The digits left over and the placeholder hold nothing a JSON string must escape.
            [b"\"".as_slice(), &text, b"\""].concat()
        } else {
            base64::engine::general_purpose::STANDARD
                .encode(&text)
                .into_bytes()
        };
        raw.push(Edit {
            start: seg.raw_start as usize,
            end: (seg.raw_start + seg.raw_len) as usize,
            with,
        });
    }
    raw.retain(|e| e.start >= from);
    raw.sort_by_key(|e| (e.start, e.end));
    // Merge any overlapping raw edits (can occur only when different detectors match overlapping
    // ranges across dual-view streams such as generic SSE joined + snapshot views) so no suffix
    // of a sensitive range is ever left unmasked.
    let mut out: Vec<Edit> = Vec::with_capacity(raw.len());
    for e in raw {
        if let Some(p) = out.last_mut() {
            if e.start < p.end {
                p.end = p.end.max(e.end);
                if !(p.with.is_empty() && e.with.is_empty()) {
                    p.with = b"[REDACTED]".to_vec();
                }
                continue;
            }
        }
        out.push(e);
    }
    out
}

/// Splice resolved edits into `buf[from..]`, producing x′ for the content part.
pub fn splice(buf: &[u8], from: usize, list: Vec<Edit>) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len() - from);
    let mut pos = from;
    for e in list {
        out.extend_from_slice(&buf[pos..e.start]);
        out.extend_from_slice(&e.with);
        pos = e.end;
    }
    out.extend_from_slice(&buf[pos..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::def::PartialMask;
    use crate::types::SpanKind;

    fn partial(keep_last: usize) -> MaskDef {
        MaskDef {
            placeholder: "[X]".to_owned(),
            partial: Some(PartialMask {
                keep_last,
                fill: '*',
            }),
        }
    }

    #[test]
    fn partial_mask_over_a_character_split_across_segments() {
        // `12１34`: the fullwidth `１` (EF BC 91) has its first byte in one JSON string, the rest in the next.
        let buf = b"12\xEF\xBC\x9134";
        let mut st = Stream::new(SpanKind::Assistant, true, false);
        st.push(0, 3, Enc::Json, &buf[0..3], None);
        st.push(3, 4, Enc::Json, &buf[3..7], None);
        let m = partial(3);
        let mut edits = Edits::default();
        assert!(add(
            &mut edits,
            buf,
            &st,
            0,
            0..7,
            Op::Mask(&m),
            0..buf.len()
        ));
        let out = splice(buf, 0, collect(0, edits, std::slice::from_ref(&st)));
        assert_eq!(out, b"**\xEF\xBC\x9134".to_vec());
    }

    #[test]
    fn partial_mask_over_invalid_utf8_uses_byte_offsets() {
        let buf = b"ab\xFF12";
        let mut st = Stream::new(SpanKind::Assistant, true, false);
        st.push(0, 5, Enc::Json, &buf[..], None);
        let m = partial(2);
        let mut edits = Edits::default();
        assert!(add(
            &mut edits,
            buf,
            &st,
            0,
            0..5,
            Op::Mask(&m),
            0..buf.len()
        ));
        let out = splice(buf, 0, collect(0, edits, std::slice::from_ref(&st)));
        assert_eq!(out, b"***12".to_vec());
    }

    #[test]
    fn base64_segment_edits_apply_in_one_pass() {
        // Edits added out of order land at their own offsets in the decoded text before re-encoding.
        let buf = b"0123456789aGVsbG8gd29ybGQ=";
        let mut st = Stream::new(SpanKind::Assistant, true, false);
        st.push(10, 16, Enc::Base64, b"hello world", None);
        let m = MaskDef {
            placeholder: "[X]".to_owned(),
            partial: None,
        };
        let mut edits = Edits::default();
        assert!(add(
            &mut edits,
            buf,
            &st,
            0,
            6..11,
            Op::Mask(&m),
            0..buf.len()
        ));
        assert!(add(&mut edits, buf, &st, 0, 0..1, Op::Strip, 0..buf.len()));
        assert!(add(
            &mut edits,
            buf,
            &st,
            0,
            2..4,
            Op::Mask(&m),
            0..buf.len()
        ));
        let out = splice(buf, 0, collect(0, edits, std::slice::from_ref(&st)));
        let want = base64::engine::general_purpose::STANDARD.encode(b"e[X]o [X]");
        assert_eq!(out, [b"0123456789".as_slice(), want.as_bytes()].concat());
    }

    #[test]
    fn base64_segment_starting_in_released_context_is_not_editable() {
        let buf = b"0123456789aGVsbG8gd29ybGQ=";
        let mut st = Stream::new(SpanKind::Assistant, true, false);
        st.push(10, 16, Enc::Base64, b"hello world", None);
        let m = MaskDef::default();
        let mut edits = Edits::default();
        // The finding is after the segment's first byte; the segment starts before `editable.start`.
        assert!(!add(
            &mut edits,
            buf,
            &st,
            0,
            6..11,
            Op::Mask(&m),
            12..buf.len()
        ));
        assert!(edits.is_empty());
    }

    #[test]
    fn pieces_past_editable_to_are_not_edited() {
        // Two strings; the second lies in an event-stream frame cut off by the end of the window (from byte 6).
        let buf = b"abc123def456";
        let mut st = Stream::new(SpanKind::Assistant, true, false);
        st.push(0, 6, Enc::Json, &buf[0..6], None);
        st.push(6, 6, Enc::Json, &buf[6..12], None);
        let m = MaskDef {
            placeholder: "[X]".to_owned(),
            partial: None,
        };
        let mut edits = Edits::default();
        assert!(!add(&mut edits, buf, &st, 0, 9..12, Op::Mask(&m), 0..6));
        assert!(edits.is_empty());
        assert!(add(&mut edits, buf, &st, 0, 3..12, Op::Mask(&m), 0..6));
        let out = splice(buf, 0, collect(0, edits, std::slice::from_ref(&st)));
        assert_eq!(out, b"abc[X]def456".to_vec());
    }

    #[test]
    fn overlapping_raw_edits_merge_without_leaking_suffix() {
        let buf = b"0123456789abcdef";
        let mut edits = Edits::default();
        edits.raw.push(Edit {
            start: 2,
            end: 8,
            with: b"[A]".to_vec(),
        });
        edits.raw.push(Edit {
            start: 5,
            end: 12,
            with: b"[B]".to_vec(),
        });
        let out = splice(buf, 0, collect(0, edits, &[]));
        assert_eq!(out, b"01[REDACTED]cdef".to_vec());
    }
}
