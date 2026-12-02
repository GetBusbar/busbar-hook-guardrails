// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Turning masks and strips into wire edits, and applying them.
//!
//! Replacements are the definition's placeholder (printable ASCII without `"` or `\`, safe inside any JSON
//! string), copies of the original raw bytes of kept characters (partial masks), fill characters, or nothing
//! (strip). So no re-escaping is ever needed. Base64 segments are the exception: their decoded text is edited
//! and the whole segment re-encoded.
//!
//! A value split across segments (SSE deltas) gets its placeholder in the first editable piece and the other
//! pieces emptied, so each event stays valid JSON and the joined text reads `…[CARD]…`.

use std::collections::BTreeMap;

use base64::Engine;

use crate::def::MaskDef;
use crate::view::{Enc, Stream};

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
    /// Base64 segment edits: (stream, seg) → decoded `(start, end, replacement)` relative to the segment.
    pub b64: BTreeMap<(u32, u32), Vec<(usize, usize, Vec<u8>)>>,
}

impl Edits {
    /// No edits.
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty() && self.b64.is_empty()
    }
}

/// What to do to a range.
#[derive(Clone, Copy, Debug)]
pub enum Op<'a> {
    /// Mask with the definition's rules.
    Mask(&'a MaskDef),
    /// Remove.
    Strip,
}

/// Add the edits for decoded range `[ds, de)` of stream `si`. Pieces before `editable_from` (released context)
/// are left alone. Returns whether every piece was editable.
#[allow(clippy::too_many_arguments)]
pub fn add(
    edits: &mut Edits,
    buf: &[u8],
    st: &Stream,
    si: u32,
    ds: usize,
    de: usize,
    op: Op<'_>,
    editable_from: usize,
) -> bool {
    let pieces = st.raw_pieces(ds, de);
    // Partial masks: which decoded characters are kept.
    let keep: Option<(Vec<(usize, usize)>, Vec<bool>, char)> = match op {
        Op::Mask(m) => m.partial.map(|p| {
            let mut spans = Vec::new();
            for (o, c) in String::from_utf8_lossy(&st.text[ds..de]).char_indices() {
                spans.push((ds + o, ds + o + c.len_utf8(), c));
            }
            let n = spans.len();
            let kept = spans
                .iter()
                .enumerate()
                .map(|(k, &(_, _, c))| n - k <= p.keep_last || c == ' ' || c == '-')
                .collect();
            (
                spans.into_iter().map(|(s, e, _)| (s, e)).collect(),
                kept,
                p.fill,
            )
        }),
        Op::Strip => None,
    };
    let mut all_editable = true;
    let mut placed = false;
    let mut fbuf = [0u8; 4];
    for &(seg_i, rs, re, a, b) in &pieces {
        let seg = &st.segs[seg_i];
        if (rs as usize) < editable_from {
            all_editable = false;
            continue;
        }
        let (ps, pe) = ((seg.dec_start + a) as usize, (seg.dec_start + b) as usize);
        let b64 = seg.enc == Enc::Base64;
        let with: Vec<u8> = match (op, &keep) {
            (Op::Strip, _) => Vec::new(),
            (Op::Mask(m), None) => {
                if placed {
                    Vec::new()
                } else {
                    placed = true;
                    m.placeholder.as_bytes().to_vec()
                }
            }
            (Op::Mask(_), Some((spans, kept, fill))) => {
                let mut out = Vec::new();
                for (k, &(cs, ce)) in spans.iter().enumerate() {
                    if ce <= ps || cs >= pe {
                        continue;
                    }
                    if kept[k] {
                        if b64 {
                            out.extend_from_slice(&st.text[cs..ce]);
                        } else {
                            let r0 = seg.raw_at((cs - seg.dec_start as usize) as u32) as usize;
                            let r1 = seg.raw_at((ce - seg.dec_start as usize) as u32) as usize;
                            out.extend_from_slice(&buf[r0..r1]);
                        }
                    } else {
                        out.extend_from_slice(fill.encode_utf8(&mut fbuf).as_bytes());
                    }
                }
                out
            }
        };
        if b64 {
            edits
                .b64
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
    }
    all_editable
}

/// Resolve edits into one sorted, non-overlapping list of raw edits at or after `from` (base64 segments are
/// re-encoded whole; everything before `from` is released context and is never edited).
pub fn collect(from: usize, edits: Edits, streams: &[Stream]) -> Vec<Edit> {
    let mut raw = edits.raw;
    for ((si, seg_i), mut list) in edits.b64 {
        let st = &streams[si as usize];
        let seg = &st.segs[seg_i as usize];
        let s = seg.dec_start as usize;
        let mut text = st.text[s..s + seg.dec_len as usize].to_vec();
        list.sort_by_key(|(a, _, _)| std::cmp::Reverse(*a));
        for (a, b, with) in list {
            text.splice(a..b, with);
        }
        let enc = base64::engine::general_purpose::STANDARD.encode(&text);
        raw.push(Edit {
            start: seg.raw_start as usize,
            end: (seg.raw_start + seg.raw_len) as usize,
            with: enc.into_bytes(),
        });
    }
    raw.retain(|e| e.start >= from);
    raw.sort_by_key(|e| (e.start, e.end));
    // Overlaps can't happen (groups are disjoint); defensively keep the earlier edit.
    let mut out: Vec<Edit> = Vec::with_capacity(raw.len());
    for e in raw {
        if out.last().is_some_and(|p| e.start < p.end) {
            continue;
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

/// Apply edits to `buf`, producing x′ for the content part `buf[from..]`.
pub fn apply(buf: &[u8], from: usize, edits: Edits, streams: &[Stream]) -> Vec<u8> {
    splice(buf, from, collect(from, edits, streams))
}
