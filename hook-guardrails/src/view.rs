// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Logical text streams and their maps back to wire bytes.
//!
//! An adapter turns wire bytes into [`Stream`]s. A stream is one logical piece of text (a message's content,
//! or every streamed delta of one choice joined) made of [`Seg`]ments, each a run of wire bytes and how to read
//! them. Detection runs on the stream's decoded text (or its normalised view); masking maps decoded ranges back
//! to wire ranges segment by segment, so a value split across SSE events is masked in every event it touches.

use smallvec::SmallVec;

use crate::types::SpanKind;

/// How a segment's wire bytes encode its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enc {
    /// The bytes are the text.
    Raw,
    /// The inside of a JSON string literal (escapes decoded).
    Json,
    /// Base64 inside a JSON string (`text/*` parts, GUARDRAILS §2). Edits re-encode the whole segment.
    Base64,
    /// A bare JSON number: the bytes are the text. An edit replaces the whole token with a JSON string, so the
    /// document stays valid.
    JsonNumber,
}

impl Enc {
    /// Whether an edit rewrites the whole segment, so a piece always covers all of its wire bytes.
    #[inline]
    pub fn rewrites_whole(self) -> bool {
        matches!(self, Enc::Base64 | Enc::JsonNumber)
    }
}

/// One run of wire bytes in a stream.
#[derive(Clone, Debug)]
pub struct Seg {
    /// Start of this segment's text in the stream's decoded text.
    pub dec_start: u32,
    /// Length of this segment's decoded text.
    pub dec_len: u32,
    /// Start in the parse buffer.
    pub raw_start: u32,
    /// Length in the parse buffer.
    pub raw_len: u32,
    /// Encoding.
    pub enc: Enc,
    /// For `Json` segments with escapes: sparse sorted escape runs mapping decoded offsets back to
    /// raw offsets relative to `raw_start`. `None` means 1:1 identity.
    pub map: Option<Box<[crate::json::EscRun]>>,
}

impl Seg {
    /// Raw offset (absolute) of decoded byte `i` (relative to the segment), `i <= dec_len`.
    #[inline]
    pub fn raw_at(&self, i: u32) -> u32 {
        match (&self.map, self.enc) {
            (_, Enc::Base64 | Enc::JsonNumber) => {
                if i == 0 {
                    self.raw_start
                } else {
                    self.raw_start + self.raw_len
                }
            }
            (Some(m), _) => self.raw_start + crate::json::raw_at_escapes(m, i),
            (None, _) => self.raw_start + i,
        }
    }
}

/// The part of one segment a decoded range covers: `(seg index, raw start, raw end, dec start, dec end)`, the
/// decoded offsets relative to the segment.
pub type RawPiece = (usize, u32, u32, u32, u32);

/// `Stream::msg` of a request's system instruction: all its parts are one message, apart from the others.
pub const SYSTEM_MSG: u32 = u32::MAX;

/// One logical piece of text.
#[derive(Clone, Debug)]
pub struct Stream {
    /// What it is.
    pub kind: SpanKind,
    /// After the last assistant turn (a "new" span, GUARDRAILS §2). History is false.
    pub new: bool,
    /// Signed (never edited, GUARDRAILS §2).
    pub signed: bool,
    /// Scanned only by output taps (never gates, e.g. duplicated logprob token strings).
    pub tap_only: bool,
    /// Still growing: a streamed delta stream with no end yet, or a string cut off at the end of the buffer.
    pub open: bool,
    /// Wire offset of the closing event or snapshot quote. Taps compare this
    /// against `prefix_len` so a deferred finding is counted once when
    /// the current window closes the stream without adding text.
    pub closed_at: Option<usize>,
    /// Decoded start of the first delta whose block or event type is still unresolved.
    /// A finding ending at this boundary can still change when the delta moves.
    pub pending_start: Option<usize>,
    /// Decoded offset where a previously unassigned delta in the released tail
    /// resolved in this window. Zero means it starts its own stream.
    pub replay_join: Option<usize>,
    /// The message this text belongs to, when the adapter knows it: a request message's index (`SYSTEM_MSG`
    /// for the system instruction), or an output reply's choice/candidate/item index. A message's parts and
    /// blocks share it. `None`: the stream stands alone (tool definitions, single-part text).
    pub msg: Option<u32>,
    /// Metadata attached to reply text (citation titles, URLs, quoted sources), not the reply itself.
    pub meta: bool,
    /// Extracted from a structured JSON tool definition (`tools[]`), so pinning verifies the whole canonical
    /// tool object by name in `check_call` rather than matching standalone description text.
    pub from_structured_tool: bool,
    /// A window of a JSON document read as text, its escapes decoded once. A string that itself holds JSON (tool-call
    /// arguments) still has escapes of its own, and the document structure is part of the text.
    pub raw_json: bool,
    /// The decoded text.
    pub text: Vec<u8>,
    /// Its segments, in order.
    pub segs: SmallVec<[Seg; 2]>,
    /// The normalised view, built only when the text is not plain ASCII.
    pub norm: Option<Norm>,
}

/// One contiguous run in the sparse normalised-to-decoded offset map.
#[derive(Clone, Copy, Debug)]
struct NormRun {
    /// Start offset in `Norm::text`.
    norm_start: u32,
    /// Start offset in the decoded `Stream::text`.
    src_start: u32,
    /// Length in `Norm::text` (always > 0).
    norm_len: u32,
    /// Length in `Stream::text`.
    src_len: u32,
    /// When true, `norm_len == src_len` and norm byte `norm_start + k` came from decoded byte `src_start + k`.
    /// When false, every byte in `norm_start..norm_start + norm_len` came from the single decoded character at
    /// `src_start..src_start + src_len`.
    identity: bool,
}

/// A normalised view (NFKC, default-ignorables dropped, decimal digits folded to ASCII), with a sparse offset
/// map back to the decoded text.
#[derive(Clone, Debug)]
pub struct Norm {
    /// The normalised bytes.
    pub text: Vec<u8>,
    /// Sparse runs mapping `text` offsets back to decoded offsets.
    runs: Vec<NormRun>,
    /// Total length of the decoded source text.
    src_len: u32,
}

impl Norm {
    /// Find the normalised suffix after a decoded range returned by `to_decoded`.
    /// Non-identity runs are always covered in full by that mapping.
    pub(crate) fn suffix_start(&self, decoded_end: usize) -> usize {
        let idx = self
            .runs
            .partition_point(|r| (r.src_start + r.src_len) as usize <= decoded_end);
        let Some(run) = self.runs.get(idx) else {
            return self.text.len();
        };
        let start = run.norm_start as usize;
        if run.identity {
            start + decoded_end.saturating_sub(run.src_start as usize)
        } else {
            start
        }
    }

    /// The decoded start offset corresponding to normalised byte position `pos` (`pos <= self.text.len()`).
    fn back_at(&self, pos: usize) -> usize {
        if pos >= self.text.len() {
            return self.src_len as usize;
        }
        let p = pos as u32;
        let idx = self
            .runs
            .partition_point(|r| r.norm_start + r.norm_len <= p);
        let r = self.runs[idx];
        if r.identity {
            (r.src_start + (p - r.norm_start)) as usize
        } else {
            r.src_start as usize
        }
    }

    /// Map normalised range `start..end` to decoded coordinates, expanding `end` past any remaining bytes of the
    /// same source character expansion (so `1` of `⑩` -> `10` covers the whole `⑩`).
    pub(crate) fn to_decoded(&self, start: usize, end: usize) -> (usize, usize) {
        let dec_start = self.back_at(start);
        if end <= start {
            return (dec_start, dec_start);
        }
        let last = (end - 1) as u32;
        let idx = self
            .runs
            .partition_point(|r| r.norm_start + r.norm_len <= last);
        let r = self.runs[idx];
        let dec_end = if r.identity && (end as u32) < r.norm_start + r.norm_len {
            (r.src_start + (end as u32 - r.norm_start)) as usize
        } else {
            self.runs
                .get(idx + 1)
                .map_or(self.src_len as usize, |next| next.src_start as usize)
        };
        (dec_start, dec_end)
    }
}

impl Stream {
    /// A new empty stream.
    pub fn new(kind: SpanKind, new: bool, signed: bool) -> Stream {
        Stream {
            kind,
            new,
            signed,
            tap_only: false,
            open: false,
            closed_at: None,
            pending_start: None,
            replay_join: None,
            msg: None,
            meta: false,
            from_structured_tool: false,
            raw_json: false,
            text: Vec::new(),
            segs: SmallVec::new(),
            norm: None,
        }
    }

    /// Mark this stream closed at wire offset `at` when currently open.
    #[inline]
    pub fn close_at(&mut self, at: usize) {
        if self.open {
            self.open = false;
            self.closed_at = Some(at);
        }
    }

    /// Set whether this stream is open, recording `at` on open→closed transitions and clearing it on reopen.
    #[inline]
    pub fn set_open(&mut self, open: bool, at: usize) {
        if open {
            self.open = true;
            self.closed_at = None;
        } else {
            self.close_at(at);
        }
    }

    /// Append a segment whose text is already decoded.
    pub fn push(
        &mut self,
        raw_start: usize,
        raw_len: usize,
        enc: Enc,
        decoded: &[u8],
        map: Option<Box<[crate::json::EscRun]>>,
    ) {
        let dec_start = self.text.len() as u32;
        self.text.extend_from_slice(decoded);
        self.segs.push(Seg {
            dec_start,
            dec_len: decoded.len() as u32,
            raw_start: raw_start as u32,
            raw_len: raw_len as u32,
            enc,
            map,
        });
    }

    /// The text detection runs on, and whether it is the normalised view.
    #[inline]
    pub fn scan_text(&self) -> (&[u8], bool) {
        match &self.norm {
            Some(n) => (&n.text, true),
            None => (&self.text, false),
        }
    }

    /// Map a range in the scan text to the decoded text.
    #[inline]
    pub fn to_decoded(&self, start: usize, end: usize) -> (usize, usize) {
        match &self.norm {
            None => (start, end),
            Some(n) => n.to_decoded(start, end),
        }
    }

    /// Build the normalised view if the text needs one.
    pub fn normalise(&mut self) {
        if self.text.is_ascii() {
            self.norm = None;
            return;
        }
        self.norm = Some(build_norm(&self.text));
    }

    /// The raw pieces a decoded range covers. A base64 or number piece starts at its segment's raw start: the whole
    /// segment is rewritten, so it is editable only when all of it is.
    pub fn raw_pieces(&self, ds: usize, de: usize) -> SmallVec<[RawPiece; 4]> {
        let mut out = SmallVec::new();
        let (ds, de) = (ds as u32, de as u32);
        // Segments are in decoded order: skip those ending at or before `ds` without a scan.
        let first = self.segs.partition_point(|s| s.dec_start + s.dec_len <= ds);
        for (i, s) in self.segs.iter().enumerate().skip(first) {
            if s.dec_start >= de {
                break;
            }
            let s_end = s.dec_start + s.dec_len;
            let a = ds.max(s.dec_start) - s.dec_start;
            let b = de.min(s_end) - s.dec_start;
            let rs = if s.enc.rewrites_whole() {
                s.raw_start
            } else {
                s.raw_at(a)
            };
            out.push((i, rs, s.raw_at(b), a, b));
        }
        out
    }
}

pub(crate) fn is_default_ignorable(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFF8 | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// Zero code points of the decimal digit (Nd) blocks folded to ASCII, ascending (fullwidth is handled by
/// NFKC, and so are the Mathematical digits). Includes the supplementary-plane blocks NFKC leaves alone
/// (Osmanya, Brahmi, Adlam…). The blocks are disjoint, so a code point is in at most one.
const DIGIT_ZEROS: &[u32] = &[
    0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66,
    0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
    0x104A0, 0x10D30, 0x10D40, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0,
    0x11650, 0x116C0, 0x116D0, 0x116DA, 0x11730, 0x118E0, 0x11950, 0x11BF0, 0x11C50, 0x11D50,
    0x11DA0, 0x11F50, 0x16130, 0x16A60, 0x16AC0, 0x16B50, 0x16D70, 0x1E140, 0x1E2F0, 0x1E4F0,
    0x1E5F1, 0x1E950,
];

fn fold_digit(c: char) -> char {
    let u = c as u32;
    // The table is ascending: only the last block starting at or before `u` can hold it.
    let i = DIGIT_ZEROS.partition_point(|&z| z <= u);
    match i.checked_sub(1).map(|i| DIGIT_ZEROS[i]) {
        Some(z) if u <= z + 9 => char::from(b'0' + (u - z) as u8),
        _ => c,
    }
}

fn push_identity(runs: &mut Vec<NormRun>, norm_start: u32, src_start: u32, len: u32) {
    if len == 0 {
        return;
    }
    if let Some(last) = runs.last_mut() {
        if last.identity
            && last.norm_start + last.norm_len == norm_start
            && last.src_start + last.src_len == src_start
        {
            last.norm_len += len;
            last.src_len += len;
            return;
        }
    }
    runs.push(NormRun {
        norm_start,
        src_start,
        norm_len: len,
        src_len: len,
        identity: true,
    });
}

fn flush_cluster(
    cluster: &mut Vec<char>,
    cluster_src: (usize, usize),
    text: &[u8],
    out: &mut Vec<u8>,
    runs: &mut Vec<NormRun>,
    buf: &mut [u8; 4],
) {
    use unicode_normalization::UnicodeNormalization;
    if cluster.is_empty() {
        return;
    }
    let (cluster_src_start, cluster_src_end) = cluster_src;
    let norm_start = out.len() as u32;
    for n in cluster.iter().copied().nfkc() {
        let n = fold_digit(n);
        out.extend_from_slice(n.encode_utf8(buf).as_bytes());
    }
    let norm_len = out.len() as u32 - norm_start;
    let src_len = (cluster_src_end - cluster_src_start) as u32;
    if norm_len > 0 {
        if out[norm_start as usize..] == text[cluster_src_start..cluster_src_end] {
            push_identity(runs, norm_start, cluster_src_start as u32, norm_len);
        } else {
            runs.push(NormRun {
                norm_start,
                src_start: cluster_src_start as u32,
                norm_len,
                src_len,
                identity: false,
            });
        }
    }
    cluster.clear();
}

fn build_norm(text: &[u8]) -> Norm {
    use unicode_normalization::char::{canonical_combining_class, compose};
    use unicode_normalization::UnicodeNormalization;
    let mut out = Vec::with_capacity(text.len());
    let mut runs: Vec<NormRun> = Vec::with_capacity(16);
    let mut src = 0usize;
    let mut buf = [0u8; 4];
    let mut cluster: Vec<char> = Vec::new();
    let mut cluster_src_start = 0usize;
    let mut cluster_src_end = 0usize;
    let mut composee: Option<char> = None;
    let mut has_marks = false;

    for chunk in text.utf8_chunks() {
        let valid = chunk.valid();
        let vb = valid.as_bytes();
        let mut i = 0usize;
        while i < vb.len() {
            if vb[i].is_ascii() {
                // An ASCII byte cannot compose with or reorder before any preceding character.
                flush_cluster(
                    &mut cluster,
                    (cluster_src_start, cluster_src_end),
                    text,
                    &mut out,
                    &mut runs,
                    &mut buf,
                );
                composee = None;
                has_marks = false;

                let run_start = i;
                while i < vb.len() && vb[i].is_ascii() {
                    i += 1;
                }
                let run_len = i - run_start;
                // Only the final ASCII byte before a non-ASCII byte could be followed by a combining mark.
                let direct_len = if i < vb.len() { run_len - 1 } else { run_len };
                if direct_len > 0 {
                    let norm_start = out.len() as u32;
                    out.extend_from_slice(&vb[run_start..run_start + direct_len]);
                    push_identity(&mut runs, norm_start, src as u32, direct_len as u32);
                    src += direct_len;
                }
                if direct_len < run_len {
                    let ch = char::from(vb[i - 1]);
                    cluster.push(ch);
                    cluster_src_start = src;
                    cluster_src_end = src + 1;
                    composee = Some(ch);
                    has_marks = false;
                    src += 1;
                }
                continue;
            }
            let c = valid[i..].chars().next().expect("non-empty UTF-8 slice");
            let clen = c.len_utf8();
            if is_default_ignorable(c) {
                i += clen;
                src += clen;
                continue;
            }
            let mut nfkd = std::iter::once(c).nfkd();
            let Some(d0) = nfkd.next() else {
                i += clen;
                src += clen;
                continue;
            };
            let joins = !cluster.is_empty()
                && (canonical_combining_class(d0) != 0
                    || (!has_marks && composee.is_some_and(|k| compose(k, d0).is_some())));
            if !joins {
                flush_cluster(
                    &mut cluster,
                    (cluster_src_start, cluster_src_end),
                    text,
                    &mut out,
                    &mut runs,
                    &mut buf,
                );
                cluster_src_start = src;
                composee = None;
                has_marks = false;
            }
            cluster.push(c);
            cluster_src_end = src + clen;
            for d in std::iter::once(d0).chain(nfkd) {
                if canonical_combining_class(d) == 0 {
                    if !has_marks {
                        if let Some(r) = composee.and_then(|k| compose(k, d)) {
                            composee = Some(r);
                            continue;
                        }
                    }
                    composee = Some(d);
                    has_marks = false;
                } else if !has_marks {
                    if let Some(r) = composee.and_then(|k| compose(k, d)) {
                        composee = Some(r);
                    } else {
                        has_marks = true;
                    }
                }
            }
            i += clen;
            src += clen;
        }
        flush_cluster(
            &mut cluster,
            (cluster_src_start, cluster_src_end),
            text,
            &mut out,
            &mut runs,
            &mut buf,
        );
        composee = None;
        has_marks = false;
        // Invalid bytes (a base64 text part that isn't UTF-8, a cut-off character) pass through unchanged.
        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            let norm_start = out.len() as u32;
            out.extend_from_slice(invalid);
            push_identity(&mut runs, norm_start, src as u32, invalid.len() as u32);
            src += invalid.len();
        }
    }
    Norm {
        text: out,
        runs,
        src_len: src as u32,
    }
}

fn hex_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some(u16::from(b - b'0')),
        b'a'..=b'f' => Some(u16::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u16::from(b - b'A' + 10)),
        _ => None,
    }
}

fn hex4(b: &[u8]) -> Option<u16> {
    if b.len() < 4 {
        return None;
    }
    Some((hex_val(b[0])? << 12) | (hex_val(b[1])? << 8) | (hex_val(b[2])? << 4) | hex_val(b[3])?)
}

/// Unescape inner JSON string escapes (`\uXXXX` including UTF-16 surrogates, `\/`, `\"`, `\\`, `\b\f\n\r\t`)
/// in a tool-call JSON document, then normalise (NFKC / default-ignorables / digit folding) with a composed
/// offset map back to `text`. Returns `None` when `text` holds no valid JSON escape sequence.
pub(crate) fn build_tool_unescaped_norm(text: &[u8]) -> Option<Norm> {
    let first_bs = memchr::memchr(b'\\', text)?;
    let mut out = Vec::with_capacity(text.len());
    let mut runs: Vec<NormRun> = Vec::with_capacity(16);
    let mut saw_escape = false;
    let mut buf = [0u8; 4];

    if first_bs > 0 {
        out.extend_from_slice(&text[..first_bs]);
        push_identity(&mut runs, 0, 0, first_bs as u32);
    }
    let mut i = first_bs;
    while i < text.len() {
        if text[i] != b'\\' || i + 1 >= text.len() {
            let start = i;
            i += 1;
            if let Some(off) = memchr::memchr(b'\\', &text[i..]) {
                i += off;
            } else {
                i = text.len();
            }
            let len = i - start;
            let norm_start = out.len() as u32;
            out.extend_from_slice(&text[start..i]);
            push_identity(&mut runs, norm_start, start as u32, len as u32);
            continue;
        }
        let esc_start = i;
        let (decoded, consumed): (&[u8], usize) = match text[i + 1] {
            b'"' => (b"\"", 2),
            b'\\' => (b"\\", 2),
            b'/' => (b"/", 2),
            b'b' => (b"\x08", 2),
            b'f' => (b"\x0c", 2),
            b'n' => (b"\n", 2),
            b'r' => (b"\r", 2),
            b't' => (b"\t", 2),
            b'u' => {
                if let Some(u) = hex4(text.get(i + 2..).unwrap_or_default()) {
                    let (ch, len) = if (0xD800..=0xDBFF).contains(&u) {
                        if text.get(i + 6..i + 8) == Some(b"\\u") {
                            if let Some(lo) = hex4(text.get(i + 8..).unwrap_or_default()) {
                                if (0xDC00..=0xDFFF).contains(&lo) {
                                    let cp = 0x10000
                                        + ((u32::from(u) - 0xD800) << 10)
                                        + (u32::from(lo) - 0xDC00);
                                    (
                                        char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER),
                                        12,
                                    )
                                } else {
                                    (char::REPLACEMENT_CHARACTER, 6)
                                }
                            } else {
                                (char::REPLACEMENT_CHARACTER, 6)
                            }
                        } else {
                            (char::REPLACEMENT_CHARACTER, 6)
                        }
                    } else {
                        (
                            char::from_u32(u32::from(u)).unwrap_or(char::REPLACEMENT_CHARACTER),
                            6,
                        )
                    };
                    (ch.encode_utf8(&mut buf).as_bytes(), len)
                } else {
                    let norm_start = out.len() as u32;
                    out.push(b'\\');
                    push_identity(&mut runs, norm_start, esc_start as u32, 1);
                    i += 1;
                    continue;
                }
            }
            _ => {
                let norm_start = out.len() as u32;
                out.push(b'\\');
                push_identity(&mut runs, norm_start, esc_start as u32, 1);
                i += 1;
                continue;
            }
        };
        saw_escape = true;
        let norm_start = out.len() as u32;
        out.extend_from_slice(decoded);
        runs.push(NormRun {
            norm_start,
            src_start: esc_start as u32,
            norm_len: decoded.len() as u32,
            src_len: consumed as u32,
            identity: false,
        });
        i += consumed;
    }

    if !saw_escape {
        return None;
    }
    let unescaped = Norm {
        text: out,
        runs,
        src_len: text.len() as u32,
    };
    if unescaped.text.is_ascii() {
        return Some(unescaped);
    }
    let second = build_norm(&unescaped.text);
    let mut composed = Vec::with_capacity(second.runs.len());
    for r in &second.runs {
        if r.identity && r.norm_len == r.src_len {
            let r_lo = r.src_start;
            let r_hi = r.src_start + r.src_len;
            let idx = unescaped
                .runs
                .partition_point(|u| u.norm_start + u.norm_len <= r_lo);
            let mut pushed = false;
            for u in &unescaped.runs[idx..] {
                if u.norm_start >= r_hi {
                    break;
                }
                let sub_lo = r_lo.max(u.norm_start);
                let sub_hi = r_hi.min(u.norm_start + u.norm_len);
                if sub_lo >= sub_hi {
                    continue;
                }
                let norm_start = r.norm_start + (sub_lo - r_lo);
                let norm_len = sub_hi - sub_lo;
                let (src_start, src_len, identity) = if u.identity && u.norm_len == u.src_len {
                    let off = sub_lo - u.norm_start;
                    (u.src_start + off, norm_len, true)
                } else {
                    (u.src_start, u.src_len, false)
                };
                composed.push(NormRun {
                    norm_start,
                    src_start,
                    norm_len,
                    src_len,
                    identity,
                });
                pushed = true;
            }
            if pushed {
                continue;
            }
        }
        let (ds, de) =
            unescaped.to_decoded(r.src_start as usize, (r.src_start + r.src_len) as usize);
        composed.push(NormRun {
            norm_start: r.norm_start,
            src_start: ds as u32,
            norm_len: r.norm_len,
            src_len: (de - ds) as u32,
            identity: false,
        });
    }
    Some(Norm {
        text: second.text,
        runs: composed,
        src_len: text.len() as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(t: &str) -> Stream {
        let mut st = Stream::new(SpanKind::User, true, false);
        st.push(0, t.len(), Enc::Raw, t.as_bytes(), None);
        st.normalise();
        st
    }

    #[test]
    fn supplementary_plane_digits_fold_to_ascii() {
        // Adlam 1, 2; Brahmi 3; Osmanya 4; Wancho 5.
        let st = stream("\u{1E951}\u{1E952}\u{11069}\u{104A4}\u{1E2F5}");
        assert_eq!(st.scan_text(), (b"12345".as_slice(), true));
    }

    #[test]
    fn reserved_default_ignorables_fff0_to_fff8_are_dropped() {
        // R106: U+FFF0..U+FFF8 are Default_Ignorable_Code_Point (DerivedCoreProperties).
        let st = stream("41\u{FFF0}11\u{FFF8}x");
        assert_eq!(st.scan_text(), (b"4111x".as_slice(), true));
    }

    #[test]
    fn end_inside_an_expansion_covers_the_whole_character() {
        // U+2469 (circled ten, 3 bytes) normalises to `10`.
        let st = stream("x\u{2469}y");
        assert_eq!(st.scan_text(), (b"x10y".as_slice(), true));
        assert_eq!(st.to_decoded(1, 2), (1, 4));
        assert_eq!(st.to_decoded(0, 3), (0, 4));
        assert_eq!(st.to_decoded(1, 3), (1, 4));
        assert_eq!(st.to_decoded(0, 1), (0, 1));
    }

    #[test]
    fn base64_piece_starts_at_the_segment_start() {
        let mut st = Stream::new(SpanKind::User, true, false);
        st.push(10, 12, Enc::Base64, b"hello wo", None);
        let p = st.raw_pieces(2, 4);
        assert_eq!(p.as_slice(), &[(0, 10, 22, 2, 4)]);
    }

    #[test]
    fn digit_fold_matches_a_linear_table_scan() {
        // The table is ascending and its blocks disjoint, so the binary search finds what a scan would.
        assert!(DIGIT_ZEROS.windows(2).all(|w| w[0] + 10 <= w[1]));
        let linear = |u: u32| {
            DIGIT_ZEROS
                .iter()
                .find(|&&z| (z..=z + 9).contains(&u))
                .map(|&z| u - z)
        };
        for u in 0x600..0x1F000u32 {
            let Some(c) = char::from_u32(u) else { continue };
            let want = linear(u).map_or(c, |d| char::from(b'0' + d as u8));
            assert_eq!(fold_digit(c), want, "U+{u:04X}");
        }
        // Mathematical digits fold through NFKC.
        let st = stream("\u{1D7CF}\u{1D7DA}\u{1D7E5}\u{1D7F0}\u{1D7FB}");
        assert_eq!(st.scan_text(), (b"12345".as_slice(), true));
    }

    /// The binary-searched segment lookup returns what a linear scan would.
    #[test]
    fn raw_pieces_skip_segments_outside_the_range() {
        let mut st = Stream::new(SpanKind::User, true, false);
        st.push(0, 3, Enc::Raw, b"abc", None);
        st.push(5, 3, Enc::Raw, b"def", None);
        st.push(10, 3, Enc::Raw, b"ghi", None);
        let p = st.raw_pieces(4, 7);
        assert_eq!(p.as_slice(), &[(1, 6, 8, 1, 3), (2, 10, 11, 0, 1)]);
    }

    #[test]
    fn sparse_norm_uses_o1_runs_for_large_ascii_with_single_unicode_char() {
        let mut s = "a".repeat(16 * 1024);
        s.push('\u{2014}');
        s.push_str(&"b".repeat(16 * 1024));
        let st = stream(&s);
        let norm = st.norm.as_ref().expect("normalised");
        assert_eq!(norm.runs.len(), 1);
        assert_eq!(st.to_decoded(0, 5), (0, 5));
        assert_eq!(
            st.to_decoded(16 * 1024 + 3, 16 * 1024 + 8),
            (16 * 1024 + 3, 16 * 1024 + 8)
        );
        let mut folded = "a".repeat(16 * 1024);
        folded.push('\u{FB01}');
        folded.push_str(&"b".repeat(16 * 1024));
        let st_folded = stream(&folded);
        let norm_folded = st_folded.norm.as_ref().expect("normalised");
        assert_eq!(norm_folded.runs.len(), 3);
        assert_eq!(
            st_folded.to_decoded(16 * 1024 + 2, 16 * 1024 + 7),
            (16 * 1024 + 3, 16 * 1024 + 8)
        );
        // Ignorable between ASCII characters maps through identically to a dense table.
        let st2 = stream("a\u{200B}b");
        assert_eq!(st2.to_decoded(0, 1), (0, 4));
        assert_eq!(st2.to_decoded(1, 2), (4, 5));
        assert_eq!(st2.to_decoded(0, 2), (0, 5));
    }

    #[test]
    fn canonical_combining_sequences_produce_identical_nfkc_and_accurate_offsets() {
        let composed = stream("caf\u{00E9}!");
        let decomposed = stream("cafe\u{0301}!");
        assert_eq!(composed.scan_text().0, decomposed.scan_text().0);
        assert_eq!(decomposed.scan_text().0, "caf\u{00E9}!".as_bytes());
        assert_eq!(decomposed.to_decoded(0, 3), (0, 3));
        assert_eq!(decomposed.to_decoded(3, 5), (3, 6));
        assert_eq!(decomposed.to_decoded(5, 6), (6, 7));

        // Reordered combining marks normalize identically and map back to the full cluster.
        let order1 = stream("x a\u{0301}\u{0323} y");
        let order2 = stream("x a\u{0323}\u{0301} y");
        assert_eq!(order1.scan_text().0, order2.scan_text().0);
        let norm_end = order1.scan_text().0.len() - 2;
        assert_eq!(order1.to_decoded(2, norm_end), (2, 7));
        assert_eq!(order2.to_decoded(2, norm_end), (2, 7));

        // Halfwidth katakana voiced mark composes with preceding katakana under NFKC.
        let half = stream("\u{30AB}\u{FF9E}");
        assert_eq!(half.scan_text().0, "\u{30AC}".as_bytes());
        assert_eq!(half.to_decoded(0, 3), (0, 6));
    }
}
