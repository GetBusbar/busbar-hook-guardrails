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
    /// For `Json` segments with escapes: decoded byte i starts at raw offset `map[i]` (relative to
    /// `raw_start`); `map[dec_len] == raw_len`. `None` means identity.
    pub map: Option<Box<[u32]>>,
}

impl Seg {
    /// Raw offset (absolute) of decoded byte `i` (relative to the segment), `i <= dec_len`.
    #[inline]
    pub fn raw_at(&self, i: u32) -> u32 {
        match (&self.map, self.enc) {
            (_, Enc::Base64) => {
                if i == 0 {
                    self.raw_start
                } else {
                    self.raw_start + self.raw_len
                }
            }
            (Some(m), _) => self.raw_start + m[i as usize],
            (None, _) => self.raw_start + i,
        }
    }
}

/// One logical piece of text.
#[derive(Clone, Debug)]
pub struct Stream {
    /// What it is.
    pub kind: SpanKind,
    /// After the last assistant turn (a "new" span, GUARDRAILS §2). History is false.
    pub new: bool,
    /// Signed (never edited, GUARDRAILS §2).
    pub signed: bool,
    /// Still growing: a streamed delta stream with no end yet, or a string cut off at the end of the buffer.
    pub open: bool,
    /// The decoded text.
    pub text: Vec<u8>,
    /// Its segments, in order.
    pub segs: SmallVec<[Seg; 2]>,
    /// The normalised view, built only when the text is not plain ASCII.
    pub norm: Option<Norm>,
}

/// A normalised view (NFKC, default-ignorables dropped, decimal digits folded to ASCII), with a map back.
#[derive(Clone, Debug)]
pub struct Norm {
    /// The normalised bytes.
    pub text: Vec<u8>,
    /// `back[i]` is the decoded offset normalised byte i came from; `back[len]` is the decoded length.
    pub back: Vec<u32>,
}

impl Stream {
    /// A new empty stream.
    pub fn new(kind: SpanKind, new: bool, signed: bool) -> Stream {
        Stream {
            kind,
            new,
            signed,
            open: false,
            text: Vec::new(),
            segs: SmallVec::new(),
            norm: None,
        }
    }

    /// Append a segment whose text is already decoded.
    pub fn push(
        &mut self,
        raw_start: usize,
        raw_len: usize,
        enc: Enc,
        decoded: &[u8],
        map: Option<Box<[u32]>>,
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
            Some(n) => (n.back[start] as usize, n.back[end] as usize),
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

    /// The raw pieces a decoded range covers: `(seg index, raw start, raw end, dec start, dec end)`.
    pub fn raw_pieces(&self, ds: usize, de: usize) -> SmallVec<[(usize, u32, u32, u32, u32); 4]> {
        let mut out = SmallVec::new();
        let (ds, de) = (ds as u32, de as u32);
        for (i, s) in self.segs.iter().enumerate() {
            let s_end = s.dec_start + s.dec_len;
            if s_end <= ds || s.dec_start >= de {
                continue;
            }
            let a = ds.max(s.dec_start) - s.dec_start;
            let b = de.min(s_end) - s.dec_start;
            out.push((i, s.raw_at(a), s.raw_at(b), a, b));
        }
        out
    }
}

fn is_default_ignorable(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// Zero code points of the decimal digit blocks folded to ASCII (fullwidth is handled by NFKC).
const DIGIT_ZEROS: &[u32] = &[
    0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66,
    0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
    0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6,
];

fn fold_digit(c: char) -> char {
    let u = c as u32;
    for &z in DIGIT_ZEROS {
        if u >= z && u <= z + 9 {
            return char::from(b'0' + (u - z) as u8);
        }
    }
    c
}

fn build_norm(text: &[u8]) -> Norm {
    use unicode_normalization::UnicodeNormalization;
    let mut out = Vec::with_capacity(text.len());
    let mut back = Vec::with_capacity(text.len() + 1);
    let mut src = 0usize;
    let mut buf = [0u8; 4];
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            let clen = c.len_utf8();
            if !is_default_ignorable(c) {
                for n in std::iter::once(c).nfkc() {
                    let n = fold_digit(n);
                    for &b in n.encode_utf8(&mut buf).as_bytes() {
                        out.push(b);
                        back.push(src as u32);
                    }
                }
            }
            src += clen;
        }
        // Invalid bytes (a base64 text part that isn't UTF-8, a cut-off character) pass through unchanged.
        for &b in chunk.invalid() {
            out.push(b);
            back.push(src as u32);
            src += 1;
        }
    }
    back.push(src as u32);
    Norm { text: out, back }
}
