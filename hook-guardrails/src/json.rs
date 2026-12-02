// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A small, allocation-light, truncation-tolerant JSON walker.
//!
//! Adapters need three things a full parser doesn't give cheaply: the exact byte range of every string (to
//! splice masks in place), the path to it, and graceful handling of a document cut off at the end of a window.
//! The walker reports strings with their raw ranges and a `complete` flag, and stops at the end of the buffer
//! without an error when the document is merely truncated.

use std::borrow::Cow;

use memchr::memchr2;
use smallvec::SmallVec;

/// One step of a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathSeg<'a> {
    /// An object key (raw bytes, escapes not decoded; keys in the formats we read carry none). An escaped key
    /// that decodes to a plain name (ASCII letters, digits, `_`) is refused as malformed: matched raw, it would
    /// hide its field from every adapter.
    Key(&'a [u8]),
    /// An array position.
    Index(u32),
}

/// A string token.
#[derive(Clone, Copy, Debug)]
pub struct JStr {
    /// First byte after the opening quote.
    pub raw_start: usize,
    /// The closing quote (or the end of the buffer when not complete).
    pub raw_end: usize,
    /// Whether the closing quote was seen.
    pub complete: bool,
    /// Whether it contains a backslash.
    pub escaped: bool,
}

/// What the walker tells an adapter.
pub trait Visitor<'a> {
    /// An object key string; `path` ends with this key.
    fn key(&mut self, _path: &[PathSeg<'a>], _k: JStr) {}
    /// A string value (keys are not reported here).
    fn string(&mut self, _path: &[PathSeg<'a>], _s: JStr) {}
    /// A number, `true`, `false` or `null`: its raw bytes.
    fn scalar(&mut self, _path: &[PathSeg<'a>], _raw: &'a [u8]) {}
    /// An object or array opens; `path` names it.
    fn enter(&mut self, _path: &[PathSeg<'a>], _is_obj: bool) {}
    /// Like `enter`, with the offset of the opening delimiter for window-aware visitors.
    fn enter_at(&mut self, path: &[PathSeg<'a>], is_obj: bool, _offset: usize) {
        self.enter(path, is_obj);
    }
    /// An object or array closes; `path` names it.
    fn leave(&mut self, _path: &[PathSeg<'a>], _is_obj: bool) {}
    /// Like `leave`, with the offset of the closing delimiter for window-aware visitors.
    fn leave_at(&mut self, path: &[PathSeg<'a>], is_obj: bool, _offset: usize) {
        self.leave(path, is_obj);
    }
}

/// How a walk ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// One complete value; the offset after it.
    Complete(usize),
    /// The buffer ended inside the value.
    Truncated,
}

/// The walk failed: not JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub usize);

/// Maximum JSON container nesting depth accepted by [`walk`]. Bounds `path`/`frames` memory on hostile input.
const MAX_JSON_DEPTH: usize = 128;

/// Maximum JSON strings (keys and string values) accepted per [`walk`] call. Bounds `Stream` memory on hostile input.
const MAX_JSON_STRINGS: usize = 262_144;

struct Frame {
    is_obj: bool,
    has_key: bool,
    expect_next: bool,
}

#[inline]
pub(crate) fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

/// Read a string token starting at the opening quote `b[i]`.
#[inline]
pub fn read_string(b: &[u8], i: usize) -> JStr {
    let start = i + 1;
    let mut j = start;
    let mut escaped = false;
    loop {
        match memchr2(b'"', b'\\', &b[j..]) {
            None => {
                return JStr {
                    raw_start: start,
                    raw_end: b.len(),
                    complete: false,
                    escaped,
                }
            }
            Some(off) => {
                let k = j + off;
                if b[k] == b'"' {
                    return JStr {
                        raw_start: start,
                        raw_end: k,
                        complete: true,
                        escaped,
                    };
                }
                escaped = true;
                if k + 1 >= b.len() {
                    return JStr {
                        raw_start: start,
                        raw_end: b.len(),
                        complete: false,
                        escaped,
                    };
                }
                j = k + 2;
            }
        }
    }
}

/// Walk one JSON value starting at `start`.
pub fn walk<'a, V: Visitor<'a>>(b: &'a [u8], start: usize, v: &mut V) -> Result<End, Malformed> {
    let mut path: SmallVec<[PathSeg<'a>; 16]> = SmallVec::new();
    let mut frames: SmallVec<[Frame; 16]> = SmallVec::new();
    let mut strings = 0usize;
    let mut i = skip_ws(b, start);
    loop {
        i = skip_ws(b, i);
        if i >= b.len() {
            return Ok(End::Truncated);
        }
        // Inside an object, before a key.
        if let Some(f) = frames.last_mut() {
            if f.is_obj && !f.has_key {
                match b[i] {
                    b'}' => {
                        if f.expect_next {
                            return Err(Malformed(i));
                        }
                        frames.pop();
                        v.leave_at(&path, true, i);
                        i += 1;
                        if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                            return e;
                        }
                        continue;
                    }
                    b'"' => {
                        if strings >= MAX_JSON_STRINGS {
                            return Err(Malformed(i));
                        }
                        strings += 1;
                        let k = read_string(b, i);
                        if !k.complete {
                            return Ok(End::Truncated);
                        }
                        let key = &b[k.raw_start..k.raw_end];
                        if k.escaped && escaped_plain_key(key) {
                            return Err(Malformed(i));
                        }
                        path.push(PathSeg::Key(key));
                        v.key(&path, k);
                        f.has_key = true;
                        f.expect_next = false;
                        i = skip_ws(b, k.raw_end + 1);
                        if i >= b.len() {
                            return Ok(End::Truncated);
                        }
                        if b[i] != b':' {
                            return Err(Malformed(i));
                        }
                        i += 1;
                        continue;
                    }
                    _ => return Err(Malformed(i)),
                }
            }
        }
        match b[i] {
            b'{' => {
                if frames.len() >= MAX_JSON_DEPTH {
                    return Err(Malformed(i));
                }
                v.enter_at(&path, true, i);
                frames.push(Frame {
                    is_obj: true,
                    has_key: false,
                    expect_next: false,
                });
                i += 1;
            }
            b'[' => {
                if frames.len() >= MAX_JSON_DEPTH {
                    return Err(Malformed(i));
                }
                v.enter_at(&path, false, i);
                let next = skip_ws(b, i + 1);
                if next < b.len() && b[next] == b']' {
                    v.leave_at(&path, false, next);
                    i = next + 1;
                    if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                        return e;
                    }
                } else {
                    frames.push(Frame {
                        is_obj: false,
                        has_key: false,
                        expect_next: false,
                    });
                    path.push(PathSeg::Index(0));
                    i = next;
                }
            }
            b'"' => {
                if strings >= MAX_JSON_STRINGS {
                    return Err(Malformed(i));
                }
                strings += 1;
                let s = read_string(b, i);
                v.string(&path, s);
                if !s.complete {
                    return Ok(End::Truncated);
                }
                i = s.raw_end + 1;
                if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                    return e;
                }
            }
            b']' => match frames.last() {
                Some(f) if !f.is_obj && !f.expect_next => {
                    path.pop();
                    frames.pop();
                    v.leave_at(&path, false, i);
                    i += 1;
                    if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                        return e;
                    }
                }
                _ => return Err(Malformed(i)),
            },
            c if c == b'-' || c.is_ascii_digit() || c == b't' || c == b'f' || c == b'n' => {
                let s = i;
                while i < b.len()
                    && !matches!(b[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    i += 1;
                }
                let raw = &b[s..i];
                if i >= b.len() {
                    if !frames.is_empty() {
                        if valid_scalar_prefix(raw) {
                            return Ok(End::Truncated);
                        }
                        return Err(Malformed(s));
                    }
                    if !valid_scalar(raw) {
                        if valid_scalar_prefix(raw) {
                            return Ok(End::Truncated);
                        }
                        return Err(Malformed(s));
                    }
                } else if !valid_scalar(raw) {
                    return Err(Malformed(s));
                }
                v.scalar(&path, raw);
                if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                    return e;
                }
            }
            _ => return Err(Malformed(i)),
        }
    }
}

/// After a value: handle `,` / `}` / `]`. Returns `Some` when the walk is over.
fn after_value<'a>(
    b: &'a [u8],
    i: &mut usize,
    path: &mut SmallVec<[PathSeg<'a>; 16]>,
    frames: &mut [Frame],
) -> Option<Result<End, Malformed>> {
    let Some(f) = frames.last_mut() else {
        return Some(Ok(End::Complete(*i)));
    };
    *i = skip_ws(b, *i);
    if *i >= b.len() {
        return Some(Ok(End::Truncated));
    }
    if f.is_obj {
        if f.has_key {
            path.pop();
            f.has_key = false;
        }
        match b[*i] {
            b',' => {
                f.expect_next = true;
                *i += 1;
                None
            }
            // Let the main loop close it (it reports `leave`).
            b'}' => {
                f.expect_next = false;
                None
            }
            _ => Some(Err(Malformed(*i))),
        }
    } else {
        match b[*i] {
            b',' => {
                if let Some(PathSeg::Index(n)) = path.last_mut() {
                    *n += 1;
                }
                f.expect_next = true;
                *i += 1;
                None
            }
            b']' => {
                f.expect_next = false;
                None
            }
            _ => Some(Err(Malformed(*i))),
        }
    }
}

/// Whether `raw` is a valid RFC 8259 scalar (`true`, `false`, `null`, or a JSON number).
fn valid_scalar(raw: &[u8]) -> bool {
    if matches!(raw, b"true" | b"false" | b"null") {
        return true;
    }
    let mut i = 0usize;
    if raw.get(i) == Some(&b'-') {
        i += 1;
    }
    match raw.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while raw.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if raw.get(i) == Some(&b'.') {
        i += 1;
        if !raw.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while raw.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    if matches!(raw.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(raw.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !raw.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while raw.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    i == raw.len()
}

/// Whether `raw` is a valid prefix of a JSON scalar (for a value cut off at the end of a window).
fn valid_scalar_prefix(raw: &[u8]) -> bool {
    if b"true".starts_with(raw) || b"false".starts_with(raw) || b"null".starts_with(raw) {
        return true;
    }
    if valid_scalar(raw) {
        return true;
    }
    // Partial number: `-`, `1.`, `1e`, `1e+`, `1e-`.
    let mut i = 0usize;
    if raw.get(i) == Some(&b'-') {
        i += 1;
        if i == raw.len() {
            return true;
        }
    }
    match raw.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while raw.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if i == raw.len() {
        return true;
    }
    if raw.get(i) == Some(&b'.') {
        i += 1;
        if i == raw.len() {
            return true;
        }
        if !raw.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while raw.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    if i == raw.len() {
        return true;
    }
    if matches!(raw.get(i), Some(b'e' | b'E')) {
        i += 1;
        if i == raw.len() {
            return true;
        }
        if matches!(raw.get(i), Some(b'+' | b'-')) {
            i += 1;
            if i == raw.len() {
                return true;
            }
        }
        while raw.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    i == raw.len()
}

/// Whether an escaped key decodes to a plain name (ASCII letters, digits, `_`). No serializer escapes those
/// characters, and keys are matched raw, so such a key could only hide a field (`"c\u006fntent"`).
fn escaped_plain_key(raw: &[u8]) -> bool {
    let (text, _, _) = decode_str(raw, true);
    !text.is_empty() && text.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Whether `r`, shorter than a whole `\uXXXX`, could be the start of one cut off by the end of the buffer.
fn cut_escape(r: &[u8]) -> bool {
    r.len() < 6
        && r.iter().enumerate().all(|(k, &c)| match k {
            0 => c == b'\\',
            1 => c == b'u',
            _ => c.is_ascii_hexdigit(),
        })
}

/// One JSON escape in a decoded string (`dec_start..dec_end` came from `raw_start..raw_end`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscRun {
    /// Start offset in the decoded text.
    pub dec_start: u32,
    /// End offset in the decoded text.
    pub dec_end: u32,
    /// Start offset of the escape in the raw JSON string.
    pub raw_start: u32,
    /// End offset of the escape in the raw JSON string.
    pub raw_end: u32,
}

/// Map decoded byte offset `i` back to raw offset using sorted sparse escape runs.
#[inline]
pub fn raw_at_escapes(escapes: &[EscRun], i: u32) -> u32 {
    let idx = escapes.partition_point(|e| e.dec_end <= i);
    if let Some(e) = escapes.get(idx) {
        if i >= e.dec_start {
            return e.raw_start;
        }
    }
    match idx.checked_sub(1) {
        Some(p) => escapes[p].raw_end + (i - escapes[p].dec_end),
        None => i,
    }
}

/// Decoded text, optional escape map, and number of raw bytes consumed.
pub type Decoded<'a> = (Cow<'a, [u8]>, Option<Box<[EscRun]>>, usize);

/// Decode the inside of a JSON string that may be cut off at the end of the buffer: [`decode_str`] with
/// `complete` false.
pub fn decode(raw: &[u8]) -> Decoded<'_> {
    decode_str(raw, false)
}

/// Decode the inside of a JSON string. Returns the text, the sparse decoded→raw escape map (only when at
/// least one escape was decoded), and how many raw bytes were consumed.
///
/// `complete`: the closing quote was seen ([`JStr::complete`]), so nothing at the end is cut off. A lone high
/// surrogate there is U+FFFD and a short `\u` escape is kept literally, as anywhere else in the string.
/// Otherwise an escape the end of the buffer may have cut off is left out.
pub fn decode_str(raw: &[u8], complete: bool) -> Decoded<'_> {
    if memchr::memchr(b'\\', raw).is_none() {
        return (Cow::Borrowed(raw), None, raw.len());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut escapes: Vec<EscRun> = Vec::new();
    let mut i = 0usize;
    let mut buf = [0u8; 4];
    while i < raw.len() {
        let b = raw[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        if i + 1 >= raw.len() {
            break;
        }
        let e = raw[i + 1];
        let simple = match e {
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'/' => Some(b'/'),
            b'b' => Some(0x08),
            b'f' => Some(0x0c),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            _ => None,
        };
        if let Some(c) = simple {
            let dec_start = out.len() as u32;
            out.push(c);
            escapes.push(EscRun {
                dec_start,
                dec_end: dec_start + 1,
                raw_start: i as u32,
                raw_end: (i + 2) as u32,
            });
            i += 2;
            continue;
        }
        if e != b'u' {
            // Invalid escape: keep it literally.
            out.push(b);
            i += 1;
            continue;
        }
        let Some(hi) = hex4(raw, i + 2) else {
            if !complete && cut_escape(&raw[i..]) {
                break;
            }
            // Invalid `\u` escape: keep it literally, like any other invalid escape.
            out.push(b);
            i += 1;
            continue;
        };
        let mut cp = hi as u32;
        let mut len = 6;
        if (0xD800..0xDC00).contains(&hi) {
            // Its low half may be cut off at the end of the buffer; otherwise a lone high surrogate is U+FFFD.
            if !complete && cut_escape(&raw[i + 6..]) {
                break;
            }
            if raw.get(i + 6..i + 8) == Some(b"\\u".as_slice()) {
                if let Some(lo) = hex4(raw, i + 8) {
                    if (0xDC00..0xE000).contains(&lo) {
                        cp = 0x10000 + (((hi as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00);
                        len = 12;
                    }
                }
            }
        }
        let c = char::from_u32(cp).unwrap_or('\u{FFFD}');
        let dec_start = out.len() as u32;
        let enc_bytes = c.encode_utf8(&mut buf).as_bytes();
        out.extend_from_slice(enc_bytes);
        escapes.push(EscRun {
            dec_start,
            dec_end: dec_start + enc_bytes.len() as u32,
            raw_start: i as u32,
            raw_end: (i + len) as u32,
        });
        i += len;
    }
    let map = (!escapes.is_empty()).then(|| escapes.into_boxed_slice());
    (Cow::Owned(out), map, i)
}

fn hex4(raw: &[u8], at: usize) -> Option<u16> {
    if at + 4 > raw.len() {
        return None;
    }
    let mut v = 0u16;
    for &c in &raw[at..at + 4] {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | d as u16;
    }
    Some(v)
}

/// Whether `path` matches `pat`, where `"*"` matches any key or index.
pub fn path_is(path: &[PathSeg<'_>], pat: &[&str]) -> bool {
    path.len() == pat.len()
        && path.iter().zip(pat).all(|(s, p)| {
            *p == "*"
                || match s {
                    PathSeg::Key(k) => *k == p.as_bytes(),
                    PathSeg::Index(_) => false,
                }
        })
}

/// Whether `path` starts with `pat`.
pub fn path_starts(path: &[PathSeg<'_>], pat: &[&str]) -> bool {
    path.len() >= pat.len() && path_is(&path[..pat.len()], pat)
}

/// The index at position `pos` of the path, if it is an index.
pub fn index_at(path: &[PathSeg<'_>], pos: usize) -> Option<u32> {
    match path.get(pos) {
        Some(PathSeg::Index(n)) => Some(*n),
        _ => None,
    }
}

/// Unquote a scalar that is a JSON string, for small fields like `role` and `type` (no escapes expected).
pub fn str_value(b: &[u8], s: JStr) -> &[u8] {
    &b[s.raw_start..s.raw_end]
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nop;
    impl Visitor<'_> for Nop {}

    #[test]
    fn invalid_unicode_escape_is_kept_and_the_rest_decoded() {
        let raw = br"\uZZZZ card 4111 1111 1111 1111";
        let (text, map, consumed) = decode(raw);
        assert_eq!(&*text, raw);
        assert_eq!(consumed, raw.len());
        assert!(map.is_none());
    }

    #[test]
    fn sparse_escape_map_maps_offsets_accurately() {
        let raw = br#"ab\ncd\ud83d\ude00!"#;
        let (text, map, consumed) = decode(raw);
        assert_eq!(&*text, b"ab\ncd\xF0\x9F\x98\x80!");
        assert_eq!(consumed, raw.len());
        let runs = map.expect("escape runs");
        // Only 2 escape runs instead of a dense per-byte vector.
        assert_eq!(runs.len(), 2);
        assert_eq!(raw_at_escapes(&runs, 0), 0);
        assert_eq!(raw_at_escapes(&runs, 2), 2);
        assert_eq!(raw_at_escapes(&runs, 3), 4);
        assert_eq!(raw_at_escapes(&runs, 5), 6);
        assert_eq!(raw_at_escapes(&runs, 8), 6);
        assert_eq!(raw_at_escapes(&runs, 9), 18);
        assert_eq!(raw_at_escapes(&runs, text.len() as u32), raw.len() as u32);
    }

    #[test]
    fn cut_off_unicode_escape_is_left_out() {
        let (text, _, consumed) = decode(br"ab\u12");
        assert_eq!(&*text, b"ab");
        assert_eq!(consumed, 2);
        let (text, _, consumed) = decode(br"ab\ud83d\ud");
        assert_eq!(&*text, b"ab");
        assert_eq!(consumed, 2);
    }

    #[test]
    fn lone_high_surrogate_near_the_end_keeps_the_tail() {
        let (text, _, consumed) = decode(br"ab\ud83d1234");
        assert_eq!(&*text, "ab\u{FFFD}1234".as_bytes());
        assert_eq!(consumed, 12);
    }

    #[test]
    fn surrogate_pair_still_decodes() {
        let (text, _, consumed) = decode(br"\ud83d\ude00!");
        assert_eq!(&*text, "\u{1F600}!".as_bytes());
        assert_eq!(consumed, 13);
    }

    #[test]
    fn decode_without_escapes_borrows_input() {
        let raw = b"plain ascii text without escapes";
        let (text, map, consumed) = decode(raw);
        assert!(matches!(text, Cow::Borrowed(_)));
        assert_eq!(&*text, raw);
        assert!(map.is_none());
        assert_eq!(consumed, raw.len());
    }

    #[test]
    fn escaped_plain_key_is_malformed() {
        let b = br#"{"messages":[{"role":"user","c\u006fntent":"secret"}]}"#;
        assert!(walk(b, 0, &mut Nop).is_err());
    }

    #[test]
    fn escaped_keys_serializers_write_still_walk() {
        for b in [
            br#"{"caf\u00e9":"x","a\/b":"y","q\"k":"z"}"#.as_slice(),
            br#"{"a\u003cb":1}"#.as_slice(),
        ] {
            assert_eq!(walk(b, 0, &mut Nop), Ok(End::Complete(b.len())));
        }
    }

    #[test]
    fn nesting_depth_above_cap_is_malformed() {
        let ok = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert_eq!(
            walk(ok.as_bytes(), 0, &mut Nop),
            Ok(End::Complete(ok.len()))
        );
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(walk(deep.as_bytes(), 0, &mut Nop).is_err());
        let deep_obj = format!(
            "{}{}",
            "{\"a\":".repeat(MAX_JSON_DEPTH + 1),
            "}".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(walk(deep_obj.as_bytes(), 0, &mut Nop).is_err());
    }

    #[test]
    fn leading_duplicate_trailing_commas_and_bad_scalars_are_malformed() {
        for bad in [
            br#"{,"a":1}"#.as_slice(),
            br#"{"a":1,,"b":2}"#.as_slice(),
            br#"{"a":1,}"#.as_slice(),
            br#"[,1]"#.as_slice(),
            br#"[1,,2]"#.as_slice(),
            br#"[1,]"#.as_slice(),
            br#"{"a":tfoo}"#.as_slice(),
            br#"{"a":123xyz}"#.as_slice(),
            br#"{"a":01}"#.as_slice(),
        ] {
            assert!(
                walk(bad, 0, &mut Nop).is_err(),
                "expected malformed for {:?}",
                std::str::from_utf8(bad)
            );
        }
    }

    #[test]
    fn root_scalar_eof_distinguishes_complete_truncated_and_malformed() {
        assert_eq!(walk(b"true", 0, &mut Nop), Ok(End::Complete(4)));
        assert_eq!(walk(b"123", 0, &mut Nop), Ok(End::Complete(3)));
        for truncated in [
            b"tru".as_slice(),
            b"fa".as_slice(),
            b"nul".as_slice(),
            b"-".as_slice(),
            b"1.".as_slice(),
            b"1e".as_slice(),
            b"1e+".as_slice(),
        ] {
            assert_eq!(
                walk(truncated, 0, &mut Nop),
                Ok(End::Truncated),
                "expected truncated for {:?}",
                std::str::from_utf8(truncated)
            );
        }
        for bad in [b"tru ".as_slice(), b"tfoo".as_slice(), b"01".as_slice()] {
            assert!(
                walk(bad, 0, &mut Nop).is_err(),
                "expected malformed for {:?}",
                std::str::from_utf8(bad)
            );
        }
    }

    #[test]
    fn a_complete_string_has_no_cut_off_escape() {
        let (text, map, consumed) = decode_str(br"ab\ud83d", true);
        assert_eq!(&*text, "ab\u{FFFD}".as_bytes());
        assert_eq!(consumed, 8);
        assert_eq!(map.expect("escape run").len(), 1);
        let (text, _, consumed) = decode_str(br"ab\ud83d\u12", true);
        assert_eq!(&*text, "ab\u{FFFD}\\u12".as_bytes());
        assert_eq!(consumed, 12);
        // The same bytes at the end of a truncated buffer may still grow.
        for raw in [br"ab\ud83d".as_slice(), br"ab\ud83d\u12".as_slice()] {
            let (text, _, consumed) = decode_str(raw, false);
            assert_eq!(&*text, b"ab");
            assert_eq!(consumed, 2);
        }
    }

    #[test]
    fn a_key_ending_in_a_lone_high_surrogate_is_not_a_plain_key() {
        // The key decodes to `ab` and U+FFFD, not to the plain name `ab`: it hides no field.
        let b = br#"{"ab\ud83d":1}"#;
        assert_eq!(walk(b, 0, &mut Nop), Ok(End::Complete(b.len())));
        // An escaped plain name is still refused.
        assert!(walk(br#"{"a\u0062":1}"#, 0, &mut Nop).is_err());
    }
}
