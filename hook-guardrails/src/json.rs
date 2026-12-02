// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A small, allocation-light, truncation-tolerant JSON walker.
//!
//! Adapters need three things a full parser doesn't give cheaply: the exact byte range of every string (to
//! splice masks in place), the path to it, and graceful handling of a document cut off at the end of a window.
//! The walker reports strings with their raw ranges and a `complete` flag, and stops at the end of the buffer
//! without an error when the document is merely truncated.

use memchr::memchr2;

/// One step of a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathSeg<'a> {
    /// An object key (raw bytes, escapes not decoded; keys in the formats we read carry none).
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
    /// A string value (keys are not reported here).
    fn string(&mut self, _path: &[PathSeg<'a>], _s: JStr) {}
    /// A number, `true`, `false` or `null`: its raw bytes.
    fn scalar(&mut self, _path: &[PathSeg<'a>], _raw: &'a [u8]) {}
    /// An object or array opens; `path` names it.
    fn enter(&mut self, _path: &[PathSeg<'a>], _is_obj: bool) {}
    /// An object or array closes; `path` names it.
    fn leave(&mut self, _path: &[PathSeg<'a>], _is_obj: bool) {}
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

struct Frame {
    is_obj: bool,
    has_key: bool,
}

#[inline]
fn skip_ws(b: &[u8], mut i: usize) -> usize {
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
    let mut path: Vec<PathSeg<'a>> = Vec::with_capacity(16);
    let mut frames: Vec<Frame> = Vec::with_capacity(16);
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
                        frames.pop();
                        v.leave(&path, true);
                        i += 1;
                        if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                            return e;
                        }
                        continue;
                    }
                    b',' => {
                        i += 1;
                        continue;
                    }
                    b'"' => {
                        let k = read_string(b, i);
                        if !k.complete {
                            return Ok(End::Truncated);
                        }
                        path.push(PathSeg::Key(&b[k.raw_start..k.raw_end]));
                        f.has_key = true;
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
                v.enter(&path, true);
                frames.push(Frame {
                    is_obj: true,
                    has_key: false,
                });
                i += 1;
            }
            b'[' => {
                v.enter(&path, false);
                frames.push(Frame {
                    is_obj: false,
                    has_key: false,
                });
                path.push(PathSeg::Index(0));
                i += 1;
                i = skip_ws(b, i);
                if i < b.len() && b[i] == b']' {
                    path.pop();
                    frames.pop();
                    v.leave(&path, false);
                    i += 1;
                    if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                        return e;
                    }
                }
            }
            b'"' => {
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
            b']' => {
                // A trailing comma or an empty array already handled; treat as close.
                match frames.last() {
                    Some(f) if !f.is_obj => {
                        path.pop();
                        frames.pop();
                        v.leave(&path, false);
                        i += 1;
                        if let Some(e) = after_value(b, &mut i, &mut path, &mut frames) {
                            return e;
                        }
                    }
                    _ => return Err(Malformed(i)),
                }
            }
            c if c == b'-' || c.is_ascii_digit() || c == b't' || c == b'f' || c == b'n' => {
                let s = i;
                while i < b.len()
                    && !matches!(b[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    i += 1;
                }
                if i >= b.len() && !frames.is_empty() {
                    return Ok(End::Truncated);
                }
                v.scalar(&path, &b[s..i]);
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
    path: &mut Vec<PathSeg<'a>>,
    frames: &mut Vec<Frame>,
) -> Option<Result<End, Malformed>> {
    loop {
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
                    *i += 1;
                    return None;
                }
                b'}' => {
                    // Let the main loop close it (it reports `leave`).
                    return None;
                }
                _ => return Some(Err(Malformed(*i))),
            }
        } else {
            match b[*i] {
                b',' => {
                    if let Some(PathSeg::Index(n)) = path.last_mut() {
                        *n += 1;
                    }
                    *i += 1;
                    return None;
                }
                b']' => return None,
                _ => return Some(Err(Malformed(*i))),
            }
        }
    }
}

/// Decode the inside of a JSON string. Returns the text, the decoded→raw map (only when there were escapes),
/// and how many raw bytes were consumed (a cut-off escape at the end is left out).
pub fn decode(raw: &[u8]) -> (Vec<u8>, Option<Box<[u32]>>, usize) {
    if memchr::memchr(b'\\', raw).is_none() {
        return (raw.to_vec(), None, raw.len());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut map: Vec<u32> = Vec::with_capacity(raw.len() + 1);
    let mut i = 0usize;
    let mut buf = [0u8; 4];
    while i < raw.len() {
        let b = raw[i];
        if b != b'\\' {
            out.push(b);
            map.push(i as u32);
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
            out.push(c);
            map.push(i as u32);
            i += 2;
            continue;
        }
        if e != b'u' {
            // Invalid escape: keep it literally.
            out.push(b);
            map.push(i as u32);
            i += 1;
            continue;
        }
        let Some(hi) = hex4(raw, i + 2) else { break };
        let mut cp = hi as u32;
        let mut len = 6;
        if (0xD800..0xDC00).contains(&hi) {
            if i + 12 > raw.len() {
                break;
            }
            if raw[i + 6] == b'\\' && raw[i + 7] == b'u' {
                if let Some(lo) = hex4(raw, i + 8) {
                    if (0xDC00..0xE000).contains(&lo) {
                        cp = 0x10000 + (((hi as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00);
                        len = 12;
                    }
                }
            }
        }
        let c = char::from_u32(cp).unwrap_or('\u{FFFD}');
        for &x in c.encode_utf8(&mut buf).as_bytes() {
            out.push(x);
            map.push(i as u32);
        }
        i += len;
    }
    map.push(i as u32);
    (out, Some(map.into_boxed_slice()), i)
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
pub fn str_value<'a>(b: &'a [u8], s: JStr) -> &'a [u8] {
    &b[s.raw_start..s.raw_end]
}
