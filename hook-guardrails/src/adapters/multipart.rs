// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Multipart form-data adapter for `/audio/transcriptions` and `/audio/translations`:
//! one `User` stream per text form field (or `text/*` file part), and one opaque part per binary file.

use super::{is_text_media, Adapter, Cx, ParseError, Parsed};
use crate::types::SpanKind;
use crate::view::{Enc, Stream};

/// Multipart form-data adapter.
pub struct Multipart;

/// The instance.
pub static ADAPTER: Multipart = Multipart;

impl Adapter for Multipart {
    fn name(&self) -> &'static str {
        "multipart"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        let Some(boundary) = parse_boundary(cx.content_type) else {
            return Err(ParseError::Malformed("missing multipart boundary"));
        };
        let mut delim = Vec::with_capacity(boundary.len() + 2);
        delim.extend_from_slice(b"--");
        delim.extend_from_slice(boundary.as_bytes());

        let Some(first) = find_bytes(buf, 0, &delim) else {
            return Err(ParseError::Malformed("missing multipart delimiter"));
        };
        let mut pos = first + delim.len();
        loop {
            if buf.get(pos..pos + 2) == Some(b"--") {
                break;
            }
            if buf.get(pos..pos + 2) == Some(b"\r\n") {
                pos += 2;
            } else if buf.get(pos) == Some(&b'\n') {
                pos += 1;
            } else if pos >= buf.len() {
                out.truncated = true;
                break;
            } else {
                return Err(ParseError::Malformed("malformed multipart boundary line"));
            }

            let part_start = pos;
            let (hdr_end, body_start) = match find_header_end(buf, pos) {
                Some(pair) => pair,
                None => {
                    out.truncated = true;
                    break;
                }
            };
            let next_delim = find_bytes(buf, body_start, &delim);
            let (body_end, next_pos) = match next_delim {
                Some(d) => {
                    let end = if d >= body_start + 2 && &buf[d - 2..d] == b"\r\n" {
                        d - 2
                    } else if d > body_start && buf[d - 1] == b'\n' {
                        d - 1
                    } else {
                        d
                    };
                    (end, d + delim.len())
                }
                None => {
                    out.truncated = true;
                    (buf.len(), buf.len())
                }
            };

            let (is_file, is_text) = inspect_headers(&buf[part_start..hdr_end]);
            if is_file && !is_text {
                if part_start >= cx.prefix_len {
                    out.opaque_parts += 1;
                }
            } else if body_end > body_start {
                let mut st = Stream::new(SpanKind::User, true, false);
                st.push(
                    body_start,
                    body_end,
                    Enc::Raw,
                    &buf[body_start..body_end],
                    None,
                );
                st.open = next_delim.is_none() && !cx.is_final;
                out.streams.push(st);
            }

            if next_delim.is_none() {
                break;
            }
            pos = next_pos;
        }
        Ok(())
    }
}

fn parse_boundary(content_type: &str) -> Option<&str> {
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        let (k, v) = trimmed.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("boundary") {
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(v);
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn find_bytes(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from + needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = from;
    while i + needle.len() <= haystack.len() {
        let off = memchr::memchr(first, &haystack[i..])?;
        let at = i + off;
        if at + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[at..at + needle.len()] == needle {
            return Some(at);
        }
        i = at + 1;
    }
    None
}

fn find_header_end(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < buf.len() {
        if buf.get(i..i + 4) == Some(b"\r\n\r\n") {
            return Some((i, i + 4));
        }
        if buf.get(i..i + 2) == Some(b"\n\n") {
            return Some((i, i + 2));
        }
        i += 1;
    }
    None
}

fn inspect_headers(headers: &[u8]) -> (bool, bool) {
    let mut is_file = false;
    let mut has_ct = false;
    let mut text_ct = false;
    for line in headers.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = memchr::memchr(b':', line) else {
            continue;
        };
        let name = line[..colon].trim_ascii();
        let val = line[colon + 1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"content-disposition") {
            if let Ok(s) = std::str::from_utf8(val) {
                for part in s.split(';').skip(1) {
                    let p = part.trim();
                    if p.len() >= 9 && p[..9].eq_ignore_ascii_case("filename=")
                        || p.len() >= 10 && p[..10].eq_ignore_ascii_case("filename*=")
                    {
                        is_file = true;
                    }
                }
            }
        } else if name.eq_ignore_ascii_case(b"content-type") {
            has_ct = true;
            text_ct = is_text_media(val);
        }
    }
    (is_file, if has_ct { text_ct } else { !is_file })
}
