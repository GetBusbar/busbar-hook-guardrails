// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `exfil.markdown`: markdown images, HTML images and links whose URL carries data (GUARDRAILS §4.3).
//!
//! The finding range is the whole image or link, so a strip action removes it. Params:
//! `{"allow_hosts": ["cdn.example.com"]}` exempts those hosts and their subdomains.

use std::collections::HashMap;

use url::Url;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name.
pub const NAME: &str = "exfil_markdown";

const MAX_ALT: usize = 256;
const MAX_LABEL: usize = 128;
const MAX_URL: usize = 4096;
const MAX_TAG: usize = 4096;
const MAX_TITLE: usize = 1024;
const MAX_PARAMS: usize = 8;
const MAX_QUERY: usize = 256;

struct Instance {
    allow: Vec<String>,
}

/// Open the module.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let mut allow = Vec::new();
    match cx.params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                if k != "allow_hosts" {
                    return Err(format!("unknown param `{k}` (expected `allow_hosts`)"));
                }
                let serde_json::Value::Array(items) = v else {
                    return Err("`allow_hosts` must be an array of host names".to_owned());
                };
                for it in items {
                    let Some(s) = it.as_str() else {
                        return Err("`allow_hosts` entries must be strings".to_owned());
                    };
                    let h = s.trim().trim_start_matches("*.").to_ascii_lowercase();
                    if h.is_empty()
                        || h.bytes()
                            .any(|b| b.is_ascii_whitespace() || b == b'/' || b == b':' || b == b'@')
                    {
                        return Err(format!("`allow_hosts` entry `{s}` is not a bare host name"));
                    }
                    allow.push(h);
                }
            }
        }
        _ => return Err("params must be an object".to_owned()),
    }
    Ok(Box::new(Instance { allow }))
}

impl ModuleInstance for Instance {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        if std::str::from_utf8(text).is_err() {
            return;
        }
        let defs = definitions(text);
        let mut i = 0;
        while i < text.len() {
            let Some(off) = memchr::memchr2(b'[', b'<', &text[i..]) else {
                break;
            };
            i += off;
            if text[i] == b'[' {
                self.bracket(text, i, &defs, out);
            } else {
                self.angle(text, i, out);
            }
            i += 1;
        }
    }
}

impl Instance {
    fn emit(&self, out: &mut Vec<ModFinding>, variant: &str, start: usize, end: usize, url: &str) {
        let url = url.replace("&amp;", "&");
        if suspicious(&url, &self.allow) {
            out.push(ModFinding {
                variant: variant.to_owned(),
                start,
                end,
                confidence: if variant == "link" { 0.85 } else { 0.9 },
                decoded: false,
            });
        }
    }

    /// `[` at `i`: an inline or reference image, or an inline link.
    fn bracket(
        &self,
        t: &[u8],
        i: usize,
        defs: &HashMap<String, String>,
        out: &mut Vec<ModFinding>,
    ) {
        let image = i > 0 && t[i - 1] == b'!';
        let Some(j) = match_bracket(t, i, MAX_ALT) else {
            return;
        };
        let start = if image { i - 1 } else { i };
        match t.get(j + 1) {
            Some(b'(') => {
                if let Some((us, ue, end)) = parse_inline(t, j + 1) {
                    if let Ok(u) = std::str::from_utf8(&t[us..ue]) {
                        let v = if image { "image" } else { "link" };
                        self.emit(out, v, start, end, u);
                    }
                }
            }
            Some(b'[') if image => {
                let Some(k) = match_bracket(t, j + 1, MAX_LABEL) else {
                    return;
                };
                let label = if k == j + 2 {
                    &t[i + 1..j]
                } else {
                    &t[j + 2..k]
                };
                if let Some(u) = defs.get(&norm_label(label)) {
                    self.emit(out, "image", start, k + 1, u);
                }
            }
            _ if image => {
                if let Some(u) = defs.get(&norm_label(&t[i + 1..j])) {
                    self.emit(out, "image", start, j + 1, u);
                }
            }
            _ => {}
        }
    }

    /// `<` at `i`: an HTML img tag or an autolink.
    fn angle(&self, t: &[u8], i: usize, out: &mut Vec<ModFinding>) {
        let rest = &t[i + 1..];
        if rest.len() > 3
            && rest[..3].eq_ignore_ascii_case(b"img")
            && (rest[3].is_ascii_whitespace() || rest[3] == b'/')
        {
            let Some(end) = tag_end(t, i) else {
                return;
            };
            if let Some(src) = img_src(&t[i + 4..end - 1]) {
                self.emit(out, "html_img", i, end, &src);
            }
            return;
        }
        let lower_http = rest.len() > 8
            && (rest[..7].eq_ignore_ascii_case(b"http://")
                || rest[..8].eq_ignore_ascii_case(b"https://"));
        if lower_http {
            let limit = rest.len().min(MAX_URL);
            for (k, &c) in rest[..limit].iter().enumerate() {
                if c == b'>' {
                    if let Ok(u) = std::str::from_utf8(&rest[..k]) {
                        self.emit(out, "link", i, i + 1 + k + 1, u);
                    }
                    return;
                }
                if c.is_ascii_whitespace() || c == b'<' {
                    return;
                }
            }
        }
    }
}

/// The `]` matching the `[` at `open`, within `max` bytes.
fn match_bracket(t: &[u8], open: usize, max: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut k = open + 1;
    let limit = t.len().min(open + 1 + max);
    while k < limit {
        match t[k] {
            b'\\' => k += 1,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
        k += 1;
    }
    None
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Parse `(dest "title")` starting at the `(`. Returns (dest start, dest end, end after `)`).
fn parse_inline(t: &[u8], open: usize) -> Option<(usize, usize, usize)> {
    let mut p = open + 1;
    while p < t.len() && is_ws(t[p]) {
        p += 1;
    }
    let (us, ue);
    if t.get(p) == Some(&b'<') {
        us = p + 1;
        let mut k = us;
        while k < t.len() && k - us < MAX_URL && t[k] != b'>' && t[k] != b'\n' && t[k] != b'<' {
            k += 1;
        }
        if t.get(k) != Some(&b'>') {
            return None;
        }
        ue = k;
        p = k + 1;
    } else {
        us = p;
        let mut depth = 0usize;
        while p < t.len() && p - us < MAX_URL {
            let c = t[p];
            if is_ws(c) || c < 0x20 {
                break;
            }
            if c == b'\\' {
                p += 2;
                continue;
            }
            if c == b'(' {
                depth += 1;
            } else if c == b')' {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            p += 1;
        }
        if p > t.len() || p == us {
            return None;
        }
        ue = p;
    }
    while p < t.len() && is_ws(t[p]) {
        p += 1;
    }
    if let Some(&q) = t.get(p) {
        if q == b'"' || q == b'\'' || q == b'(' {
            let close = if q == b'(' { b')' } else { q };
            let limit = t.len().min(p + 1 + MAX_TITLE);
            let k = memchr::memchr(close, &t[p + 1..limit])?;
            p = p + 1 + k + 1;
            while p < t.len() && is_ws(t[p]) {
                p += 1;
            }
        }
    }
    if t.get(p) == Some(&b')') {
        Some((us, ue, p + 1))
    } else {
        None
    }
}

/// The end (exclusive) of the HTML tag starting at `<` at `i`, honouring quoted attribute values.
fn tag_end(t: &[u8], i: usize) -> Option<usize> {
    let limit = t.len().min(i + MAX_TAG);
    let mut quote = 0u8;
    let mut k = i + 1;
    while k < limit {
        let c = t[k];
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'"' || c == b'\'' {
            quote = c;
        } else if c == b'>' {
            return Some(k + 1);
        }
        k += 1;
    }
    None
}

/// The `src` attribute value in the attribute text of an img tag.
fn img_src(attrs: &[u8]) -> Option<String> {
    let mut p = 0;
    while p < attrs.len() {
        while p < attrs.len() && (is_ws(attrs[p]) || attrs[p] == b'/') {
            p += 1;
        }
        let ns = p;
        while p < attrs.len() && !is_ws(attrs[p]) && attrs[p] != b'=' && attrs[p] != b'/' {
            p += 1;
        }
        let name = &attrs[ns..p];
        while p < attrs.len() && is_ws(attrs[p]) {
            p += 1;
        }
        if attrs.get(p) != Some(&b'=') {
            continue;
        }
        p += 1;
        while p < attrs.len() && is_ws(attrs[p]) {
            p += 1;
        }
        let (vs, ve);
        match attrs.get(p) {
            Some(&q) if q == b'"' || q == b'\'' => {
                vs = p + 1;
                let k = memchr::memchr(q, &attrs[vs..]).map_or(attrs.len(), |k| vs + k);
                ve = k;
                p = (k + 1).min(attrs.len());
            }
            Some(_) => {
                vs = p;
                while p < attrs.len() && !is_ws(attrs[p]) {
                    p += 1;
                }
                ve = p;
            }
            None => return None,
        }
        if name.eq_ignore_ascii_case(b"src") {
            return std::str::from_utf8(&attrs[vs..ve]).ok().map(str::to_owned);
        }
    }
    None
}

fn norm_label(l: &[u8]) -> String {
    let s = String::from_utf8_lossy(l);
    s.split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reference definitions (`[label]: url`) in the text.
fn definitions(t: &[u8]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if memchr::memmem::find(t, b"]:").is_none() {
        return m;
    }
    for line in t.split(|&b| b == b'\n') {
        let mut p = 0;
        while p < line.len() && p < 3 && line[p] == b' ' {
            p += 1;
        }
        if line.get(p) != Some(&b'[') {
            continue;
        }
        let Some(j) = match_bracket(line, p, MAX_LABEL) else {
            continue;
        };
        if line.get(j + 1) != Some(&b':') {
            continue;
        }
        let mut q = j + 2;
        while q < line.len() && is_ws(line[q]) {
            q += 1;
        }
        let (us, ue);
        if line.get(q) == Some(&b'<') {
            us = q + 1;
            let Some(k) = memchr::memchr(b'>', &line[us..]) else {
                continue;
            };
            ue = us + k;
        } else {
            us = q;
            let mut k = q;
            while k < line.len() && !is_ws(line[k]) {
                k += 1;
            }
            ue = k;
        }
        if ue > us {
            if let Ok(u) = std::str::from_utf8(&line[us..ue]) {
                m.entry(norm_label(&line[p + 1..j]))
                    .or_insert_with(|| u.to_owned());
            }
        }
    }
    m
}

fn shannon(b: &[u8]) -> f32 {
    if b.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let n = b.len() as f32;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / n;
            -p * p.log2()
        })
        .sum()
}

/// A base64-, base64url- or hex-looking token of at least `min` characters.
fn datalike(s: &str, min: usize) -> bool {
    let s = s.trim_end_matches('=');
    let b = s.as_bytes();
    if b.len() < min {
        return false;
    }
    let (mut up, mut lo, mut dg) = (false, false, false);
    let mut dashes = 0usize;
    for &c in b {
        match c {
            b'A'..=b'Z' => up = true,
            b'a'..=b'z' => lo = true,
            b'0'..=b'9' => dg = true,
            b'-' => dashes += 1,
            b'+' | b'/' | b'_' => {}
            _ => return false,
        }
    }
    if b.len() >= 32 && b.iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    up && lo && dg && dashes * 6 <= b.len() && shannon(b) >= 3.5
}

fn value_suspicious(v: &str) -> bool {
    v.len() >= 64 || datalike(v, 24) || (v.len() >= 32 && v.contains(' '))
}

/// Whether the URL is an absolute http(s) URL that carries data, and its host is not allowed.
fn suspicious(raw: &str, allow: &[String]) -> bool {
    let raw = raw.trim();
    let owned;
    let s = if raw.starts_with("//") {
        owned = format!("https:{raw}");
        owned.as_str()
    } else {
        raw
    };
    let Ok(u) = Url::parse(s) else {
        return false;
    };
    if u.scheme() != "http" && u.scheme() != "https" {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if allow.iter().any(|a| {
        host == *a
            || (host.len() > a.len()
                && host.ends_with(a.as_str())
                && host.as_bytes()[host.len() - a.len() - 1] == b'.')
    }) {
        return false;
    }
    if let Some(url::Host::Domain(d)) = u.host() {
        if d.split('.').any(|l| l.len() >= 40 || datalike(l, 32)) {
            return true;
        }
    }
    let mut n = 0usize;
    for (k, v) in u.query_pairs() {
        n += 1;
        if value_suspicious(&v) || datalike(&k, 24) {
            return true;
        }
    }
    if n >= MAX_PARAMS || u.query().map_or(0, str::len) >= MAX_QUERY {
        return true;
    }
    if let Some(f) = u.fragment() {
        if f.len() >= 48 || datalike(f, 24) {
            return true;
        }
    }
    if let Some(segs) = u.path_segments() {
        for seg in segs {
            let core = match seg.rfind('.') {
                Some(p) if seg.len() - p <= 6 => &seg[..p],
                _ => seg,
            };
            if datalike(core, 32) {
                return true;
            }
        }
    }
    false
}
