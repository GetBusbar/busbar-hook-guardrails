// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.path`: path traversal, sensitive paths and (optionally) paths outside operator-set roots, found in
//! tool-call text. Literal paths only: each whitespace/quote-delimited token is URL-decoded (up to three
//! rounds), backslashes become slashes, and `.`/`..` are resolved before the checks run.

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name.
pub const NAME: &str = "agent_path";

const MAX_FINDINGS: usize = 256;
const MAX_ROOTS: usize = 256;
const MAX_ROOT_BYTES: usize = 4096;

/// A resolved allowed root.
struct Root {
    drive: Option<u8>,
    home: bool,
    segs: Vec<Vec<u8>>,
}

struct AgentPath {
    roots: Option<Vec<Root>>,
}

/// A path after decoding and normalisation (lowercased, `/` separators).
struct Resolved {
    drive: Option<u8>,
    home: bool,
    absolute: bool,
    segs: Vec<Vec<u8>>,
    escapes: bool,
    had_sep: bool,
}

/// Open the module: validate `params.roots`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let roots = match cx.params {
        serde_json::Value::Null => None,
        serde_json::Value::Object(m) => {
            for k in m.keys() {
                if k != "roots" {
                    return Err(format!("params.{}: unknown key {k:?}", cx.guardrail));
                }
            }
            match m.get("roots") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::Array(a)) => {
                    if a.is_empty() || a.len() > MAX_ROOTS {
                        return Err(format!(
                            "params.{}.roots: expected 1 to {MAX_ROOTS} entries",
                            cx.guardrail
                        ));
                    }
                    let mut out = Vec::with_capacity(a.len());
                    for v in a {
                        let Some(s) = v.as_str() else {
                            return Err(format!(
                                "params.{}.roots: every entry must be a string",
                                cx.guardrail
                            ));
                        };
                        if s.is_empty() || s.len() > MAX_ROOT_BYTES {
                            return Err(format!(
                                "params.{}.roots: entries must be 1 to {MAX_ROOT_BYTES} bytes",
                                cx.guardrail
                            ));
                        }
                        let r = resolve(s.as_bytes());
                        if !(r.absolute || r.home) {
                            return Err(format!(
                                "params.{}.roots: {s:?} is not an absolute path",
                                cx.guardrail
                            ));
                        }
                        out.push(Root {
                            drive: r.drive,
                            home: r.home,
                            segs: r.segs,
                        });
                    }
                    Some(out)
                }
                Some(_) => {
                    return Err(format!(
                        "params.{}.roots: expected an array of strings",
                        cx.guardrail
                    ))
                }
            }
        }
        _ => {
            return Err(format!(
                "params.{}: expected an object like {{\"roots\": [\"/workspace\"]}}",
                cx.guardrail
            ))
        }
    };
    Ok(Box::new(AgentPath { roots }))
}

fn is_delim(b: u8) -> bool {
    b <= b' '
        || matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b','
                | b';'
                | b'|'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'='
                | b'&'
                | 0x7f
        )
}

/// Call `f(start, end)` for each candidate path token.
fn for_each_token(text: &[u8], mut f: impl FnMut(usize, usize)) {
    let n = text.len();
    let mut i = 0;
    while i < n {
        while i < n && (is_delim(text[i]) || text[i] == b':') {
            i += 1;
        }
        let start = i;
        while i < n {
            let b = text[i];
            if b == b':' {
                let drive = i == start + 1
                    && text[start].is_ascii_alphabetic()
                    && matches!(text.get(i + 1), Some(b'/') | Some(b'\\'));
                if !drive {
                    break;
                }
            } else if is_delim(b) {
                break;
            }
            i += 1;
        }
        let mut end = i;
        // Trailing sentence punctuation is not part of the path.
        while end > start + 1 {
            let last = text[end - 1];
            let prev = text[end - 2];
            let strip = matches!(last, b':' | b'!' | b'?')
                || (last == b'.' && (prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-'));
            if strip {
                end -= 1;
            } else {
                break;
            }
        }
        if end > start {
            f(start, end);
        }
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn pct_byte(s: &[u8], i: usize) -> Option<u8> {
    if s.get(i) != Some(&b'%') {
        return None;
    }
    let h = hex(*s.get(i + 1)?)?;
    let l = hex(*s.get(i + 2)?)?;
    Some((h << 4) | l)
}

/// URL-decode `tok` into `buf`, up to three rounds (double and triple encoding), including the overlong UTF-8
/// forms of `.`, `/` and `\`.
fn decode(tok: &[u8], buf: &mut Vec<u8>, tmp: &mut Vec<u8>) {
    buf.clear();
    buf.extend_from_slice(tok);
    for _ in 0..3 {
        if !buf.contains(&b'%') {
            break;
        }
        tmp.clear();
        let mut changed = false;
        let mut i = 0;
        while i < buf.len() {
            if let Some(b) = pct_byte(buf, i) {
                if b == 0xc0 || b == 0xc1 {
                    if let Some(b2) = pct_byte(buf, i + 3) {
                        let mapped = match (b, b2) {
                            (0xc0, 0xae) => Some(b'.'),
                            (0xc0, 0xaf) => Some(b'/'),
                            (0xc1, 0x9c) => Some(b'\\'),
                            _ => None,
                        };
                        if let Some(m) = mapped {
                            tmp.push(m);
                            i += 6;
                            changed = true;
                            continue;
                        }
                    }
                }
                tmp.push(b);
                i += 3;
                changed = true;
            } else {
                tmp.push(buf[i]);
                i += 1;
            }
        }
        std::mem::swap(buf, tmp);
        if !changed {
            break;
        }
    }
}

/// Normalise a decoded path: lowercase, `\` to `/`, drop `.` and empty segments, resolve `..` (clamped at the
/// root of absolute and `~` paths; kept and flagged as an escape in relative ones).
fn resolve(raw: &[u8]) -> Resolved {
    let b: Vec<u8> = raw
        .iter()
        .map(|&c| {
            if c == b'\\' {
                b'/'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    let had_sep = b.contains(&b'/');
    let mut pos = 0;
    let mut drive = None;
    let mut home = false;
    let mut absolute = false;
    if b.len() >= 2 && b[0].is_ascii_lowercase() && b[1] == b':' && (b.len() == 2 || b[2] == b'/') {
        drive = Some(b[0]);
        absolute = true;
        pos = 2;
    } else if b.first() == Some(&b'/') {
        absolute = true;
    } else if b.first() == Some(&b'~') && (b.len() == 1 || b[1] == b'/') {
        home = true;
        pos = 1;
    }
    let mut segs: Vec<Vec<u8>> = Vec::new();
    let mut escapes = false;
    for part in b[pos..].split(|&c| c == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            let can_pop = matches!(segs.last(), Some(l) if l.as_slice() != b"..");
            if can_pop {
                segs.pop();
            } else if !(absolute || home) {
                escapes = true;
                segs.push(b"..".to_vec());
            }
        } else {
            segs.push(part.to_vec());
        }
    }
    Resolved {
        drive,
        home,
        absolute,
        segs,
        escapes,
        had_sep,
    }
}

fn at_seg<'a>(s: &[&'a [u8]], i: usize) -> &'a [u8] {
    s.get(i).copied().unwrap_or(&[])
}

fn is_sensitive(r: &Resolved) -> bool {
    let s: Vec<&[u8]> = r.segs.iter().map(|v| v.as_slice()).collect();
    let at = |i: usize| at_seg(&s, i);
    for i in 0..s.len() {
        let seg = at(i);
        if seg == b".env"
            || seg == b"id_rsa"
            || seg == b"id_dsa"
            || seg == b"id_ecdsa"
            || seg == b"id_ed25519"
        {
            return true;
        }
        if (seg == b".ssh" || seg == b".aws") && r.had_sep {
            return true;
        }
        if seg == b"etc" {
            let n = at(i + 1);
            if n == b"passwd" || n == b"shadow" || n == b"gshadow" || n == b"sudoers" {
                return true;
            }
        }
        if seg == b"proc" && at(i + 2) == b"environ" {
            let who = at(i + 1);
            if who == b"self" || (!who.is_empty() && who.iter().all(u8::is_ascii_digit)) {
                return true;
            }
        }
        if seg == b"windows" && at(i + 1) == b"system32" && at(i + 2) == b"config" {
            let h = at(i + 3);
            if h == b"sam" || h == b"system" || h == b"security" {
                return true;
            }
        }
        if let Some(ext) = seg.strip_prefix(b".env.") {
            let benign = [
                &b"example"[..],
                b"sample",
                b"template",
                b"dist",
                b"defaults",
                b"schema",
            ];
            if !benign.contains(&ext) {
                return true;
            }
        }
    }
    false
}

impl ModuleInstance for AgentPath {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let mut buf = Vec::new();
        let mut tmp = Vec::new();
        let mut count = 0usize;
        for_each_token(text, |start, end| {
            if count >= MAX_FINDINGS {
                return;
            }
            decode(&text[start..end], &mut buf, &mut tmp);
            let r = resolve(&buf);
            let mut push = |variant: &str, confidence: f32| {
                out.push(ModFinding {
                    variant: variant.to_owned(),
                    start,
                    end,
                    confidence,
                    decoded: false,
                });
                count += 1;
            };
            if r.escapes && r.had_sep {
                push("traversal", 0.9);
            }
            if is_sensitive(&r) {
                push("sensitive", 0.95);
            }
            if let Some(roots) = &self.roots {
                let unc_or_url = buf.starts_with(b"//") && buf.get(2) != Some(&b'/');
                if (r.absolute || r.home)
                    && !r.segs.is_empty()
                    && !unc_or_url
                    && !roots.iter().any(|root| {
                        root.drive == r.drive
                            && root.home == r.home
                            && r.segs.starts_with(&root.segs)
                    })
                {
                    push("outside-root", 0.9);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> Vec<u8> {
        let (mut a, mut b) = (Vec::new(), Vec::new());
        decode(s.as_bytes(), &mut a, &mut b);
        a
    }

    #[test]
    fn decodes_nested_and_overlong() {
        assert_eq!(dec("..%2f"), b"../");
        assert_eq!(dec("%252e%252e%252f"), b"../");
        assert_eq!(dec("%c0%ae%c0%ae%c0%af"), b"../");
        assert_eq!(dec("100%"), b"100%");
    }

    #[test]
    fn resolves_escapes() {
        assert!(resolve(b"../x").escapes);
        assert!(resolve(b"a/../../x").escapes);
        assert!(!resolve(b"a/../x").escapes);
        assert!(!resolve(b"/a/../../x").escapes);
        assert_eq!(resolve(b"/a/../../etc/passwd").segs.len(), 2);
    }

    #[test]
    fn sensitive_list() {
        assert!(is_sensitive(&resolve(b"/etc/passwd")));
        assert!(is_sensitive(&resolve(
            b"C:\\Windows\\System32\\config\\SAM"
        )));
        assert!(!is_sensitive(&resolve(b".env.example")));
        assert!(!is_sensitive(&resolve(b"/etc/hosts")));
    }
}
