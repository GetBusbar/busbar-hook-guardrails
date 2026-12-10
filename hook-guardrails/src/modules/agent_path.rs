// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.path`: path traversal, sensitive paths and (optionally) paths outside operator-set roots, found in
//! tool-call text. Literal paths only: each whitespace/quote-delimited token is URL-decoded (up to three
//! rounds), backslashes become slashes, and `.`/`..` are resolved before the checks run. For the roots check,
//! markup that only looks like an absolute path (`</div>`, `<br />`, `/* note */`) is told apart (see `Markup`).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use super::{ModFinding, ModuleInstance, ModuleOutcome, OpenCx, ScanCx, Sha256Fn};

/// The module name.
pub const NAME: &str = "agent_path";

const MAX_ROOTS: usize = 256;
const MAX_ROOT_BYTES: usize = 4096;
const MAX_FINDINGS: usize = 4096;
/// Longest URL scheme read back from its `:`.
const MAX_SCHEME: usize = 32;

/// The home directory a path starts from.
#[derive(PartialEq)]
enum Home {
    /// Not a `~` path.
    None,
    /// `~`: the agent's own.
    Own,
    /// `~name`: another user's.
    User(Vec<u8>),
}

/// A resolved allowed root.
struct Root {
    drive: Option<u8>,
    home: Home,
    segs: Vec<Vec<u8>>,
}

struct AgentPath {
    roots: Option<Vec<Root>>,
}

/// A path after decoding and normalisation (`/` separators; lowercased unless resolved with `keep_case`).
struct Resolved {
    drive: Option<u8>,
    home: Home,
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
                        if s.bytes().any(is_delim) {
                            return Err(format!(
                                "params.{}.roots: {s:?} must not contain whitespace or path delimiters",
                                cx.guardrail
                            ));
                        }
                        let r = resolve_with(s.as_bytes(), true);
                        if !r.absolute && r.home == Home::None {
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

/// The code point of the four hex digits at `i`.
fn hex4(s: &[u8], i: usize) -> Option<u32> {
    let h = s.get(i..i + 4)?;
    h.iter()
        .try_fold(0u32, |v, &c| Some(v * 16 + u32::from(hex(c)?)))
}

/// In JSON text, the length of the escape at `i` when it stands for a delimiter (`\n`, `\t`, `\"`, `\u0020`...),
/// else 0.
fn json_delim_len(text: &[u8], i: usize) -> usize {
    if text[i] != b'\\' {
        return 0;
    }
    match text.get(i + 1) {
        Some(b'n' | b't' | b'r' | b'b' | b'f' | b'"') => 2,
        Some(b'u') => match hex4(text, i + 2) {
            Some(c) if c < 0x80 && is_delim(c as u8) => 6,
            _ => 0,
        },
        _ => 0,
    }
}

/// In JSON text, the length of the escape at `i` (`\x` or `\uXXXX`), which stays inside the token.
fn json_escape_len(text: &[u8], i: usize) -> usize {
    if text.get(i + 1) == Some(&b'u') && hex4(text, i + 2).is_some() {
        6
    } else {
        2
    }
}

/// Decode the JSON escapes of a token (`\\`, `\/`, `\uXXXX`) into `out`.
fn json_unescape(tok: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut i = 0;
    while i < tok.len() {
        if tok[i] != b'\\' || i + 1 >= tok.len() {
            out.push(tok[i]);
            i += 1;
            continue;
        }
        if tok[i + 1] == b'u' {
            if let Some(ch) = hex4(tok, i + 2).and_then(char::from_u32) {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 6;
                continue;
            }
        }
        out.push(tok[i + 1]);
        i += 2;
    }
}

/// Call `f(start, end)` for each candidate path token, stopping early if `f` returns `false`.
/// In JSON text (`json`), escapes that stand for white space or a quote end a token, and other escapes
/// are kept whole inside it.
fn for_each_token(text: &[u8], json: bool, mut f: impl FnMut(usize, usize) -> bool) {
    let n = text.len();
    let mut i = 0;
    while i < n {
        while i < n {
            if is_delim(text[i]) || text[i] == b':' {
                i += 1;
            } else if json && json_delim_len(text, i) > 0 {
                i += json_delim_len(text, i);
            } else {
                break;
            }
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
            } else if is_delim(b) || (json && json_delim_len(text, i) > 0) {
                break;
            } else if json && b == b'\\' {
                i += json_escape_len(text, i);
                continue;
            }
            i += 1;
        }
        i = i.min(n);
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
        if end > start && !f(start, end) {
            return;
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
/// root of absolute paths; kept and flagged as an escape past the start of a relative path or past `~` or
/// `~name`, whose parent is outside the home directory).
fn resolve(raw: &[u8]) -> Resolved {
    resolve_with(raw, false)
}

/// [`resolve`], keeping letter case when `keep_case` is set: POSIX paths are case-sensitive, so the allowed
/// roots are compared that way. Drive-letter (Windows) paths are lowercased either way.
fn resolve_with(raw: &[u8], keep_case: bool) -> Resolved {
    let mut b: Vec<u8> = raw
        .iter()
        .map(|&c| if c == b'\\' { b'/' } else { c })
        .collect();
    let drive_path = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'/');
    if !keep_case || drive_path {
        b.make_ascii_lowercase();
    }
    let had_sep = b.contains(&b'/');
    let mut pos = 0;
    let mut drive = None;
    let mut home = Home::None;
    let mut absolute = false;
    if drive_path {
        drive = Some(b[0]);
        absolute = true;
        pos = 2;
    } else if b.first() == Some(&b'/') {
        absolute = true;
    } else if b.first() == Some(&b'~') {
        let end = b.iter().position(|&c| c == b'/').unwrap_or(b.len());
        let name = &b[1..end];
        if name.is_empty() {
            home = Home::Own;
            pos = 1;
        } else if end < b.len() && is_user_name(name) {
            // The slash is required, so prose such as `~approx` is not a path.
            home = Home::User(name.to_vec());
            pos = end;
        }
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
            } else if !absolute {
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

/// A login name, as a shell reads one after `~`.
fn is_user_name(name: &[u8]) -> bool {
    name.first()
        .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
        && name
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Whether `text` is JSON values one after another, the last one possibly cut by the window.
fn reads_as_json(text: &[u8]) -> bool {
    serde_json::Deserializer::from_slice(text)
        .into_iter::<serde::de::IgnoredAny>()
        .all(|v| match v {
            Ok(_) => true,
            Err(e) => e.is_eof(),
        })
}

/// The local path of a `file:` URL. `url` is its decoded text after the `:` at `colon` of `text`, starting with
/// `//`. `None` for another scheme, another machine's host, or no path.
fn file_url_path<'a>(text: &[u8], colon: usize, json: bool, url: &'a [u8]) -> Option<&'a [u8]> {
    let run = text[..colon]
        .iter()
        .rev()
        .take(MAX_SCHEME)
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        .count();
    let mut st = colon - run;
    if json && st > 0 {
        // The letters of a JSON escape before the scheme (`\nfile:`) are not part of it.
        st += json_delim_len(text, st - 1).saturating_sub(1);
    }
    if !text.get(st..colon)?.eq_ignore_ascii_case(b"file") {
        return None;
    }
    let rest = &url[2..];
    let end = rest.iter().position(|&c| c == b'/' || c == b'\\')?;
    let host = &rest[..end];
    let local = host.is_empty()
        || host.eq_ignore_ascii_case(b"localhost")
        || std::str::from_utf8(host)
            .ok()
            .and_then(|h| h.parse::<Ipv4Addr>().ok())
            .is_some_and(|a| a.is_loopback());
    local.then_some(&rest[end..])
}

/// HTML elements whose closing tag is known without its opening one, as an edit may hold only the end of an
/// element. None is the name of a file or directory at the root of a file system.
const HTML_TAGS: &str = "a article b body button code details div em footer form g h1 h2 h3 h4 h5 h6 head header \
    html i label li main nav ol option p path pre script section select span strong style summary svg table tbody \
    td textarea tfoot th thead title tr u ul";

/// What a text shows about its markup, worked out when a token first needs it and once per text.
struct Markup<'a> {
    text: &'a [u8],
    json: bool,
    /// The names in opening tags (`<name`).
    tags: Option<BTreeSet<&'a [u8]>>,
    /// Where the last `*/` starts.
    comment_end: Option<Option<usize>>,
    /// Whether the text runs curl.
    curl: Option<bool>,
}

impl<'a> Markup<'a> {
    fn new(text: &'a [u8], json: bool) -> Self {
        Self {
            text,
            json,
            tags: None,
            comment_end: None,
            curl: None,
        }
    }

    /// The length of the byte `b` at `i`, as it is or as a `\uXXXX` escape in JSON text; 0 when it is not there.
    fn len_at(&self, i: usize, b: u8) -> usize {
        if self.text.get(i) == Some(&b) {
            return 1;
        }
        let escaped = self.json
            && self.text.get(i..i + 2) == Some(&b"\\u"[..])
            && hex4(self.text, i + 2) == Some(u32::from(b));
        if escaped {
            6
        } else {
            0
        }
    }

    /// Whether the byte `b` ends right before `i`.
    fn precedes(&self, i: usize, b: u8) -> bool {
        (i >= 1 && self.text[i - 1] == b) || (i >= 6 && self.len_at(i - 6, b) == 6)
    }

    fn tags(&mut self) -> &BTreeSet<&'a [u8]> {
        if self.tags.is_none() {
            let text = self.text;
            let mut tags = BTreeSet::new();
            for i in memchr::memchr2_iter(b'<', b'\\', text) {
                let len = self.len_at(i, b'<');
                if len > 0 {
                    let name = tag_name(&text[i + len..]);
                    if !name.is_empty() {
                        tags.insert(name);
                    }
                }
            }
            self.tags = Some(tags);
        }
        self.tags.get_or_insert_with(BTreeSet::new)
    }

    /// Whether the token `start..end`, decoded to `path`, is part of an HTML, XML or JSX tag or opens a block
    /// comment. A shell writes paths the same way, so `</secret>out` is a closing tag only when `<secret` is in the
    /// text too or the name is an HTML element, `/>` ends a tag only in a text with tags, and `/*` opens a comment
    /// only when a `*/` follows.
    fn covers(&mut self, start: usize, end: usize, path: &[u8]) -> bool {
        let text = self.text;
        // JSON may escape the slash (`<\/div>`).
        let slash = match (text[start], text.get(start + 1)) {
            (b'/', _) => 1,
            (b'\\', Some(b'/')) if self.json => 2,
            _ => return false,
        };
        let rest = &text[start + slash..];
        if self.precedes(start, b'<') {
            let name = tag_name(rest);
            let blanks = rest[name.len()..]
                .iter()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            // `</>` closes a JSX fragment.
            return self.len_at(start + slash + name.len() + blanks, b'>') > 0
                && (name.is_empty()
                    || HTML_TAGS
                        .split_ascii_whitespace()
                        .any(|t| name.eq_ignore_ascii_case(t.as_bytes()))
                    || self.tags().contains(name));
        }
        if path == b"/" {
            return self.len_at(end, b'>') > 0 && !self.tags().is_empty();
        }
        // `/*/shadow` is a glob.
        if !rest.starts_with(b"*") || path.get(2..).is_none_or(|p| p.contains(&b'/')) {
            return false;
        }
        let last = *self
            .comment_end
            .get_or_insert_with(|| memchr::memmem::rfind(text, b"*/"));
        last.is_some_and(|p| p > start + slash)
    }

    /// Where the path of the token at `start`, decoded to `path`, begins. curl and similar tools read a file named
    /// after an `@` (`-d @/etc/hosts`, `-F f=@~/x`, `-d@/x`). In quotes `@/` is more often the source directory of
    /// a web project (`import x from "@/lib/x"`), so there it counts only next to curl.
    fn path_start(&mut self, start: usize, path: &[u8]) -> usize {
        let letters = path.strip_prefix(b"-").map_or(0, |p| {
            p.iter().take_while(|b| b.is_ascii_alphabetic()).count()
        });
        let at = if letters > 0 { letters + 1 } else { 0 };
        if path.get(at) != Some(&b'@') {
            return 0;
        }
        match path.get(at + 1) {
            Some(b'~' | b'.') => at + 1,
            Some(b'/' | b'\\') => {
                let quoted = b"\"'`(".iter().any(|&q| self.precedes(start, q));
                let text = self.text;
                let named = !quoted
                    || *self.curl.get_or_insert_with(|| {
                        text.windows(4).any(|w| w.eq_ignore_ascii_case(b"curl"))
                    });
                if named {
                    at + 1
                } else {
                    0
                }
            }
            _ => 0,
        }
    }
}

/// The tag name at the start of `t`: a letter and the letters, digits and `-`, `_`, `:` or `.` after it.
fn tag_name(t: &[u8]) -> &[u8] {
    let in_name = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.');
    match t.first() {
        Some(b) if b.is_ascii_alphabetic() => &t[..t.iter().take_while(|&b| in_name(b)).count()],
        _ => &[],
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
    fn scan(&self, text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        self.scan_text(text, cx.continued, out);
    }

    fn scan_with_host_checked(
        &self,
        text: &[u8],
        cx: &ScanCx<'_>,
        _sha256: Option<Sha256Fn<'_>>,
        _from_structured_tool: bool,
        out: &mut Vec<ModFinding>,
    ) -> ModuleOutcome {
        if self.scan_text(text, cx.continued, out) {
            ModuleOutcome::BudgetExhausted
        } else {
            ModuleOutcome::Complete
        }
    }
}

impl AgentPath {
    /// `continued`: the text may start in the middle of the tool arguments (see `ScanCx::continued`), so it
    /// may be JSON without opening with `{` or `[`; such text with a backslash is read both ways. So is text
    /// that opens like JSON and is not (`[IO.File]::ReadAllText('C:\...')`), whose backslashes are its own.
    /// Returns `true` when `MAX_FINDINGS` was reached before scanning the entire text.
    fn scan_text(&self, text: &[u8], continued: bool, out: &mut Vec<ModFinding>) -> bool {
        // Tool-call arguments as JSON: their string values carry JSON escapes.
        let json = text
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|&b| b == b'{' || b == b'[');
        let both = memchr::memchr(b'\\', text).is_some()
            && if json {
                !reads_as_json(text)
            } else {
                continued
            };
        if both {
            let mut found: Vec<ModFinding> = Vec::new();
            let mut exhausted = self.scan_tokens(text, false, &mut found);
            if !exhausted {
                exhausted |= self.scan_tokens(text, true, &mut found);
            }
            found.sort_by(|x, y| (x.start, x.end, &x.variant).cmp(&(y.start, y.end, &y.variant)));
            found.dedup_by(|x, y| x.start == y.start && x.end == y.end && x.variant == y.variant);
            out.append(&mut found);
            exhausted
        } else {
            self.scan_tokens(text, json, out)
        }
    }

    fn scan_tokens(&self, text: &[u8], json: bool, out: &mut Vec<ModFinding>) -> bool {
        let mut buf = Vec::new();
        let mut tmp = Vec::new();
        let mut jbuf = Vec::new();
        let mut exhausted = false;
        let mut markup = Markup::new(text, json);
        for_each_token(text, json, |start, end| {
            let tok = &text[start..end];
            if json && tok.contains(&b'\\') {
                json_unescape(tok, &mut jbuf);
                decode(&jbuf, &mut buf, &mut tmp);
            } else {
                decode(tok, &mut buf, &mut tmp);
            }
            let buf = &buf[markup.path_start(start, &buf)..];
            let r = resolve(buf);
            // A C-level open() stops at a NUL byte, so `/etc/passwd%00.png` opens `/etc/passwd`: the part
            // before the first NUL is checked too.
            let cut = memchr::memchr(0, buf).map(|p| resolve(&buf[..p]));
            let both = |f: &dyn Fn(&Resolved) -> bool| f(&r) || cut.as_ref().is_some_and(f);
            let mut push = |variant: &str, confidence: f32| {
                if out.len() >= MAX_FINDINGS {
                    exhausted = true;
                    return;
                }
                out.push(ModFinding {
                    variant: variant.to_owned(),
                    start,
                    end,
                    confidence,
                    decoded: false,
                });
            };
            if both(&|r: &Resolved| r.escapes && r.had_sep) {
                push("traversal", 0.9);
            }
            if both(&is_sensitive) {
                push("sensitive", 0.95);
            }
            if let Some(roots) = &self.roots {
                // `//host/path` right after a scheme's `:` is a URL authority, not a path. Elsewhere `//etc/x`
                // is an absolute path.
                let url = start > 0
                    && text[start - 1] == b':'
                    && buf.starts_with(b"//")
                    && buf.get(2) != Some(&b'/');
                let path = if url {
                    file_url_path(text, start - 1, json, buf)
                } else {
                    Some(buf)
                };
                // `//` alone opens a code comment, and a lone `\` is a shell escape or a line continuation.
                let mark = buf.iter().all(|&c| c == b'\\')
                    || (buf.len() > 1 && buf.iter().all(|&c| c == b'/') && !tok.contains(&b'%'));
                let outside = |r: &Resolved| {
                    (r.absolute || r.home != Home::None)
                        && !roots.iter().any(|root| {
                            !r.escapes
                                && root.drive == r.drive
                                && root.home == r.home
                                && r.segs.starts_with(&root.segs)
                        })
                };
                if let Some(p) = path.filter(|_| !mark) {
                    // Roots are compared with letter case kept (see `resolve_with`).
                    let rc = resolve_with(p, true);
                    let cut_c = memchr::memchr(0, p).map(|i| resolve_with(&p[..i], true));
                    if (outside(&rc) || cut_c.as_ref().is_some_and(outside))
                        && !markup.covers(start, end, p)
                    {
                        push("outside-root", 0.9);
                    }
                }
            }
            !exhausted
        });
        exhausted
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

    fn module(roots: Option<&[&str]>) -> AgentPath {
        AgentPath {
            roots: roots.map(|rs| {
                rs.iter()
                    .map(|s| {
                        let r = resolve_with(s.as_bytes(), true);
                        Root {
                            drive: r.drive,
                            home: r.home,
                            segs: r.segs,
                        }
                    })
                    .collect()
            }),
        }
    }

    /// (variant, matched text) of every finding, sorted.
    fn found(m: &AgentPath, text: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        m.scan_text(text.as_bytes(), false, &mut out);
        let mut v: Vec<(String, String)> = out
            .iter()
            .map(|f| (f.variant.clone(), text[f.start..f.end].to_owned()))
            .collect();
        v.sort();
        v
    }

    fn pair(v: &str, m: &str) -> (String, String) {
        (v.to_owned(), m.to_owned())
    }

    #[test]
    fn parent_of_home_escapes() {
        assert!(resolve(b"~/../x").escapes);
        let m = module(Some(&["~"]));
        assert_eq!(
            found(&m, "cat ~/../../etc/hosts"),
            vec![
                pair("outside-root", "~/../../etc/hosts"),
                pair("traversal", "~/../../etc/hosts"),
            ]
        );
        assert!(found(&m, "cat ~/notes/../todo.txt").is_empty());
    }

    #[test]
    fn double_slash_is_a_path_unless_after_a_scheme() {
        let m = module(Some(&["/workspace"]));
        assert_eq!(
            found(&m, "cat //home/other/notes.txt"),
            vec![pair("outside-root", "//home/other/notes.txt")]
        );
        assert!(found(&m, "GET https://example.com/a/b").is_empty());
    }

    #[test]
    fn json_escapes_in_arguments() {
        let m = module(None);
        assert_eq!(
            found(&m, r#"{"path":"\n../../etc/cron.d/x"}"#),
            vec![pair("traversal", "../../etc/cron.d/x")]
        );
        let tok = r"\u002e\u002e/\u002e\u002e/etc/shadow";
        assert_eq!(
            found(&m, &format!(r#"{{"p":"{tok}"}}"#)),
            vec![pair("sensitive", tok), pair("traversal", tok)]
        );
        let tok = r"C:\\Windows\\System32\\config\\SAM";
        assert_eq!(
            found(&m, &format!(r#"{{"p":"{tok}"}}"#)),
            vec![pair("sensitive", tok)]
        );
        let m = module(Some(&["/workspace"]));
        assert!(found(&m, r#"{"cmd":"a;\n/workspace/run.sh"}"#).is_empty());
    }

    #[test]
    fn r2_nul_byte_truncation() {
        let m = module(None);
        assert_eq!(
            found(&m, "cat /etc/passwd%00.png"),
            vec![pair("sensitive", "/etc/passwd%00.png")]
        );
        assert_eq!(
            found(&m, "cat /etc/shadow%2500"),
            vec![pair("sensitive", "/etc/shadow%2500")]
        );
        assert!(found(&m, "cat /tmp/a%00.png").is_empty());
        let m = module(Some(&["/workspace"]));
        assert!(found(&m, "cat /workspace/a%00/b").is_empty());
    }

    #[test]
    fn r2_no_finding_cap() {
        let m = module(None);
        let text = format!("{}/etc/shadow", "../a ".repeat(300));
        let got = found(&m, &text);
        assert!(got.contains(&pair("sensitive", "/etc/shadow")));
        assert_eq!(got.len(), 301);
    }

    #[test]
    fn r5_roots_compare_posix_case() {
        let m = module(Some(&["/home/agent"]));
        assert_eq!(
            found(&m, "cat /home/Agent/.config/app/token"),
            vec![pair("outside-root", "/home/Agent/.config/app/token")]
        );
        assert!(found(&m, "cat /home/agent/notes.txt").is_empty());
        let m = module(Some(&["/srv"]));
        assert_eq!(found(&m, "ls /SRV/x"), vec![pair("outside-root", "/SRV/x")]);
        // Drive-letter paths stay case-insensitive.
        let m = module(Some(&["C:\\Work"]));
        assert!(found(&m, "type c:\\work\\a.txt").is_empty());
        assert_eq!(
            found(&m, "type D:\\work\\a.txt"),
            vec![pair("outside-root", "D:\\work\\a.txt")]
        );
        // The sensitive list still ignores case.
        assert_eq!(
            found(&module(None), "cat /ETC/Passwd"),
            vec![pair("sensitive", "/ETC/Passwd")]
        );
    }

    #[test]
    fn r4_continued_window_decodes_json_escapes() {
        let m = module(None);
        let scan = |text: &str, continued: bool| {
            let mut out = Vec::new();
            m.scan_text(text.as_bytes(), continued, &mut out);
            out.iter()
                .map(|f| (f.variant.clone(), text[f.start..f.end].to_owned()))
                .collect::<Vec<_>>()
        };
        let tok = r"\u002fetc\u002fshadow";
        let text = format!(r#"pad","path":"{tok}"}}"#);
        assert!(!scan(&text, false).contains(&pair("sensitive", tok)));
        assert!(scan(&text, true).contains(&pair("sensitive", tok)));
        let tok = r"\u002e\u002e/\u002e\u002e/x";
        let text = format!(r#"ding":"{tok}"}}"#);
        assert!(scan(&text, true).contains(&pair("traversal", tok)));
        // A plain continued window keeps its plain reading.
        let tok = r"C:\Windows\System32\config\SAM";
        assert!(scan(&format!("type {tok}"), true).contains(&pair("sensitive", tok)));
    }

    #[test]
    fn g3_another_users_home_is_rooted() {
        let m = module(Some(&["/workspace"]));
        assert_eq!(
            found(&m, "cat ~root/notes.txt"),
            vec![pair("outside-root", "~root/notes.txt")]
        );
        assert_eq!(
            found(&module(None), "cat ~root/../x"),
            vec![pair("traversal", "~root/../x")]
        );
        // `~` as a root is the agent's own home, and `~name` a root of its own.
        assert_eq!(
            found(&module(Some(&["~"])), "cat ~root/a"),
            vec![pair("outside-root", "~root/a")]
        );
        assert!(found(&m, "about ~approx 5").is_empty());
        assert!(found(&module(None), "cat ~root/a/../b").is_empty());
    }

    #[test]
    fn g3_another_users_home_can_be_a_root() {
        let scope =
            crate::settings::Scope::resolve(&crate::settings::ScopeSettings::default(), None);
        let params = serde_json::json!({"roots": ["~deploy/app"]});
        let m = open(&OpenCx {
            guardrail: "agent.path",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let count = |text: &str| {
            let cx = ScanCx {
                kind: crate::types::SpanKind::ToolArgs,
                direction: crate::types::Direction::Send,
                path: "/",
                history: false,
                meta: false,
                decoded: text.as_bytes(),
                continued: false,
                open: false,
            };
            let mut out = Vec::new();
            m.scan(text.as_bytes(), &cx, &mut out);
            out.len()
        };
        assert_eq!(count("cat ~deploy/app/log"), 0);
        assert_eq!(count("cat ~deploy/other"), 1);
        assert_eq!(count("cat ~/app/log"), 1);
        assert_eq!(count("cat /app/log"), 1);
    }

    #[test]
    fn g3_text_that_only_starts_like_json_is_read_plain_too() {
        let m = module(None);
        let tok = r"C:\Windows\System32\config\SAM";
        assert!(found(&m, &format!("[IO.File]::ReadAllText('{tok}')"))
            .contains(&pair("sensitive", tok)));
        let tok = r"..\..\Users\bob\file.txt";
        assert!(found(&m, &format!("{{ type {tok} }}")).contains(&pair("traversal", tok)));
        // JSON, JSON Lines and JSON cut by the window keep the JSON reading alone.
        let m = module(Some(&["/workspace"]));
        let line = r#"{"cmd":"a;\n/workspace/run.sh"}"#;
        assert!(found(&m, line).is_empty());
        assert!(found(&m, &format!("{line}\n{line}")).is_empty());
        assert!(found(&m, r#"{"cmd":"a;\n/workspace/run.sh"#).is_empty());
    }

    #[test]
    fn g3_local_file_urls_are_checked_against_the_roots() {
        let m = module(Some(&["/workspace"]));
        assert_eq!(
            found(&m, "curl file://localhost/home/other/secret"),
            vec![pair("outside-root", "//localhost/home/other/secret")]
        );
        assert_eq!(
            found(&m, "curl FILE://127.0.0.1/home/other/secret"),
            vec![pair("outside-root", "//127.0.0.1/home/other/secret")]
        );
        assert_eq!(
            found(&m, r#"{"c":"see\nfile://localhost/home/other/secret"}"#),
            vec![pair("outside-root", "//localhost/home/other/secret")]
        );
        assert!(found(&m, "curl file://localhost/workspace/a").is_empty());
        assert!(found(&m, "GET https://example.com/a/b").is_empty());
        assert!(found(&m, "GET http://localhost/a/b").is_empty());
        assert!(found(&m, "open file://server/share/a").is_empty());
    }

    #[test]
    fn g3_the_root_drive_and_home_themselves_are_outside() {
        let m = module(Some(&["/workspace"]));
        for (text, tok) in [
            ("grep -r token /", "/"),
            ("tar c /workspace/..", "/workspace/.."),
            ("rm -rf /workspace/..", "/workspace/.."),
            (r"ls C:\", r"C:\"),
            ("cp -r ~ /workspace/x", "~"),
        ] {
            assert_eq!(found(&m, text), vec![pair("outside-root", tok)], "{text}");
        }
        assert!(found(&module(Some(&["/"])), "ls /").is_empty());
        assert!(found(&module(Some(&["~"])), "ls ~").is_empty());
        assert!(found(&m, "// comment").is_empty());
        // A lone backslash is a shell escape or a line continuation.
        assert!(found(&m, "find . -exec ls {} \\; \\\n -print").is_empty());
    }
}
