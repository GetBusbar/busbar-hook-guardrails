// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.code`: source code in text.
//!
//! * `fenced`: markdown code fences. The finding is the whole block, from the opening fence to the end of the
//!   closing fence (or to the last non-blank line when the text ends inside the block).
//! * `inline-heuristic`: a deterministic per-line score (keywords, bracket and semicolon density, operators,
//!   calls, assignments, indentation). A run of consecutive code-like lines is reported as one span.
//!
//! Params: none, or `{"min_code_lines": N}` with N in 3..=100 to raise the inline minimum.

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_code";

const DEFAULT_MIN_STRONG: usize = 3;
const MAX_MIN_STRONG: u64 = 100;
/// A line scoring at least this is clearly code-like.
const STRONG: i32 = 3;
/// A line scoring this much may continue a run but never starts or ends one.
const WEAK: i32 = 2;
/// Most weak lines in a row inside a run.
const MAX_WEAK_RUN: usize = 2;
/// Fence languages that are not code.
const PLAIN_LANGS: &[&str] = &["text", "txt", "plaintext", "plain"];

/// Python block openers that end in `:`. Each must also be in `KEYWORDS` (checked by a test).
const PY_BLOCK: &[&[u8]] = &[
    b"def", b"class", b"elif", b"else", b"try", b"except", b"finally",
];
const KEYWORDS: &[&[u8]] = &[
    b"function",
    b"fn",
    b"func",
    b"struct",
    b"enum",
    b"impl",
    b"interface",
    b"const",
    b"let",
    b"var",
    b"import",
    b"package",
    b"using",
    b"namespace",
    b"public",
    b"private",
    b"protected",
    b"static",
    b"return",
    b"if",
    b"for",
    b"while",
    b"switch",
    b"catch",
    b"throw",
    b"pub",
    b"use",
    b"mod",
    b"async",
    b"with",
    b"match",
    b"do",
    b"from",
    b"def",
    b"class",
    b"else",
    b"try",
    b"elif",
    b"except",
    b"finally",
];
const OPERATORS: &[&[u8; 2]] = &[
    b"==", b"!=", b"&&", b"||", b"->", b"=>", b"::", b"+=", b"-=", b"<=", b">=",
];

struct Code {
    min_strong: usize,
}

/// Open the module. `params` is `null` or `{"min_code_lines": N}`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    let mut min_strong = DEFAULT_MIN_STRONG;
    match cx.params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                if k == "min_code_lines" {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| format!("{g}: params.min_code_lines must be an integer"))?;
                    if !(DEFAULT_MIN_STRONG as u64..=MAX_MIN_STRONG).contains(&n) {
                        return Err(format!(
                            "{g}: params.min_code_lines must be between {DEFAULT_MIN_STRONG} and {MAX_MIN_STRONG}"
                        ));
                    }
                    min_strong = n as usize;
                } else {
                    return Err(format!("{g}: unknown param `{k}`"));
                }
            }
        }
        _ => return Err(format!("{g}: params must be an object")),
    }
    Ok(Box::new(Code { min_strong }))
}

/// Start and end (exclusive) of the non-whitespace part of a line.
fn trim_bounds(line: &[u8]) -> Option<(usize, usize)> {
    let a = line.iter().position(|c| !c.is_ascii_whitespace())?;
    let b = line.iter().rposition(|c| !c.is_ascii_whitespace())? + 1;
    Some((a, b))
}

struct Open {
    ch: u8,
    len: usize,
    /// Offset of the fence characters within the line.
    indent: usize,
    skip: bool,
}

/// An opening fence: up to three spaces, then three or more backticks or tildes. A backtick fence's info
/// string may not contain a backtick.
fn open_fence(line: &[u8]) -> Option<Open> {
    let indent = line.iter().take_while(|&&c| c == b' ').count();
    if indent > 3 {
        return None;
    }
    let ch = *line.get(indent)?;
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let len = line[indent..].iter().take_while(|&&c| c == ch).count();
    if len < 3 {
        return None;
    }
    let rest = &line[indent + len..];
    if ch == b'`' && rest.contains(&b'`') {
        return None;
    }
    let info = String::from_utf8_lossy(rest).trim().to_ascii_lowercase();
    let lang = info.split_whitespace().next().unwrap_or("");
    let skip = PLAIN_LANGS.contains(&lang);
    Some(Open {
        ch,
        len,
        indent,
        skip,
    })
}

/// The end offset (within the line) of a closing fence, if the line is one.
fn close_fence(line: &[u8], ch: u8, min_len: usize) -> Option<usize> {
    let indent = line.iter().take_while(|&&c| c == b' ').count();
    if indent > 3 {
        return None;
    }
    let len = line[indent..].iter().take_while(|&&c| c == ch).count();
    if len < min_len {
        return None;
    }
    let rest = &line[indent + len..];
    if rest.iter().all(|c| c.is_ascii_whitespace()) {
        Some(indent + len)
    } else {
        None
    }
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Keyword points for the first word of the line.
fn keyword_score(t: &[u8], last: u8) -> i32 {
    let w_end = t
        .iter()
        .position(|&c| !(c.is_ascii_alphabetic() || c == b'_'))
        .unwrap_or(t.len());
    if w_end == 0 {
        return 0;
    }
    let w = &t[..w_end];
    if !matches!(
        t.get(w_end).copied(),
        None | Some(b' ' | b'(' | b':' | b'{')
    ) {
        return 0;
    }
    if w == b"from" && t.windows(8).any(|x| x == b" import ") {
        return 2;
    }
    if w == b"import" {
        let mut it = t.split(|&c| c == b' ').filter(|x| !x.is_empty());
        let _ = it.next();
        if let (Some(m), None) = (it.next(), it.next()) {
            if m.iter().all(|&c| is_word_byte(c) || c == b'.' || c == b',') {
                return 2;
            }
        }
    }
    if !KEYWORDS.contains(&w) {
        return 0;
    }
    if t.iter().any(|c| b"(){}=;[]<>".contains(c)) {
        return 2;
    }
    if last == b':' && PY_BLOCK.contains(&w) {
        return 2;
    }
    0
}

/// `ident = value` (also `:=`, `+=`, `-=`), the identifier may carry dots and index brackets.
fn is_assignment(t: &[u8]) -> bool {
    if !(t[0].is_ascii_alphabetic() || t[0] == b'_') {
        return false;
    }
    let mut i = 0;
    while i < t.len() && (is_word_byte(t[i]) || matches!(t[i], b'.' | b'[' | b']')) {
        i += 1;
    }
    while i < t.len() && t[i] == b' ' {
        i += 1;
    }
    if i < t.len() && matches!(t[i], b':' | b'+' | b'-') {
        i += 1;
    }
    if i < t.len() && t[i] == b'=' {
        return t.get(i + 1) != Some(&b'=');
    }
    false
}

/// How code-like one line is. At least `STRONG` is clearly code; `WEAK` can sit inside a run.
fn score(line: &[u8]) -> i32 {
    let Some((a, b)) = trim_bounds(line) else {
        return 0;
    };
    let t = &line[a..b];
    let last = t[t.len() - 1];
    if t.iter().all(|c| b"{}()[];,".contains(c)) {
        return if t.iter().any(|&c| c == b'{' || c == b'}') {
            3
        } else {
            2
        };
    }
    if t.starts_with(b"#include")
        || t.starts_with(b"#define")
        || t.starts_with(b"#pragma")
        || t.starts_with(b"#!/")
    {
        return 4;
    }
    let indent: usize = line[..a]
        .iter()
        .map(|&c| if c == b'\t' { 4 } else { 1 })
        .sum();
    let comment = t.starts_with(b"//") || t.starts_with(b"/*") || t.starts_with(b"*/");
    let mut s = 0i32;
    if comment {
        s += 2;
    }
    if matches!(last, b';' | b'{' | b'}') {
        s += 2;
    }
    s += keyword_score(t, last);

    let nonspace = t.iter().filter(|c| !c.is_ascii_whitespace()).count().max(1);
    let sym = t
        .iter()
        .filter(|c| b"{}()[];=<>+*&|!^~%".contains(c))
        .count();
    let pct = sym * 100 / nonspace;
    if pct >= 22 {
        s += 2;
    } else if pct >= 12 {
        s += 1;
    }
    if t.windows(2).any(|w| OPERATORS.iter().any(|o| &o[..] == w)) {
        s += 1;
    }
    if (2..t.len()).any(|i| t[i] == b'(' && is_word_byte(t[i - 1]) && is_word_byte(t[i - 2])) {
        s += 1;
    }
    if is_assignment(t) {
        s += 2;
    }
    if s >= 1 && indent >= 2 {
        s += 1;
    }
    if !comment {
        let words = t.split(|&c| c == b' ').filter(|x| !x.is_empty()).count();
        if matches!(last, b'.' | b'?' | b'!') && words >= 5 {
            s -= 3;
        }
        if words >= 14 && !t.iter().any(|c| b"{};".contains(c)) {
            s -= 1;
        }
    }
    s
}

/// The run of code-like lines being built.
#[derive(Default)]
struct Run {
    active: bool,
    start: usize,
    end: usize,
    strong: usize,
    weak: usize,
    blanks: usize,
}

impl Run {
    fn flush(&mut self, min_strong: usize, out: &mut Vec<ModFinding>) {
        if self.active && self.strong >= min_strong {
            let conf = (0.6 + 0.07 * self.strong as f32).min(0.97);
            out.push(ModFinding {
                variant: "inline-heuristic".to_owned(),
                start: self.start,
                end: self.end,
                confidence: conf,
                decoded: false,
            });
        }
        *self = Run::default();
    }
}

/// A fenced block being read.
struct Fence {
    ch: u8,
    len: usize,
    start: usize,
    skip: bool,
    /// End of the last non-blank content line, if any.
    content_end: Option<usize>,
}

fn push_fenced(f: &Fence, end: usize, out: &mut Vec<ModFinding>) {
    if f.skip || f.content_end.is_none() {
        return;
    }
    out.push(ModFinding {
        variant: "fenced".to_owned(),
        start: f.start,
        end,
        confidence: 1.0,
        decoded: false,
    });
}

impl ModuleInstance for Code {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let mut pos = 0usize;
        let mut fence: Option<Fence> = None;
        let mut run = Run::default();
        while pos < text.len() {
            let nl = memchr::memchr(b'\n', &text[pos..])
                .map(|i| pos + i)
                .unwrap_or(text.len());
            let mut e = nl;
            if e > pos && text[e - 1] == b'\r' {
                e -= 1;
            }
            let s = pos;
            pos = nl + 1;
            let line = &text[s..e];

            if let Some(f) = fence.as_mut() {
                if let Some(close_end) = close_fence(line, f.ch, f.len) {
                    push_fenced(f, s + close_end, out);
                    fence = None;
                } else if let Some((_, b)) = trim_bounds(line) {
                    f.content_end = Some(s + b);
                }
                continue;
            }
            if let Some(o) = open_fence(line) {
                run.flush(self.min_strong, out);
                fence = Some(Fence {
                    ch: o.ch,
                    len: o.len,
                    start: s + o.indent,
                    skip: o.skip,
                    content_end: None,
                });
                continue;
            }

            let Some((a, b)) = trim_bounds(line) else {
                if run.active {
                    run.blanks += 1;
                    if run.blanks >= 2 {
                        run.flush(self.min_strong, out);
                    }
                }
                continue;
            };
            let sc = score(line);
            if sc >= STRONG {
                if !run.active {
                    run.active = true;
                    run.start = s + a;
                }
                run.end = s + b;
                run.strong += 1;
                run.weak = 0;
                run.blanks = 0;
            } else if sc >= WEAK && run.active {
                run.weak += 1;
                run.blanks = 0;
                if run.weak > MAX_WEAK_RUN {
                    run.flush(self.min_strong, out);
                }
            } else {
                run.flush(self.min_strong, out);
            }
        }
        if let Some(f) = fence.as_ref() {
            if let Some(end) = f.content_end {
                push_fenced(f, end, out);
            }
        }
        run.flush(self.min_strong, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn py_block_words_are_keywords() {
        for w in PY_BLOCK {
            assert!(
                KEYWORDS.contains(w),
                "{} is in PY_BLOCK but not KEYWORDS",
                String::from_utf8_lossy(w)
            );
        }
    }
}
