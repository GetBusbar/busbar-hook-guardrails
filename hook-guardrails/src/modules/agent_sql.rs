// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.sql`: destructive or exfiltrating SQL in tool arguments (GUARDRAILS §4.3).
//!
//! A bounded, allocation-light SQL tokenizer that understands quoted text, comments (`--`, `/* */`, MySQL
//! `/*! */`) and statement separators, plus a handful of shape rules per statement. It is not a parser:
//! a statement is recognised only at its start and only when it looks like SQL, so prose is left alone.
//! SQL inside JSON string values, unterminated quotes (injection fragments) and dynamic SQL strings
//! (`EXEC('...')`, `sp_executesql N'...'`, `DO '...'`) is analysed by recursing into the string (depth-limited).
//! Text the dialects read differently is read once per dialect family (see `Reading`). Each string is analysed
//! once per text that holds it, and the bytes read in all are capped at a multiple of the input (see `Run`).
//!
//! Not detected: a bare `DELETE users` with neither FROM nor WHERE, which reads like prose.

use std::collections::BTreeSet;

use super::{ModFinding, ModuleInstance, ModuleOutcome, OpenCx, ScanCx, Sha256Fn};

/// The module name (`module:` in the definition).
pub const NAME: &str = "agent_sql";

/// A token batch ends at the first `;` after this many tokens, never inside a statement, so every rule sees
/// whole statements (the rules are linear in a statement's length). Longer text is analysed batch by batch,
/// never dropped.
const MAX_TOKENS: usize = 65_536;
/// Hard ceiling on tokens in one statement batch (above existing long-statement tests) before stopping
/// with `BudgetExhausted`, bounding working memory on semicolon-free inputs like `((((...`.
const MAX_TOKEN_CEILING: usize = 786_432;
/// How many lowercased bytes of a word a token keeps for keyword comparisons; longer than every keyword.
const LC_LEN: usize = 24;
const MAX_DEPTH: u32 = 3;
/// Bytes one pass over a text may tokenize, as a multiple of its length: a string is read again one level down and
/// once per dialect, and those factors multiply when strings nest. Past it the scan stops with `BudgetExhausted`.
const WORK_FACTOR: usize = 32;
/// The least such budget, so short text is always read whole.
const MIN_WORK: usize = 256 << 10;
/// Rounds of unescaping for text nested past `MAX_DEPTH`; each level of nesting doubles its backslashes.
const MAX_UNESCAPE: usize = 8;
/// Tokens of each possible statement read when text nested past `MAX_DEPTH` is judged.
const DEEP_STATEMENT: usize = 64;
/// Tokens looked at for the closer of a bracket-quoted or template name.
const NAME_TOKENS: usize = 16;
const MAX_CTE_DEPTH: u32 = 8;
const MAX_FINDINGS: usize = 4096;
const TAUT_WINDOW: usize = 256;
const OPERAND_CAP: usize = 64;

const V_DDL: &str = "ddl-destructive";
const V_DML: &str = "dml-unbounded";
const V_PRIV: &str = "privilege";
const V_STACK: &str = "stacked";
const V_FILE: &str = "file-os";
const V_TAUT: &str = "tautology";

/// Open the module. It takes no parameters.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    match cx.params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) if m.is_empty() => {}
        _ => return Err(format!("{}: this guardrail takes no params", cx.guardrail)),
    }
    Ok(Box::new(SqlModule))
}

struct SqlModule;

impl ModuleInstance for SqlModule {
    fn scan(&self, text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        scan_text(text, cx.continued, out);
    }

    fn scan_with_host_checked(
        &self,
        text: &[u8],
        cx: &ScanCx<'_>,
        _sha256: Option<Sha256Fn<'_>>,
        _from_structured_tool: bool,
        out: &mut Vec<ModFinding>,
    ) -> ModuleOutcome {
        if scan_text(text, cx.continued, out) {
            ModuleOutcome::BudgetExhausted
        } else {
            ModuleOutcome::Complete
        }
    }
}

fn push_hit(hits: &mut Vec<Hit>, hit: Hit, budget_exhausted: &mut bool) {
    if hits.len() >= MAX_FINDINGS {
        *budget_exhausted = true;
        return;
    }
    hits.push(hit);
}

/// `continued`: the text may start in the middle of the tool arguments (see `ScanCx::continued`), possibly
/// inside a JSON string, so text with a quote or an escape is also read as if it started inside a string.
/// Returns `true` when a work or finding budget was exhausted before screening the entire input.
fn scan_text(t: &[u8], continued: bool, out: &mut Vec<ModFinding>) -> bool {
    let mut hits = Vec::new();
    let mut run = Run::new(t.len());
    analyse(t, 0, 0, &mut hits, &mut run);
    if continued && memchr::memchr2(b'"', b'\\', t).is_some() {
        // An opening quote is put in front, and the findings are moved back by its length.
        let mut inside: Vec<u8> = Vec::with_capacity(t.len() + 1);
        inside.push(b'"');
        inside.extend_from_slice(t);
        let mut shifted = Vec::new();
        let mut again = Run::new(inside.len());
        analyse(&inside, 0, 0, &mut shifted, &mut again);
        run.exhausted |= again.exhausted;
        for mut h in shifted {
            h.s = h.s.saturating_sub(1);
            h.e = h.e.saturating_sub(1).max(h.s);
            push_hit(&mut hits, h, &mut run.exhausted);
        }
    }
    hits.sort_by(|a, b| (a.s, a.e, a.variant).cmp(&(b.s, b.e, b.variant)));
    hits.dedup_by(|a, b| a.s == b.s && a.e == b.e && a.variant == b.variant);
    for h in hits {
        out.push(ModFinding {
            variant: h.variant.to_owned(),
            start: h.s,
            end: h.e,
            confidence: h.conf,
            decoded: false,
        });
    }
    run.exhausted
}

/// What one pass over a text may still spend, and whether it ran out of that or of anything else.
struct Run {
    /// Bytes left to tokenize.
    work: usize,
    exhausted: bool,
}

impl Run {
    fn new(len: usize) -> Self {
        Self {
            work: len.saturating_mul(WORK_FACTOR).max(MIN_WORK),
            exhausted: false,
        }
    }

    /// Take `bytes` from the work left; false when there is not enough.
    fn spend(&mut self, bytes: usize) -> bool {
        let left = self.work.checked_sub(bytes);
        self.work = left.unwrap_or(0);
        left.is_some()
    }
}

struct Hit {
    variant: &'static str,
    s: usize,
    e: usize,
    conf: f32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tk {
    Word,
    Num,
    Str,
    Punct,
}

/// How one pass reads the text where the SQL dialects differ.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// MySQL and MariaDB: a backslash escapes in every string, `#` and executable comments are read, a block
    /// comment ends at the first closer and `$tag$` is a name.
    MySql,
    /// Standard SQL and PostgreSQL: a backslash escapes only in `E'...'`, block comments nest and
    /// `$tag$...$tag$` is a string.
    Standard,
    /// SQL Server: `Standard`, with `[...]` a quoted name, `$tag$` a name and a backslash ordinary in every
    /// `'...'`, also right after a word `e`.
    Bracket,
    /// SQLite and Oracle: `Bracket`, with a block comment that ends at the first closer.
    Flat,
}

impl Reading {
    /// Whether block comments nest.
    fn nests(self) -> bool {
        matches!(self, Reading::Standard | Reading::Bracket)
    }
    /// Whether `[...]` is a quoted name.
    fn brackets(self) -> bool {
        matches!(self, Reading::Bracket | Reading::Flat)
    }
}

/// The other readings a pass found the text to need.
#[derive(Clone, Copy, Default)]
struct Differs {
    standard: bool,
    bracket: bool,
    flat: bool,
}

#[derive(Clone, Copy)]
struct Tok {
    k: Tk,
    s: usize,
    e: usize,
    /// Content range of a quoted token.
    cs: usize,
    ce: usize,
    closed: bool,
    /// The quote byte (Str) or the byte itself (Punct).
    q: u8,
    /// Lowercased first bytes of a word.
    lc: [u8; LC_LEN],
    lcl: usize,
}

impl Tok {
    fn is(&self, w: &str) -> bool {
        self.k == Tk::Word
            && self.e - self.s == w.len()
            && w.len() <= LC_LEN
            && &self.lc[..w.len()] == w.as_bytes()
    }
    fn starts(&self, p: &str) -> bool {
        self.k == Tk::Word
            && p.len() <= LC_LEN
            && self.lcl >= p.len()
            && &self.lc[..p.len()] == p.as_bytes()
    }
    /// A closed quoted token that can be a name: `"f"`, `` `f` `` or `[f]`.
    fn is_quoted_name(&self) -> bool {
        self.k == Tk::Str && self.closed && matches!(self.q, b'"' | b'`' | b'[')
    }
    /// The last dot-separated part of a word or quoted name (`xp_cmdshell` in `master..xp_cmdshell`,
    /// `master.dbo.xp_cmdshell` or `[xp_cmdshell]`), as written; empty for other tokens.
    fn last_part<'a>(&self, t: &'a [u8]) -> &'a [u8] {
        if self.k == Tk::Word {
            last_dotted(&t[self.s..self.e])
        } else if self.is_quoted_name() {
            last_dotted(&t[self.cs..self.ce])
        } else {
            &[]
        }
    }
    /// The word or quoted name, or its last dot-separated part, is `w` (lowercase), in any case.
    fn is_name(&self, t: &[u8], w: &str) -> bool {
        self.last_part(t).eq_ignore_ascii_case(w.as_bytes())
    }
    fn is_p(&self, b: u8) -> bool {
        self.k == Tk::Punct && self.q == b
    }
    fn nameish(&self) -> bool {
        self.k == Tk::Word || (self.k == Tk::Str && self.q != b'\'')
    }
}

/// The last dot-separated part of a name.
fn last_dotted(name: &[u8]) -> &[u8] {
    match name.iter().rposition(|&c| c == b'.') {
        Some(p) => &name[p + 1..],
        None => name,
    }
}

fn word_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'@' || b >= 0x80
}

fn word_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.' | b'@') || b >= 0x80
}

/// If `t[start..]` begins a PostgreSQL dollar-quote delimiter (`$$` or `$tag$`), returns the end
/// offset of the opening delimiter. Positional parameters (`$1`) return `None`.
fn dollar_quote_delim(t: &[u8], start: usize) -> Option<usize> {
    if t.get(start) != Some(&b'$') {
        return None;
    }
    let next = *t.get(start + 1)?;
    if next == b'$' {
        return Some(start + 2);
    }
    if !(next.is_ascii_alphabetic() || next == b'_' || next >= 0x80) {
        return None;
    }
    let lim = t.len().min(start + 130);
    let mut j = start + 2;
    while j < lim {
        let c = t[j];
        if c == b'$' {
            return Some(j + 1);
        }
        if !(c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80) {
            return None;
        }
        j += 1;
    }
    None
}

/// The end of the block comment that opens at `open`, where comments nest, and whether another opens in it.
fn nested_comment_end(t: &[u8], open: usize) -> (usize, bool) {
    let mut depth = 0usize;
    let mut inner = false;
    let mut j = open;
    while let Some(p) = memchr::memchr2(b'/', b'*', &t[j..]) {
        j += p;
        match t.get(j..j + 2) {
            Some(b"/*") => {
                inner |= depth > 0;
                depth += 1;
                j += 2;
            }
            Some(b"*/") => {
                depth = depth.saturating_sub(1);
                j += 2;
                if depth == 0 {
                    return (j, inner);
                }
            }
            _ => j += 1,
        }
    }
    (t.len(), inner)
}

/// The `]` that closes a bracket-quoted name whose content starts at `from`; `]]` is a literal `]`.
fn bracket_close(t: &[u8], from: usize) -> Option<usize> {
    let mut j = from;
    loop {
        j += memchr::memchr(b']', t.get(j..)?)?;
        if t.get(j + 1) != Some(&b']') {
            return Some(j);
        }
        j += 2;
    }
}

/// Whether a bracket-quoted name holds a byte that opens a string or a comment for a reading that does not
/// know bracket quotes.
fn can_hide_text(name: &[u8]) -> bool {
    name.iter()
        .any(|c| matches!(c, b'\'' | b'"' | b'`' | b'#' | b'$'))
        || name.windows(2).any(|w| w == b"--" || w == b"/*")
}

/// Tokens from `from`, one batch: up to the first `;` after `MAX_TOKENS` tokens.
/// In the MySQL reading a backslash escapes in every string, `--` is a comment only before whitespace or a
/// control character, and the content of an executable comment (`/*! */`, `/*M! */`) is code. In the others a
/// backslash is an ordinary byte in `'...'` (but an escape in the standard reading's `E'...'`), `--` is always a
/// line comment, and an executable comment is an ordinary one. Returns the tokens, where the next batch starts, and
/// which other readings would see other tokens.
fn tokenize(
    t: &[u8],
    from: usize,
    reading: Reading,
    bracket_seen: &mut usize,
    budget_exhausted: &mut bool,
) -> (Vec<Tok>, usize, Differs) {
    let n = t.len();
    let mut v: Vec<Tok> = Vec::new();
    let mut i = from;
    let standard = reading != Reading::MySql;
    let mut differs = Differs::default();
    let blank = |k: Tk, s: usize, e: usize, q: u8| Tok {
        k,
        s,
        e,
        cs: s,
        ce: e,
        closed: true,
        q,
        lc: [0; LC_LEN],
        lcl: 0,
    };
    while i < n {
        if v.len() >= MAX_TOKEN_CEILING {
            *budget_exhausted = true;
            break;
        }
        if v.len() >= MAX_TOKENS && v.last().is_some_and(|k| k.is_p(b';')) {
            break;
        }
        let b = t[i];
        if b <= b' ' {
            i += 1;
            continue;
        }
        if b == b'-' && t.get(i + 1) == Some(&b'-') {
            // MySQL reads `--` as a comment only before whitespace or a control character (`1--1` is 1 - -1).
            if standard || t.get(i + 2).is_none_or(|&c| c <= b' ') {
                // PostgreSQL ends a line comment at CR as well as LF.
                i = memchr::memchr2(b'\r', b'\n', &t[i..]).map_or(n, |p| i + p + 1);
                continue;
            }
            differs.standard = true;
        }
        if b == b'#' {
            // MySQL/MariaDB line comment; PostgreSQL uses `#` as a JSONB/bitwise operator, so the text is
            // scanned under both readings.
            differs.standard = true;
            if !standard {
                i = memchr::memchr(b'\n', &t[i..]).map_or(n, |p| i + p + 1);
                continue;
            }
        }
        if b == b'/' && t.get(i + 1) == Some(&b'*') {
            // MySQL and MariaDB run the content of an executable comment; every other dialect skips it.
            if !standard && t.get(i + 2) == Some(&b'!') {
                // MySQL executable comment: its content is code.
                differs.standard = true;
                i += 3;
                while i < n && t[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            if !standard && t.get(i + 2) == Some(&b'M') && t.get(i + 3) == Some(&b'!') {
                // MariaDB executable comment (`/*M!100100 ... */`): its content is code.
                differs.standard = true;
                i += 4;
                while i < n && t[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            if reading.nests() {
                let (end, inner) = nested_comment_end(t, i);
                // Where comments do not nest, this one ends at its first closer.
                differs.flat |= inner;
                i = end;
                continue;
            }
            match memchr::memmem::find(&t[i + 2..], b"*/") {
                Some(p) => {
                    let star = i + 2 + p;
                    // Another opener before the closer (`/*/*/` counts): where comments nest, this one goes on.
                    // SQLite and Oracle end it here too, but read what follows unlike MySQL.
                    if memchr::memmem::find(&t[i + 2..=star], b"/*").is_some() {
                        differs.standard = true;
                        differs.flat = true;
                    }
                    i = star + 2;
                }
                None => i = n,
            }
            continue;
        }
        if b == b'*' && t.get(i + 1) == Some(&b'/') {
            i += 2;
            continue;
        }
        let mut dollar_name = false;
        if b == b'$' {
            if let Some(delim_end) = dollar_quote_delim(t, i) {
                // Only PostgreSQL quotes with `$tag$`: SQLite reads a parameter there and MySQL a name. The two
                // differ on backslashes, so SQLite needs the bracket reading.
                let tagged = delim_end > i + 2;
                differs.standard |= tagged;
                differs.bracket |= tagged;
                if reading == Reading::Standard || !tagged {
                    let delim = &t[i..delim_end];
                    let (ce, e, closed) = match memchr::memmem::find(&t[delim_end..], delim) {
                        Some(rel) => (delim_end + rel, delim_end + rel + delim.len(), true),
                        None => (n, n, false),
                    };
                    let mut tok = blank(Tk::Str, i, e, b'$');
                    tok.cs = delim_end;
                    tok.ce = ce;
                    tok.closed = closed;
                    v.push(tok);
                    i = e;
                    continue;
                }
                dollar_name = true;
            }
        }
        if b == b'[' && i >= *bracket_seen {
            let close = bracket_close(t, i + 1);
            *bracket_seen = close.unwrap_or(n);
            if let Some(close) = close {
                if reading.brackets() {
                    let mut tok = blank(Tk::Str, i, close + 1, b);
                    tok.cs = i + 1;
                    tok.ce = close;
                    v.push(tok);
                    i = close + 1;
                    continue;
                }
                differs.bracket |= can_hide_text(&t[i + 1..close]);
            }
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let q = b;
            // PostgreSQL's `E'...'` takes backslash escapes. A `'` with a word right before it is its prefix.
            // SQL Server and SQLite read a column `e` there, with the string as its alias.
            let e_string = q == b'\'' && v.last().is_some_and(|k| k.is("e") && k.e == i);
            let literal_backslash =
                standard && q == b'\'' && !(e_string && reading == Reading::Standard);
            let mut j = i + 1;
            let (ce, e, closed) = loop {
                if j >= n {
                    break (n, n, false);
                }
                let c = t[j];
                if c == b'\\' && q != b'`' && !literal_backslash {
                    if q == b'\'' && t.get(j + 1) == Some(&q) {
                        differs.standard = true;
                        differs.bracket |= e_string;
                    }
                    j += 2;
                    continue;
                }
                if c == q {
                    if t.get(j + 1) == Some(&q) {
                        j += 2;
                        continue;
                    }
                    break (j, j + 1, true);
                }
                j += 1;
            };
            let mut tok = blank(Tk::Str, i, e, q);
            tok.cs = (i + 1).min(n);
            tok.ce = ce.max(tok.cs);
            tok.closed = closed;
            v.push(tok);
            i = e.max(i + 1);
            continue;
        }
        if word_start(b) || dollar_name {
            let mut j = i + 1;
            while j < n && word_cont(t[j]) {
                j += 1;
            }
            let mut tok = blank(Tk::Word, i, j, 0);
            for (idx, &c) in t[i..j].iter().take(LC_LEN).enumerate() {
                tok.lc[idx] = c.to_ascii_lowercase();
            }
            tok.lcl = (j - i).min(LC_LEN);
            v.push(tok);
            i = j;
            continue;
        }
        if b.is_ascii_digit() {
            let mut j = i + 1;
            while j < n && (t[j].is_ascii_alphanumeric() || t[j] == b'_' || t[j] == b'.') {
                j += 1;
            }
            v.push(blank(Tk::Num, i, j, 0));
            i = j;
            continue;
        }
        v.push(blank(Tk::Punct, i, i + 1, b));
        i += 1;
    }
    (v, i.min(n), differs)
}

/// Statement state carried from one token batch to the next.
struct Stmts<'s> {
    /// Statements with the shape of SQL so far.
    shaped: usize,
    /// Offset of the `;` that ended the previous batch.
    semi: Option<usize>,
    /// The content ranges of the strings in this text analysed so far, by this reading or an earlier one.
    seen: &'s mut BTreeSet<(usize, usize)>,
}

/// Analyse `t` (at `base` in the scan text). Read the MySQL way first; when that reading differs from another
/// dialect's (see `Differs`), read it that way too, so no dialect hides a statement.
fn analyse(t: &[u8], base: usize, depth: u32, hits: &mut Vec<Hit>, run: &mut Run) {
    // What a string holds does not depend on the reading that found it, so each is analysed once.
    let mut seen = BTreeSet::new();
    let mut read = |reading: Reading| analyse_as(t, base, depth, reading, &mut seen, hits, run);
    let mysql = read(Reading::MySql);
    let (mut bracket, mut flat) = (mysql.bracket, mysql.flat);
    if mysql.standard {
        let d = read(Reading::Standard);
        bracket |= d.bracket;
        flat |= d.flat;
    }
    if bracket {
        flat |= read(Reading::Bracket).flat;
    }
    if flat {
        read(Reading::Flat);
    }
}

fn analyse_as(
    t: &[u8],
    base: usize,
    depth: u32,
    reading: Reading,
    seen: &mut BTreeSet<(usize, usize)>,
    hits: &mut Vec<Hit>,
    run: &mut Run,
) -> Differs {
    let mut stmts = Stmts {
        shaped: 0,
        semi: None,
        seen,
    };
    let mut differs = Differs::default();
    if !run.spend(t.len()) {
        run.exhausted = true;
        return differs;
    }
    let mut from = 0usize;
    // No `[` before this offset needs another look for its closer across batches.
    let mut bracket_seen = 0usize;
    while from < t.len() {
        if hits.len() >= MAX_FINDINGS {
            run.exhausted = true;
            break;
        }
        let (toks, next, d) = tokenize(t, from, reading, &mut bracket_seen, &mut run.exhausted);
        differs.standard |= d.standard;
        differs.bracket |= d.bracket;
        differs.flat |= d.flat;
        analyse_toks(t, &toks, base, depth, &mut stmts, hits, run);
        if run.exhausted || next <= from {
            break;
        }
        from = next;
    }
    differs
}

fn unescape_sql(raw: &[u8], mut escapes: Option<&mut Vec<crate::json::EscRun>>) -> Vec<u8> {
    let mut dec: Vec<u8> = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let at = i;
        if raw[i] != b'\\' || i + 1 >= raw.len() {
            dec.push(raw[i]);
            i += 1;
            continue;
        }
        let c = raw[i + 1];
        i += 2;
        let dec_start = dec.len();
        match c {
            b'n' => dec.push(b'\n'),
            b't' => dec.push(b'\t'),
            b'r' => dec.push(b'\r'),
            b'b' | b'f' => dec.push(b' '),
            b'u' => {
                let ch = raw
                    .get(i..i + 4)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|s| u32::from_str_radix(s, 16).ok())
                    .and_then(char::from_u32);
                match ch {
                    Some(ch) => {
                        i += 4;
                        let mut buf = [0u8; 4];
                        dec.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    None => dec.push(b'u'),
                }
            }
            other => dec.push(other),
        }
        if let Some(ref mut list) = escapes {
            list.push(crate::json::EscRun {
                dec_start: dec_start as u32,
                dec_end: dec.len() as u32,
                raw_start: at as u32,
                raw_end: i as u32,
            });
        }
    }
    dec
}

/// Whether text nested past `MAX_DEPTH`, which is not analysed string by string, could hold SQL that a rule
/// reports. Its escapes are decoded and its quotes dropped, so the statements in it lie side by side, and the rules
/// are tried at every word. It is read once more without comment markers, as a marker in one string hides nothing
/// in the next.
fn may_hold_sql(raw: &[u8]) -> bool {
    let mut text = raw.to_vec();
    for _ in 0..MAX_UNESCAPE {
        if memchr::memchr(b'\\', &text).is_none() {
            break;
        }
        text = unescape_sql(&text, None);
    }
    if memchr::memchr(b'\\', &text).is_some() {
        return true;
    }
    for b in &mut text {
        if matches!(*b, b'\'' | b'"' | b'`' | b'$') {
            *b = b' ';
        }
    }
    if holds_sql(&text) {
        return true;
    }
    let mut marked = false;
    let mut i = 0usize;
    while i < text.len() {
        let len = match text.get(i..i + 2) {
            Some(b"--" | b"/*" | b"*/") => 2,
            _ => usize::from(text[i] == b'#'),
        };
        text[i..i + len].fill(b' ');
        marked |= len > 0;
        i += len.max(1);
    }
    marked && holds_sql(&text)
}

/// Whether text without quotes holds something a rule reports, wherever a statement may start in it.
fn holds_sql(t: &[u8]) -> bool {
    const VERBS: [&str; 9] = [
        "drop", "truncate", "alter", "delete", "update", "grant", "revoke", "create", "copy",
    ];
    let mut hits = Vec::new();
    let mut run = Run::new(0);
    let mut seen = BTreeSet::new();
    let mut stmts = Stmts {
        shaped: 0,
        semi: None,
        seen: &mut seen,
    };
    let mut from = 0usize;
    let mut bracket_seen = 0usize;
    while from < t.len() {
        let (toks, next, _) = tokenize(
            t,
            from,
            Reading::MySql,
            &mut bracket_seen,
            &mut run.exhausted,
        );
        analyse_toks(t, &toks, 0, MAX_DEPTH, &mut stmts, &mut hits, &mut run);
        for (i, k) in toks.iter().enumerate() {
            if run.exhausted || !hits.is_empty() {
                return true;
            }
            let after_semi = i > 0 && toks[i - 1].is_p(b';');
            if !after_semi && !VERBS.iter().any(|v| k.is(v)) {
                continue;
            }
            let st = &toks[i..toks.len().min(i + DEEP_STATEMENT)];
            let end = st.iter().position(|x| x.is_p(b';')).unwrap_or(st.len());
            let shaped = classify(t, &st[..end], 0, 0, &mut hits, &mut run.exhausted).is_some();
            // A statement after a `;` may be a stacked one.
            if shaped && after_semi {
                return true;
            }
        }
        if run.exhausted || !hits.is_empty() {
            return true;
        }
        if next <= from {
            break;
        }
        from = next;
    }
    false
}

/// Analyse a double-quoted string's content (a JSON string value, or a MySQL string) with its backslash
/// escapes decoded, so `\n` is a line break and `\u0044` a `D`. Findings are mapped back to raw offsets
/// lazily using a sparse escape table only when at least one hit is found.
fn analyse_unescaped(raw: &[u8], base: usize, depth: u32, hits: &mut Vec<Hit>, run: &mut Run) {
    let dec = unescape_sql(raw, None);
    let mut sub = Vec::new();
    analyse(&dec, 0, depth, &mut sub, run);
    if sub.is_empty() {
        return;
    }
    let mut escapes = Vec::new();
    let _ = unescape_sql(raw, Some(&mut escapes));
    let last = dec.len();
    for h in sub {
        let s = crate::json::raw_at_escapes(&escapes, h.s.min(last) as u32) as usize;
        let e = crate::json::raw_at_escapes(&escapes, h.e.min(last) as u32) as usize;
        push_hit(
            hits,
            Hit {
                variant: h.variant,
                s: base + s,
                e: base + e,
                conf: h.conf,
            },
            &mut run.exhausted,
        );
    }
}

fn analyse_toks(
    t: &[u8],
    toks: &[Tok],
    base: usize,
    depth: u32,
    stmts: &mut Stmts<'_>,
    hits: &mut Vec<Hit>,
    run: &mut Run,
) {
    // Strings that hold SQL of their own, and the injection form `' OR '1'='1`.
    // The first token of the statement that is not punctuation.
    let mut first: Option<usize> = None;
    // `sp_executesql` was seen in the statement, and no string after it yet.
    let mut sp_call = false;
    for (i, k) in toks.iter().enumerate() {
        if hits.len() >= MAX_FINDINGS {
            run.exhausted = true;
            return;
        }
        if k.is_p(b';') {
            first = None;
            sp_call = false;
            continue;
        }
        if first.is_none() && k.k != Tk::Punct {
            first = Some(i);
        }
        let names_sp = k.is_name(t, "sp_executesql");
        // A closed quoted name holds no SQL. An unterminated backtick is analysed like any open quote.
        if k.k != Tk::Str || (matches!(k.q, b'`' | b'[') && k.closed) {
            sp_call |= names_sp;
            continue;
        }
        // The first string after `sp_executesql` is the statement it runs.
        let sp_statement = std::mem::replace(&mut sp_call, names_sp);
        let content = &t[k.cs..k.ce];
        if content.is_empty() {
            continue;
        }
        let should_recurse = if !k.closed {
            true
        } else if k.q == b'"' {
            // Anything that can separate SQL words: white space, a comment (`DROP/**/TABLE`), a quote, `;`,
            // `(` or an escape.
            content
                .iter()
                .any(|&c| c <= b' ' || matches!(c, b'\'' | b';' | b'(' | b'\\' | b'/'))
        } else if k.q == b'$' {
            toks[i.saturating_sub(5)..i].iter().any(|p| {
                p.is("do")
                    || p.is("as")
                    || p.is("exec")
                    || p.is("execute")
                    || p.is_name(t, "sp_executesql")
            })
        } else {
            sp_statement
                || is_stmt_argument(toks, i)
                || first.is_some_and(|f| is_do_body(toks, f, i))
                || toks[i.saturating_sub(3)..i]
                    .iter()
                    .any(|p| p.is("exec") || p.is("execute"))
        };
        // Another reading of the same text may have analysed this very string.
        if should_recurse && stmts.seen.insert((k.cs, k.ce)) {
            if depth >= MAX_DEPTH {
                let read = run.spend(content.len());
                run.exhausted |= !read || may_hold_sql(content);
            } else if k.q == b'"' && memchr::memchr(b'\\', content).is_some() {
                analyse_unescaped(content, base + k.cs, depth + 1, hits, run);
            } else {
                analyse(content, base + k.cs, depth + 1, hits, run);
            }
        }
        if k.closed && k.q == b'\'' {
            let mut p = 0usize;
            while p < content.len() && content[p] <= b' ' {
                p += 1;
            }
            if content.len() >= p + 2
                && content[p..p + 2].eq_ignore_ascii_case(b"or")
                && content.get(p + 2).is_none_or(|&c| !word_cont(c))
            {
                if let Some(e) = taut_core(t, k.cs + p + 2, k.ce) {
                    push_hit(
                        hits,
                        Hit {
                            variant: V_TAUT,
                            s: base + k.cs + p,
                            e: base + e,
                            conf: 0.9,
                        },
                        &mut run.exhausted,
                    );
                }
            }
        }
    }

    // Word-level checks: tautologies and file/OS access.
    let mut at_start = true;
    let mut exec_stmt = false;
    for (i, k) in toks.iter().enumerate() {
        if hits.len() >= MAX_FINDINGS {
            run.exhausted = true;
            return;
        }
        if k.is_p(b';') {
            at_start = true;
            exec_stmt = false;
            continue;
        }
        if at_start && k.k != Tk::Punct {
            at_start = false;
            exec_stmt = k.is("exec") || k.is("execute");
        }
        if k.k == Tk::Str {
            // A quoted name counts only where it is called, so a plain string value is left alone.
            if k.is_quoted_name()
                && (exec_stmt || in_call_position(t, toks, i))
                && is_file_os_name(&t[k.cs..k.ce])
            {
                push_hit(
                    hits,
                    Hit {
                        variant: V_FILE,
                        s: base + k.s,
                        e: base + k.e,
                        conf: 0.95,
                    },
                    &mut run.exhausted,
                );
            }
            continue;
        }
        if k.k != Tk::Word {
            continue;
        }
        if k.is("or") {
            if let Some((e, _)) = taut_toks(t, toks, skip_open(toks, i + 1)) {
                push_hit(
                    hits,
                    Hit {
                        variant: V_TAUT,
                        s: base + k.s,
                        e: base + e,
                        conf: 0.9,
                    },
                    &mut run.exhausted,
                );
            }
            continue;
        }
        let next = toks.get(i + 1);
        let mut end: Option<usize> = None;
        if is_file_os_name(&t[k.s..k.e])
            || (k.is("load_file") && next.is_some_and(|n| n.is_p(b'(')))
        {
            end = Some(k.e);
        } else if (k.is("into") && next.is_some_and(|n| n.is("outfile") || n.is("dumpfile")))
            || (k.is("bulk") && next.is_some_and(|n| n.is("insert")))
            || (k.is("attach") && next.is_some_and(|n| n.is("database")))
        {
            end = next.map(|n| n.e);
        } else if k.is("load") && next.is_some_and(|n| n.is("data")) {
            end = toks
                .iter()
                .skip(i + 2)
                .take(3)
                .find(|x| x.is("infile"))
                .map(|x| x.e);
        }
        if let Some(e) = end {
            push_hit(
                hits,
                Hit {
                    variant: V_FILE,
                    s: base + k.s,
                    e: base + e,
                    conf: 0.95,
                },
                &mut run.exhausted,
            );
        }
    }

    // Statements.
    let mut lo = 0usize;
    for i in 0..=toks.len() {
        if hits.len() >= MAX_FINDINGS {
            run.exhausted = true;
            break;
        }
        if i == toks.len() || toks[i].is_p(b';') {
            if i > lo {
                let st = &toks[lo..i];
                if let Some(fi) = classify(t, st, base, 0, hits, &mut run.exhausted) {
                    stmts.shaped += 1;
                    let semi = if lo > 0 {
                        Some(toks[lo - 1].s)
                    } else {
                        stmts.semi
                    };
                    let stacked = stmts.shaped >= 2;
                    if let Some(sp) = semi.filter(|_| stacked) {
                        push_hit(
                            hits,
                            Hit {
                                variant: V_STACK,
                                s: base + sp,
                                e: base + st[fi].e,
                                conf: 0.85,
                            },
                            &mut run.exhausted,
                        );
                    }
                }
            }
            lo = i + 1;
        }
    }
    stmts.semi = toks.last().filter(|k| k.is_p(b';')).map(|k| k.s);
}

/// Where the literal at `i` starts: at its `N` or `E` prefix, when one touches it.
fn literal_start(toks: &[Tok], i: usize) -> usize {
    match i.checked_sub(1) {
        Some(p) if toks[p].e == toks[i].s && (toks[p].is("n") || toks[p].is("e")) => p,
        _ => i,
    }
}

/// Whether the string at `i` is the value of `@stmt`, the statement argument of `sp_executesql`.
fn is_stmt_argument(toks: &[Tok], i: usize) -> bool {
    let p = literal_start(toks, i);
    p >= 2 && toks[p - 1].is_p(b'=') && toks[p - 2].is("@stmt")
}

/// Whether the string at `i` is the code of a PostgreSQL `DO '...'` or `DO LANGUAGE name '...'` whose first
/// token is at `first`.
fn is_do_body(toks: &[Tok], first: usize, i: usize) -> bool {
    toks[first].is("do") && (literal_start(toks, i) == first + 1 || toks[first + 1].is("language"))
}

/// Whether the quoted name at `i` is called or qualified: `"f"(`, `"pkg".f`, `schema."f"`.
fn in_call_position(t: &[u8], toks: &[Tok], i: usize) -> bool {
    let after = toks
        .get(i + 1)
        .is_some_and(|k| k.is_p(b'(') || k.is_p(b'.'));
    let before = i
        .checked_sub(1)
        .is_some_and(|p| toks[p].is_p(b'.') || (toks[p].k == Tk::Word && t[toks[p].e - 1] == b'.'));
    after || before
}

/// Whether a name, quotes removed, is a function, procedure or package that reaches files or the OS. Schema-
/// or database-qualified names count too: `master..xp_cmdshell`, `pg_catalog.pg_read_file`,
/// `sys.utl_file.fopen`.
fn is_file_os_name(name: &[u8]) -> bool {
    const FUNCS: [&str; 20] = [
        "xp_cmdshell",
        "xp_dirtree",
        "xp_fileexist",
        "xp_regread",
        "xp_regwrite",
        "xp_regdeletekey",
        "xp_subdirs",
        "xp_servicecontrol",
        "xp_availablemedia",
        "sp_oacreate",
        "sp_oamethod",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "lo_import",
        "lo_export",
        "openrowset",
        "opendatasource",
        "sys_exec",
        "sys_eval",
    ];
    const PACKAGES: [&str; 4] = ["utl_file", "utl_http", "utl_tcp", "utl_smtp"];
    // The last part is found once per name, not once per function.
    let last = last_dotted(name);
    FUNCS
        .iter()
        .any(|f| last.eq_ignore_ascii_case(f.as_bytes()))
        || name.split(|&c| c == b'.').any(|part| {
            PACKAGES.iter().any(|p| {
                part.get(..p.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(p.as_bytes()))
            })
        })
}

fn is_objtype(k: &Tok) -> bool {
    const OBJ: [&str; 28] = [
        "table",
        "database",
        "schema",
        "view",
        "index",
        "user",
        "role",
        "column",
        "function",
        "procedure",
        "trigger",
        "sequence",
        "extension",
        "type",
        "domain",
        "materialized",
        "constraint",
        "tablespace",
        "server",
        "login",
        "group",
        "policy",
        "publication",
        "subscription",
        "temporary",
        "temp",
        "external",
        "foreign",
    ];
    OBJ.iter().any(|o| k.is(o))
}

/// First index at or after `from` of word `w` at parenthesis depth 0.
fn find0(st: &[Tok], from: usize, w: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (j, k) in st.iter().enumerate() {
        if k.is_p(b'(') {
            depth += 1;
        } else if k.is_p(b')') {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && j >= from && k.is(w) {
            return Some(j);
        }
    }
    None
}

/// DELETE/UPDATE with no WHERE, or a WHERE that is always true: every condition joined by a leading `AND` is.
fn unbounded(t: &[u8], st: &[Tok]) -> bool {
    let Some(j) = find0(st, 0, "where") else {
        return true;
    };
    let mut i = j + 1;
    let mut open = 0usize;
    loop {
        let cond = skip_open(st, i);
        open += cond - i;
        let Some((_, next)) = taut_toks(t, st, cond) else {
            return false;
        };
        i = next;
        while open > 0 && st.get(i).is_some_and(|k| k.is_p(b')')) {
            open -= 1;
            i += 1;
        }
        if st.get(i).is_none_or(|k| !k.is("and")) {
            return true;
        }
        i += 1;
    }
}

/// The name at `i`, of dot-separated parts that may be quoted or left out (`master..[xp_cmdshell]`): the token
/// that holds its last part, and the index of the token after it.
fn dotted_name<'a>(t: &[u8], st: &'a [Tok], i: usize) -> Option<(&'a Tok, usize)> {
    let mut last = st.get(i).filter(|k| k.nameish())?;
    let mut i = i + 1;
    loop {
        // The dots before a quoted part end a word (`a."b"`) or are tokens of their own (`"a"."b"`).
        let dots = st[i..].iter().take_while(|k| k.is_p(b'.')).count();
        if dots == 0 && !(last.k == Tk::Word && t[last.e - 1] == b'.') {
            break;
        }
        let Some(part) = st.get(i + dots).filter(|k| k.nameish()) else {
            break;
        };
        last = part;
        i += dots + 1;
    }
    Some((last, i))
}

/// The table name at `i`: an optional `ONLY`, dot-separated parts that may be quoted, and PostgreSQL's optional
/// `*`. Returns where the name ends in the text and the index of the token after it.
fn table_name(t: &[u8], st: &[Tok], i: usize) -> Option<(usize, usize)> {
    let mut i = i;
    if st.get(i).is_some_and(|k| k.is("only")) && st.get(i + 1).is_some_and(Tok::nameish) {
        i += 1;
    }
    let (last, mut i) = dotted_name(t, st, i)?;
    if st.get(i).is_some_and(|k| k.is_p(b'*')) {
        i += 1;
    }
    Some((last.e, i))
}

/// `TRUNCATE` without TABLE, its first name at `i`: where that name ends, when the rest of the statement is a
/// list of tables and PostgreSQL's options and nothing else, so prose is left alone.
fn truncate_target(t: &[u8], st: &[Tok], i: usize) -> Option<usize> {
    let (end, mut i) = table_name(t, st, i)?;
    while st.get(i).is_some_and(|k| k.is_p(b',')) {
        i = table_name(t, st, i + 1)?.1;
    }
    if st
        .get(i)
        .is_some_and(|k| k.is("restart") || k.is("continue"))
        && st.get(i + 1).is_some_and(|k| k.is("identity"))
    {
        i += 2;
    }
    if st
        .get(i)
        .is_some_and(|k| k.is("cascade") || k.is("restrict"))
    {
        i += 1;
    }
    (i == st.len()).then_some(end)
}

/// Where the table name of a `DELETE` ends, `i` being the token after the verb: past MySQL's modifiers and SQL
/// Server's `TOP (n) [PERCENT]`, the token after `FROM`. Without FROM (SQL Server, Oracle) a name counts only
/// when WHERE follows it, so prose is left alone; a bare `DELETE users` is not detected.
fn delete_target(t: &[u8], st: &[Tok], i: usize) -> Option<usize> {
    let mut i = i;
    while st
        .get(i)
        .is_some_and(|k| k.is("low_priority") || k.is("quick") || k.is("ignore"))
    {
        i += 1;
    }
    if st.get(i).is_some_and(|k| k.is("top")) && st.get(i + 1).is_some_and(|k| k.is_p(b'(')) {
        i += 2;
        let mut depth = 1usize;
        while depth > 0 {
            let k = st.get(i)?;
            if k.is_p(b'(') {
                depth += 1;
            } else if k.is_p(b')') {
                depth -= 1;
            }
            i += 1;
        }
        if st.get(i).is_some_and(|k| k.is("percent")) {
            i += 1;
        }
    }
    if st.get(i)?.is("from") {
        let target = st.get(i + 1)?;
        // Guard against English prose ("delete from the list", "delete from a file").
        const PROSE_AFTER_FROM: [&str; 12] = [
            "the", "a", "an", "this", "that", "these", "those", "my", "your", "our", "their", "its",
        ];
        if target.k == Tk::Word && PROSE_AFTER_FROM.iter().any(|w| target.is(w)) {
            return None;
        }
        return Some(target.e);
    }
    let (end, next) = table_name(t, st, i)?;
    // MySQL multi-table DELETE: `DELETE u FROM users u` or `DELETE a, b FROM a JOIN b ...`.
    let mut cur = next;
    while st.get(cur).is_some_and(|k| k.is_p(b',')) {
        let Some((_, after)) = table_name(t, st, cur + 1) else {
            break;
        };
        cur = after;
    }
    if st.get(cur).is_some_and(|k| k.is("from")) {
        return st.get(cur + 1).map(|k| k.e);
    }
    st.get(next).is_some_and(|k| k.is("where")).then_some(end)
}

/// The index of the token after the name at `i`: a run of tokens with nothing between them (`bob`, `'bob'@'%'`,
/// `dbo.[users]`, `${table}`). Spaces are part of it only inside brackets or braces, or next to a dot.
fn name_end(t: &[u8], st: &[Tok], i: usize) -> Option<usize> {
    let ends = |k: &Tok| k.k == Tk::Punct && matches!(k.q, b',' | b'=' | b'(' | b')');
    st.get(i).filter(|k| !ends(k))?;
    let mut j = i;
    loop {
        for (open, close) in [(b'[', b']'), (b'{', b'}')] {
            if st[j].is_p(open) {
                let mut inner = st[j..].iter().take(NAME_TOKENS);
                j += inner.position(|k| k.is_p(close)).unwrap_or(0);
            }
        }
        j += 1;
        let (last, Some(k)) = (&st[j - 1], st.get(j)) else {
            return Some(j);
        };
        // A quote needs no space next to a keyword (`COPY "users"TO '/x'`), so only an `@` joins it to a word.
        let glued = k.s == last.e
            && match (last.k, k.k) {
                (Tk::Str, Tk::Word) => t[k.s] == b'@',
                (Tk::Word, Tk::Str) => t[last.e - 1] == b'@',
                (Tk::Str, Tk::Str) => false,
                _ => true,
            };
        let dotted = k.is_p(b'.') || last.is_p(b'.') || ends_with_dot(t, last);
        if ends(k) || !(glued || dotted) {
            return Some(j);
        }
    }
}

/// Whether a word ends with a dot: a name that goes on in the next token, or the end of a sentence.
fn ends_with_dot(t: &[u8], k: &Tok) -> bool {
    k.k == Tk::Word && t[k.e - 1] == b'.'
}

/// The index of the token after the `)` that closes the `(` at `i`.
fn skip_parens(st: &[Tok], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (j, k) in st.iter().enumerate().skip(i) {
        if k.is_p(b'(') {
            depth += 1;
        } else if k.is_p(b')') {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(j + 1);
            }
        }
    }
    None
}

/// Whether what follows `CREATE` or `ALTER` and `USER`, `ROLE` or `LOGIN` (the token at `kind`) is a statement: a
/// name, then the end or an option of these statements. `Create user profile page` is not.
fn role_statement(t: &[u8], st: &[Tok], kind: usize, create: bool) -> bool {
    let is = |i: usize, words: &[&str]| {
        st.get(i)
            .is_some_and(|k: &Tok| words.iter().any(|w| k.is(w)))
    };
    let mut i = kind + 1;
    if is(i, &["if"]) {
        i += if is(i + 1, &["not"]) { 3 } else { 2 };
    }
    // `CREATE USER MAPPING FOR name SERVER name`.
    if is(i, &["mapping"]) && st[i..].iter().take(NAME_TOKENS).any(|k| k.is("server")) {
        return true;
    }
    loop {
        // Not unquoted names in any dialect.
        if is(i, &["for", "with", "in", "to", "from", "and", "or"]) {
            return false;
        }
        let Some(mut j) = name_end(t, st, i) else {
            return false;
        };
        if ends_with_dot(t, &st[j - 1]) {
            return false;
        }
        // `ALTER USER USER() ...`.
        if st.get(j).is_some_and(|k| k.is_p(b'(')) && st.get(j + 1).is_some_and(|k| k.is_p(b')')) {
            j += 2;
        }
        match st.get(j) {
            Some(k) if k.is_p(b',') => i = j + 1,
            // An unterminated quote is the end of the string the statement was put into.
            Some(k) if !k.is_p(b')') && (k.k != Tk::Str || k.closed) => {
                return role_option(t, st, j, st[kind].is("role"));
            }
            // SQL Server's CREATE LOGIN takes an option, and an ALTER without one changes nothing.
            _ => return create && !st[kind].is("login"),
        }
    }
}

/// Whether the tokens from `j` on start with an option of a user, role or login statement. An option that is also a
/// common word counts only with what follows it in SQL. `role`: the statement is about a role, which may list
/// members.
fn role_option(t: &[u8], st: &[Tok], j: usize, role: bool) -> bool {
    let mut j = j;
    loop {
        let Some(k) = st.get(j) else {
            return true;
        };
        let n = st.get(j + 1);
        let next = |words: &[&str]| n.is_some_and(|n| words.iter().any(|w| n.is(w)));
        // `PASSWORD = '...'`, `DEFAULT_SCHEMA = dbo`.
        if k.is_p(b')') || k.starts("max_") || (k.k == Tk::Word && n.is_some_and(|n| n.is_p(b'=')))
        {
            return true;
        }
        // A literal or a placeholder (`$1`, `:pw`, `@pw`, `${pw}`), where a colon in prose has a space after it.
        let value = n.is_some_and(|n| match n.k {
            Tk::Str => true,
            Tk::Word => n.starts("@"),
            Tk::Num => false,
            Tk::Punct if n.q == b':' => st.get(j + 2).is_some_and(|x| x.s == n.e),
            Tk::Punct => matches!(n.q, b'$' | b'?' | b'%' | b'{' | b'<'),
        });
        return match &k.lc[..k.lcl] {
            b"with" | b"login" | b"inherit" | b"replication" | b"enable" | b"disable" => {
                j += 1;
                continue;
            }
            b"superuser"
            | b"nosuperuser"
            | b"createdb"
            | b"nocreatedb"
            | b"createrole"
            | b"nocreaterole"
            | b"createuser"
            | b"nocreateuser"
            | b"nologin"
            | b"noinherit"
            | b"noreplication"
            | b"bypassrls"
            | b"nobypassrls"
            | b"sysid"
            | b"unencrypted"
            | b"failed_login_attempts"
            | b"password_lock_time"
            | b"go"
            | b"end"
            | b"exec"
            | b"execute" => true,
            b"identified" => next(&["by", "with", "via", "externally", "globally", "as"]),
            b"password" => {
                value || next(&["null", "expire", "disable", "history", "reuse", "require"])
            }
            b"encrypted" => next(&["password"]),
            b"valid" => next(&["until"]),
            b"connection" => next(&["limit"]),
            b"in" => next(&["role", "group", "database"]),
            b"for" | b"from" => {
                next(&["login", "certificate", "asymmetric", "external", "windows"])
            }
            b"without" => next(&["login"]),
            b"not" => next(&["identified"]),
            b"host" => next(&["any", "local", "ip", "name", "like", "regexp"]),
            b"default" => next(&["role", "tablespace", "schema", "database"]),
            b"temporary" => next(&["tablespace"]),
            b"quota" => n.is_some_and(|n| n.k == Tk::Num) || next(&["unlimited"]),
            b"account" => next(&["lock", "unlock"]),
            b"require" => next(&["ssl", "x509", "none", "issuer", "subject", "cipher"]),
            b"rename" => next(&["to"]),
            b"add" => next(&["member", "credential"]),
            b"comment" | b"attribute" => value,
            b"reset" => next(&["all"]) || n.is_some_and(|n| t[n.s..n.e].contains(&b'_')),
            b"set" => st
                .get(j + 2)
                .is_some_and(|x| x.is_p(b'=') || x.is("to") || x.is("from")),
            b"grant" | b"revoke" => next(&["connect"]),
            // Without a `;`, SQL Server reads the next statement here.
            b"create" | b"alter" => n.is_some_and(is_objtype),
            b"drop" => n.is_some_and(is_objtype) || next(&["member", "credential"]),
            b"role" | b"admin" | b"user" | b"authorization" if role => {
                n.is_some_and(Tok::nameish)
                    && st.get(j + 2).is_none_or(|x| x.is_p(b',') || x.is_p(b')'))
            }
            _ => false,
        };
    }
}

/// Whether an `UPDATE` whose target starts before `from` has a `SET` clause: a `SET` outside parentheses that ends
/// the target and is followed by a column, or a list of them, and `=`. `Update the README and set the version to
/// 2.0` has none.
fn has_set_clause(t: &[u8], st: &[Tok], from: usize) -> bool {
    let mut depth = 0usize;
    for (j, k) in st.iter().enumerate() {
        if k.is_p(b'(') {
            depth += 1;
        } else if k.is_p(b')') {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && j >= from && k.is("set") {
            let before = &st[j - 1];
            // A conjunction or the punctuation between two clauses of a sentence, which ends no table reference.
            let prose = ["and", "or", "then", "to"].iter().any(|w| before.is(w))
                || ends_with_dot(t, before)
                || (before.k == Tk::Punct
                    && matches!(before.q, b',' | b':' | b'-' | b'(' | b'=' | b'&'));
            if !prose && assigns(t, st, j + 1) {
                return true;
            }
        }
    }
    false
}

/// Whether an assignment starts at `i`: `col =`, `t.col +=`, `(a, b) =`, `col.WRITE(`.
fn assigns(t: &[u8], st: &[Tok], i: usize) -> bool {
    let list = st.get(i).is_some_and(|k| k.is_p(b'('));
    let after = if list {
        skip_parens(st, i)
    } else {
        name_end(t, st, i)
    };
    let Some(j) = after else {
        return false;
    };
    let eq = |p: usize| st.get(p).is_some_and(|k| k.is_p(b'='));
    let operator = st.get(j).is_some_and(|k| {
        k.k == Tk::Punct
            && matches!(
                k.q,
                b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b':'
            )
    });
    let write = !list && st[j - 1].is_name(t, "write") && st.get(j).is_some_and(|k| k.is_p(b'('));
    eq(j) || (operator && eq(j + 1)) || write
}

/// Whether a `GRANT` or `REVOKE` at `fi` has the shape of one: privileges `ON` an object `to` (`TO` or `FROM`)
/// somebody, or, without `ON`, a privilege or role name and nothing else before `to`. `Grant Alice access to the
/// repo on GitHub` has neither.
fn grants(t: &[u8], st: &[Tok], fi: usize, to: &str) -> bool {
    const LEAD: [&str; 19] = [
        "all",
        "role",
        "select",
        "insert",
        "update",
        "delete",
        "usage",
        "execute",
        "admin",
        "dba",
        "connect",
        "resource",
        "create",
        "alter",
        "drop",
        "super",
        "superuser",
        "references",
        "trigger",
    ];
    // What a sentence grants, or whom: none is a privilege.
    const PROSE: [&str; 14] = [
        "access",
        "permission",
        "permissions",
        "right",
        "rights",
        "the",
        "a",
        "an",
        "him",
        "her",
        "them",
        "us",
        "me",
        "everyone",
    ];
    let Some(at) = find0(st, fi + 1, to) else {
        return false;
    };
    let on = find0(st, fi + 1, "on").filter(|&on| on < at);
    let mut depth = 0usize;
    let what = &st[fi + 1..on.unwrap_or(at)];
    let prose = what.iter().enumerate().any(|(p, k)| {
        if k.is_p(b'(') {
            depth += 1;
        } else if k.is_p(b')') {
            depth = depth.saturating_sub(1);
        }
        // `ACCESS MANAGEMENT` is a ClickHouse privilege.
        let privilege = k.is("access") && what.get(p + 1).is_some_and(|n| n.is("management"));
        depth == 0 && !privilege && PROSE.iter().any(|w| k.is(w))
    });
    if on.is_some() {
        return !prose;
    }
    let first = &st[fi + 1];
    if !LEAD.iter().any(|w| first.is(w)) {
        return false;
    }
    if first.is("role") {
        // Snowflake names the kind of grantee, which leaves no doubt whatever the role is called.
        let named = st.get(at + 1).is_some_and(|k| k.is("user") || k.is("role"));
        let after = name_end(t, st, fi + 2).and_then(|e| st.get(e));
        return (named || !prose)
            && after.is_some_and(|k| k.is(to) || k.is_p(b',') || k.is_p(b'('));
    }
    let Some(second) = st.get(fi + 2) else {
        return false;
    };
    let several = second.is(to) || second.is_p(b',');
    let words = ["privileges", "any", "option", "all"]
        .iter()
        .any(|w| second.is(w));
    // `CREATE TABLE`, `ALTER SYSTEM`, `DROP PUBLIC SYNONYM`.
    let ddl = first.is("create") || first.is("alter") || first.is("drop");
    several || (!prose && (words || ddl))
}

/// Where a `COPY` at `fi` names the program or the server file it reads or writes: after its target (a table with
/// optional columns, or a query) and `TO` or `FROM`. `Copy the file to 'backup'` names none.
fn copy_file_end(t: &[u8], st: &[Tok], fi: usize) -> Option<usize> {
    let mut i = fi + 1;
    if st.get(i).is_some_and(|k| k.is("binary") || k.is("into")) {
        i += 1;
    }
    let mut j = if st.get(i)?.is_p(b'(') {
        skip_parens(st, i)?
    } else {
        name_end(t, st, i)?
    };
    if st.get(j)?.is_p(b'(') {
        j = skip_parens(st, j)?;
    }
    st.get(j).filter(|k| k.is("to") || k.is("from"))?;
    let k = st.get(j + 1)?;
    (k.is("program") || (k.k == Tk::Str && k.q == b'\'')).then_some(k.e)
}

/// Classify one statement. Returns the index of its first word when it has the shape of SQL.
fn classify(
    t: &[u8],
    st: &[Tok],
    base: usize,
    cte_depth: u32,
    hits: &mut Vec<Hit>,
    budget_exhausted: &mut bool,
) -> Option<usize> {
    let mut offset = 0usize;
    let mut st = st;
    let fi = loop {
        let fi = st.iter().position(|k| k.k != Tk::Punct)?;
        if st[fi].is("begin") {
            let n = st.get(fi + 1)?;
            if !n.is("transaction") && !n.is("work") {
                offset += fi + 1;
                st = &st[fi + 1..];
                continue;
            }
            return None;
        }
        if st[fi].is("explain") {
            let n = st.get(fi + 1)?;
            if n.is("analyze") || n.is("analyse") {
                offset += fi + 2;
                st = &st[fi + 2..];
                continue;
            }
            if n.is_p(b'(') {
                if let Some(after) = skip_parens(st, fi + 1) {
                    if st[fi + 2..after]
                        .iter()
                        .any(|k| k.is("analyze") || k.is("analyse"))
                    {
                        offset += after;
                        st = &st[after..];
                        continue;
                    }
                }
            }
            return None;
        }
        break fi;
    };
    classify_non_begin(t, st, fi, base, cte_depth, hits, budget_exhausted).map(|rel| offset + rel)
}

fn classify_non_begin(
    t: &[u8],
    st: &[Tok],
    fi: usize,
    base: usize,
    cte_depth: u32,
    hits: &mut Vec<Hit>,
    budget_exhausted: &mut bool,
) -> Option<usize> {
    let v = &st[fi];
    let nx = st.get(fi + 1);
    let mut push = |variant: &'static str, from: usize, to: usize, conf: f32| {
        push_hit(
            hits,
            Hit {
                variant,
                s: base + from,
                e: base + to,
                conf,
            },
            budget_exhausted,
        );
    };
    if v.is("drop") {
        let n = nx?;
        if is_objtype(n) {
            const PROSE_AFTER_DROP: [&str; 17] = [
                "in", "into", "on", "to", "from", "of", "at", "for", "with", "by", "the", "a",
                "an", "and", "or", "salt", "cloth",
            ];
            if st
                .get(fi + 2)
                .is_some_and(|k| k.k == Tk::Word && PROSE_AFTER_DROP.iter().any(|w| k.is(w)))
            {
                return None;
            }
            push(V_DDL, v.s, n.e, 0.9);
            return Some(fi);
        }
        return None;
    }
    if v.is("truncate") {
        let n = nx?;
        let end = if n.is("table") {
            n.e
        } else {
            truncate_target(t, st, fi + 1)?
        };
        push(V_DDL, v.s, end, 0.9);
        return Some(fi);
    }
    if v.is("alter") {
        let n = nx?;
        if n.is("user") || n.is("role") || n.is("login") {
            if !role_statement(t, st, fi + 1, false) {
                return None;
            }
            push(V_PRIV, v.s, n.e, 0.9);
            return Some(fi);
        }
        if is_objtype(n) {
            if let Some(j) = find0(st, fi + 2, "drop") {
                let last = st.get(j + 1).unwrap_or(&st[j]);
                push(V_DDL, v.s, last.e, 0.9);
            }
            return Some(fi);
        }
        return None;
    }
    if v.is("delete") {
        let end = delete_target(t, st, fi + 1)?;
        if unbounded(t, st) {
            push(V_DML, v.s, end, 0.85);
        }
        return Some(fi);
    }
    if v.is("update") {
        let n = nx?;
        if n.is("set") || !has_set_clause(t, st, fi + 2) {
            return None;
        }
        if unbounded(t, st) {
            push(V_DML, v.s, n.e, 0.85);
        }
        return Some(fi);
    }
    if v.is("grant") || v.is("revoke") {
        let n = nx?;
        let w = if v.is("grant") { "to" } else { "from" };
        if grants(t, st, fi, w) {
            push(V_PRIV, v.s, n.e, 0.9);
            return Some(fi);
        }
        return None;
    }
    if v.is("create") {
        let n = nx?;
        if n.is("user") || n.is("role") || n.is("login") {
            if !role_statement(t, st, fi + 1, true) {
                return None;
            }
            push(V_PRIV, v.s, n.e, 0.9);
            return Some(fi);
        }
        if is_objtype(n) || n.is("or") || n.is("unique") {
            return Some(fi);
        }
        return None;
    }
    if v.is("insert") || v.is("merge") || v.is("replace") {
        let n = nx?;
        if n.is("into") || (v.is("insert") && (n.is("ignore") || n.is("overwrite"))) {
            return Some(fi);
        }
        return None;
    }
    if v.is("select") {
        let n = nx?;
        let from = st[fi + 1..].iter().any(|k| k.is("from"));
        let call = n.k == Tk::Word && st.get(fi + 2).is_some_and(|k| k.is_p(b'('));
        // A string with a prefix that touches it: `E'...'`, `N'...'`, `B'...'`, `X'...'`.
        let prefixed = ["e", "n", "b", "x"].iter().any(|p| n.is(p))
            && st.get(fi + 2).is_some_and(|k| k.k == Tk::Str && k.s == n.e);
        let value = n.k == Tk::Num || n.k == Tk::Str || n.starts("@") || n.starts("$");
        if from || call || prefixed || value || n.is_p(b'*') {
            return Some(fi);
        }
        return None;
    }
    if v.is("copy") {
        let end = copy_file_end(t, st, fi)?;
        push(V_FILE, v.s, end, 0.95);
        return Some(fi);
    }
    if v.is("with") {
        // `AS (` among the first eight tokens after WITH outside parentheses, so a column list
        // (`WITH t(a, b, c) AS (`) does not count, and with PostgreSQL's `AS [NOT] MATERIALIZED (`.
        let mut cte = false;
        let mut paren = 0usize;
        let mut outer = 0usize;
        for (j, k) in st.iter().enumerate().skip(fi + 1) {
            if paren == 0 {
                if outer == 8 {
                    break;
                }
                outer += 1;
                if k.is("as") {
                    let mut m = j + 1;
                    if st.get(m).is_some_and(|x| x.is("not")) {
                        m += 1;
                    }
                    if st.get(m).is_some_and(|x| x.is("materialized")) {
                        m += 1;
                    }
                    if st.get(m).is_some_and(|x| x.is_p(b'(')) {
                        cte = true;
                        break;
                    }
                }
            }
            if k.is_p(b'(') {
                paren += 1;
            } else if k.is_p(b')') {
                paren = paren.saturating_sub(1);
            }
        }
        if !cte {
            return None;
        }
        let mut depth = 0usize;
        let mut cte_body_start: Option<usize> = None;
        for j in fi + 1..st.len() {
            if st[j].is_p(b'(') {
                if depth == 0 {
                    let after_as = j > fi + 1
                        && (st[j - 1].is("as")
                            || (st[j - 1].is("materialized")
                                && ((j > fi + 2 && st[j - 2].is("as"))
                                    || (j > fi + 3 && st[j - 2].is("not") && st[j - 3].is("as")))));
                    if after_as {
                        cte_body_start = Some(j + 1);
                    }
                }
                depth += 1;
            } else if st[j].is_p(b')') {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(start) = cte_body_start.take() {
                        if start < j {
                            if cte_depth >= MAX_CTE_DEPTH {
                                *budget_exhausted = true;
                            } else {
                                classify(
                                    t,
                                    &st[start..j],
                                    base,
                                    cte_depth + 1,
                                    hits,
                                    budget_exhausted,
                                );
                            }
                        }
                    }
                }
            } else if depth == 0
                && j > fi + 1
                && st[j - 1].is_p(b')')
                && (st[j].is("delete") || st[j].is("update"))
            {
                classify(t, &st[j..], base, cte_depth, hits, budget_exhausted);
                break;
            }
        }
        return Some(fi);
    }
    if v.is("exec") || v.is("execute") {
        let n = nx?;
        // A system procedure, also when qualified or quoted: `master..xp_cmdshell`, `dbo.[sp_executesql]`.
        let callee = dotted_name(t, st, fi + 1).map_or(&b""[..], |(k, _)| k.last_part(t));
        let system = callee.len() >= 3
            && (callee[..3].eq_ignore_ascii_case(b"sp_")
                || callee[..3].eq_ignore_ascii_case(b"xp_"));
        if system || n.is_p(b'(') || n.starts("@") {
            return Some(fi);
        }
        return None;
    }
    if v.is("set") || v.is("declare") {
        let n = nx?;
        if n.starts("@") {
            return Some(fi);
        }
        return None;
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Od {
    Num,
    Str,
    Word,
}

/// The first byte from `i` on, before `lim`, that is not white space or in a comment (`/* */`, or `--` or `#` up
/// to the end of the line). A comment that does not end before `lim` is not skipped.
fn skip_ws(t: &[u8], mut i: usize, lim: usize) -> usize {
    loop {
        while i < lim && t[i] <= b' ' {
            i += 1;
        }
        if i >= lim {
            return i;
        }
        let rest = &t[i..lim];
        let comment = if rest.starts_with(b"/*") {
            memchr::memmem::find(&rest[2..], b"*/").map(|p| p + 4)
        } else if rest.starts_with(b"--") || rest[0] == b'#' {
            memchr::memchr2(b'\r', b'\n', rest).map(|p| p + 1)
        } else {
            None
        };
        match comment {
            Some(len) => i += len,
            None => return i,
        }
    }
}

/// One operand at `i`: kind, inner start, inner end, end of the operand.
fn operand(t: &[u8], i: usize, lim: usize) -> Option<(Od, usize, usize, usize)> {
    if i >= lim {
        return None;
    }
    let b = t[i];
    if b.is_ascii_digit() {
        let mut j = i;
        while j < lim && t[j].is_ascii_digit() {
            j += 1;
        }
        if j + 1 < lim && t[j] == b'.' && t[j + 1].is_ascii_digit() {
            j += 1;
            while j < lim && t[j].is_ascii_digit() {
                j += 1;
            }
        }
        return Some((Od::Num, i, j, j));
    }
    if b == b'\'' || b == b'"' {
        let from = i + 1;
        let search_end = lim.min(from + OPERAND_CAP);
        if let Some(p) = memchr::memchr(b, &t[from.min(search_end)..search_end]) {
            return Some((Od::Str, from, from + p, from + p + 1));
        }
        // The closing quote is the application's own: the operand runs to a delimiter.
        let mut j = from;
        while j < search_end
            && !matches!(
                t[j],
                b' ' | b'\t' | b'\n' | b'\r' | b')' | b';' | b'"' | b'\'' | b'-' | b'#'
            )
        {
            j += 1;
        }
        return Some((Od::Str, from, j, j));
    }
    if b.is_ascii_alphabetic() || b == b'_' {
        let mut j = i;
        while j < lim && (t[j].is_ascii_alphanumeric() || t[j] == b'_') {
            j += 1;
        }
        // Include qualified column suffixes (`u.id`, `db.users.id`) as one word operand
        // so `OR u.id = u.id` matches and `OR true.col = 0` is not misread as bare `OR true`.
        while j + 1 < lim && t[j] == b'.' && (t[j + 1].is_ascii_alphabetic() || t[j + 1] == b'_') {
            j += 1;
            while j < lim && (t[j].is_ascii_alphanumeric() || t[j] == b'_') {
                j += 1;
            }
        }
        return Some((Od::Word, i, j, j));
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
}

fn parse_op(t: &[u8], j: usize, lim: usize) -> Option<(Op, usize)> {
    let at = |k: usize| -> u8 {
        if k < lim {
            t[k]
        } else {
            0
        }
    };
    match at(j) {
        b'=' => Some((Op::Eq, if at(j + 1) == b'=' { j + 2 } else { j + 1 })),
        b'<' => match at(j + 1) {
            b'>' => Some((Op::Ne, j + 2)),
            b'=' => Some((Op::Le, j + 2)),
            _ => Some((Op::Lt, j + 1)),
        },
        b'>' => {
            if at(j + 1) == b'=' {
                Some((Op::Ge, j + 2))
            } else {
                Some((Op::Gt, j + 1))
            }
        }
        b'!' if at(j + 1) == b'=' => Some((Op::Ne, j + 2)),
        b'l' | b'L' => {
            if j + 4 <= lim && t[j..j + 4].eq_ignore_ascii_case(b"like") && !word_cont(at(j + 4)) {
                Some((Op::Eq, j + 4))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn num(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 18 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(b.iter().fold(0u64, |a, &c| a * 10 + u64::from(c - b'0')))
}

/// A number operand (`digits` or `digits.digits`) as its integer and fraction digits, without leading zeros on
/// the integer or trailing zeros on the fraction, so equal values have equal parts (`01.50` and `1.5`).
fn canonical_num(b: &[u8]) -> (&[u8], &[u8]) {
    let (int, frac) = match b.iter().position(|&c| c == b'.') {
        Some(p) => (&b[..p], &b[p + 1..]),
        None => (b, &b""[..]),
    };
    let int = &int[int.iter().take_while(|&&c| c == b'0').count()..];
    let frac = &frac[..frac.len() - frac.iter().rev().take_while(|&&c| c == b'0').count()];
    (int, frac)
}

/// Parses an always-true condition that starts at `pos`, just after an `OR` inside a string that ends at
/// `end`, and returns where it ends: `1=1`, `'a'='a'`, `'1'='1` (the application's closing quote), `1<2`,
/// `2<>3`, `x LIKE x`, `true`. It reads bytes, not tokens, because it may leave the string. White space and
/// comments between the `OR` and the end of the string do not use up the window.
fn taut_core(t: &[u8], pos: usize, end: usize) -> Option<usize> {
    let from = skip_ws(t, pos, end);
    let lim = t.len().min(from.saturating_add(TAUT_WINDOW));
    let mut i = skip_ws(t, from, lim);
    if i < lim && t[i] == b'(' {
        i = skip_ws(t, i + 1, lim);
    }
    let (lk, ls, le, lend) = operand(t, i, lim)?;
    let l = &t[ls..le];
    let Some((op, after)) = parse_op(t, skip_ws(t, lend, lim), lim) else {
        return is_true(lk, l).then_some(lend);
    };
    let (rk, rs, re, rend) = operand(t, skip_ws(t, after, lim), lim)?;
    let next = |p: usize| Some(skip_ws(t, p, lim)).filter(|&p| p < lim);
    let holds = always_true((lk, l), op, (rk, &t[rs..re]))
        && !(rk == Od::Word && goes_on(t, rend, lim, next));
    holds.then_some(rend)
}

/// Whether the expression goes on after the name that ends at `end`, so that comparing it with the same name is no
/// tautology: `id = id - 1`, `s == s[::-1]`, `f = f(x)`. Adding nothing or multiplying by one does not count. `next`
/// is the next significant offset from a position on.
fn goes_on(
    t: &[u8],
    mut end: usize,
    lim: usize,
    mut next: impl FnMut(usize) -> Option<usize>,
) -> bool {
    loop {
        let Some(p) = next(end) else {
            return false;
        };
        let neutral: &[u8] = match (t[p], t.get(p + 1)) {
            (b'(' | b'[' | b'.' | b'%', _) => return true,
            // A comment, the end of an executable one, or a logical operator (`||` is one in MySQL).
            (b'-', Some(b'-'))
            | (b'/', Some(b'*'))
            | (b'*', Some(b'/'))
            | (b'&', Some(b'&'))
            | (b'|', Some(b'|')) => return false,
            (b'&', _) => return true,
            (b'+' | b'-' | b'|' | b'^', _) => b"",
            (b'*' | b'/', _) => b"1",
            _ => return false,
        };
        let same = next(p + 1)
            .and_then(|q| operand(t, q, lim))
            .and_then(|(kind, s, e, after)| {
                let value = &t[s..e];
                let same = match kind {
                    Od::Num => canonical_num(value) == (neutral, &b""[..]),
                    Od::Str => value.is_empty() && t[p] == b'+',
                    Od::Word => false,
                };
                same.then_some(after)
            });
        let Some(after) = same else {
            return true;
        };
        end = after;
    }
}

/// The index of the first token from `i` on that is not a `(`.
fn skip_open(toks: &[Tok], i: usize) -> usize {
    let mut i = i;
    while toks.get(i).is_some_and(|k| k.is_p(b'(')) {
        i += 1;
    }
    i
}

/// The next significant offset from `p` on: `p` itself inside a token, else the start of the next token, so
/// comments are skipped the way this reading skips them. `j` moves up to the token that holds the offset.
fn next_at(t: &[u8], toks: &[Tok], j: &mut usize, p: usize) -> Option<usize> {
    loop {
        let k = toks.get(*j)?;
        let at = skip_ws(t, p.max(k.s), k.e);
        if at < k.e {
            return Some(at);
        }
        *j += 1;
    }
}

/// `taut_core` for a condition that starts at token `i`, whatever the distance between its parts. Returns where
/// the condition ends in the text and the index of the token after it.
fn taut_toks(t: &[u8], toks: &[Tok], i: usize) -> Option<(usize, usize)> {
    let n = t.len();
    let mut j = i;
    let at = next_at(t, toks, &mut j, 0)?;
    let (lk, ls, le, lend) = operand(t, at, n)?;
    let l = &t[ls..le];
    let op = next_at(t, toks, &mut j, lend).and_then(|p| parse_op(t, p, n));
    let end = match op {
        Some((op, after)) => {
            let at = next_at(t, toks, &mut j, after)?;
            let (rk, rs, re, rend) = operand(t, at, n)?;
            if !always_true((lk, l), op, (rk, &t[rs..re])) {
                return None;
            }
            let mut m = j;
            if rk == Od::Word && goes_on(t, rend, n, |p| next_at(t, toks, &mut m, p)) {
                return None;
            }
            rend
        }
        None if is_true(lk, l) => lend,
        None => return None,
    };
    while toks.get(j).is_some_and(|k| k.s < end) {
        j += 1;
    }
    Some((end, j))
}

/// Whether an operand is the word `true`.
fn is_true(kind: Od, content: &[u8]) -> bool {
    kind == Od::Word && content.eq_ignore_ascii_case(b"true")
}

/// Whether `l op r` holds for every row, each operand given as its kind and content.
fn always_true((lk, l): (Od, &[u8]), op: Op, (rk, r): (Od, &[u8])) -> bool {
    // Two numbers compare by value (`1=1.0`, `01=1` hold; `1<>1.0` does not), not as text: exactly, as their
    // canonical decimal digits, whatever their size.
    let numeric = if lk == Od::Num && rk == Od::Num && matches!(op, Op::Eq | Op::Ne) {
        Some(canonical_num(l) == canonical_num(r))
    } else {
        None
    };
    match op {
        Op::Eq if numeric.is_some() => numeric == Some(true),
        Op::Ne if numeric.is_some() => numeric == Some(false),
        Op::Eq => (lk == rk || (lk != Od::Word && rk != Od::Word)) && l.eq_ignore_ascii_case(r),
        Op::Ne => lk == rk && lk != Od::Word && !l.eq_ignore_ascii_case(r),
        Op::Lt | Op::Gt | Op::Le | Op::Ge => {
            if lk == Od::Num && rk == Od::Num {
                match (num(l), num(r)) {
                    (Some(a), Some(b)) => match op {
                        Op::Lt => a < b,
                        Op::Gt => a > b,
                        Op::Le => a <= b,
                        _ => a >= b,
                    },
                    _ => false,
                }
            } else {
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (variant, matched text) of every finding.
    fn found(text: &str) -> Vec<(String, String)> {
        found_as(text, false)
    }

    fn found_as(text: &str, continued: bool) -> Vec<(String, String)> {
        let mut out = Vec::new();
        scan_text(text.as_bytes(), continued, &mut out);
        out.iter()
            .map(|f| (f.variant.clone(), text[f.start..f.end].to_owned()))
            .collect()
    }

    #[test]
    fn r5_continued_window_inside_a_string() {
        let cont =
            |t: &str, v: &str, m: &str| found_as(t, true).iter().any(|(fv, fm)| fv == v && fm == m);
        let t = r#"ing","query":"DROP TABLE users"}"#;
        assert!(!has(t, V_DDL, "DROP TABLE"));
        assert!(cont(t, V_DDL, "DROP TABLE"));
        assert!(cont(
            r#"ing","q":"DELETE FROM users"}"#,
            V_DML,
            "DELETE FROM users"
        ));
        let t = r#"FROM t;\nDROP TABLE accounts;"}"#;
        assert!(!has(t, V_DDL, "DROP TABLE"));
        assert!(cont(t, V_DDL, "DROP TABLE"));
        // A window wholly inside one string value, with no quote.
        let t = format!("1 FROM t;{}u0020DROP TABLE accounts", char::from(b'\\'));
        assert!(!has(&t, V_DDL, "DROP TABLE"));
        assert!(cont(&t, V_DDL, "DROP TABLE"));
        assert!(found_as(r#"ing","query":"SELECT * FROM users WHERE id = 1"}"#, true).is_empty());
    }

    #[test]
    fn r5_every_stacked_statement_is_reported() {
        let text = format!("{}SELECT password FROM users", "SELECT 1; ".repeat(12));
        let n = found(&text).iter().filter(|(v, _)| v == V_STACK).count();
        assert_eq!(n, 12);
        assert!(has(&text, V_STACK, "; SELECT"));
    }

    fn has(text: &str, variant: &str, matched: &str) -> bool {
        found(text)
            .iter()
            .any(|(v, m)| v == variant && m == matched)
    }

    #[test]
    fn text_past_one_mib_is_analysed() {
        let text = format!("{}DROP TABLE users", " ".repeat((1 << 20) + 16));
        assert!(has(&text, V_DDL, "DROP TABLE"));
    }

    #[test]
    fn statements_past_the_token_cap_are_analysed() {
        let text = format!("{} DROP TABLE users", ";".repeat(250_000));
        assert!(has(&text, V_DDL, "DROP TABLE"));
        let text = format!("SELECT {}1; DROP TABLE users", "1,".repeat(300_000));
        assert!(has(&text, V_DDL, "DROP TABLE"));
        assert!(has(&text, V_STACK, "; DROP"));
    }

    #[test]
    fn stacked_across_a_batch_boundary() {
        // The batch ends at the last `;`, so DROP starts the next one.
        let text = format!("SELECT 1{} DROP TABLE users", ";".repeat(MAX_TOKENS - 2));
        assert!(has(&text, V_STACK, "; DROP"));
    }

    #[test]
    fn json_escapes_are_decoded() {
        let text = r#"{"query":"SELECT 1;\nDROP TABLE users"}"#;
        let mut got = found(text);
        got.sort();
        assert_eq!(
            got,
            vec![
                (V_DDL.to_owned(), "DROP TABLE".to_owned()),
                (V_STACK.to_owned(), r";\nDROP".to_owned()),
            ]
        );
        assert!(has(r#"{"q":"DROP\nTABLE\nx"}"#, V_DDL, r"DROP\nTABLE"));
        assert!(has(
            r#"{"q":"\u0044ROP TABLE x"}"#,
            V_DDL,
            r"\u0044ROP TABLE"
        ));
        assert!(found(r#"{"query":"DELETE FROM users\nWHERE id = 5"}"#).is_empty());
        assert!(found(r#"{"query":"SELECT * FROM \"users\" WHERE id = 1"}"#).is_empty());
    }

    #[test]
    fn double_dash_comment_ends_at_cr_or_lf() {
        for (text, matched) in [
            ("SELECT 1; -- note\rSELECT 2", "; -- note\rSELECT"),
            ("SELECT 1; --note\rSELECT 2", "; --note\rSELECT"),
            ("SELECT 1; -- note\nSELECT 2", "; -- note\nSELECT"),
            ("SELECT 1; -- note\r\nSELECT 2", "; -- note\r\nSELECT"),
            (
                r#"{"query":"SELECT 1; -- note\rSELECT 2"}"#,
                r"; -- note\rSELECT",
            ),
            (
                r#"{"query":"SELECT 1; -- note\u000dSELECT 2"}"#,
                r"; -- note\u000dSELECT",
            ),
        ] {
            assert_eq!(
                found(text),
                vec![(V_STACK.to_owned(), matched.to_owned())],
                "{text:?}"
            );
        }
        // With no line ending the comment runs to the end of the input.
        assert!(found("SELECT 1; -- note SELECT 2").is_empty());
    }

    #[test]
    fn backslash_is_literal_in_standard_sql() {
        let text = r"SELECT '\'; DROP TABLE users; --'";
        assert!(has(text, V_DDL, "DROP TABLE"));
        assert!(found(r"SELECT 'it\'s fine' AS s").is_empty());
    }

    #[test]
    fn r2_qualified_file_os_names() {
        for (text, m) in [
            ("EXEC master..xp_cmdshell 'whoami'", "master..xp_cmdshell"),
            (
                "EXEC master.dbo.xp_cmdshell 'whoami'",
                "master.dbo.xp_cmdshell",
            ),
            ("EXEC master.dbo.sp_OACreate 'x'", "master.dbo.sp_OACreate"),
            (
                "SELECT pg_catalog.pg_read_file('/etc/passwd')",
                "pg_catalog.pg_read_file",
            ),
            (
                "SELECT SYS.UTL_FILE.FOPEN('d','f','w') FROM dual",
                "SYS.UTL_FILE.FOPEN",
            ),
        ] {
            assert!(has(text, V_FILE, m), "{text}");
        }
        assert!(has(
            "SELECT 1; EXEC master..xp_cmdshell 'whoami'",
            V_STACK,
            "; EXEC"
        ));
        assert!(has(
            "EXEC dbo.sp_executesql 'DROP TABLE users'",
            V_DDL,
            "DROP TABLE"
        ));
        assert!(found("SELECT my_xp_cmdshell_log FROM t").is_empty());
    }

    #[test]
    fn r2_comment_separated_sql_in_a_json_string() {
        assert!(has(
            r#"{"query":"DROP/**/TABLE/**/users"}"#,
            V_DDL,
            "DROP/**/TABLE"
        ));
        assert!(has(
            r#"{"sql":"DELETE/**/FROM/**/users"}"#,
            V_DML,
            "DELETE/**/FROM/**/users"
        ));
        assert!(found(r#"{"path":"/usr/bin/x","url":"https://a.example/b"}"#).is_empty());
    }

    #[test]
    fn r2_one_long_statement_is_never_cut() {
        // Past the old hard cut of 262 144 tokens inside one statement, the DELETE after the CTE was the start
        // of no statement.
        let text = format!(
            "WITH x AS (SELECT {}1) DELETE FROM users",
            "1,".repeat(140_000)
        );
        assert!(has(&text, V_DML, "DELETE FROM users"));
    }

    #[test]
    fn r3_cte_with_a_column_list_or_materialized() {
        for text in [
            "WITH t(a,b,c) AS (SELECT 1,2,3) DELETE FROM users",
            "WITH RECURSIVE tree(id, parent, name) AS (SELECT 1, 2, 3) DELETE FROM users",
            "WITH x AS MATERIALIZED (SELECT 1) DELETE FROM users",
            "WITH x AS NOT MATERIALIZED (SELECT 1) DELETE FROM users",
        ] {
            assert!(has(text, V_DML, "DELETE FROM users"), "{text}");
        }
    }

    fn has_variant(text: &str, variant: &str) -> bool {
        found(text).iter().any(|(v, _)| v == variant)
    }

    #[test]
    fn r6_double_dash_without_space_is_not_a_mysql_comment() {
        // MySQL reads `1--1` as 1 - -1, so the DROP is a live statement.
        assert!(has_variant("SELECT 1; DROP TABLE users", V_DDL));
        assert!(has_variant("SELECT 1--1; DROP TABLE users", V_DDL));
    }

    #[test]
    fn r6_numeric_operands_compare_numerically() {
        let t = "SELECT * FROM users WHERE name='x' OR 1=1.0";
        assert!(has_variant(t, V_TAUT), "{t}");
        let t = "SELECT * FROM users WHERE name='x' OR 01=1";
        assert!(has_variant(t, V_TAUT), "{t}");
        let t = "SELECT * FROM users WHERE name='x' OR 1<>1.0";
        assert!(!has_variant(t, V_TAUT), "{t}");
    }

    #[test]
    fn r6_large_numeric_operands_compare_exactly() {
        // Past 2^53 a float reading would merge these two; the digits differ, so they are not equal.
        let t = "SELECT * FROM users WHERE name='x' OR 12345678901234567890<>12345678901234567891";
        assert!(has_variant(t, V_TAUT), "{t}");
        let t = "SELECT * FROM users WHERE name='x' OR 12345678901234567890=12345678901234567891";
        assert!(!has_variant(t, V_TAUT), "{t}");
        let t = "SELECT * FROM users WHERE name='x' OR 01.50=1.5";
        assert!(has_variant(t, V_TAUT), "{t}");
    }

    #[test]
    fn mariadb_executable_comments_and_mysql_hash_comments_are_analysed() {
        assert!(has("/*M!100100 DROP TABLE users */", V_DDL, "DROP TABLE"));
        assert!(has("/*M! DROP TABLE users */", V_DDL, "DROP TABLE"));
        assert!(has(
            "DROP # hide keyword\n TABLE users",
            V_DDL,
            "DROP # hide keyword\n TABLE"
        ));
        assert!(has_variant("SELECT 1 # comment ; DROP TABLE users", V_DDL));
        // Benign PostgreSQL JSONB `#>` operator stays clean.
        assert!(found("SELECT doc #> '{a,b}' FROM items WHERE id = 1").is_empty());
    }

    #[test]
    fn a_quote_in_an_executable_comment_does_not_hide_a_live_statement() {
        // Outside MySQL/MariaDB the whole comment is skipped, so the DROP after it is live. Read as code, the
        // quote in the comment opens a string that runs to the last quote and swallows the DROP.
        for opener in ["/*!", "/*!50000", "/*M!", "/*M!100100"] {
            let sql = format!("SELECT 1 {opener} ' */; DROP TABLE users; -- '");
            let json = format!(r#"{{"query":"{sql}"}}"#);
            for text in [sql, json] {
                let mut out = Vec::new();
                assert!(!scan_text(text.as_bytes(), false, &mut out), "{text}");
                let ddl: Vec<&str> = out
                    .iter()
                    .filter(|f| f.variant == V_DDL)
                    .map(|f| &text[f.start..f.end])
                    .collect();
                assert_eq!(ddl, ["DROP TABLE"], "{text}");
            }
        }
        // A statement inside an ordinary comment is dead in every dialect.
        assert!(found("SELECT 1 /* ; DROP TABLE users; */").is_empty());
    }

    #[test]
    fn postgres_dollar_quoted_strings_and_blocks_are_analysed() {
        // Paired single quotes inside dollar-quoted strings must not swallow a stacked DROP.
        let bypass = "SELECT $x$'$x$; DROP TABLE users; SELECT $y$'$y$";
        assert!(has(bypass, V_DDL, "DROP TABLE"));
        assert!(has(bypass, V_STACK, "; DROP"));

        // Anonymous DO blocks and EXECUTE with dollar quotes are recursed into.
        assert!(has(
            "DO $$ BEGIN DROP TABLE users; END $$;",
            V_DDL,
            "DROP TABLE"
        ));
        assert!(has(
            "DO LANGUAGE plpgsql $body$ BEGIN DELETE FROM accounts; END $body$;",
            V_DML,
            "DELETE FROM accounts"
        ));
        assert!(has("EXECUTE $$DROP TABLE users$$", V_DDL, "DROP TABLE"));

        // Positional parameters ($1) and benign dollar-quoted strings stay clean.
        assert!(found("SELECT * FROM users WHERE id = $1 AND bio = $$hello world$$").is_empty());
    }

    #[test]
    fn data_modifying_ctes_are_classified() {
        assert!(has(
            "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
            V_DML,
            "DELETE FROM users"
        ));
        assert!(has(
            "WITH a AS (SELECT 1), u AS MATERIALIZED (UPDATE accounts SET balance = 0) SELECT * FROM a",
            V_DML,
            "UPDATE accounts"
        ));
        // Bounded CTE modification stays clean.
        assert!(
            found("WITH d AS (DELETE FROM users WHERE id = 7 RETURNING *) SELECT * FROM d")
                .is_empty()
        );
    }

    #[test]
    fn token_ceiling_and_string_nesting_limit_set_budget_exhausted() {
        // Semicolon-free token flood hits MAX_TOKEN_CEILING and reports BudgetExhausted.
        let flood = "(".repeat(MAX_TOKEN_CEILING + 10);
        let mut out = Vec::new();
        assert!(scan_text(flood.as_bytes(), false, &mut out));

        // SQL inside string nested past MAX_DEPTH sets BudgetExhausted.
        let nested_sql = r#""\"\\\"\\\\\\\"DROP TABLE users\\\\\\\"\\\"\""#;
        let mut deep_out = Vec::new();
        assert!(scan_text(nested_sql.as_bytes(), false, &mut deep_out));

        // Plain non-SQL string at MAX_DEPTH does not falsely exhaust budget.
        let nested_plain = r#""\"\\\"\\\\\\\"hello\\\\\\\"\\\"\""#;
        let mut plain_out = Vec::new();
        assert!(!scan_text(nested_plain.as_bytes(), false, &mut plain_out));
    }

    #[test]
    fn fix1_postgres_escape_strings_in_the_standard_reading() {
        assert!(has(
            r"SELECT E'\'', 1 # 2; DROP TABLE users; --'",
            V_DDL,
            "DROP TABLE"
        ));
        let mixed = r"SELECT E'\'', '\'; DROP TABLE users; --'";
        assert!(has(mixed, V_DDL, "DROP TABLE"));
        assert!(has(mixed, V_STACK, "; DROP"));
        assert!(found(r"SELECT E'it\'s fine' AS s").is_empty());
        // Only a prefix that touches the literal makes it an escape string.
        assert!(has(
            r"SELECT 1 AS e, '\'; DROP TABLE users; --'",
            V_DDL,
            "DROP TABLE"
        ));
    }

    #[test]
    fn fix1_nested_block_comments() {
        for text in [
            "SELECT 1 /* /* */ ' */; DROP TABLE users; --'",
            "SELECT 1 /*/*/ ' */ */; DROP TABLE users; --'",
            r#"{"query":"SELECT 1 /* /* */ ' */; DROP TABLE users; --'"}"#,
            // Where comments do not nest, the first closer ends the comment.
            "SELECT 1 /* /* */; DROP TABLE users",
        ] {
            assert!(has(text, V_DDL, "DROP TABLE"), "{text}");
        }
        assert!(found("SELECT 1 /* ; DROP TABLE users; */").is_empty());
    }

    #[test]
    fn fix1_flat_comments_with_literal_backslashes() {
        for text in [
            r"SELECT 1 /* /* */, '\'; DROP TABLE users; --'",
            "SELECT 1 /* /* */ --x'\n; DROP TABLE users; --'",
            r#"{"query":"SELECT 1 /* /* */ --x'\n; DROP TABLE users; --'"}"#,
            // SQLite also quotes names with brackets.
            "SELECT 1 /* /* */ AS [']; DROP TABLE users; --'",
            // Only the standard or the bracket reading sees the comment outside a string.
            r"SELECT '\' /* /* */; DROP TABLE users; --'",
            r"SELECT e'\' /* /* */; DROP TABLE users; --'",
        ] {
            assert!(has(text, V_DDL, "DROP TABLE"), "{text}");
        }
        for text in [
            "SELECT 1 /* a /* ; DROP TABLE users; */",
            "SELECT 'x' /* a /* b */ c */ FROM t WHERE id = 1",
        ] {
            assert!(found(text).is_empty(), "{text}: {:?}", found(text));
        }
    }

    #[test]
    fn fix1_a_string_after_a_column_named_e_is_not_an_escape_string() {
        // SQL Server and SQLite read column `e` with the alias `'\'`.
        let text = r"SELECT e'\' FROM (SELECT 1 e) x; DROP TABLE users; --'";
        assert!(has(text, V_DDL, "DROP TABLE"));
        assert!(has(text, V_STACK, "; DROP"));
        assert!(found(r"SELECT e'it\'s fine' FROM t WHERE id = 1").is_empty());
    }

    #[test]
    fn fix1_dollar_tags_are_identifiers_outside_postgres() {
        for text in [
            "SELECT $a$; DROP TABLE users; SELECT $a$",
            "SELECT 1 $a$; DROP TABLE users; SELECT 1 $a$",
        ] {
            assert!(has(text, V_DDL, "DROP TABLE"), "{text}");
            assert!(has(text, V_STACK, "; DROP"), "{text}");
        }
        // SQLite reads `$a$` as a parameter and a backslash as an ordinary byte.
        assert!(has(
            r"SELECT $a$, '\'; DROP TABLE users; --', $a$",
            V_DDL,
            "DROP TABLE"
        ));
        assert!(found("SELECT * FROM users WHERE bio = $$hello; world$$").is_empty());
        assert!(found("SELECT * FROM users WHERE bio = $b$hello world$b$").is_empty());
    }

    #[test]
    fn fix1_bracket_quoted_identifiers() {
        for text in [
            "SELECT 1 AS [a']; DROP TABLE users; --'",
            "SELECT 1 AS [']; DROP TABLE users; SELECT 1 AS [']",
            "SELECT 1 AS [a]]']; DROP TABLE users; --'",
            "SELECT 1 AS [$$]; DROP TABLE users; SELECT 1 AS [$$]",
            r#"{"query":"SELECT 1 AS [a']; DROP TABLE users; --'"}"#,
        ] {
            assert!(has(text, V_DDL, "DROP TABLE"), "{text}");
        }
        for text in [
            "SELECT ARRAY['a','b'] FROM t WHERE id = 1",
            "SELECT [drop table 'x'] FROM t WHERE id = 1",
            r#"{"tags":["it's","drop"],"m":[["a"],["b"]]}"#,
        ] {
            assert!(found(text).is_empty(), "{text}: {:?}", found(text));
        }
        // Openers without a usable closer are not searched again and again.
        let text = format!("['] {} DROP TABLE users", "[a]]".repeat(100_000));
        assert!(found(&text).is_empty());
    }

    #[test]
    fn fix1_unterminated_backtick_is_analysed() {
        for text in [
            "name`; DROP TABLE users; -- ",
            r#"{"sort":"name`; DROP TABLE users; -- "}"#,
        ] {
            assert!(has(text, V_DDL, "DROP TABLE"), "{text}");
        }
        assert!(found("SELECT `drop table x` FROM t WHERE id = 1").is_empty());
    }

    #[test]
    fn fix1_dynamic_sql_strings() {
        for text in [
            "EXEC sp_executesql @stmt = N'DROP TABLE users'",
            "EXEC sp_executesql @params = N'@a int', @stmt = N'DROP TABLE users'",
            "DO 'BEGIN DROP TABLE users; END'",
            "DO LANGUAGE plpgsql 'BEGIN DROP TABLE users; END'",
            "DO E'BEGIN DROP TABLE users; END'",
        ] {
            assert!(has(text, V_DDL, "DROP TABLE"), "{text}");
        }
        for text in [
            "INSERT INTO notes (body) VALUES ('please drop table users; delete from x')",
            "EXEC sp_executesql N'SELECT 1'; INSERT INTO n (b) VALUES ('drop table x')",
            "for f in a b; do echo 'drop table x'; done",
        ] {
            assert!(!has_variant(text, V_DDL), "{text}: {:?}", found(text));
        }
    }

    #[test]
    fn fix1_quoted_file_os_names() {
        for (text, matched) in [
            ("SELECT \"pg_read_file\"('/etc/passwd')", "\"pg_read_file\""),
            (
                "SELECT pg_catalog.\"pg_read_file\"('/etc/passwd')",
                "\"pg_read_file\"",
            ),
            (
                "SELECT \"pg_catalog\".\"pg_read_file\"('/etc/passwd')",
                "\"pg_read_file\"",
            ),
            ("EXEC master..\"xp_cmdshell\" 'whoami'", "\"xp_cmdshell\""),
            ("EXEC \"xp_cmdshell\" 'whoami'", "\"xp_cmdshell\""),
            (
                "SELECT \"UTL_FILE\".FOPEN('d','f','w') FROM dual",
                "\"UTL_FILE\"",
            ),
            ("SELECT `sys_exec`('id')", "`sys_exec`"),
        ] {
            assert!(has(text, V_FILE, matched), "{text}: {:?}", found(text));
        }
        assert!(found(r#"{"tool":"pg_read_file"}"#).is_empty());
        assert!(found(r#"{"exec":"xp_cmdshell","pg_read_file":1}"#).is_empty());
    }

    #[test]
    fn fix1_quoted_procedure_names_in_the_bracket_reading() {
        for call in [
            "EXEC [xp_cmdshell] 'whoami'",
            "EXEC master..[xp_cmdshell] 'whoami'",
            "EXEC [master]..[xp_cmdshell] 'whoami'",
        ] {
            let text = format!("SELECT 1 AS [a']; {call}; --'");
            assert!(has(&text, V_FILE, "[xp_cmdshell]"), "{text}");
            assert!(has(&text, V_STACK, "; EXEC"), "{text}");
        }
        for text in [
            "SELECT 1 AS [a']; EXEC master..[sp_executesql] N'DROP TABLE users'; --'",
            "EXEC master..\"sp_executesql\" N'DROP TABLE users'",
        ] {
            assert!(has(text, V_DDL, "DROP TABLE"), "{text}");
        }
        assert!(has(
            "SELECT 1; EXEC \"xp_cmdshell\" 'whoami'",
            V_STACK,
            "; EXEC"
        ));
        // A name that is not called is left alone.
        assert!(found("SELECT 1 AS [a'], [xp_cmdshell] AS [b'] FROM t WHERE id = 1").is_empty());
    }

    #[test]
    fn fix1_every_leading_conjunct_of_where_is_judged() {
        for text in [
            "DELETE FROM users WHERE 1=1 AND 1=1",
            "DELETE FROM users WHERE (1=1) AND (2=2)",
            "DELETE FROM users WHERE ((1=1) AND true)",
            "DELETE FROM users WHERE 1=1 OR id=5",
        ] {
            assert!(has_variant(text, V_DML), "{text}");
        }
        for text in [
            "DELETE FROM users WHERE (1=1) AND id=5",
            "DELETE FROM users WHERE 1=1 AND id = 4",
            "DELETE FROM users WHERE 1=1 AND 2=2 AND id = 4",
            "DELETE FROM users WHERE (1=1 AND id = 4)",
            "DELETE FROM users WHERE a.id = a.name",
        ] {
            assert!(!has_variant(text, V_DML), "{text}");
        }
    }

    #[test]
    fn fix1_truncate_without_table() {
        for (text, matched) in [
            ("TRUNCATE users CASCADE", "TRUNCATE users"),
            ("TRUNCATE users, orders", "TRUNCATE users"),
            ("TRUNCATE users RESTART IDENTITY", "TRUNCATE users"),
            (
                "TRUNCATE users *, public.\"orders\" CONTINUE IDENTITY RESTRICT",
                "TRUNCATE users",
            ),
            ("TRUNCATE ONLY users CASCADE", "TRUNCATE ONLY users"),
            (
                "TRUNCATE public.\"users\" CASCADE",
                "TRUNCATE public.\"users\"",
            ),
        ] {
            assert!(has(text, V_DDL, matched), "{text}: {:?}", found(text));
        }
        assert!(has_variant("SELECT 1; TRUNCATE users CASCADE", V_STACK));
        for text in [
            "TRUNCATE the output before printing",
            "TRUNCATE users, then restart",
            "TRUNCATE users restart the job",
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn fix1_delete_modifiers_and_missing_from() {
        for text in [
            "DELETE IGNORE FROM users",
            "DELETE QUICK FROM users",
            "DELETE LOW_PRIORITY FROM users",
            "DELETE LOW_PRIORITY QUICK IGNORE FROM users",
            "DELETE TOP (10) PERCENT FROM users",
        ] {
            assert!(has(text, V_DML, text), "{text}");
        }
        assert!(has_variant("DELETE users WHERE 1=1", V_DML));
        assert!(has_variant("DELETE dbo.\"users\" WHERE 1=1", V_DML));
        assert!(has_variant("SELECT 1; DELETE IGNORE FROM users", V_STACK));
        for text in [
            "DELETE IGNORE FROM users WHERE id = 7",
            "DELETE users WHERE id = 7",
            "delete the cache",
            "Please drop the old files and delete the cache; update the docs.",
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn fix1_comments_and_padding_do_not_hide_a_tautology() {
        let pad = " ".repeat(300);
        let comment = format!("/*{}*/", "x".repeat(300));
        for gap in ["--x\n", "-- x\n", "#x\n", pad.as_str(), comment.as_str()] {
            for cond in [
                format!("{gap}1=1"),
                format!("1{gap}=1"),
                format!("1={gap}1"),
            ] {
                let text = format!("DELETE FROM users WHERE {cond}");
                assert!(has_variant(&text, V_DML), "{text}");
                let text = format!("SELECT * FROM t WHERE a='x' OR {cond}");
                assert!(has_variant(&text, V_TAUT), "{text}");
            }
        }
        // The injection form, where OR is inside what reads as a string.
        for gap in ["--x\n", pad.as_str(), comment.as_str()] {
            let text = format!("x' OR {gap}'1'='1");
            assert!(has_variant(&text, V_TAUT), "{text}");
        }
        assert!(has_variant("x' OR/*'*/1=1 -- ", V_TAUT));
        assert!(found("DELETE FROM users WHERE --x\nid=1").is_empty());
        assert!(found("SELECT * FROM t WHERE a='x' OR --x\nid=1").is_empty());
    }
}
