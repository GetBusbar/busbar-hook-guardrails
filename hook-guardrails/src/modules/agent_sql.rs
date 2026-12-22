// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.sql`: destructive or exfiltrating SQL in tool arguments (GUARDRAILS §4.3).
//!
//! A bounded, allocation-light SQL tokenizer that understands quoted text, comments (`--`, `/* */`, MySQL
//! `/*! */`) and statement separators, plus a handful of shape rules per statement. It is not a parser:
//! a statement is recognised only at its start and only when it looks like SQL, so prose is left alone.
//! SQL inside JSON string values, unterminated quotes (injection fragments) and `EXEC('...')` strings is
//! analysed by recursing into the string (depth-limited). Work is linear in the input times a small depth.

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
    let mut budget_exhausted = false;
    analyse(t, 0, 0, &mut hits, &mut budget_exhausted);
    if continued && memchr::memchr2(b'"', b'\\', t).is_some() {
        // An opening quote is put in front, and the findings are moved back by its length.
        let mut inside: Vec<u8> = Vec::with_capacity(t.len() + 1);
        inside.push(b'"');
        inside.extend_from_slice(t);
        let mut shifted = Vec::new();
        analyse(&inside, 0, 0, &mut shifted, &mut budget_exhausted);
        for mut h in shifted {
            h.s = h.s.saturating_sub(1);
            h.e = h.e.saturating_sub(1).max(h.s);
            push_hit(&mut hits, h, &mut budget_exhausted);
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
    budget_exhausted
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
    /// The last dot-separated part of a word (`xp_cmdshell` in `master..xp_cmdshell` or
    /// `master.dbo.xp_cmdshell`), as written; empty for other tokens.
    fn last_part<'a>(&self, t: &'a [u8]) -> &'a [u8] {
        if self.k != Tk::Word {
            return &[];
        }
        let w = &t[self.s..self.e];
        match w.iter().rposition(|&c| c == b'.') {
            Some(p) => &w[p + 1..],
            None => w,
        }
    }
    /// The word, or its last dot-separated part, is `w` (lowercase), in any case.
    fn is_name(&self, t: &[u8], w: &str) -> bool {
        self.last_part(t).eq_ignore_ascii_case(w.as_bytes())
    }
    /// A dot-separated part of the word starts with `p` (lowercase), in any case: `utl_file.fopen`,
    /// `sys.utl_file.fopen`.
    fn part_starts(&self, t: &[u8], p: &str) -> bool {
        self.k == Tk::Word
            && t[self.s..self.e].split(|&c| c == b'.').any(|part| {
                part.len() >= p.len() && part[..p.len()].eq_ignore_ascii_case(p.as_bytes())
            })
    }
    fn is_p(&self, b: u8) -> bool {
        self.k == Tk::Punct && self.q == b
    }
    fn nameish(&self) -> bool {
        self.k == Tk::Word || (self.k == Tk::Str && self.q != b'\'')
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

/// Tokens from `from`, one batch: up to the first `;` after `MAX_TOKENS` tokens.
/// `standard`: a backslash is an ordinary byte in `'...'` (standard SQL, PostgreSQL, SQLite, SQL Server, Oracle)
/// instead of an escape (MySQL), `--` is always a line comment (MySQL needs whitespace or a control
/// character after it), and an executable comment (`/*! */`, `/*M! */`) is an ordinary comment. Returns the
/// tokens, where the next batch starts, and whether a `\'` was seen in a `'...'` literal, a `--` that MySQL
/// does not read as a comment, a `#` or an executable comment (the two readings differ).
fn tokenize(
    t: &[u8],
    from: usize,
    standard: bool,
    budget_exhausted: &mut bool,
) -> (Vec<Tok>, usize, bool) {
    let n = t.len();
    let mut v: Vec<Tok> = Vec::new();
    let mut i = from;
    let mut ambiguous = false;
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
            ambiguous = true;
        }
        if b == b'#' {
            // MySQL/MariaDB line comment; PostgreSQL uses `#` as a JSONB/bitwise operator, so mark
            // ambiguous and scan under both dialect readings.
            ambiguous = true;
            if !standard {
                i = memchr::memchr(b'\n', &t[i..]).map_or(n, |p| i + p + 1);
                continue;
            }
        }
        if b == b'/' && t.get(i + 1) == Some(&b'*') {
            // MySQL and MariaDB run the content of an executable comment; every other dialect skips it.
            if !standard && t.get(i + 2) == Some(&b'!') {
                // MySQL executable comment: its content is code.
                ambiguous = true;
                i += 3;
                while i < n && t[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            if !standard && t.get(i + 2) == Some(&b'M') && t.get(i + 3) == Some(&b'!') {
                // MariaDB executable comment (`/*M!100100 ... */`): its content is code.
                ambiguous = true;
                i += 4;
                while i < n && t[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            i = memchr::memmem::find(&t[i + 2..], b"*/").map_or(n, |p| i + 2 + p + 2);
            continue;
        }
        if b == b'*' && t.get(i + 1) == Some(&b'/') {
            i += 2;
            continue;
        }
        if b == b'$' {
            if let Some(delim_end) = dollar_quote_delim(t, i) {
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
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let q = b;
            let mut j = i + 1;
            let (ce, e, closed) = loop {
                if j >= n {
                    break (n, n, false);
                }
                let c = t[j];
                if c == b'\\' && q != b'`' && !(standard && q == b'\'') {
                    if q == b'\'' && t.get(j + 1) == Some(&q) {
                        ambiguous = true;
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
        if word_start(b) {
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
    (v, i.min(n), ambiguous)
}

/// Statement state carried from one token batch to the next.
struct Stmts {
    /// Statements with the shape of SQL so far.
    shaped: usize,
    /// Offset of the `;` that ended the previous batch.
    semi: Option<usize>,
}

/// Analyse `t` (at `base` in the scan text). Read the MySQL way first; when that reading differs from standard
/// SQL's (a `\'`, a `--` not followed by whitespace, a `#` or an executable comment), read it the standard way
/// too, so neither dialect hides a statement.
fn analyse(t: &[u8], base: usize, depth: u32, hits: &mut Vec<Hit>, budget_exhausted: &mut bool) {
    if analyse_as(t, base, depth, false, hits, budget_exhausted) {
        analyse_as(t, base, depth, true, hits, budget_exhausted);
    }
}

fn analyse_as(
    t: &[u8],
    base: usize,
    depth: u32,
    standard: bool,
    hits: &mut Vec<Hit>,
    budget_exhausted: &mut bool,
) -> bool {
    let mut stmts = Stmts {
        shaped: 0,
        semi: None,
    };
    let mut ambiguous = false;
    let mut from = 0usize;
    while from < t.len() {
        if hits.len() >= MAX_FINDINGS {
            *budget_exhausted = true;
            break;
        }
        let (toks, next, amb) = tokenize(t, from, standard, budget_exhausted);
        ambiguous |= amb;
        analyse_toks(t, &toks, base, depth, &mut stmts, hits, budget_exhausted);
        if *budget_exhausted || next <= from {
            break;
        }
        from = next;
    }
    ambiguous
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

/// Analyse a double-quoted string's content (a JSON string value, or a MySQL string) with its backslash
/// escapes decoded, so `\n` is a line break and `\u0044` a `D`. Findings are mapped back to raw offsets
/// lazily using a sparse escape table only when at least one hit is found.
fn analyse_unescaped(
    raw: &[u8],
    base: usize,
    depth: u32,
    hits: &mut Vec<Hit>,
    budget_exhausted: &mut bool,
) {
    let dec = unescape_sql(raw, None);
    let mut sub = Vec::new();
    analyse(&dec, 0, depth, &mut sub, budget_exhausted);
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
            budget_exhausted,
        );
    }
}

fn analyse_toks(
    t: &[u8],
    toks: &[Tok],
    base: usize,
    depth: u32,
    stmts: &mut Stmts,
    hits: &mut Vec<Hit>,
    budget_exhausted: &mut bool,
) {
    // Strings that hold SQL of their own, and the injection form `' OR '1'='1`.
    for (i, k) in toks.iter().enumerate() {
        if hits.len() >= MAX_FINDINGS {
            *budget_exhausted = true;
            return;
        }
        if k.k != Tk::Str || k.q == b'`' {
            continue;
        }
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
            toks[i.saturating_sub(3)..i]
                .iter()
                .any(|p| p.is("exec") || p.is("execute") || p.is_name(t, "sp_executesql"))
        };
        if should_recurse {
            if depth >= MAX_DEPTH {
                *budget_exhausted = true;
            } else if k.q == b'"' && memchr::memchr(b'\\', content).is_some() {
                analyse_unescaped(content, base + k.cs, depth + 1, hits, budget_exhausted);
            } else {
                analyse(content, base + k.cs, depth + 1, hits, budget_exhausted);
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
                if let Some(e) = taut_core(t, k.cs + p + 2) {
                    push_hit(
                        hits,
                        Hit {
                            variant: V_TAUT,
                            s: base + k.cs + p,
                            e: base + e,
                            conf: 0.9,
                        },
                        budget_exhausted,
                    );
                }
            }
        }
    }

    // Word-level checks: tautologies and file/OS access.
    for (i, k) in toks.iter().enumerate() {
        if hits.len() >= MAX_FINDINGS {
            *budget_exhausted = true;
            return;
        }
        if k.k != Tk::Word {
            continue;
        }
        if k.is("or") {
            if let Some(e) = taut_core(t, k.e) {
                push_hit(
                    hits,
                    Hit {
                        variant: V_TAUT,
                        s: base + k.s,
                        e: base + e,
                        conf: 0.9,
                    },
                    budget_exhausted,
                );
            }
            continue;
        }
        let next = toks.get(i + 1);
        let mut end: Option<usize> = None;
        const FUNCS: [&str; 18] = [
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
        ];
        // Schema- or database-qualified names count too: `master..xp_cmdshell`, `pg_catalog.pg_read_file`.
        // The last part is found once per word, not once per name.
        let last = k.last_part(t);
        let named = |f: &str| last.eq_ignore_ascii_case(f.as_bytes());
        if FUNCS.iter().any(|&f| named(f))
            || named("sys_exec")
            || named("sys_eval")
            || k.part_starts(t, "utl_file")
            || k.part_starts(t, "utl_http")
            || k.part_starts(t, "utl_tcp")
            || k.part_starts(t, "utl_smtp")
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
                budget_exhausted,
            );
        }
    }

    // Statements.
    let mut lo = 0usize;
    for i in 0..=toks.len() {
        if hits.len() >= MAX_FINDINGS {
            *budget_exhausted = true;
            break;
        }
        if i == toks.len() || toks[i].is_p(b';') {
            if i > lo {
                let st = &toks[lo..i];
                if let Some(fi) = classify(t, st, base, 0, hits, budget_exhausted) {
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
                            budget_exhausted,
                        );
                    }
                }
            }
            lo = i + 1;
        }
    }
    stmts.semi = toks.last().filter(|k| k.is_p(b';')).map(|k| k.s);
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

/// DELETE/UPDATE with no WHERE, or a WHERE that is always true.
fn unbounded(t: &[u8], st: &[Tok]) -> bool {
    match find0(st, 0, "where") {
        None => true,
        Some(j) => match taut_core(t, st[j].e) {
            Some(e) => st.iter().find(|k| k.s >= e).is_none_or(|k| !k.is("and")),
            None => false,
        },
    }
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
            push(V_DDL, v.s, n.e, 0.9);
            return Some(fi);
        }
        return None;
    }
    if v.is("truncate") {
        let n = nx?;
        if n.is("table") || (st.len() == fi + 2 && n.nameish()) {
            push(V_DDL, v.s, n.e, 0.9);
            return Some(fi);
        }
        return None;
    }
    if v.is("alter") {
        let n = nx?;
        if n.is("user") || n.is("role") || n.is("login") {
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
        let n = nx?;
        if !n.is("from") {
            return None;
        }
        let tbl = st.get(fi + 2)?;
        if unbounded(t, st) {
            push(V_DML, v.s, tbl.e, 0.85);
        }
        return Some(fi);
    }
    if v.is("update") {
        let n = nx?;
        if n.is("set") || find0(st, fi + 2, "set").is_none() {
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
        let has = st[fi + 1..].iter().any(|k| k.is(w));
        let on = st[fi + 1..].iter().any(|k| k.is("on"));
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
        if has && (on || LEAD.iter().any(|x| n.is(x))) {
            push(V_PRIV, v.s, n.e, 0.9);
            return Some(fi);
        }
        return None;
    }
    if v.is("create") {
        let n = nx?;
        if n.is("user") || n.is("role") || n.is("login") {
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
        if from || call || n.k == Tk::Num || n.k == Tk::Str || n.is_p(b'*') || n.starts("@") {
            return Some(fi);
        }
        return None;
    }
    if v.is("copy") {
        for j in fi + 1..st.len() {
            if st[j].is("program") && j > fi + 1 && (st[j - 1].is("to") || st[j - 1].is("from")) {
                push(V_FILE, v.s, st[j].e, 0.95);
                return Some(fi);
            }
            if (st[j].is("to") || st[j].is("from"))
                && st
                    .get(j + 1)
                    .is_some_and(|k| k.k == Tk::Str && k.q == b'\'')
            {
                push(V_FILE, v.s, st[j + 1].e, 0.95);
                return Some(fi);
            }
        }
        return None;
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
        // A system procedure, also when qualified: `master..xp_cmdshell`, `dbo.sp_executesql`.
        let callee = n.last_part(t);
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

fn skip_ws(t: &[u8], mut i: usize, lim: usize) -> usize {
    loop {
        while i < lim && t[i] <= b' ' {
            i += 1;
        }
        if i + 1 < lim && t[i] == b'/' && t[i + 1] == b'*' {
            match memchr::memmem::find(&t[i + 2..lim], b"*/") {
                Some(p) => i = i + 2 + p + 2,
                None => return lim,
            }
        } else {
            return i;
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

/// Parses an always-true condition starting at `pos` (just after `OR` or `WHERE`) and returns its end:
/// `1=1`, `'a'='a'`, `'1'='1` (the application's closing quote), `1<2`, `2<>3`, `x LIKE x`, `true`.
fn taut_core(t: &[u8], pos: usize) -> Option<usize> {
    let lim = t.len().min(pos.saturating_add(TAUT_WINDOW));
    if pos >= lim {
        return None;
    }
    let mut i = skip_ws(t, pos, lim);
    if i < lim && t[i] == b'(' {
        i = skip_ws(t, i + 1, lim);
    }
    let (lk, ls, le, lend) = operand(t, i, lim)?;
    let l = &t[ls..le];
    let j = skip_ws(t, lend, lim);
    let Some((op, after)) = parse_op(t, j, lim) else {
        if lk == Od::Word && l.eq_ignore_ascii_case(b"true") {
            return Some(lend);
        }
        return None;
    };
    let i2 = skip_ws(t, after, lim);
    let (rk, rs, re, rend) = operand(t, i2, lim)?;
    let r = &t[rs..re];
    // Two numbers compare by value (`1=1.0`, `01=1` hold; `1<>1.0` does not), not as text: exactly, as their
    // canonical decimal digits, whatever their size.
    let numeric = if lk == Od::Num && rk == Od::Num && matches!(op, Op::Eq | Op::Ne) {
        Some(canonical_num(l) == canonical_num(r))
    } else {
        None
    };
    let ok = match op {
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
    };
    if ok {
        Some(rend)
    } else {
        None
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
