// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.sql`: destructive or exfiltrating SQL in tool arguments (GUARDRAILS §4.3).
//!
//! A bounded, allocation-light SQL tokenizer that understands quoted text, comments (`--`, `/* */`, MySQL
//! `/*! */`) and statement separators, plus a handful of shape rules per statement. It is not a parser:
//! a statement is recognised only at its start and only when it looks like SQL, so prose is left alone.
//! SQL inside JSON string values, unterminated quotes (injection fragments) and `EXEC('...')` strings is
//! analysed by recursing into the string (depth-limited). Work is linear in the input times a small depth.

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name (`module:` in the definition).
pub const NAME: &str = "agent_sql";

const MAX_INPUT: usize = 1 << 20;
const MAX_TOKENS: usize = 200_000;
const MAX_DEPTH: u32 = 3;
const MAX_STACKED: usize = 8;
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
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let t = if text.len() > MAX_INPUT {
            &text[..MAX_INPUT]
        } else {
            text
        };
        let mut hits = Vec::new();
        analyse(t, 0, 0, &mut hits);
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
    lc: [u8; 24],
    lcl: usize,
}

impl Tok {
    fn is(&self, w: &str) -> bool {
        self.k == Tk::Word
            && self.e - self.s == w.len()
            && w.len() <= 24
            && &self.lc[..w.len()] == w.as_bytes()
    }
    fn starts(&self, p: &str) -> bool {
        self.k == Tk::Word
            && p.len() <= 24
            && self.lcl >= p.len()
            && &self.lc[..p.len()] == p.as_bytes()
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

fn tokenize(t: &[u8]) -> Vec<Tok> {
    let n = t.len();
    let mut v: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    let blank = |k: Tk, s: usize, e: usize, q: u8| Tok {
        k,
        s,
        e,
        cs: s,
        ce: e,
        closed: true,
        q,
        lc: [0; 24],
        lcl: 0,
    };
    while i < n && v.len() < MAX_TOKENS {
        let b = t[i];
        if b <= b' ' {
            i += 1;
            continue;
        }
        if b == b'-' && t.get(i + 1) == Some(&b'-') {
            i = memchr::memchr(b'\n', &t[i..]).map_or(n, |p| i + p + 1);
            continue;
        }
        if b == b'/' && t.get(i + 1) == Some(&b'*') {
            if t.get(i + 2) == Some(&b'!') {
                // MySQL executable comment: its content is code.
                i += 3;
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
        if b == b'\'' || b == b'"' || b == b'`' {
            let q = b;
            let mut j = i + 1;
            let (ce, e, closed) = loop {
                if j >= n {
                    break (n, n, false);
                }
                let c = t[j];
                if c == b'\\' && q != b'`' {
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
            for (idx, &c) in t[i..j].iter().take(24).enumerate() {
                tok.lc[idx] = c.to_ascii_lowercase();
            }
            tok.lcl = (j - i).min(24);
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
    v
}

fn analyse(t: &[u8], base: usize, depth: u32, hits: &mut Vec<Hit>) {
    let toks = tokenize(t);

    // Strings that hold SQL of their own, and the injection form `' OR '1'='1`.
    for (i, k) in toks.iter().enumerate() {
        if k.k != Tk::Str || k.q == b'`' {
            continue;
        }
        let content = &t[k.cs..k.ce];
        if content.is_empty() {
            continue;
        }
        let recurse = if depth >= MAX_DEPTH {
            false
        } else if !k.closed {
            true
        } else if k.q == b'"' {
            content
                .iter()
                .any(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\'' | b';' | b'('))
        } else {
            toks[i.saturating_sub(3)..i]
                .iter()
                .any(|p| p.is("exec") || p.is("execute") || p.is("sp_executesql"))
        };
        if recurse {
            analyse(content, base + k.cs, depth + 1, hits);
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
                    hits.push(Hit {
                        variant: V_TAUT,
                        s: base + k.cs + p,
                        e: base + e,
                        conf: 0.9,
                    });
                }
            }
        }
    }

    // Word-level checks: tautologies and file/OS access.
    for (i, k) in toks.iter().enumerate() {
        if k.k != Tk::Word {
            continue;
        }
        if k.is("or") {
            if let Some(e) = taut_core(t, k.e) {
                hits.push(Hit {
                    variant: V_TAUT,
                    s: base + k.s,
                    e: base + e,
                    conf: 0.9,
                });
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
        if FUNCS.iter().any(|f| k.is(f))
            || k.is("sys_exec")
            || k.is("sys_eval")
            || k.starts("utl_file")
            || k.starts("utl_http")
            || k.starts("utl_tcp")
            || k.starts("utl_smtp")
        {
            end = Some(k.e);
        } else if k.is("load_file") && next.is_some_and(|n| n.is_p(b'(')) {
            end = Some(k.e);
        } else if k.is("into") && next.is_some_and(|n| n.is("outfile") || n.is("dumpfile")) {
            end = next.map(|n| n.e);
        } else if k.is("load") && next.is_some_and(|n| n.is("data")) {
            end = toks
                .iter()
                .skip(i + 2)
                .take(3)
                .find(|x| x.is("infile"))
                .map(|x| x.e);
        } else if k.is("bulk") && next.is_some_and(|n| n.is("insert")) {
            end = next.map(|n| n.e);
        } else if k.is("attach") && next.is_some_and(|n| n.is("database")) {
            end = next.map(|n| n.e);
        }
        if let Some(e) = end {
            hits.push(Hit {
                variant: V_FILE,
                s: base + k.s,
                e: base + e,
                conf: 0.95,
            });
        }
    }

    // Statements.
    let mut lo = 0usize;
    let mut shaped = 0usize;
    for i in 0..=toks.len() {
        if i == toks.len() || toks[i].is_p(b';') {
            if i > lo {
                let st = &toks[lo..i];
                if let Some(fi) = classify(t, st, base, hits) {
                    shaped += 1;
                    if shaped >= 2 && shaped - 1 <= MAX_STACKED && lo > 0 {
                        hits.push(Hit {
                            variant: V_STACK,
                            s: base + toks[lo - 1].s,
                            e: base + st[fi].e,
                            conf: 0.85,
                        });
                    }
                }
            }
            lo = i + 1;
        }
    }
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
fn classify(t: &[u8], st: &[Tok], base: usize, hits: &mut Vec<Hit>) -> Option<usize> {
    let fi = st.iter().position(|k| k.k != Tk::Punct)?;
    let v = &st[fi];
    let nx = st.get(fi + 1);
    let mut push = |variant: &'static str, from: usize, to: usize, conf: f32| {
        hits.push(Hit {
            variant,
            s: base + from,
            e: base + to,
            conf,
        });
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
        let cte = st[fi + 1..]
            .windows(2)
            .take(8)
            .any(|w| w[0].is("as") && w[1].is_p(b'('));
        if !cte {
            return None;
        }
        let mut depth = 0usize;
        for j in fi + 1..st.len() {
            if st[j].is_p(b'(') {
                depth += 1;
            } else if st[j].is_p(b')') {
                depth = depth.saturating_sub(1);
            } else if depth == 0
                && j > fi + 1
                && st[j - 1].is_p(b')')
                && (st[j].is("delete") || st[j].is("update"))
            {
                classify(t, &st[j..], base, hits);
                break;
            }
        }
        return Some(fi);
    }
    if v.is("exec") || v.is("execute") {
        let n = nx?;
        if n.starts("sp_") || n.starts("xp_") || n.is_p(b'(') || n.starts("@") {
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
    let ok = match op {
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
