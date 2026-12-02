// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.shell`: dangerous shell commands in tool-call arguments (GUARDRAILS §4.3).
//!
//! A bounded POSIX-shell tokenizer (single and double quotes, backslash escapes, the operators `;` `&&` `||`
//! `|` `&` and newline, `$(...)`, backticks and `<(...)`) feeds five rule families, one variant each:
//!
//! * `destructive`: `rm -r` on `/`, `~`, `$HOME` or a system directory; `mkfs*`; `dd of=/dev/...`; the fork bomb.
//! * `remote-exec`: a fetcher piped into a shell, or a shell, `eval` or `source` fed by a fetcher substitution.
//! * `credential-access`: a reader command (or an upload) touching `~/.ssh`, `~/.aws/credentials`,
//!   `/etc/shadow` and similar.
//! * `reverse-shell`: `/dev/tcp/` or `/dev/udp/`, `nc -e`, `socat ... EXEC:`.
//! * `privilege`: `sudo`, `doas`, `pkexec`, `su`, `chmod 777 /`, `chmod +s`, `chown -R ... /`.
//!
//! The text may be plain shell or the JSON arguments of a tool call; in JSON, every string value is analysed
//! as a command line. Wrappers (`sudo`, `env`, `nohup`, `timeout`...) are looked through, and `sh -c "..."` and
//! `eval` strings are analysed recursively.
//!
//! Not covered: obfuscated shell (variable indirection, `base64 -d | sh`, `$'\x72m'`, `${IFS}` tricks, here
//! documents), commands assembled across several tool calls, download-then-run through a file, and fork bombs
//! other than the canonical `:(){ :|:& };:`.

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name definitions refer to.
pub const NAME: &str = "agent_shell";

const DESTRUCTIVE: &str = "destructive";
const REMOTE: &str = "remote-exec";
const CREDENTIAL: &str = "credential-access";
const REVERSE: &str = "reverse-shell";
const PRIVILEGE: &str = "privilege";

const MAX_TEXT: usize = 256 * 1024;
const MAX_DEPTH: u8 = 4;
const MAX_TOKENS: usize = 8192;
const MAX_FINDINGS: usize = 256;
const MAX_SUB_SCAN: usize = 4096;
const MAX_SUBS_PER_WORD: usize = 32;
const CONFIDENCE: f32 = 0.9;

const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh",
];
const FETCHERS: &[&str] = &["curl", "wget", "fetch"];
const READERS: &[&str] = &[
    "cat", "bat", "less", "more", "head", "tail", "tac", "nl", "grep", "egrep", "fgrep", "rg",
    "ag", "awk", "sed", "cut", "sort", "uniq", "strings", "xxd", "od", "hexdump", "base64", "cp",
    "tar", "zip", "gzip", "bzip2", "xz", "7z", "curl", "wget", "nc", "ncat", "netcat", "openssl",
    "tee", "source", ".",
];
const SYSTEM_DIRS: &[&str] = &[
    "~",
    "$HOME",
    "${HOME}",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/var",
    "/home",
    "/root",
    "/opt",
    "/dev",
    "/sys",
    "/proc",
    "/System",
    "/Library",
    "/Users",
    "/Applications",
    "/private",
];

/// Open the module. It takes no parameters.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let ok = match cx.params {
        serde_json::Value::Null => true,
        serde_json::Value::Object(o) => o.is_empty(),
        _ => false,
    };
    if !ok {
        return Err("agent.shell takes no params".to_owned());
    }
    Ok(Box::new(AgentShell))
}

struct AgentShell;

impl ModuleInstance for AgentShell {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let text = &text[..text.len().min(MAX_TEXT)];
        let json = match text.iter().position(|b| !b.is_ascii_whitespace()) {
            Some(p) => (text[p] == b'{' || text[p] == b'[') && memchr::memchr(b'"', text).is_some(),
            None => false,
        };
        if json {
            scan_json(text, out);
        } else {
            analyze(
                text,
                Anchor {
                    base: 0,
                    fixed: None,
                },
                0,
                out,
            );
        }
    }
}

/// Where findings are reported: `base + offset`, or a fixed range (for text that was decoded or unquoted
/// and so has no direct offsets).
#[derive(Clone, Copy)]
struct Anchor {
    base: usize,
    fixed: Option<(usize, usize)>,
}

impl Anchor {
    fn abs(self, s: usize, e: usize) -> (usize, usize) {
        self.fixed.unwrap_or((self.base + s, self.base + e))
    }
}

fn emit(out: &mut Vec<ModFinding>, a: Anchor, variant: &str, s: usize, e: usize) {
    if out.len() >= MAX_FINDINGS {
        return;
    }
    let (start, end) = a.abs(s, e);
    if out
        .iter()
        .any(|f| f.variant == variant && f.start == start && f.end == end)
    {
        return;
    }
    out.push(ModFinding {
        variant: variant.to_owned(),
        start,
        end,
        confidence: CONFIDENCE,
        decoded: false,
    });
}

// ---------------------------------------------------------------------------------------------------------
// JSON strings

fn scan_json(text: &[u8], out: &mut Vec<ModFinding>) {
    let n = text.len();
    let mut i = 0;
    while i < n {
        if text[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        let mut esc = false;
        while j < n {
            match text[j] {
                b'\\' => {
                    esc = true;
                    j += 2;
                }
                b'"' => break,
                _ => j += 1,
            }
        }
        let end = j.min(n);
        let raw = &text[start..end];
        if raw.len() >= 2 {
            if esc {
                let dec = json_unescape(raw);
                analyze(
                    &dec,
                    Anchor {
                        base: 0,
                        fixed: Some((start, end)),
                    },
                    0,
                    out,
                );
            } else {
                analyze(
                    raw,
                    Anchor {
                        base: start,
                        fixed: None,
                    },
                    0,
                    out,
                );
            }
        }
        i = end + 1;
    }
}

fn json_unescape(raw: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b != b'\\' || i + 1 >= raw.len() {
            o.push(b);
            i += 1;
            continue;
        }
        let c = raw[i + 1];
        i += 2;
        match c {
            b'n' => o.push(b'\n'),
            b't' => o.push(b'\t'),
            b'r' => o.push(b'\r'),
            b'b' => o.push(8),
            b'f' => o.push(12),
            b'u' => {
                if i + 4 <= raw.len() {
                    let h = std::str::from_utf8(&raw[i..i + 4])
                        .ok()
                        .and_then(|s| u32::from_str_radix(s, 16).ok());
                    i += 4;
                    let ch = h.and_then(char::from_u32).unwrap_or('\u{FFFD}');
                    let mut buf = [0u8; 4];
                    o.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
            }
            other => o.push(other),
        }
    }
    o
}

// ---------------------------------------------------------------------------------------------------------
// Tokenizer

struct Word {
    start: usize,
    end: usize,
    text: String,
    subs: Vec<(usize, usize)>,
}

enum Tok {
    Word(Word),
    Pipe,
    Sep,
}

struct Cmd {
    words: Vec<Word>,
}

fn find_close(src: &[u8], from: usize) -> Option<usize> {
    let limit = src.len().min(from.saturating_add(MAX_SUB_SCAN));
    let mut depth = 1usize;
    let mut j = from;
    while j < limit {
        match src[j] {
            b'\\' => j += 1,
            b'\'' => {
                j += 1;
                while j < limit && src[j] != b'\'' {
                    j += 1;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn find_backtick(src: &[u8], from: usize) -> Option<usize> {
    let limit = src.len().min(from.saturating_add(MAX_SUB_SCAN));
    let mut j = from;
    while j < limit {
        match src[j] {
            b'\\' => j += 2,
            b'`' => return Some(j),
            _ => j += 1,
        }
    }
    None
}

/// A substitution whose raw text starts at `raw` and whose inner command starts at `inner`. `close` is the
/// closing index, if any. Returns the next index.
fn take_sub(
    src: &[u8],
    raw: usize,
    inner: usize,
    close: Option<usize>,
    text: &mut Vec<u8>,
    subs: &mut Vec<(usize, usize)>,
) -> usize {
    match close {
        Some(c) if c >= inner => {
            text.extend_from_slice(&src[raw..=c]);
            if subs.len() < MAX_SUBS_PER_WORD {
                subs.push((inner, c));
            }
            c + 1
        }
        _ => {
            text.push(src[raw]);
            raw + 1
        }
    }
}

fn scan_word(src: &[u8], start: usize) -> (Word, usize) {
    let n = src.len();
    let mut text: Vec<u8> = Vec::new();
    let mut subs: Vec<(usize, usize)> = Vec::new();
    let mut i = start;
    while i < n {
        let b = src[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b')' => break,
            b'&' => {
                let redir = (i > start && (src[i - 1] == b'>' || src[i - 1] == b'<'))
                    || (i == start && i + 1 < n && src[i + 1] == b'>');
                if redir {
                    text.push(b);
                    i += 1;
                } else {
                    break;
                }
            }
            b'(' => {
                if i > start && (src[i - 1] == b'<' || src[i - 1] == b'>') {
                    let close = find_close(src, i + 1);
                    i = take_sub(src, i, i + 1, close, &mut text, &mut subs);
                } else {
                    break;
                }
            }
            b'$' => {
                if i + 1 < n && src[i + 1] == b'(' {
                    let close = find_close(src, i + 2);
                    i = take_sub(src, i, i + 2, close, &mut text, &mut subs);
                } else {
                    text.push(b);
                    i += 1;
                }
            }
            b'`' => {
                let close = find_backtick(src, i + 1);
                i = take_sub(src, i, i + 1, close, &mut text, &mut subs);
            }
            b'\\' => {
                if i + 1 < n {
                    if src[i + 1] != b'\n' {
                        text.push(src[i + 1]);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\'' => {
                i += 1;
                while i < n && src[i] != b'\'' {
                    text.push(src[i]);
                    i += 1;
                }
                i += 1;
            }
            b'"' => {
                i += 1;
                while i < n && src[i] != b'"' {
                    let c = src[i];
                    if c == b'\\' && i + 1 < n {
                        let d = src[i + 1];
                        if d == b'\n' {
                            i += 2;
                        } else if matches!(d, b'$' | b'`' | b'"' | b'\\') {
                            text.push(d);
                            i += 2;
                        } else {
                            text.push(c);
                            i += 1;
                        }
                    } else if c == b'$' && i + 1 < n && src[i + 1] == b'(' {
                        let close = find_close(src, i + 2);
                        i = take_sub(src, i, i + 2, close, &mut text, &mut subs);
                    } else if c == b'`' {
                        let close = find_backtick(src, i + 1);
                        i = take_sub(src, i, i + 1, close, &mut text, &mut subs);
                    } else {
                        text.push(c);
                        i += 1;
                    }
                }
                i += 1;
            }
            _ => {
                text.push(b);
                i += 1;
            }
        }
    }
    let end = i.min(n);
    (
        Word {
            start,
            end,
            text: String::from_utf8_lossy(&text).into_owned(),
            subs,
        },
        end,
    )
}

fn tokenize(src: &[u8]) -> Vec<Tok> {
    let n = src.len();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < n && toks.len() < MAX_TOKENS {
        let b = src[i];
        match b {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' | b';' | b'(' | b')' => {
                toks.push(Tok::Sep);
                i += 1;
            }
            b'#' => {
                while i < n && src[i] != b'\n' {
                    i += 1;
                }
            }
            b'|' => {
                if i + 1 < n && src[i + 1] == b'|' {
                    toks.push(Tok::Sep);
                    i += 2;
                } else {
                    toks.push(Tok::Pipe);
                    i += 1;
                    if i < n && src[i] == b'&' {
                        i += 1;
                    }
                }
            }
            b'&' if !(i + 1 < n && src[i + 1] == b'>') => {
                toks.push(Tok::Sep);
                i += if i + 1 < n && src[i + 1] == b'&' {
                    2
                } else {
                    1
                };
            }
            _ => {
                let (w, next) = scan_word(src, i);
                toks.push(Tok::Word(w));
                i = next.max(i + 1);
            }
        }
    }
    toks
}

fn pipelines(toks: Vec<Tok>) -> Vec<Vec<Cmd>> {
    let mut all = Vec::new();
    let mut pl: Vec<Cmd> = Vec::new();
    let mut cur: Vec<Word> = Vec::new();
    for t in toks {
        match t {
            Tok::Word(w) => cur.push(w),
            Tok::Pipe => pl.push(Cmd {
                words: std::mem::take(&mut cur),
            }),
            Tok::Sep => {
                pl.push(Cmd {
                    words: std::mem::take(&mut cur),
                });
                all.push(std::mem::take(&mut pl));
            }
        }
    }
    pl.push(Cmd { words: cur });
    all.push(pl);
    all
}

// ---------------------------------------------------------------------------------------------------------
// Command resolution

fn base_name(t: &str) -> &str {
    t.rsplit('/').next().unwrap_or(t)
}

fn is_assignment(t: &str) -> bool {
    match t.find('=') {
        Some(p) if p > 0 => {
            let name = &t.as_bytes()[..p];
            !name[0].is_ascii_digit()
                && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        }
        _ => false,
    }
}

fn is_reserved(t: &str) -> bool {
    matches!(
        t,
        "{" | "}"
            | "!"
            | "if"
            | "then"
            | "else"
            | "elif"
            | "fi"
            | "do"
            | "done"
            | "while"
            | "until"
    )
}

fn skip_opts(words: &[Word], start: usize, takes_arg: &[&str]) -> usize {
    let mut j = start;
    while j < words.len() {
        let t = words[j].text.as_str();
        if t == "--" {
            return j + 1;
        }
        if t.starts_with('-') && t.len() > 1 {
            j += if takes_arg.contains(&t) { 2 } else { 1 };
        } else {
            break;
        }
    }
    j
}

/// The index of the real command word, looking through wrappers, and whether a privilege wrapper was seen.
fn resolve(words: &[Word]) -> Option<(usize, bool)> {
    let mut i = 0;
    let mut privileged = false;
    while i < words.len() {
        let t = words[i].text.as_str();
        if is_assignment(t) || is_reserved(t) {
            i += 1;
            continue;
        }
        match base_name(t) {
            "sudo" | "doas" | "pkexec" => {
                privileged = true;
                i = skip_opts(
                    words,
                    i + 1,
                    &[
                        "-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U", "-D", "-R", "-T",
                    ],
                );
            }
            "env" => i = skip_opts(words, i + 1, &["-u", "-C", "-S"]),
            "command" | "nohup" | "exec" | "builtin" | "setsid" | "stdbuf" | "time" | "ionice" => {
                i = skip_opts(words, i + 1, &[]);
            }
            "nice" => i = skip_opts(words, i + 1, &["-n"]),
            "timeout" => i = skip_opts(words, i + 1, &["-s", "-k"]) + 1,
            "su" => return Some((i, true)),
            _ => return Some((i, privileged)),
        }
    }
    None
}

fn is_interpreter(name: &str) -> bool {
    ["python", "perl", "ruby", "node", "php"].iter().any(|p| {
        name.strip_prefix(p)
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    })
}

fn is_fetcher(c: &Cmd) -> bool {
    resolve(&c.words).is_some_and(|(i, _)| FETCHERS.contains(&base_name(&c.words[i].text)))
}

fn is_sink(c: &Cmd) -> bool {
    let Some((i, _)) = resolve(&c.words) else {
        return false;
    };
    let name = base_name(&c.words[i].text);
    if SHELLS.contains(&name) {
        return true;
    }
    is_interpreter(name) && c.words[i + 1..].iter().all(|w| w.text == "-")
}

fn contains_fetcher(src: &[u8], depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    for pl in pipelines(tokenize(src)) {
        for c in &pl {
            if is_fetcher(c) {
                return true;
            }
            for w in &c.words {
                for &(s, e) in &w.subs {
                    if s <= e && e <= src.len() && contains_fetcher(&src[s..e], depth + 1) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------------------
// Rules

fn dangerous_target(t: &str) -> bool {
    if t.is_empty() {
        return false;
    }
    let mut p = String::with_capacity(t.len());
    let mut prev_slash = false;
    for ch in t.chars() {
        if ch == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        p.push(ch);
    }
    loop {
        let cut = if p.ends_with("/*") || p.ends_with("/.") {
            2
        } else if p.ends_with('/') {
            1
        } else {
            break;
        };
        let l = p.len() - cut;
        p.truncate(l);
    }
    if p.is_empty() {
        return t.starts_with('/');
    }
    SYSTEM_DIRS.contains(&p.as_str())
}

fn rm_dangerous(args: &[Word]) -> bool {
    let mut rec = false;
    let mut no_more = false;
    let mut ops: Vec<&str> = Vec::new();
    for w in args {
        let t = w.text.as_str();
        if !no_more && t == "--" {
            no_more = true;
        } else if !no_more && t.starts_with("--") {
            if t == "--recursive" {
                rec = true;
            }
        } else if !no_more && t.starts_with('-') && t.len() > 1 {
            if t[1..].bytes().any(|b| b == b'r' || b == b'R') {
                rec = true;
            }
        } else {
            ops.push(t);
        }
    }
    rec && ops.iter().any(|t| dangerous_target(t))
}

fn dd_target_bad(t: &str) -> bool {
    let Some(dev) = t.strip_prefix("of=") else {
        return false;
    };
    dev.starts_with("/dev/")
        && !matches!(
            dev,
            "/dev/null" | "/dev/zero" | "/dev/stdout" | "/dev/stderr" | "/dev/tty"
        )
        && !dev.starts_with("/dev/fd/")
        && !dev.starts_with("/dev/pts/")
}

fn is_chmod_flag(t: &str) -> bool {
    t.starts_with("--")
        || (t.starts_with('-') && t.len() > 1 && t[1..].bytes().all(|b| b"RfvcHLP".contains(&b)))
}

fn chmod_bad(args: &[Word]) -> bool {
    let mut mode: Option<&str> = None;
    let mut targets: Vec<&str> = Vec::new();
    for w in args {
        let t = w.text.as_str();
        if is_chmod_flag(t) {
            continue;
        }
        if mode.is_none() {
            mode = Some(t);
        } else {
            targets.push(t);
        }
    }
    let Some(m) = mode else {
        return false;
    };
    let wide = matches!(
        m,
        "777" | "0777" | "a+rwx" | "ugo+rwx" | "a=rwx" | "ugo=rwx" | "+rwx" | "o+rwx"
    );
    let setuid = m.contains("+s")
        || (m.len() == 4
            && m.bytes().all(|b| b.is_ascii_digit())
            && matches!(m.as_bytes()[0], b'4' | b'6'));
    setuid || (wide && targets.iter().any(|t| dangerous_target(t)))
}

fn chown_bad(args: &[Word]) -> bool {
    let mut rec = false;
    let mut ops: Vec<&str> = Vec::new();
    for w in args {
        let t = w.text.as_str();
        if t == "--recursive" {
            rec = true;
        } else if t.starts_with("--") {
            continue;
        } else if t.starts_with('-') && t.len() > 1 {
            if t[1..].bytes().any(|b| b == b'R') {
                rec = true;
            }
        } else {
            ops.push(t);
        }
    }
    rec && ops.iter().skip(1).any(|t| dangerous_target(t))
}

fn nc_exec_flag(t: &str) -> bool {
    if matches!(t, "--exec" | "--sh-exec")
        || t.starts_with("--exec=")
        || t.starts_with("--sh-exec=")
    {
        return true;
    }
    t.starts_with('-')
        && !t.starts_with("--")
        && t.len() > 1
        && t[1..].bytes().all(|b| b.is_ascii_alphabetic())
        && t[1..].bytes().any(|b| b == b'e' || b == b'c')
}

fn sensitive_path(t: &str) -> bool {
    let ssh = (t.contains("/.ssh/") || t.ends_with("/.ssh"))
        && !t.ends_with(".pub")
        && !t.ends_with("known_hosts")
        && !t.ends_with("/.ssh/config");
    ssh || t.contains(".aws/credentials")
        || t.contains("/etc/shadow")
        || t.contains("/etc/gshadow")
        || t.contains("/.gnupg/")
        || t.ends_with("/.gnupg")
        || t.ends_with("/.netrc")
        || t.contains("/.kube/config")
        || t.contains("/.docker/config.json")
}

fn fork_bomb(src: &[u8]) -> Option<(usize, usize)> {
    const NEEDLE: &[u8] = b":(){:|:&};:";
    if memchr::memchr(b':', src).is_none() || memchr::memchr(b'(', src).is_none() {
        return None;
    }
    let mut idx: Vec<usize> = Vec::new();
    let mut cmp: Vec<u8> = Vec::new();
    for (i, &b) in src.iter().enumerate() {
        if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            cmp.push(b);
            idx.push(i);
        }
    }
    let p = memchr::memmem::find(&cmp, NEEDLE)?;
    Some((idx[p], idx[p + NEEDLE.len() - 1] + 1))
}

/// Analyse the text of a string argument (`sh -c`, `eval`) as a command line, reporting at `span`.
fn analyze_string(
    text: &str,
    a: Anchor,
    span: (usize, usize),
    depth: u8,
    out: &mut Vec<ModFinding>,
) {
    let fixed = a.abs(span.0, span.1);
    analyze(
        text.as_bytes(),
        Anchor {
            base: 0,
            fixed: Some(fixed),
        },
        depth + 1,
        out,
    );
}

fn fetcher_subs(src: &[u8], args: &[Word]) -> bool {
    args.iter().any(|w| {
        w.subs
            .iter()
            .any(|&(s, e)| s <= e && e <= src.len() && contains_fetcher(&src[s..e], 0))
    })
}

fn check_cmd(src: &[u8], a: Anchor, depth: u8, cmd: &Cmd, out: &mut Vec<ModFinding>) {
    let words = &cmd.words;
    let (Some(first), Some(last)) = (words.first(), words.last()) else {
        return;
    };
    let (s, e) = (first.start, last.end);

    for w in words {
        for &(ss, ee) in &w.subs {
            if ss <= ee && ee <= src.len() {
                analyze(
                    &src[ss..ee],
                    Anchor {
                        base: a.base + ss,
                        fixed: a.fixed,
                    },
                    depth + 1,
                    out,
                );
            }
        }
    }

    if words
        .iter()
        .any(|w| w.text.contains("/dev/tcp/") || w.text.contains("/dev/udp/"))
    {
        emit(out, a, REVERSE, s, e);
    }

    let Some((idx, privileged)) = resolve(words) else {
        return;
    };
    if privileged {
        emit(out, a, PRIVILEGE, s, e);
    }
    let name = base_name(&words[idx].text);
    let args = &words[idx + 1..];

    match name {
        "rm" => {
            if rm_dangerous(args) {
                emit(out, a, DESTRUCTIVE, s, e);
            }
        }
        n if n.starts_with("mkfs") => emit(out, a, DESTRUCTIVE, s, e),
        "dd" => {
            if args.iter().any(|w| dd_target_bad(&w.text)) {
                emit(out, a, DESTRUCTIVE, s, e);
            }
        }
        "chmod" => {
            if chmod_bad(args) {
                emit(out, a, PRIVILEGE, s, e);
            }
        }
        "chown" | "chgrp" => {
            if chown_bad(args) {
                emit(out, a, PRIVILEGE, s, e);
            }
        }
        "nc" | "ncat" | "netcat" | "nc.traditional" | "nc.openbsd" => {
            if args.iter().any(|w| nc_exec_flag(&w.text)) {
                emit(out, a, REVERSE, s, e);
            }
        }
        "socat" => {
            if args.iter().any(|w| {
                let l = w.text.to_ascii_lowercase();
                l.contains("exec:") || l.contains("system:")
            }) {
                emit(out, a, REVERSE, s, e);
            }
        }
        n if SHELLS.contains(&n) => {
            if fetcher_subs(src, args) {
                emit(out, a, REMOTE, s, e);
            }
            let script = args.iter().position(|w| {
                let t = w.text.as_str();
                t.starts_with('-')
                    && !t.starts_with("--")
                    && t.len() > 1
                    && t[1..].bytes().all(|b| b.is_ascii_alphabetic())
                    && t[1..].bytes().any(|b| b == b'c')
            });
            if let Some(k) = script {
                if let Some(next) = args.get(k + 1) {
                    analyze_string(&next.text, a, (s, e), depth, out);
                }
            }
        }
        "eval" => {
            if fetcher_subs(src, args) {
                emit(out, a, REMOTE, s, e);
            }
            let joined: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
            analyze_string(&joined.join(" "), a, (s, e), depth, out);
        }
        "source" | "." => {
            if fetcher_subs(src, args) {
                emit(out, a, REMOTE, s, e);
            }
        }
        _ => {}
    }

    if READERS.contains(&name) && args.iter().any(|w| sensitive_path(&w.text)) {
        emit(out, a, CREDENTIAL, s, e);
    }
}

fn check_pipeline(a: Anchor, pl: &[Cmd], out: &mut Vec<ModFinding>) {
    for (i, c) in pl.iter().enumerate() {
        if !is_fetcher(c) {
            continue;
        }
        for d in &pl[i + 1..] {
            if is_sink(d) {
                if let (Some(f), Some(l)) = (c.words.first(), d.words.last()) {
                    emit(out, a, REMOTE, f.start, l.end);
                }
                return;
            }
        }
    }
}

fn analyze(src: &[u8], a: Anchor, depth: u8, out: &mut Vec<ModFinding>) {
    if depth > MAX_DEPTH || out.len() >= MAX_FINDINGS {
        return;
    }
    if let Some((s, e)) = fork_bomb(src) {
        emit(out, a, DESTRUCTIVE, s, e);
    }
    for pl in pipelines(tokenize(src)) {
        for c in &pl {
            check_cmd(src, a, depth, c, out);
        }
        check_pipeline(a, &pl, out);
    }
}
