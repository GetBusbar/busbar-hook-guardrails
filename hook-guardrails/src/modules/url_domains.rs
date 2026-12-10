// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `url.domains`: operator allow and deny lists for the domains of URLs found in text.
//!
//! What is looked at:
//! * `http`, `https`, `ftp` and `ftps` URLs (`scheme://…`), parsed with the `url` crate. The host is what the
//!   parser says it is, so `http://good.com@evil.com/` is a URL for `evil.com`;
//! * bare domains (`evil.com`, `sub.example.ru`) whose last label is a known TLD, written all lower or all
//!   upper case. Common file extensions that are also TLDs (`.py`, `.rs`, `.sh`, `.md`, `.zip`…) are not
//!   treated as TLDs, so `main.rs` is not a domain; URLs with a scheme are always checked.
//!
//! Hosts are IDNA-normalised (lowercase, punycode, ideographic full stops) before comparison, and list entries
//! are normalised the same way. An entry `evil.com` matches that host only; `*.evil.com` matches any
//! subdomain of it (not `evil.com` itself); `*.ru` matches every host under `.ru`.
//!
//! Params: `{"deny": [...], "allow": [...]}`. At least one list must be present once params are set. Without
//! params the module does nothing (the guardrail is log-only until the lists are set). A host on the deny
//! list is `denied`. When an allow list is set, any other host is `not-allowed`.

use std::collections::{BTreeMap, BTreeSet};

use url::Url;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "url_domains";

const MAX_ENTRIES: usize = 4096;
const MAX_ENTRY_BYTES: usize = 253;
/// Longest host or bare-domain token normalised, in bytes.
const MAX_HOST_BYTES: usize = 4096;
/// Places inside one URL host where the text around it may have gone on, each checked as the end of the host.
const MAX_CUTS: usize = 16;

// Bytes walked or parsed by the scheme-URL pass, for the linear-work test.
work_counter!(usize);

/// TLDs accepted for bare domains (lowercase). Country codes that collide with common file extensions
/// (`cc`, `md`, `ml`, `mm`, `pl`, `pm`, `ps`, `py`, `rs`, `sh`, `so`) and `zip`, `mov`, `name` are left out on
/// purpose.
const TLDS: &[&str] = &[
    // generic
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "mil",
    "int",
    "info",
    "biz",
    "pro",
    "mobi",
    "app",
    "dev",
    "xyz",
    "top",
    "site",
    "online",
    "shop",
    "store",
    "tech",
    "cloud",
    "club",
    "live",
    "link",
    "click",
    "work",
    "world",
    "today",
    "life",
    "icu",
    "vip",
    "win",
    "bid",
    "loan",
    "download",
    "stream",
    "review",
    "party",
    "trade",
    "date",
    "science",
    "cricket",
    "men",
    "gdn",
    "kim",
    "agency",
    "blog",
    "news",
    "page",
    "email",
    "digital",
    "network",
    "space",
    "website",
    "fun",
    "art",
    "media",
    "group",
    "company",
    "solutions",
    "services",
    "support",
    "systems",
    "zone",
    "host",
    "pw",
    "ink",
    "wiki",
    "social",
    "chat",
    "game",
    "games",
    "money",
    "bank",
    "pizza",
    "rocks",
    "ninja",
    "guru",
    "photos",
    "studio",
    "center",
    "global",
    "tools",
    "run",
    "sbs",
    "cfd",
    "monster",
    "buzz",
    "cyou",
    "lol",
    // country codes
    "ac",
    "ad",
    "ae",
    "af",
    "ag",
    "ai",
    "al",
    "am",
    "ao",
    "aq",
    "ar",
    "as",
    "at",
    "au",
    "aw",
    "ax",
    "az",
    "ba",
    "bb",
    "bd",
    "be",
    "bf",
    "bg",
    "bh",
    "bi",
    "bj",
    "bm",
    "bn",
    "bo",
    "br",
    "bs",
    "bt",
    "bw",
    "by",
    "bz",
    "ca",
    "cd",
    "cf",
    "cg",
    "ch",
    "ci",
    "ck",
    "cl",
    "cm",
    "cn",
    "co",
    "cr",
    "cu",
    "cv",
    "cw",
    "cx",
    "cy",
    "cz",
    "de",
    "dj",
    "dk",
    "dm",
    "do",
    "dz",
    "ec",
    "ee",
    "eg",
    "es",
    "et",
    "eu",
    "fi",
    "fj",
    "fk",
    "fm",
    "fo",
    "fr",
    "ga",
    "gd",
    "ge",
    "gf",
    "gg",
    "gh",
    "gi",
    "gl",
    "gm",
    "gn",
    "gp",
    "gq",
    "gr",
    "gs",
    "gt",
    "gu",
    "gw",
    "gy",
    "hk",
    "hn",
    "hr",
    "ht",
    "hu",
    "id",
    "ie",
    "il",
    "im",
    "in",
    "io",
    "iq",
    "ir",
    "is",
    "it",
    "je",
    "jm",
    "jo",
    "jp",
    "ke",
    "kg",
    "kh",
    "ki",
    "km",
    "kn",
    "kp",
    "kr",
    "kw",
    "ky",
    "kz",
    "la",
    "lb",
    "lc",
    "li",
    "lk",
    "lr",
    "ls",
    "lt",
    "lu",
    "lv",
    "ly",
    "ma",
    "mc",
    "me",
    "mg",
    "mh",
    "mk",
    "mn",
    "mo",
    "mp",
    "mq",
    "mr",
    "ms",
    "mt",
    "mu",
    "mv",
    "mw",
    "mx",
    "my",
    "mz",
    "na",
    "nc",
    "ne",
    "nf",
    "ng",
    "ni",
    "nl",
    "no",
    "np",
    "nr",
    "nu",
    "nz",
    "om",
    "pa",
    "pe",
    "pf",
    "pg",
    "ph",
    "pk",
    "pn",
    "pr",
    "pt",
    "qa",
    "re",
    "ro",
    "ru",
    "rw",
    "sa",
    "sb",
    "sc",
    "sd",
    "se",
    "sg",
    "si",
    "sk",
    "sl",
    "sm",
    "sn",
    "sr",
    "ss",
    "st",
    "su",
    "sv",
    "sx",
    "sy",
    "sz",
    "tc",
    "td",
    "tf",
    "tg",
    "th",
    "tj",
    "tk",
    "tl",
    "tm",
    "tn",
    "to",
    "tr",
    "tt",
    "tv",
    "tw",
    "tz",
    "ua",
    "ug",
    "uk",
    "us",
    "uy",
    "uz",
    "va",
    "vc",
    "ve",
    "vg",
    "vi",
    "vn",
    "vu",
    "wf",
    "ws",
    "ye",
    "yt",
    "za",
    "zm",
    "zw",
];

/// A set of normalised hosts: exact entries and `*.` suffix entries.
#[derive(Default)]
struct HostSet {
    exact: BTreeSet<String>,
    suffix: BTreeSet<String>,
    any: bool,
}

impl HostSet {
    fn hit(&self, host: &str) -> bool {
        if self.exact.contains(host) {
            return true;
        }
        host.bytes().enumerate().any(|(i, b)| {
            b == b'.'
                && host
                    .get(i + 1..)
                    .map(|s| self.suffix.contains(s))
                    .unwrap_or(false)
        })
    }
}

struct UrlDomains {
    deny: HostSet,
    allow: HostSet,
}

/// Normalise a host or domain: IDNA (lowercase, punycode), no trailing dot.
fn norm_host(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > MAX_HOST_BYTES {
        return None;
    }
    let u = Url::parse(&format!("http://{s}/")).ok()?;
    let h = u.host_str()?;
    let h = h.trim_end_matches('.');
    if h.is_empty() {
        return None;
    }
    Some(h.to_ascii_lowercase())
}

fn parse_list(g: &str, params: &serde_json::Value, key: &str) -> Result<HostSet, String> {
    let mut set = HostSet::default();
    let Some(v) = params.get(key) else {
        return Ok(set);
    };
    let list = v
        .as_array()
        .ok_or_else(|| format!("{g}: params.{key} must be an array of strings"))?;
    if list.len() > MAX_ENTRIES {
        return Err(format!(
            "{g}: params.{key} has {} entries, at most {MAX_ENTRIES}",
            list.len()
        ));
    }
    set.any = true;
    for (i, v) in list.iter().enumerate() {
        let s = v
            .as_str()
            .ok_or_else(|| format!("{g}: params.{key}[{i}] must be a string"))?
            .trim();
        if s.is_empty() || s.len() > MAX_ENTRY_BYTES {
            return Err(format!(
                "{g}: params.{key}[{i}] must be 1..={MAX_ENTRY_BYTES} bytes"
            ));
        }
        let (wild, rest) = match s.strip_prefix("*.") {
            Some(r) => (true, r),
            None => (false, s),
        };
        if rest.contains(|c: char| {
            c == '*'
                || c == '/'
                || c == '@'
                || c == '?'
                || c == '#'
                || c == ':'
                || c == '\\'
                || c.is_whitespace()
        }) {
            return Err(format!(
                "{g}: params.{key}[{i}] ({s:?}) must be a domain, optionally starting with \"*.\""
            ));
        }
        let host = norm_host(rest)
            .filter(|h| !h.split('.').any(str::is_empty))
            .ok_or_else(|| format!("{g}: params.{key}[{i}] ({s:?}) is not a valid domain"))?;
        if wild {
            set.suffix.insert(host);
        } else {
            set.exact.insert(host);
        }
    }
    Ok(set)
}

/// Open the module from `params`: `{"deny": ["evil.com", "*.ru"], "allow": ["example.com"]}`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    if cx.params.is_null() {
        return Ok(Box::new(UrlDomains {
            deny: HostSet::default(),
            allow: HostSet::default(),
        }));
    }
    let obj = cx
        .params
        .as_object()
        .ok_or_else(|| format!("{g}: params must be an object with \"deny\" and/or \"allow\""))?;
    for k in obj.keys() {
        if k != "deny" && k != "allow" {
            return Err(format!("{g}: unknown param {k:?} (expected deny, allow)"));
        }
    }
    let deny = parse_list(g, cx.params, "deny")?;
    let allow = parse_list(g, cx.params, "allow")?;
    if !deny.any && !allow.any {
        return Err(format!(
            "{g}: params needs a \"deny\" and/or an \"allow\" list"
        ));
    }
    Ok(Box::new(UrlDomains { deny, allow }))
}

impl UrlDomains {
    fn classify(&self, host: &str) -> Option<&'static str> {
        if self.deny.hit(host) {
            Some("denied")
        } else if self.allow.any && !self.allow.hit(host) {
            Some("not-allowed")
        } else {
            None
        }
    }

    fn report(&self, host: &str, start: usize, end: usize, out: &mut Vec<ModFinding>) {
        if let Some(variant) = self.classify(host) {
            push(variant, start, end, out);
        }
    }
}

fn is_dot(c: char) -> bool {
    c == '.' || c == '\u{3002}'
}

fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || c == '-' || is_dot(c)
}

fn known_tld(label: &str) -> bool {
    if label.len() > 6
        && label
            .get(..4)
            .map(|p| p.eq_ignore_ascii_case("xn--"))
            .unwrap_or(false)
    {
        return label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    }
    if !label.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let lower = label.bytes().all(|b| b.is_ascii_lowercase());
    let upper = label.bytes().all(|b| b.is_ascii_uppercase());
    if !lower && !upper {
        return false;
    }
    let l = label.to_ascii_lowercase();
    TLDS.contains(&l.as_str())
}

/// A letter of a script written without spaces between words: Han, Hiragana, Katakana, Thai, Lao, Myanmar or
/// Khmer.
fn is_unspaced(c: char) -> bool {
    matches!(
        c,
        '\u{0E00}'..='\u{0EFF}'
            | '\u{1000}'..='\u{109F}'
            | '\u{1780}'..='\u{17FF}'
            | '\u{19E0}'..='\u{19FF}'
            | '\u{2E80}'..='\u{2FDF}'
            | '\u{3005}'..='\u{3007}'
            | '\u{3021}'..='\u{3029}'
            | '\u{3031}'..='\u{3035}'
            | '\u{3038}'..='\u{303C}'
            | '\u{3040}'..='\u{30FF}'
            | '\u{31F0}'..='\u{31FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{A9E0}'..='\u{A9FF}'
            | '\u{AA60}'..='\u{AA7F}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{FF66}'..='\u{FF9F}'
            | '\u{20000}'..='\u{3FFFF}'
    )
}

/// Punctuation and symbols outside ASCII that text puts next to a URL: quotation marks, dashes, brackets, bullets,
/// arrows and emoji. The URL parser takes them into a host, but no registry allows them in a name.
fn is_wide_punct(c: char) -> bool {
    matches!(
        c,
        '\u{A1}' | '\u{A7}' | '\u{AB}' | '\u{B6}' | '\u{BB}' | '\u{BF}'
            | '\u{60C}'
            | '\u{61B}'
            | '\u{61F}'
            | '\u{6D4}'
            | '\u{964}'
            | '\u{965}'
            | '\u{2010}'..='\u{2027}'
            | '\u{2030}'..='\u{205E}'
            | '\u{2190}'..='\u{2BFF}'
            | '\u{3001}'
            | '\u{3003}'
            | '\u{3008}'..='\u{3020}'
            | '\u{3030}'
            | '\u{FE10}'..='\u{FE19}'
            | '\u{FE30}'..='\u{FE6F}'
            | '\u{1F000}'..='\u{1FAFF}'
    )
}

/// Where the text around a URL may have gone on inside its `host`: before `_`, `~` or wide punctuation
/// (`evil.com”`, `evil.com_`), and where an unspaced script follows an ASCII label (`evil.com查看`). Each offset
/// comes with whether what follows can only be other text: a host may hold a `_` or a `~`. The first one always
/// counts, later ones only after a dot, as a name with its TLD has one.
fn host_cuts(host: &str) -> Vec<(usize, bool)> {
    work(host.len());
    let mut cuts = Vec::new();
    // The last character that is not a dot, and whether a dot was seen.
    let mut last: Option<char> = None;
    let mut dotted = false;
    let marks = |c: char| matches!(c, '_' | '~') || is_wide_punct(c);
    for (i, c) in host.char_indices() {
        if is_dot(c) {
            dotted = true;
            continue;
        }
        let cut = match last {
            Some(l) => (marks(c) && !marks(l)) || (is_unspaced(c) && l.is_ascii_alphanumeric()),
            None => false,
        };
        if cut && (cuts.is_empty() || dotted) {
            cuts.push((i, !matches!(c, '_' | '~')));
            if cuts.len() == MAX_CUTS {
                break;
            }
        }
        last = Some(c);
    }
    cuts
}

/// The range `a..z` of `s` without the dots and hyphens at its ends.
fn trim_token(s: &str, a: usize, z: usize) -> (usize, usize) {
    let edge = |c: char| is_dot(c) || c == '-';
    let t = s[a..z].trim_start_matches(edge);
    let a = z - t.len();
    (a, a + t.trim_end_matches(edge).len())
}

/// The normalised host of a bare-domain token, or `None` when it is not one: two or more labels of 1 to 63 bytes,
/// the last a known TLD.
fn bare_host(tok: &str) -> Option<String> {
    let mut labels = 0usize;
    let mut last = "";
    for l in tok.split(is_dot) {
        if l.is_empty() || l.len() > 63 {
            return None;
        }
        labels += 1;
        last = l;
    }
    if labels < 2 || !known_tld(last) {
        return None;
    }
    norm_host(tok)
}

/// The normalised host of `url` (a scheme and an authority), or `None` when the parser refuses it.
fn url_host(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    let host = u.host_str()?.trim_end_matches('.');
    // `ftps` is not a special scheme, so its host comes back opaque (percent-encoded, not IDNA-mapped):
    // normalise every host the way list entries are.
    let host = norm_host(host).unwrap_or_else(|| host.to_ascii_lowercase());
    (!host.is_empty()).then_some(host)
}

fn push(variant: &str, start: usize, end: usize, out: &mut Vec<ModFinding>) {
    out.push(ModFinding {
        variant: variant.to_owned(),
        start,
        end,
        confidence: 1.0,
        decoded: false,
    });
}

impl ModuleInstance for UrlDomains {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        if !self.deny.any && !self.allow.any {
            return;
        }
        // Every valid UTF-8 run is scanned: an invalid byte (the normaliser keeps them) only splits the text.
        let mut base = 0usize;
        for chunk in text.utf8_chunks() {
            let s = chunk.valid();
            if !s.is_empty() {
                self.scan_str(s, base, out);
            }
            base += s.len() + chunk.invalid().len();
        }
    }
}

/// `end` without trailing punctuation, not below `floor`; a `]` is kept when `keep_bracket`, a `)` when
/// `keep_paren`.
fn trim_url_end(
    s: &str,
    floor: usize,
    mut end: usize,
    keep_bracket: bool,
    keep_paren: bool,
) -> usize {
    while end > floor {
        let Some(c) = s[..end].chars().next_back() else {
            break;
        };
        let trim = match c {
            '.' | ',' | ';' | ':' | '!' | '?' | '*' | '}' | '_' | '~' => true,
            ')' => !keep_paren,
            ']' => !keep_bracket,
            _ => is_wide_punct(c),
        };
        if !trim {
            break;
        }
        work(c.len_utf8());
        end -= c.len_utf8();
    }
    end
}

/// One run of URL characters (between delimiters), shared by every `://` inside it.
struct UrlRun {
    /// Where it ends (the delimiter).
    end: usize,
    /// The end without trailing punctuation: `[0]` trims a `]`, `[1]` keeps it.
    trimmed: [usize; 2],
    /// The last `[` in the run.
    last_open: Option<usize>,
}

impl UrlRun {
    /// Walk the run that starts at `from`.
    fn new(s: &str, from: usize) -> Self {
        let mut end = from;
        for (i, c) in s[from..].char_indices() {
            if c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '<' | '>' | '"' | '\'' | '`' | '\\' | '|' | '^' | '{' | '}'
                )
            {
                break;
            }
            end = from + i + c.len_utf8();
        }
        work(end - from);
        UrlRun {
            end,
            trimmed: [
                trim_url_end(s, from, end, false, false),
                trim_url_end(s, from, end, true, false),
            ],
            last_open: s[from..end].rfind('[').map(|i| from + i),
        }
    }

    /// Where the URL starting at `st` ends, not below `floor`: at the end of the Markdown destination that
    /// holds it, or at the end of this run when that comes first.
    fn url_end(&self, dest: Option<&Dest>, st: usize, floor: usize) -> usize {
        // Trailing characters are never `[`, so whether the URL holds one does not change while trimming.
        let keep = self.last_open.is_some_and(|o| o >= st);
        let trimmed = match dest {
            Some(d) if d.end < self.end => d.trimmed,
            _ => self.trimmed,
        };
        trimmed[usize::from(keep)].max(floor)
    }
}

/// A Markdown link destination (`](...)`), shared by every `://` inside it.
struct Dest {
    /// The offset of its closing `)`.
    end: usize,
    /// The end without trailing punctuation, as in `UrlRun`; a `)` before the closing one is balanced and kept.
    trimmed: [usize; 2],
}

/// The closing `)` of each `](`, by the offset of its `(`. Backslash escapes need no care here: a `\` ends the
/// URL run, so a `)` past one never bounds a URL.
fn destination_ends(b: &[u8]) -> BTreeMap<usize, usize> {
    work(b.len());
    let mut open = Vec::new();
    let mut ends = BTreeMap::new();
    for i in memchr::memchr2_iter(b'(', b')', b) {
        if b[i] == b'(' {
            open.push(i);
        } else if let Some(o) = open.pop().filter(|&o: &usize| o > 0 && b[o - 1] == b']') {
            ends.insert(o, i);
        }
    }
    ends
}

/// The offset after the last `@` of an authority that goes on past the delimiter at `from`, if it has one.
/// `'`, `` ` ``, `|`, `^`, `{` and `}` are accepted in userinfo, so they end the authority only when no `@`
/// follows. `close` closes the quote or bracket the URL was opened with, so it does end it.
fn userinfo_end(s: &str, from: usize, limit: usize, close: Option<char>) -> Option<usize> {
    let mut at = None;
    for (i, c) in s[from..limit].char_indices() {
        if c.is_control() || matches!(c, '/' | '?' | '#' | '\r' | '\n') || Some(c) == close {
            break;
        }
        work(c.len_utf8());
        if c == '@' {
            at = Some(from + i + 1);
        }
    }
    at
}

/// One reading of a URL.
#[derive(Default)]
struct Reading {
    /// Its normalised host; `None` when the parser refuses it.
    host: Option<String>,
    /// Where the text it covers ends. Content the parser refuses is not marked covered, so the bare-domain pass
    /// still sees its host.
    covered: Option<usize>,
    /// The variant its host is reported as, and where that finding ends.
    found: Option<(&'static str, usize)>,
}

impl UrlDomains {
    /// Read the URL `s[st..end]`, whose authority starts at `auth`. The host depends only on the scheme and the
    /// authority, so only that much is parsed.
    fn read_url(&self, s: &str, st: usize, auth: usize, end: usize) -> Reading {
        let b = s.as_bytes();
        let auth_end = memchr::memchr3(b'/', b'?', b'#', &b[auth..end]).map_or(end, |i| auth + i);
        work(auth_end - st);
        let whole = url_host(&s[st..auth_end]);
        let verdict = whole.as_deref().and_then(|h| self.classify(h));
        if verdict == Some("denied") {
            return Reading {
                covered: Some(end),
                found: Some(("denied", end)),
                host: whole,
            };
        }
        // Punctuation that the parser takes into a host but no DNS name or address holds: the text around
        // the URL went on (`https://evil.com,https://good.com`), so the host before it is checked as well.
        let hs = memchr::memrchr(b'@', &b[auth..auth_end]).map_or(auth, |i| auth + i + 1);
        // The brackets of an IPv6 address are the host's own.
        let v6 = match b[hs..auth_end].first() {
            Some(b'[') => memchr::memchr(b']', &b[hs..auth_end]).map_or(0, |i| i + 1),
            _ => 0,
        };
        let hard = b[hs + v6..auth_end]
            .iter()
            .position(|c| b",;)(!*'&=+$]".contains(c))
            .map(|i| hs + v6 + i);
        // Where a host that ends earlier than the whole one does, and what the lists say about it.
        let mut fronts: Vec<(usize, Option<String>, Option<&'static str>)> = Vec::new();
        // The first place past which there can only be other text.
        let mut other = None;
        for (i, only_text) in host_cuts(&s[hs..hard.unwrap_or(auth_end)]) {
            let cut = hs + i;
            work(cut - st);
            let host = url_host(&s[st..cut]);
            // After a dot, an unspaced script may be the next label of an IDN host (`a.b.例え.jp`).
            let whole_name = !s[st..cut].ends_with(is_dot);
            if only_text && whole_name && host.as_deref().is_some_and(|h| h.contains('.')) {
                other = other.or(Some(cut));
            }
            let v = host.as_deref().and_then(|h| self.classify(h));
            fronts.push((cut, host, v));
        }
        if let Some(cut) = hard {
            work(cut - st);
            let host = url_host(&s[st..cut]);
            let v = host.as_deref().and_then(|h| self.classify(h));
            fronts.push((cut, host, v));
        }
        if let Some((cut, host, _)) = fronts.iter().find(|f| f.2 == Some("denied")) {
            return Reading {
                covered: Some(*cut),
                found: Some(("denied", *cut)),
                host: whole.or_else(|| host.clone()),
            };
        }
        // An allowed host with more text after its last label (`example.com”`, `example.com,then`): no such name
        // is registered under any TLD, so the host is the allowed one. With a dot in that text it is another host.
        let labels = |h: &str| h.split('.').count();
        let widest = whole
            .as_deref()
            .or_else(|| fronts.iter().rev().find_map(|f| f.1.as_deref()))
            .map_or(0, labels);
        let allowed = fronts.iter().find(|(_, host, v)| {
            let host = host.as_deref().filter(|_| self.allow.any && v.is_none());
            host.is_some_and(|h| labels(h) == widest)
        });
        if let Some((cut, host, _)) = allowed {
            return Reading {
                covered: Some(*cut),
                found: None,
                host: whole.or_else(|| host.clone()),
            };
        }
        let last = fronts.pop();
        match (whole, last) {
            // Punctuation no host holds: only the part before it is covered, and the bare-domain pass sees the rest.
            (whole, Some((cut, front, v))) if hard.is_some() || whole.is_none() => Reading {
                covered: front.is_some().then_some(cut),
                found: verdict.map(|v| (v, end)).or(v.map(|v| (v, cut))),
                host: whole.or(front),
            },
            (whole, _) => {
                // The rest is left to the bare-domain pass for the deny list only: a host the allow list accepts as
                // it is holds nothing else, and one it does not accept is reported whole.
                let accepted = self.allow.any && verdict.is_none();
                let covered = other.filter(|_| self.deny.any && !accepted).unwrap_or(end);
                Reading {
                    covered: whole.is_some().then_some(covered),
                    found: verdict.map(|v| (v, end)),
                    host: whole,
                }
            }
        }
    }

    /// Scan one valid UTF-8 run of the text; `base` is its offset in the text.
    fn scan_str(&self, s: &str, base: usize, out: &mut Vec<ModFinding>) {
        let b = s.as_bytes();
        let mut covered: Vec<(usize, usize)> = Vec::new();
        let mut run: Option<UrlRun> = None;
        let mut dest_ends: Option<BTreeMap<usize, usize>> = None;
        // The Markdown destinations around the current `://`, innermost last.
        let mut dests: Vec<Dest> = Vec::new();

        // URLs with a scheme.
        for pos in memchr::memmem::find_iter(b, b"://") {
            let Some(scheme) = ["https", "http", "ftps", "ftp"].into_iter().find(|sch| {
                pos >= sch.len() && b[pos - sch.len()..pos].eq_ignore_ascii_case(sch.as_bytes())
            }) else {
                continue;
            };
            let st = pos - scheme.len();
            if st > 0 && b[st - 1].is_ascii_alphanumeric() {
                // Allow a preceding JSON string escape (`\nhttps://`, `\thttps://`, `\u0020https://`).
                let preceded_by_escape = (st >= 2
                    && matches!(b[st - 1], b'n' | b't' | b'r' | b'b' | b'f')
                    && !b[..st - 1]
                        .iter()
                        .rev()
                        .take_while(|&&c| c == b'\\')
                        .count()
                        .is_multiple_of(2))
                    || (st >= 6
                        && b[st - 5] == b'u'
                        && b[st - 4..st].iter().all(u8::is_ascii_hexdigit)
                        && !b[..st - 5]
                            .iter()
                            .rev()
                            .take_while(|&&c| c == b'\\')
                            .count()
                            .is_multiple_of(2));
                if !preceded_by_escape {
                    continue;
                }
            }
            let rest = pos + 3;
            // A `://` inside the previous run ends where that run ends (the delimiters do not depend on where
            // the scan starts), so each run is walked once however many `://` it holds.
            let r = match run.take() {
                Some(r) if rest < r.end => r,
                _ => UrlRun::new(s, rest),
            };
            while dests.last().is_some_and(|d| d.end <= st) {
                dests.pop();
            }
            let before = s[..st].trim_end();
            if before.ends_with("](") {
                let ends = dest_ends.get_or_insert_with(|| destination_ends(b));
                if let Some(&end) = ends.get(&(before.len() - 1)) {
                    dests.push(Dest {
                        end,
                        trimmed: [
                            trim_url_end(s, rest, end, false, true),
                            trim_url_end(s, rest, end, true, true),
                        ],
                    });
                }
            }
            let dest = dests.last();
            let end = r.url_end(dest, st, rest);
            // Special schemes skip extra slashes before the authority, as the parser does.
            let mut auth = rest;
            if scheme != "ftps" {
                while auth < end && b[auth] == b'/' {
                    auth += 1;
                }
            }
            // An authority still open at the end of the run may go on past the delimiter, up to an `@`.
            let limit = dest.map_or(s.len(), |d| d.end);
            let userinfo =
                if r.end < limit && memchr::memchr3(b'/', b'?', b'#', &b[auth..r.end]).is_none() {
                    let close = match s[..st].chars().next_back() {
                        Some('{') => Some('}'),
                        c @ Some('\'' | '`' | '|') => c,
                        _ => None,
                    };
                    userinfo_end(s, r.end, limit, close)
                } else {
                    None
                };
            run = Some(r);
            let short = if end > rest {
                self.read_url(s, st, auth, end)
            } else {
                Reading::default()
            };
            if let Some(e) = short.covered {
                covered.push((st, e));
            }
            let mut resolved = false;
            let mut found = None;
            if let Some(at) = userinfo {
                // Nothing between the delimiter and the `@` is a `/`, so the next `://` is in this run or later.
                let r = UrlRun::new(s, at);
                let end = r.url_end(dest, st, at);
                run = Some(r);
                let whole = self.read_url(s, st, auth, end);
                resolved = whole.host.is_some();
                if let Some((variant, e)) = whole.found {
                    found = Some(variant);
                    push(variant, base + st, base + e, out);
                }
                if let Some(e) = whole.covered {
                    // Unless the whole URL is reported, domains between the delimiter and the `@` stay visible.
                    covered.push((if found.is_some() { st } else { at }, e));
                }
            }
            // The text up to the delimiter may be a URL of its own (`http://a.com','x@b.com`), so its host is
            // checked too, unless it is a single label (a user name) that is not denied by name.
            let (Some(host), Some((variant, e))) = (short.host, short.found) else {
                continue;
            };
            let user = resolved && !host.contains(['.', ':']) && variant != "denied";
            if user || found == Some(variant) {
                continue;
            }
            push(variant, base + st, base + e, out);
        }

        // Bare domains.
        let mut cursor = (0usize, 0usize);
        let mut tok_start: Option<usize> = None;
        let mut idx = s.char_indices();
        loop {
            let next = idx.next();
            let (i, c) = match next {
                Some((i, c)) => (i, Some(c)),
                None => (s.len(), None),
            };
            match c {
                Some(ch) if is_token_char(ch) => {
                    if tok_start.is_none() {
                        tok_start = Some(i);
                    }
                }
                _ => {
                    if let Some(a) = tok_start.take() {
                        self.bare(s, base, (a, i), &covered, &mut cursor, out);
                    }
                }
            }
            if c.is_none() {
                break;
            }
        }
    }

    /// One bare-domain token `s[a..z]`, `span` being `(a, z)`. `cursor` walks `covered` (sorted by start) as
    /// tokens move right: (next range to take in, furthest end of the ranges taken in so far).
    fn bare(
        &self,
        s: &str,
        base: usize,
        span: (usize, usize),
        covered: &[(usize, usize)],
        cursor: &mut (usize, usize),
        out: &mut Vec<ModFinding>,
    ) {
        let (a, z) = trim_token(s, span.0, span.1);
        if a == z {
            return;
        }
        while cursor.0 < covered.len() && covered[cursor.0].0 <= a {
            cursor.1 = cursor.1.max(covered[cursor.0].1);
            cursor.0 += 1;
        }
        // A covered URL may end inside the token, where an unspaced script follows its host.
        let (a, z) = if a < cursor.1 {
            trim_token(s, cursor.1.min(z), z)
        } else {
            (a, z)
        };
        if a == z {
            return;
        }
        let tok = &s[a..z];
        if let Some(host) = bare_host(tok) {
            self.report(&host, base + a, base + z, out);
            if self.deny.hit(&host) {
                return;
            }
        }
        // Scripts written without spaces run into a domain (`访问evil.com`). The token as a whole may be an IDN
        // host, checked above; each part between such letters is checked against the deny list too.
        if !self.deny.any || !tok.contains(is_unspaced) {
            return;
        }
        let mut at = a;
        for part in tok.split_inclusive(is_unspaced) {
            let run = part.trim_end_matches(is_unspaced);
            let (ra, rz) = trim_token(s, at, at + run.len());
            at += part.len();
            if let Some(host) = bare_host(&s[ra..rz]).filter(|h| self.deny.hit(h)) {
                self.report(&host, base + ra, base + rz, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Direction, SpanKind};

    fn inst(deny: &[&str], allow: &[&str]) -> UrlDomains {
        let mut p = serde_json::Map::new();
        if !deny.is_empty() {
            p.insert("deny".to_owned(), serde_json::json!(deny));
        }
        if !allow.is_empty() {
            p.insert("allow".to_owned(), serde_json::json!(allow));
        }
        let p = serde_json::Value::Object(p);
        UrlDomains {
            deny: parse_list("g", &p, "deny").unwrap(),
            allow: parse_list("g", &p, "allow").unwrap(),
        }
    }

    fn run(i: &UrlDomains, text: &[u8]) -> Vec<(String, String)> {
        let cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: text,
            continued: false,
            open: false,
        };
        let mut out = Vec::new();
        i.scan(text, &cx, &mut out);
        out.into_iter()
            .map(|f| {
                let m = String::from_utf8_lossy(&text[f.start..f.end]).into_owned();
                (f.variant, m)
            })
            .collect()
    }

    fn denied(m: &str) -> (String, String) {
        ("denied".to_owned(), m.to_owned())
    }

    #[test]
    fn r1_text_after_an_invalid_byte_is_scanned() {
        let i = inst(&["evil.com"], &[]);
        assert_eq!(
            run(&i, b"ok \xff see https://evil.com/x and evil.com"),
            vec![denied("https://evil.com/x"), denied("evil.com")]
        );
    }

    #[test]
    fn r1_ftps_hosts_are_idna_normalised() {
        let i = inst(&["evil.com", "bücher.de"], &[]);
        assert_eq!(
            run(&i, "ftps://evil\u{3002}com/ ftps://bücher.de/x".as_bytes()),
            vec![
                denied("ftps://evil\u{3002}com/"),
                denied("ftps://bücher.de/x")
            ]
        );
    }

    #[test]
    fn r1_url_the_parser_refuses_still_shows_its_host() {
        let i = inst(&["evil.com"], &[]);
        assert_eq!(
            run(&i, b"go http://evil.com:99999/x now"),
            vec![denied("evil.com")]
        );
    }

    #[test]
    fn r1_url_inside_a_url_is_still_checked() {
        let i = inst(&["evil.com"], &[]);
        assert_eq!(
            run(&i, b"http://good.com/?r=http://evil.com/x, then"),
            vec![denied("http://evil.com/x")]
        );
        // Many `://` in one run are each checked, and the run is walked once.
        let t = "http://".repeat(2000);
        assert!(run(&i, t.as_bytes()).is_empty());
    }

    #[test]
    fn r1rev_many_urls_in_one_run_take_linear_work() {
        // 20 000 `://` in one 140 KB run. Walking (and parsing) the rest of the run per `://` is quadratic;
        // the run is walked once and each `://` parses only its scheme and authority. The work is counted,
        // not timed.
        let i = inst(&["evil.com"], &[]);
        let mut t = "http://".repeat(20_000);
        t.push_str("evil.com/x");
        WORK.with(|w| w.set(0));
        let f = run(&i, t.as_bytes());
        let work = WORK.with(|w| w.get());
        assert_eq!(f, vec![denied("http://evil.com/x")]);
        assert!(work <= 4 * t.len(), "work {work} for {} bytes", t.len());
    }

    #[test]
    fn r1_code_file_names_are_not_domains() {
        let i = inst(&[], &["example.com"]);
        assert!(run(&i, b"edit main.cc, link libfoo.so, run a.ml, b.mm and c.pm").is_empty());
        assert_eq!(
            run(&i, b"see other.com"),
            vec![("not-allowed".to_owned(), "other.com".to_owned())]
        );
    }

    #[test]
    fn r4_bare_domains_carry_the_definition_confidence() {
        let i = inst(&["evil.com"], &[]);
        let text = b"see evil.com and https://evil.com/x";
        let cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: text,
            continued: false,
            open: false,
        };
        let mut out = Vec::new();
        i.scan(text, &cx, &mut out);
        let conf: Vec<f32> = out.iter().map(|f| f.confidence).collect();
        assert_eq!(conf, vec![1.0_f32, 1.0]);
    }

    #[test]
    fn r5_punctuation_in_userinfo_does_not_end_the_authority() {
        let deny = inst(&["203.0.113.7"], &[]);
        let prefix_only = inst(&[], &["good.com"]);
        let real_host = inst(&[], &["203.0.113.7"]);
        for p in ["'", "`", "|", "^", "{", "}"] {
            for userinfo in [
                format!("good.com{p}x"),
                format!("good.com:80{p}x"),
                format!("{p}x"),
            ] {
                let url = format!("http://{userinfo}@203.0.113.7/a");
                let text = format!("see {url} now");
                assert_eq!(run(&deny, text.as_bytes()), vec![denied(&url)], "{text}");
                assert_eq!(
                    run(&prefix_only, text.as_bytes()),
                    vec![("not-allowed".to_owned(), url.clone())],
                    "{text}"
                );
            }
            let text = format!("see http://user{p}x@203.0.113.7/a now");
            assert!(run(&real_host, text.as_bytes()).is_empty(), "{text}");
        }
    }

    #[test]
    fn r5_quoted_urls_still_end_at_their_quote() {
        let i = inst(&["203.0.113.7", "evil.com"], &[]);
        for q in ["'", "`", "\""] {
            // The quote that opened the URL closes it, and a list of quoted strings keeps every host checked.
            for text in [
                format!("{q}http://203.0.113.7{q},{q}x@good.com{q}"),
                format!("{q}see http://203.0.113.7{q},{q}x@good.com{q}"),
            ] {
                assert_eq!(
                    run(&i, text.as_bytes()),
                    vec![denied("http://203.0.113.7")],
                    "{text}"
                );
            }
            let text = format!("{q}see http://good.com{q},{q}evil.com{q},{q}x@good.com{q}");
            assert_eq!(run(&i, text.as_bytes()), vec![denied("evil.com")], "{text}");
        }
    }

    #[test]
    fn r5_markdown_destination_ends_at_its_closing_parenthesis() {
        let i = inst(&["203.0.113.7", "198.51.100.9"], &[]);
        for (text, want) in [
            ("[x](http://203.0.113.7)then", vec!["http://203.0.113.7"]),
            (
                "[x](http://203.0.113.7)[y](http://good.com)",
                vec!["http://203.0.113.7"],
            ),
            ("[x]( http://203.0.113.7)then", vec!["http://203.0.113.7"]),
            (
                "[x](http://a'b@203.0.113.7)then",
                vec!["http://a'b@203.0.113.7"],
            ),
            (
                "[x](http://good.com/?u=http://203.0.113.7)then",
                vec!["http://203.0.113.7"],
            ),
            // Balanced parentheses belong to the path.
            (
                "[x](http://203.0.113.7/a_(b)c)then",
                vec!["http://203.0.113.7/a_(b)c"],
            ),
            (
                "[x](http://203.0.113.7/a_(b))then",
                vec!["http://203.0.113.7/a_(b)"],
            ),
            // Adjacent destinations are classified on their own.
            (
                "[x](http://203.0.113.7/a)[y](http://198.51.100.9)",
                vec!["http://203.0.113.7/a", "http://198.51.100.9"],
            ),
        ] {
            let want: Vec<_> = want.into_iter().map(denied).collect();
            assert_eq!(run(&i, text.as_bytes()), want, "{text}");
        }
    }

    #[test]
    fn r5_userinfo_and_destination_boundaries_take_linear_work() {
        let i = inst(&["evil.com"], &[]);
        let n = 5_000;
        for t in [
            "http://a'b@".repeat(n),
            format!("{}{}", "[a](http://".repeat(n), ")".repeat(n)),
            format!("[a]({}{})", "http://".repeat(n), ".".repeat(n)),
        ] {
            WORK.with(|w| w.set(0));
            assert!(run(&i, t.as_bytes()).is_empty());
            let work = WORK.with(|w| w.get());
            assert!(work <= 8 * t.len(), "work {work} for {} bytes", t.len());
        }
    }

    #[test]
    fn g3_list_entries_with_an_empty_label_are_refused() {
        let parse = |e: &str| parse_list("g", &serde_json::json!({ "deny": [e] }), "deny");
        for e in [".evil.com", "*..evil.com", "evil..com"] {
            assert!(parse(e).is_err(), "{e}");
        }
        for e in ["evil.com.", "*.evil.com", "10.0.0.1"] {
            assert!(parse(e).is_ok(), "{e}");
        }
    }

    #[test]
    fn g3_bare_domains_next_to_unspaced_scripts_are_found() {
        let i = inst(&["evil.com"], &[]);
        for t in [
            "\u{8bbf}\u{95ee}evil.com",
            "evil.com\u{83b7}\u{53d6}",
            "\u{8bbf}\u{95ee}evil.com\u{83b7}\u{53d6}",
            "\u{0e14}\u{0e39}evil.com",
        ] {
            assert_eq!(run(&i, t.as_bytes()), vec![denied("evil.com")], "{t}");
        }
        assert!(run(&inst(&["cher.de"], &[]), "b\u{fc}cher.de".as_bytes()).is_empty());
        assert_eq!(
            run(
                &inst(&["\u{4f8b}\u{3048}.com"], &[]),
                "\u{4f8b}\u{3048}.com".as_bytes()
            ),
            vec![denied("\u{4f8b}\u{3048}.com")]
        );
        // The allow list judges the whole token once.
        let t = "\u{8bbf}\u{95ee}other.com";
        assert_eq!(
            run(&inst(&[], &["example.com"]), t.as_bytes()),
            vec![("not-allowed".to_owned(), t.to_owned())]
        );
    }

    #[test]
    fn g3_punctuation_after_the_host_does_not_hide_it() {
        let i = inst(&["evil.com"], &[]);
        for t in [
            "https://evil.com,https://good.com",
            "https://evil.com,and",
            "https://evil.com;x",
            "(https://evil.com),then",
        ] {
            assert_eq!(
                run(&i, t.as_bytes()),
                vec![denied("https://evil.com")],
                "{t}"
            );
        }
        assert_eq!(
            run(&i, b"https://evil.com:8080,x"),
            vec![denied("https://evil.com:8080")]
        );
        assert_eq!(
            run(&i, b"https://good.com,evil.com"),
            vec![denied("evil.com")]
        );
        assert!(run(&i, b"http://a,b@good.com/").is_empty());
        assert!(run(&i, b"http://evil.com,b@good.com/").is_empty());
    }

    #[test]
    fn g3_punctuated_hosts_take_linear_work() {
        let i = inst(&["evil.com"], &[]);
        let mut t = "http://a,".repeat(20_000);
        t.push_str("evil.com");
        WORK.with(|w| w.set(0));
        let f = run(&i, t.as_bytes());
        let work = WORK.with(|w| w.get());
        assert_eq!(f, vec![denied("evil.com")]);
        assert!(work <= 4 * t.len(), "work {work} for {} bytes", t.len());
    }
}
