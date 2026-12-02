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

use std::collections::BTreeSet;

use url::Url;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "url_domains";

const MAX_ENTRIES: usize = 4096;
const MAX_ENTRY_BYTES: usize = 253;
const MAX_URL_BYTES: usize = 4096;

/// TLDs accepted for bare domains (lowercase). Country codes that collide with common file extensions
/// (`md`, `pl`, `ps`, `py`, `rs`, `sh`) and `zip`, `mov`, `name` are left out on purpose.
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
    "email",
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
    "cc",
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
    "ml",
    "mm",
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
    "pm",
    "pn",
    "pr",
    "pt",
    "pw",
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
    "so",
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
    if s.is_empty() || s.len() > MAX_URL_BYTES {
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

    fn report(
        &self,
        host: &str,
        start: usize,
        end: usize,
        confidence: f32,
        out: &mut Vec<ModFinding>,
    ) {
        if let Some(variant) = self.classify(host) {
            out.push(ModFinding {
                variant: variant.to_owned(),
                start,
                end,
                confidence,
                decoded: false,
            });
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

impl ModuleInstance for UrlDomains {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        if !self.deny.any && !self.allow.any {
            return;
        }
        let s = match std::str::from_utf8(text) {
            Ok(s) => s,
            Err(e) => match std::str::from_utf8(&text[..e.valid_up_to()]) {
                Ok(s) => s,
                Err(_) => return,
            },
        };
        let b = s.as_bytes();
        let mut covered: Vec<(usize, usize)> = Vec::new();

        // URLs with a scheme.
        for pos in memchr::memmem::find_iter(b, b"://") {
            let mut st = pos;
            while st > 0 && b[st - 1].is_ascii_alphabetic() && pos - st <= 5 {
                st -= 1;
            }
            if pos - st > 5 || (st > 0 && b[st - 1].is_ascii_alphanumeric()) {
                continue;
            }
            let scheme = s[st..pos].to_ascii_lowercase();
            if !matches!(scheme.as_str(), "http" | "https" | "ftp" | "ftps") {
                continue;
            }
            let rest = pos + 3;
            let mut end = rest;
            for (i, c) in s[rest..].char_indices() {
                if c.is_whitespace()
                    || c.is_control()
                    || matches!(
                        c,
                        '<' | '>' | '"' | '\'' | '`' | '\\' | '|' | '^' | '{' | '}'
                    )
                    || i >= MAX_URL_BYTES
                {
                    break;
                }
                end = rest + i + c.len_utf8();
            }
            while end > rest {
                let Some(c) = s[..end].chars().next_back() else {
                    break;
                };
                let trim = match c {
                    '.' | ',' | ';' | ':' | '!' | '?' | ')' | '*' | '}' => true,
                    ']' => !s[st..end].contains('['),
                    _ => false,
                };
                if !trim {
                    break;
                }
                end -= c.len_utf8();
            }
            if end <= rest {
                continue;
            }
            covered.push((st, end));
            let Ok(u) = Url::parse(&s[st..end]) else {
                continue;
            };
            let Some(host) = u.host_str() else {
                continue;
            };
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                continue;
            }
            self.report(&host, st, end, 1.0, out);
        }

        // Bare domains.
        let mut tok_start: Option<usize> = None;
        let mut idx = s.char_indices().peekable();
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
                        self.bare(s, a, i, &covered, out);
                    }
                }
            }
            if c.is_none() {
                break;
            }
        }
    }
}

impl UrlDomains {
    fn bare(
        &self,
        s: &str,
        a: usize,
        z: usize,
        covered: &[(usize, usize)],
        out: &mut Vec<ModFinding>,
    ) {
        let tok = &s[a..z];
        let trimmed = tok.trim_matches(|c: char| is_dot(c) || c == '-');
        if trimmed.is_empty() {
            return;
        }
        let a = a
            + (tok.len()
                - tok
                    .trim_start_matches(|c: char| is_dot(c) || c == '-')
                    .len());
        let z = a + trimmed.len();
        if covered.iter().any(|&(x, y)| a >= x && a < y) {
            return;
        }
        let mut labels = 0usize;
        let mut last = "";
        for l in trimmed.split(is_dot) {
            if l.is_empty() || l.len() > 63 {
                return;
            }
            labels += 1;
            last = l;
        }
        if labels < 2 || !known_tld(last) {
            return;
        }
        let Some(host) = norm_host(trimmed) else {
            return;
        };
        self.report(&host, a, z, 0.9, out);
    }
}
