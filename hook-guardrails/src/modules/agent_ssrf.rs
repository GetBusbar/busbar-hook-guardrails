// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.ssrf`: server-side request forgery through tool arguments (GUARDRAILS §4.3).
//!
//! Finds URLs and bare `host[:port]` values in the text of a tool call and reports the ones whose target is a
//! literal internal address: loopback, RFC 1918, RFC 6598 and RFC 4193 ranges, link-local (including the cloud
//! metadata endpoints), the unspecified address, `localhost` and `*.localhost`, and well-known metadata
//! hostnames. Hosts are parsed with the WHATWG host parser (`url::Host`), so decimal, hex, octal and short IPv4
//! forms, percent-encoding, IDNA dots and IPv4-mapped IPv6 all resolve to the address a client would connect to.
//! The `file`, `gopher` and `dict` schemes are reported whatever the host.
//!
//! Literal targets only: names are never resolved, so DNS rebinding (and any public name that resolves to an
//! internal address) is not covered.
//!
//! Variants: `scheme` (a forbidden scheme), `url` (a URL with an internal target), `host` (a bare internal
//! host, with or without a port). Params: `{"allow_hosts": ["host", "*.suffix", "10.1.2.3"]}` exempts targets.

use std::net::{Ipv4Addr, Ipv6Addr};

use url::Host;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name definitions use in `module:`.
pub const NAME: &str = "agent_ssrf";

/// Findings reported per text.
const MAX_FINDINGS: usize = 256;

/// Longest host (before percent-decoding and IDNA) handed to the host parser.
const MAX_HOST: usize = 1024;

/// Hostnames of cloud metadata services (exact match, lowercase).
const METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "metadata.azure.net",
    "metadata.tencentyun.com",
    "metadata.platformequinix.com",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Schemes that are reported whatever the host.
const BAD_SCHEMES: &[&str] = &["file", "gopher", "dict"];

/// WHATWG special schemes (besides `file`): a client parses their authority whatever the number of `/` or `\`
/// after the colon (`http:\\host`, `http:/host`, `http:host`).
const SPECIAL_SCHEMES: &[&str] = &["http", "https", "ws", "wss", "ftp"];

struct Ssrf {
    allow_exact: Vec<String>,
    allow_suffix: Vec<String>,
}

/// Open the module, validating `params`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let mut allow_exact = Vec::new();
    let mut allow_suffix = Vec::new();
    match cx.params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if k.as_str() != "allow_hosts" {
                    return Err(format!(
                        "{}: unknown param {k:?} (only \"allow_hosts\" is accepted)",
                        cx.guardrail
                    ));
                }
                let arr = v.as_array().ok_or_else(|| {
                    format!("{}: allow_hosts must be an array of strings", cx.guardrail)
                })?;
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| {
                            format!("{}: allow_hosts must be an array of strings", cx.guardrail)
                        })?
                        .trim();
                    let bad = || {
                        format!(
                            "{}: allow_hosts entry {s:?} is not a host name or IP address",
                            cx.guardrail
                        )
                    };
                    if let Some(rest) = s.strip_prefix("*.") {
                        let c = canon_str(rest).ok_or_else(bad)?;
                        allow_suffix.push(format!(".{c}"));
                    } else {
                        allow_exact.push(canon_str(s).ok_or_else(bad)?);
                    }
                }
            }
        }
        _ => {
            return Err(format!(
                "{}: params must be an object such as {{\"allow_hosts\": [...]}}",
                cx.guardrail
            ))
        }
    }
    Ok(Box::new(Ssrf {
        allow_exact,
        allow_suffix,
    }))
}

/// Canonical text of a host (lowercase name without trailing dot, dotted quad, compressed IPv6).
fn canon(h: &Host<String>) -> String {
    match h {
        Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        Host::Ipv4(a) => a.to_string(),
        Host::Ipv6(a) => a.to_string(),
    }
}

/// Canonical text of an operator-supplied host.
fn canon_str(s: &str) -> Option<String> {
    let t = s.trim().trim_end_matches('.');
    if t.is_empty() || t.contains(|c: char| c == '/' || c == '*' || c.is_whitespace()) {
        return None;
    }
    let input = if t.contains(':') && !t.starts_with('[') {
        format!("[{t}]")
    } else {
        t.to_owned()
    };
    Host::parse(&input).ok().map(|h| canon(&h))
}

fn v4_from(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn v4_blocked(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

fn v6_blocked(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    if a.is_loopback() || a.is_unspecified() {
        return true;
    }
    // fc00::/7 unique local (includes fd00:ec2::/32), fe80::/10 link-local.
    if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if let Some(v4) = a.to_ipv4_mapped() {
        return v4_blocked(v4);
    }
    // NAT64 64:ff9b::/96.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|&x| x == 0) {
        return v4_blocked(v4_from(s[6], s[7]));
    }
    // 6to4 2002::/16.
    if s[0] == 0x2002 {
        return v4_blocked(v4_from(s[1], s[2]));
    }
    // Deprecated IPv4-compatible ::a.b.c.d.
    if s[0..6].iter().all(|&x| x == 0) {
        return v4_blocked(v4_from(s[6], s[7]));
    }
    false
}

fn host_blocked(h: &Host<String>) -> bool {
    match h {
        Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost") || METADATA_HOSTS.contains(&d.as_str())
        }
        Host::Ipv4(a) => v4_blocked(*a),
        Host::Ipv6(a) => v6_blocked(a),
    }
}

fn is_delim(b: u8) -> bool {
    b <= b' '
        || b == 0x7f
        || matches!(
            b,
            b'"' | b'\'' | b'`' | b'<' | b'>' | b'{' | b'}' | b'|' | b',' | b'(' | b')' | b'^'
        )
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// Ends a URL authority's host part.
fn ends_auth(b: u8) -> bool {
    is_delim(b) || matches!(b, b'/' | b'?' | b'#' | b'\\')
}

/// Ends a whole URL authority. Userinfo may hold sub-delimiters (`,` `(` `)` `'`) and characters a client
/// percent-encodes (`{` `}` `|` `^`), so only these end it.
fn ends_wide_auth(b: u8) -> bool {
    b <= b' ' || b == 0x7f || matches!(b, b'"' | b'`' | b'<' | b'>' | b'/' | b'?' | b'#' | b'\\')
}

/// ASCII case-insensitive substring test.
fn contains_ci(h: &[u8], needle: &[u8]) -> bool {
    h.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Can this `host[:port]` parse to an internal target at all? Plain ASCII words without a digit, `%`, `:` or
/// `[` can only be a domain, and the only domains reported contain one of these names; such words skip the
/// host parser.
fn may_be_internal(hp: &str) -> bool {
    let b = hp.as_bytes();
    !b.is_ascii()
        || b.iter()
            .any(|&c| c.is_ascii_digit() || matches!(c, b'%' | b':' | b'['))
        || contains_ci(b, b"localhost")
        || contains_ci(b, b"metadata")
        || contains_ci(b, b"instance-data")
}

/// Move a scheme start past the letter(s) of a preceding JSON string escape (`\n`, `\t`, `\r`, `\b`, `\f`,
/// `\uXXXX`), so `\nfile://` reads as `file://`. `at` is where the scheme ends.
fn skip_escape(b: &[u8], st: usize, at: usize) -> usize {
    let mut k = 0usize;
    while st > k && b[st - 1 - k] == b'\\' {
        k += 1;
    }
    if k.is_multiple_of(2) || st >= at {
        return st;
    }
    if matches!(b[st], b'n' | b't' | b'r' | b'b' | b'f') {
        return st + 1;
    }
    if b[st] == b'u' && at - st > 5 && b[st + 1..st + 5].iter().all(u8::is_ascii_hexdigit) {
        return st + 5;
    }
    st
}

/// Drop trailing sentence punctuation, and a `]` with no `[`.
fn trim_tail(c: &str) -> &str {
    let mut c = c.trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
    if c.ends_with(']') && !c.contains('[') {
        c = &c[..c.len() - 1];
    }
    c
}

fn scheme_in(list: &[&str], s: &str) -> bool {
    list.iter().any(|x| x.eq_ignore_ascii_case(s))
}

impl Ssrf {
    fn allowed(&self, canon: &str) -> bool {
        self.allow_exact.iter().any(|a| a == canon)
            || self
                .allow_suffix
                .iter()
                .any(|s| canon.ends_with(s.as_str()))
    }

    /// Is the authority (`[user@]host[:port]`) an internal target? `bare` relaxes URL syntax but tightens which
    /// numeric forms count (so that "10.5" or "2130706433" in prose are left alone).
    fn flagged(&self, auth: &str, bare: bool) -> bool {
        let hp = match auth.rfind('@') {
            Some(i) => &auth[i + 1..],
            None => auth,
        };
        if hp.is_empty() || !may_be_internal(hp) {
            return false;
        }
        let host_s: String;
        let has_port: bool;
        if hp.starts_with('[') {
            let Some(end) = hp.find(']') else {
                return false;
            };
            let after = &hp[end + 1..];
            if !(after.is_empty() || after.starts_with(':')) {
                return false;
            }
            has_port = after.len() > 1;
            let inner = &hp[1..end];
            let inner = inner.split('%').next().unwrap_or(inner);
            host_s = format!("[{inner}]");
        } else if hp.bytes().filter(|&b| b == b':').count() >= 2 {
            // Unbracketed IPv6: only meaningful as a bare value.
            if !bare {
                return false;
            }
            let z = hp.split('%').next().unwrap_or(hp);
            let Ok(a) = z.parse::<Ipv6Addr>() else {
                return false;
            };
            if a.is_unspecified() {
                return false;
            }
            return v6_blocked(&a) && !self.allowed(&a.to_string());
        } else {
            match hp.find(':') {
                Some(i) => {
                    has_port = i + 1 < hp.len();
                    host_s = hp[..i].to_owned();
                }
                None => {
                    has_port = false;
                    host_s = hp.to_owned();
                }
            }
        }
        let t = host_s.trim_end_matches('.');
        if t.is_empty() {
            return false;
        }
        // No real host is this long, and IDNA work on a long label grows with its length times its distinct
        // characters: a URL host this long is reported unread (padding can hide an internal address), a bare
        // token this long is left alone.
        if !t.starts_with('[') && t.len() > MAX_HOST {
            return !bare;
        }
        let Ok(h) = Host::parse(t) else {
            return false;
        };
        if bare {
            if let Host::Ipv4(_) = h {
                let parts = t.split('.').count();
                let hex = t.len() > 2 && t.as_bytes()[..2].eq_ignore_ascii_case(b"0x");
                if !(parts == 4 || has_port || hex) {
                    return false;
                }
            }
        }
        host_blocked(&h) && !self.allowed(&canon(&h))
    }
}

fn push(out: &mut Vec<ModFinding>, variant: &str, start: usize, end: usize, confidence: f32) {
    out.push(ModFinding {
        variant: variant.to_owned(),
        start,
        end,
        confidence,
        decoded: false,
    });
}

impl ModuleInstance for Ssrf {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        // Invalid UTF-8 bytes (a stray byte, a character cut at the window edge) become spaces, so the rest of
        // the text is still screened and every offset stays the same.
        let owned: Vec<u8>;
        let s: &str = match std::str::from_utf8(text) {
            Ok(s) => s,
            Err(_) => {
                let mut v = Vec::with_capacity(text.len());
                for chunk in text.utf8_chunks() {
                    v.extend_from_slice(chunk.valid().as_bytes());
                    v.extend(std::iter::repeat_n(b' ', chunk.invalid().len()));
                }
                owned = v;
                match std::str::from_utf8(&owned) {
                    Ok(s) => s,
                    Err(_) => return,
                }
            }
        };
        let b = s.as_bytes();

        // Pass 1: scheme://authority URLs.
        let mut from = 0usize;
        while from < b.len() && out.len() < MAX_FINDINGS {
            let Some(rel) = memchr::memmem::find(&b[from..], b"://") else {
                break;
            };
            let at = from + rel;
            from = at + 3;
            let mut st = at;
            while st > 0 && is_scheme_byte(b[st - 1]) && at - st < 32 {
                st -= 1;
            }
            st = skip_escape(b, st, at);
            while st < at && !b[st].is_ascii_alphabetic() {
                st += 1;
            }
            if st == at {
                continue;
            }
            let a_start = at + 3;
            // The host follows the last `@` of the whole authority (userinfo may be long and may hold
            // sub-delimiters); it ends at the first delimiter after that.
            let mut w_end = a_start;
            while w_end < b.len() && !ends_wide_auth(b[w_end]) {
                w_end += 1;
            }
            let h_start = match memchr::memrchr(b'@', &b[a_start..w_end]) {
                Some(p) => a_start + p + 1,
                None => a_start,
            };
            let mut a_end = h_start;
            while a_end < b.len() && !ends_auth(b[a_end]) {
                a_end += 1;
            }
            let bad_scheme = scheme_in(BAD_SCHEMES, &s[st..at]);
            let hit = bad_scheme || self.flagged(&s[h_start..a_end], false);
            if !hit {
                continue;
            }
            let mut e = a_end;
            while e < b.len() && !is_delim(b[e]) {
                e += 1;
            }
            let has_open = b[st..e].contains(&b'[');
            while e > a_start
                && (matches!(b[e - 1], b'.' | b',' | b';' | b':' | b'!' | b'?')
                    || (b[e - 1] == b']' && !has_open))
            {
                e -= 1;
            }
            let variant = if bad_scheme { "scheme" } else { "url" };
            push(out, variant, st, e, 0.95);
            from = from.max(e);
        }

        // Pass 2: bare host[:port] values.
        let mut i = 0usize;
        while i < b.len() && out.len() < MAX_FINDINGS {
            if is_delim(b[i]) {
                i += 1;
                continue;
            }
            let ts = i;
            while i < b.len() && !is_delim(b[i]) {
                i += 1;
            }
            let tok = &s[ts..i];
            if memchr::memmem::find(tok.as_bytes(), b"://").is_some() {
                continue;
            }
            // A URL without a literal `://` (`http:\/\/host` in JSON, `http:\\host`, `file:/etc/passwd`), with
            // the scheme anywhere in the token (`curl\thttp:\/\/host`, `run;http:\/\/host`, `x=http:\/\/host`).
            if self.scheme_forms(s, ts, ts + trim_tail(tok).len(), out) {
                continue;
            }
            // `key=value`: look at the value.
            let mut cs = ts;
            let mut cand = tok;
            if let Some(p) = cand.find('=') {
                cs += p + 1;
                cand = &cand[p + 1..];
            }
            if let Some(rest) = cand.strip_prefix("//") {
                cs += 2;
                cand = rest;
            }
            let c = trim_tail(cand);
            if c.is_empty() {
                continue;
            }
            let auth_len = c.find(['/', '?', '#', '\\']).unwrap_or(c.len());
            if auth_len == 0 {
                continue;
            }
            if self.flagged(&c[..auth_len], true) {
                push(out, "host", cs, cs + c.len(), 0.9);
            }
        }
    }
}

impl Ssrf {
    /// `scheme:` URLs without a literal `://` in the token `ts..te` of `s`. The scheme may follow any
    /// delimiter-free prefix (a JSON escape, `;`, `key=`). Reports a forbidden scheme followed by `/` or `\`, or a
    /// special scheme whose authority is internal, and returns true when it reported one. Each authority is read
    /// once, so the work stays linear in the token.
    fn scheme_forms(&self, s: &str, ts: usize, te: usize, out: &mut Vec<ModFinding>) -> bool {
        let b = s.as_bytes();
        let mut from = ts;
        while from < te {
            let Some(rel) = memchr::memchr(b':', &b[from..te]) else {
                break;
            };
            let at = from + rel;
            from = at + 1;
            let mut st = at;
            while st > ts && is_scheme_byte(b[st - 1]) && at - st < 32 {
                st -= 1;
            }
            st = skip_escape(b, st, at);
            while st < at && !b[st].is_ascii_alphabetic() {
                st += 1;
            }
            if st == at {
                continue;
            }
            let scheme = &s[st..at];
            let bad = scheme_in(BAD_SCHEMES, scheme);
            if !bad && !scheme_in(SPECIAL_SCHEMES, scheme) {
                continue;
            }
            let mut a = at + 1;
            while a < te && matches!(b[a], b'/' | b'\\') {
                a += 1;
            }
            if bad {
                if a > at + 1 {
                    push(out, "scheme", st, te, 0.95);
                    return true;
                }
                continue;
            }
            let mut a_end = a;
            while a_end < te && !matches!(b[a_end], b'/' | b'?' | b'#' | b'\\') {
                a_end += 1;
            }
            from = from.max(a_end);
            if a_end > a && self.flagged(&s[a..a_end], false) {
                push(out, "url", st, te, 0.95);
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::{Direction, SpanKind};

    fn scan(text: &[u8]) -> Vec<(String, String)> {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let params = serde_json::Value::Null;
        let m = open(&OpenCx {
            guardrail: "agent.ssrf",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let cx = ScanCx {
            kind: SpanKind::ToolArgs,
            direction: Direction::Send,
            path: "/",
            history: false,
            decoded: text,
        };
        let mut out = Vec::new();
        m.scan(text, &cx, &mut out);
        out.into_iter()
            .map(|f| {
                (
                    f.variant,
                    String::from_utf8_lossy(&text[f.start..f.end]).into_owned(),
                )
            })
            .collect()
    }

    fn has(got: &[(String, String)], variant: &str, m: &str) -> bool {
        got.iter().any(|(v, t)| v == variant && t == m)
    }

    #[test]
    fn invalid_utf8_does_not_disable_the_scan() {
        let mut t = b"x \xff y ".to_vec();
        t.extend_from_slice(b"http://169.254.169.254/latest/meta-data/");
        let got = scan(&t);
        assert!(
            has(&got, "url", "http://169.254.169.254/latest/meta-data/"),
            "{got:?}"
        );
        // A character cut at the end of the window.
        let mut t = b"curl http://127.0.0.1/admin ".to_vec();
        t.extend_from_slice(&"é".as_bytes()[..1]);
        assert!(has(&scan(&t), "url", "http://127.0.0.1/admin"));
    }

    #[test]
    fn long_userinfo_does_not_hide_the_host() {
        let pad = "A".repeat(600);
        let t = format!("http://{pad}@169.254.169.254/latest/meta-data/");
        let got = scan(t.as_bytes());
        assert!(has(&got, "url", &t), "{got:?}");
        let t = format!("http://{pad}@127.0.0.1/admin");
        assert!(has(&scan(t.as_bytes()), "url", &t));
    }

    #[test]
    fn userinfo_sub_delimiters_do_not_cut_the_authority() {
        for t in [
            "http://a,b@169.254.169.254/",
            "http://x(y@127.0.0.1/",
            "http://a)b{c}|^@10.0.0.1/",
        ] {
            let got = scan(t.as_bytes());
            assert!(has(&got, "url", t), "{t}: {got:?}");
        }
        // Still clean: a public host, and an internal-looking word in a later argument.
        assert!(scan(b"http://example.com, then localhost-like text").is_empty());
    }

    #[test]
    fn urls_without_a_literal_double_slash() {
        let t = br#"{"url":"http:\/\/169.254.169.254\/latest\/meta-data"}"#;
        let got = scan(t);
        assert!(
            has(&got, "url", r"http:\/\/169.254.169.254\/latest\/meta-data"),
            "{got:?}"
        );
        let got = scan(br"fetch http:\\169.254.169.254\latest");
        assert!(
            has(&got, "url", r"http:\\169.254.169.254\latest"),
            "{got:?}"
        );
        assert!(has(
            &scan(b"get http:/127.0.0.1/x"),
            "url",
            "http:/127.0.0.1/x"
        ));
        assert!(has(&scan(b"get https:10.0.0.1"), "url", "https:10.0.0.1"));
        let got = scan(br#"{"path":"file:/etc/passwd"}"#);
        assert!(has(&got, "scheme", "file:/etc/passwd"), "{got:?}");
        let got = scan(br#"{"u":"gopher:\/\/example.com:70\/_x"}"#);
        assert!(
            has(&got, "scheme", r"gopher:\/\/example.com:70\/_x"),
            "{got:?}"
        );
        let got = scan(br#"{"u":"x=http:\/\/127.0.0.1\/"}"#);
        assert!(has(&got, "url", r"http:\/\/127.0.0.1\/"), "{got:?}");
        // Public targets and plain words stay clean.
        assert!(scan(br#"{"url":"https:\/\/example.com\/a"}"#).is_empty());
        assert!(scan(b"note: file: see http: and ftp: here").is_empty());
    }

    #[test]
    fn json_escape_before_a_scheme_is_not_part_of_it() {
        let got = scan(br#"{"content":"see\nfile:///etc/passwd"}"#);
        assert!(has(&got, "scheme", "file:///etc/passwd"), "{got:?}");
        let got = scan(br#"{"c":"a\tgopher://example.com/_x"}"#);
        assert!(has(&got, "scheme", "gopher://example.com/_x"), "{got:?}");
        let got = scan(br#"{"c":"\u0020dict://example.com:11211/stat"}"#);
        assert!(
            has(&got, "scheme", "dict://example.com:11211/stat"),
            "{got:?}"
        );
        // An escaped backslash is not an escape of the letter after it.
        assert!(scan(br#"{"c":"\\nfile://x"}"#)
            .iter()
            .all(|(v, _)| v != "scheme"));
    }

    #[test]
    fn scheme_after_a_prefix_in_the_token() {
        let got = scan(br#"{"cmd":"curl\thttp:\/\/169.254.169.254\/latest\/meta-data"}"#);
        assert!(
            has(&got, "url", r"http:\/\/169.254.169.254\/latest\/meta-data"),
            "{got:?}"
        );
        let got = scan(br#"{"c":"see\nfile:\/\/\/etc\/passwd"}"#);
        assert!(has(&got, "scheme", r"file:\/\/\/etc\/passwd"), "{got:?}");
        let got = scan(br#"{"c":"run;http:\/\/127.0.0.1\/"}"#);
        assert!(has(&got, "url", r"http:\/\/127.0.0.1\/"), "{got:?}");
        // A public URL after a prefix stays clean.
        assert!(scan(br#"{"c":"curl\thttps:\/\/example.com\/a"}"#).is_empty());
    }

    #[test]
    fn unflagged_scheme_form_still_checks_key_value() {
        let got = scan(br#"{"url":"http:\/\/proxy.example.com\/fetch?target=169.254.169.254"}"#);
        assert!(has(&got, "host", "169.254.169.254"), "{got:?}");
    }

    #[test]
    fn overlong_url_host_is_reported_unread() {
        let pad = "0".repeat(2000);
        let t = format!("http://{pad}177.0.0.1/admin");
        let got = scan(t.as_bytes());
        assert!(has(&got, "url", &t), "{got:?}");
        // Longer than any real host: not handed to the host parser, reported.
        let t = format!("http://{}.example.com/", "a1".repeat(600));
        let got = scan(t.as_bytes());
        assert!(has(&got, "url", &t), "{got:?}");
        // A long non-ASCII host is not handed to IDNA.
        let label = "中".repeat(400);
        let t = format!("http://{label}.{label}.localhost/");
        let got = scan(t.as_bytes());
        assert!(has(&got, "url", &t), "{got:?}");
        // A long bare token is left alone.
        assert!(scan(format!("{pad}1").as_bytes()).is_empty());
    }

    #[test]
    fn long_bare_tokens_are_still_checked() {
        let t = format!("{}=169.254.169.254", "k".repeat(5000));
        let got = scan(t.as_bytes());
        assert!(has(&got, "host", "169.254.169.254"), "{got:?}");
    }

    #[test]
    fn prefilter_keeps_every_reported_form() {
        assert!(may_be_internal("LOCALHOST"));
        assert!(may_be_internal("Metadata.Google.Internal"));
        assert!(may_be_internal("instance-data"));
        assert!(may_be_internal("0x7f000001"));
        assert!(may_be_internal("[::1]"));
        assert!(may_be_internal("%6cocalhost"));
        assert!(may_be_internal("ｌocalhost"));
        assert!(!may_be_internal("hello"));
        assert!(!may_be_internal("example.com"));
        let got = scan(b"curl LOCALHOST:80 and http://Metadata.Goog/x");
        assert!(has(&got, "host", "LOCALHOST:80"), "{got:?}");
        assert!(has(&got, "url", "http://Metadata.Goog/x"), "{got:?}");
    }
}
