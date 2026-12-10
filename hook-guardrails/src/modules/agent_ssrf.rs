// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.ssrf`: server-side request forgery through tool arguments (GUARDRAILS §4.3).
//!
//! Finds URLs and bare `host[:port]` values in the text of a tool call and reports the ones whose target is a
//! literal internal address: loopback, RFC 1918, RFC 6598 and RFC 4193 ranges, link-local (including the cloud
//! metadata endpoints), `0.0.0.0/8`, multicast and reserved ranges, `localhost` and `*.localhost`, and well-known
//! metadata hostnames. Hosts are parsed with the WHATWG host parser (`url::Host`), so decimal, hex, octal and
//! short IPv4 forms, percent-encoding, IDNA dots and IPv4-mapped IPv6 all resolve to the address a client would
//! connect to.
//! An authority holding a `\` is also read the RFC 3986 way (Python clients), where the `\` belongs to the
//! userinfo and the host follows the last `@` before the path.
//! The `file`, `gopher` and `dict` schemes are reported whatever the host. Text that holds JSON string escapes
//! (`\u0031`, `\/`) is screened as written and again with them decoded, as the tool reads it. Both readings are
//! screened for URLs once more without their tabs, line feeds and carriage returns, which a WHATWG client removes
//! before it parses. Past `MAX_FINDINGS` findings the rest of the text is unscreened, so the module keeps the
//! collected findings and reports `BudgetExhausted` so gates fail closed.
//!
//! Literal targets only: names are never resolved, so DNS rebinding (and any public name that resolves to an
//! internal address) is not covered.
//!
//! Variants: `scheme` (a forbidden scheme), `url` (a URL with an internal target), `host` (a bare internal
//! host, with or without a port). Params: `{"allow_hosts": ["host", "*.suffix", "10.1.2.3"]}` exempts targets.

use std::net::{Ipv4Addr, Ipv6Addr};

use url::Host;

use super::{ModFinding, ModuleInstance, ModuleOutcome, OpenCx, ScanCx, Sha256Fn};

/// The module name definitions use in `module:`.
pub const NAME: &str = "agent_ssrf";

/// Findings reported per text.
const MAX_FINDINGS: usize = 256;

/// Longest host (before percent-decoding and IDNA) handed to the host parser.
const MAX_HOST: usize = 1024;

/// Hostnames of cloud metadata services (exact match, lowercase).
const METADATA_HOSTS: &[&str] = &[
    "metadata",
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
    let hosts = crate::modules::parse_allow_hosts(
        cx.guardrail,
        cx.params,
        "a host name or IP address",
        |s| match s.strip_prefix("*.") {
            Some(rest) => canon_str(rest).map(|c| (true, format!(".{c}"))),
            None => canon_str(s).map(|c| (false, c)),
        },
    )?;
    let (mut allow_exact, mut allow_suffix) = (Vec::new(), Vec::new());
    for (suffix, h) in hosts {
        if suffix {
            allow_suffix.push(h);
        } else {
            allow_exact.push(h);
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
    // 0.0.0.0/8 ("this network", routes to localhost on Linux/macOS), loopback, RFC 1918, link-local,
    // multicast (224/4), reserved & broadcast (240/4), and RFC 6598 CGNAT (100.64/10).
    o[0] == 0
        || a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_multicast()
        || o[0] >= 240
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

/// Whether a bare IPv4 address that is not a dotted quad (`2130706433:80`, `127.1:80`, `0x7f000001`) is meant as
/// one. Port mappings (`8080:80`), clock times (`10:30`) and ratios (`16:9`, `10.5:1`) have the same shape: they
/// give an address in `0.0.0.0/8`, no port number or a port of one digit. Nothing answers on that network but
/// `0.0.0.0` itself, which is this host, so `0:8080` counts while `0:30` is a clock time. `port` is what follows
/// the colon, `hex` whether the address starts with `0x`.
fn short_form_counts(a: Ipv4Addr, port: &str, hex: bool) -> bool {
    let digits = port.bytes().take_while(u8::is_ascii_digit).count();
    let ends = port
        .as_bytes()
        .get(digits)
        .is_none_or(|b| !b.is_ascii_alphanumeric());
    let number = port[..digits].parse::<u16>().ok().filter(|_| ends);
    if a.octets()[0] == 0 {
        return a.is_unspecified() && number.is_some_and(|n| n >= 60);
    }
    if hex && port.is_empty() && (a.octets()[0] >= 224 || a == Ipv4Addr::new(127, 255, 255, 255)) {
        return false;
    }
    hex || (number.is_some() && digits >= 2)
}

/// Whether the address is a netmask of one or more leading ones (`255.255.255.0`).
fn is_netmask(a: Ipv4Addr) -> bool {
    let bits = u32::from(a);
    bits.leading_ones() > 0 && bits.leading_ones() + bits.trailing_zeros() == 32
}

fn v6_blocked(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() {
        return true;
    }
    // fc00::/7 unique local (includes fd00:ec2::/32), fe80::/10 link-local, fec0::/10 deprecated site-local.
    if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Teredo 2001::/32 (can tunnel arbitrary IPv4 targets).
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return true;
    }
    if let Some(v4) = a.to_ipv4_mapped() {
        return v4_blocked(v4);
    }
    // NAT64 64:ff9b:1::/48 (RFC 8215, local use only): where the IPv4 address sits depends on the operator's
    // prefix length, so the whole range is internal.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 {
        return true;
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

/// Ends a URL netloc as RFC 3986 parsers read it (Python's `urlsplit`, urllib3's `parse_url`): only `/`, `?` and
/// `#` (and the text's own delimiters), so a `\` is part of the userinfo.
fn ends_netloc(b: u8) -> bool {
    b <= b' ' || b == 0x7f || matches!(b, b'"' | b'`' | b'<' | b'>' | b'/' | b'?' | b'#')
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

/// Longest scheme read back from its `:`.
const MAX_SCHEME: usize = 32;

/// Where the scheme that ends at `at` starts, not before `lo`: back over scheme bytes, past the letter(s) of a
/// preceding JSON escape when `esc` (the text still holds its escapes), then forward to its first letter. `at`
/// when there is no scheme.
fn scheme_start(b: &[u8], lo: usize, at: usize, esc: bool) -> usize {
    let mut st = at;
    while st > lo && is_scheme_byte(b[st - 1]) && at - st < MAX_SCHEME {
        st -= 1;
    }
    if esc {
        st = skip_escape(b, st, at);
    }
    while st < at && !b[st].is_ascii_alphabetic() {
        st += 1;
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
    /// numeric forms count (so that "10.5" or "2130706433" in prose are left alone); `single_label` permits
    /// bare cloud-metadata aliases (`metadata`, `instance-data`) when followed by `/<path>` or standing alone
    /// as an entire field value.
    fn flagged(&self, auth: &str, bare: bool, single_label: bool) -> bool {
        let hp = match auth.rfind('@') {
            Some(i) => &auth[i + 1..],
            None => auth,
        };
        // `]` is never valid in a host outside brackets: it closes the text around the URL (`[http://127.0.0.1]`).
        let hp = match hp.find(']') {
            Some(i) if !hp.starts_with('[') => &hp[..i],
            _ => hp,
        };
        let hp = hp.split([';', '&']).next().unwrap_or(hp);
        // A host longer than `MAX_HOST` skips the prefilter: it is reported unread below (URL) or left alone
        // (bare token), whatever it holds.
        if hp.is_empty() || (hp.len() <= MAX_HOST && !may_be_internal(hp)) {
            return false;
        }
        let host_s: String;
        let has_port: bool;
        let mut port = "";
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
            // Unbracketed IPv6: in a URL host (`http://::ffff:169.254.169.254:80/`), split a trailing
            // numeric port off at the last `:` and judge the address as IPv6.
            let candidate = if !bare {
                match hp.rsplit_once(':') {
                    Some((addr, port_s))
                        if !port_s.is_empty() && port_s.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        addr
                    }
                    _ => hp,
                }
            } else {
                hp
            };
            let z = candidate.split('%').next().unwrap_or(candidate);
            let Ok(a) = z.parse::<Ipv6Addr>() else {
                return false;
            };
            if a.is_unspecified() {
                return false;
            }
            if bare {
                let g = a.segments();
                if g[..7] == [0; 7] && g[7] != 1 {
                    return false;
                }
            }
            return v6_blocked(&a) && !self.allowed(&a.to_string());
        } else {
            match hp.find(':') {
                Some(i) => {
                    port = &hp[i + 1..];
                    has_port = !port.is_empty();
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
            match &h {
                Host::Ipv4(a) => {
                    let quad = t.split('.').count() == 4;
                    let hex = t.len() > 2 && t.as_bytes()[..2].eq_ignore_ascii_case(b"0x");
                    // A mask in a network setting or a version quad like `0.9.8.1` (without a port) is no target.
                    if (!quad && !short_form_counts(*a, port, hex))
                        || (!has_port
                            && (is_netmask(*a) || (a.octets()[0] == 0 && !a.is_unspecified())))
                    {
                        return false;
                    }
                }
                Host::Domain(d) => {
                    // Single-label cloud metadata aliases (`metadata`, `instance-data`) are common English
                    // words in prose, so flag them only inside URL authorities, with an explicit port, with a
                    // trailing `/<path>`, or when the token is the entire standalone JSON string/input value.
                    let lower = d.trim_end_matches('.').to_ascii_lowercase();
                    if !has_port && !single_label && !lower.contains('.') && lower != "localhost" {
                        return false;
                    }
                }
                Host::Ipv6(_) => {}
            }
        }
        host_blocked(&h) && !self.allowed(&canon(&h))
    }

    /// The RFC 3986 reading of the authority at `a_start` of `s`, when it differs from the WHATWG one (whose host
    /// starts at `h_start`): the netloc runs past a `\` to the first `/`, `?` or `#`, and the host follows its last
    /// `@`, so `http://a\@169.254.169.254/` connects to the metadata address in Python clients. True when that
    /// host is an internal target.
    fn flagged_netloc(&self, s: &str, a_start: usize, h_start: usize) -> bool {
        let b = s.as_bytes();
        let mut n_end = a_start;
        while n_end < b.len() && !ends_netloc(b[n_end]) {
            n_end += 1;
        }
        let netloc = &b[a_start..n_end];
        if memchr::memchr(b'\\', netloc).is_none() {
            return false;
        }
        let Some(p) = memchr::memrchr(b'@', netloc) else {
            return false;
        };
        let hs = a_start + p + 1;
        if hs == h_start {
            return false;
        }
        let mut he = hs;
        while he < n_end && !ends_auth(b[he]) {
            he += 1;
        }
        self.flagged(&s[hs..he], false, false)
    }

    /// The WHATWG reading of a userinfo that goes on past `w_end`, a character that ends a URL in text but that a
    /// client percent-encodes (`<`, `>`, a backtick, a space, an escaped `"`), so `http://x<@2130706433/` connects
    /// to 127.0.0.1. `st` is where the URL starts. The end of that host when it is an internal target. The walk
    /// stops at the first `/`, before any later URL's authority, so the work stays linear.
    fn flagged_past_delim(&self, s: &str, st: usize, w_end: usize, decoded: bool) -> Option<usize> {
        let b = s.as_bytes();
        // The delimiter that opened the URL closes it.
        let opener = st.checked_sub(1).map(|i| b[i]);
        let quoted = matches!(opener, Some(b'"' | b'\'' | b'`'));
        let closer = match opener {
            Some(b'<') => Some(b'>'),
            _ if quoted => opener,
            _ => None,
        };
        let escaped_opener = !decoded && opener == Some(b'"') && st >= 2 && b[st - 2] == b'\\';
        // A space is part of the URL only when the URL is a whole value.
        let spaces = quoted || st == 0;
        let mut end = w_end;
        while let Some(&c) = b.get(end) {
            let next = b.get(end + 1).copied();
            if !decoded && c == b'\\' && next == Some(b'"') && !escaped_opener {
                end += 2;
                continue;
            }
            // In decoded text the quote that closes a JSON string is never followed by one of these.
            if decoded && c == b'"' && next.is_some_and(|n| n == b'@' || n.is_ascii_alphanumeric())
            {
                end += 1;
                continue;
            }
            if c < b' '
                || matches!(c, 0x7f | b'/' | b'?' | b'#' | b'\\' | b'"')
                || Some(c) == closer
                || (c == b' ' && !spaces)
            {
                break;
            }
            end += 1;
        }
        let hs = w_end + memchr::memrchr(b'@', &b[w_end..end])? + 1;
        let mut he = hs;
        while he < end && !ends_auth(b[he]) {
            he += 1;
        }
        // No client takes a host with a space in it, so words after one that follows a space make it prose.
        if b[w_end..hs].contains(&b' ') && b[he..end].iter().any(|&c| c != b' ') {
            return None;
        }
        self.flagged(&s[hs..he], false, false).then_some(he)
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

/// The text with its JSON string escapes decoded (`\uXXXX` with surrogate pairs joined and a lone surrogate as
/// U+FFFD; `\/`, `\\`, `\"`, `\b`, `\f`, `\n`, `\r`, `\t`), plus optional sparse escape runs for mapping
/// decoded offsets back to raw offsets lazily only when a finding is emitted.
fn unescape_impl(s: &str, mut escapes: Option<&mut Vec<crate::json::EscRun>>) -> Option<String> {
    let b = s.as_bytes();
    memchr::memchr(b'\\', b)?;
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            let simple = match b.get(i + 1) {
                Some(b'"') => Some(b'"'),
                Some(b'\\') => Some(b'\\'),
                Some(b'/') => Some(b'/'),
                Some(b'b') => Some(0x08),
                Some(b'f') => Some(0x0c),
                Some(b'n') => Some(b'\n'),
                Some(b'r') => Some(b'\r'),
                Some(b't') => Some(b'\t'),
                _ => None,
            };
            if let Some(c) = simple {
                let dec_start = out.len() as u32;
                out.push(c);
                if let Some(ref mut runs) = escapes {
                    runs.push(crate::json::EscRun {
                        dec_start,
                        dec_end: dec_start + 1,
                        raw_start: i as u32,
                        raw_end: (i + 2) as u32,
                    });
                }
                i += 2;
                changed = true;
                continue;
            }
            if b.get(i + 1) == Some(&b'u') {
                if let Some(hi) = hex4(b, i + 2) {
                    let mut cp = hi;
                    let mut len = 6;
                    if (0xD800..0xDC00).contains(&hi)
                        && b.get(i + 6) == Some(&b'\\')
                        && b.get(i + 7) == Some(&b'u')
                    {
                        if let Some(lo) = hex4(b, i + 8).filter(|lo| (0xDC00..0xE000).contains(lo))
                        {
                            cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                            len = 12;
                        }
                    }
                    let c = char::from_u32(cp).unwrap_or('\u{FFFD}');
                    let mut buf = [0u8; 4];
                    let dec_start = out.len() as u32;
                    let enc_bytes = c.encode_utf8(&mut buf).as_bytes();
                    out.extend_from_slice(enc_bytes);
                    if let Some(ref mut runs) = escapes {
                        runs.push(crate::json::EscRun {
                            dec_start,
                            dec_end: dec_start + enc_bytes.len() as u32,
                            raw_start: i as u32,
                            raw_end: (i + len) as u32,
                        });
                    }
                    i += len;
                    changed = true;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    if !changed {
        return None;
    }
    String::from_utf8(out).ok()
}

fn unescape(s: &str) -> Option<String> {
    unescape_impl(s, None)
}

fn unescape_runs(s: &str) -> Vec<crate::json::EscRun> {
    let mut runs = Vec::new();
    let _ = unescape_impl(s, Some(&mut runs));
    runs
}

/// The text without its ASCII tabs, line feeds and carriage returns, as a WHATWG client reads a URL, plus the
/// offset in it of each one removed (ascending). `None` when the text holds none.
fn join_breaks(s: &str) -> Option<(String, Vec<u32>)> {
    memchr::memchr3(b'\t', b'\n', b'\r', s.as_bytes())?;
    let mut out = String::with_capacity(s.len());
    let mut breaks = Vec::new();
    for piece in s.split(['\t', '\n', '\r']) {
        out.push_str(piece);
        breaks.push(out.len() as u32);
    }
    // The last piece ends at the end of the text, not at a removed character.
    breaks.pop();
    Some((out, breaks))
}

/// Offset in the original text of the byte at `i` of the text `join_breaks` returned.
fn unjoin(breaks: &[u32], i: usize) -> usize {
    i + breaks.partition_point(|&p| p as usize <= i)
}

/// Does the scheme at `st..at` still belong to the authority (or path) at `a` in a text whose `breaks` were
/// removed? A line that ends in a word and a colon (`this file:`, `over http:`) is no URL with the next line, so
/// with a break between the colon and `a` the scheme has to open the text or a JSON string.
fn joins_scheme(b: &[u8], breaks: &[u32], st: usize, at: usize, a: usize) -> bool {
    let next = breaks.partition_point(|&p| p as usize <= at);
    if breaks.get(next).is_none_or(|&p| p as usize > a) {
        return true;
    }
    b[..st]
        .iter()
        .rev()
        .find(|&&c| c > b' ')
        .is_none_or(|&c| c == b'"')
}

/// Add to `out` the findings `more` of another reading of the same text, whose own findings start at `base`.
/// `map` turns a span of that reading into one of the original text. A finding that overlaps one already there is
/// not reported twice. Returns true when the finding cap was reached.
fn merge(
    out: &mut Vec<ModFinding>,
    base: usize,
    more: &[ModFinding],
    map: impl Fn(usize, usize) -> (usize, usize),
) -> bool {
    for f in more {
        let (start, end) = map(f.start, f.end);
        if out[base..].iter().any(|g| g.start < end && start < g.end) {
            continue;
        }
        if out.len() - base >= MAX_FINDINGS {
            return true;
        }
        push(out, &f.variant, start, end, f.confidence);
    }
    false
}

/// The four hex digits at `at`, as a number.
fn hex4(b: &[u8], at: usize) -> Option<u32> {
    let h = b.get(at..at + 4)?;
    if !h.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
}

impl ModuleInstance for Ssrf {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let _ = self.scan_checked(text, out);
    }

    fn scan_with_host_checked(
        &self,
        text: &[u8],
        _cx: &ScanCx<'_>,
        _sha256: Option<Sha256Fn<'_>>,
        _from_structured_tool: bool,
        out: &mut Vec<ModFinding>,
    ) -> ModuleOutcome {
        self.scan_checked(text, out)
    }
}

impl Ssrf {
    fn scan_checked(&self, text: &[u8], out: &mut Vec<ModFinding>) -> ModuleOutcome {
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
                    Err(_) => return ModuleOutcome::Complete,
                }
            }
        };
        let base = out.len();
        let mut capped = self.scan_text(s, false, &[], out)
            || self.scan_joined(s, false, base, out, |start, end| (start, end));
        // JSON string escapes in the text (`http://\u0031\u0032\u0037.0.0.1/`, `http:\u002f\u002f…`): the tool
        // reading the arguments decodes them, so the decoded text is screened too, and its findings map back to
        // the escaped text. A finding the escaped text already gave is not reported twice.
        if !capped {
            if let Some(d) = unescape(s) {
                let runs = std::cell::LazyCell::new(|| unescape_runs(s));
                let map = |start: usize, end: usize| {
                    (
                        crate::json::raw_at_escapes(&runs, start as u32) as usize,
                        crate::json::raw_at_escapes(&runs, end as u32) as usize,
                    )
                };
                let mut more = Vec::new();
                capped = self.scan_text(&d, true, &[], &mut more);
                capped |= merge(out, base, &more, map);
                capped = capped || self.scan_joined(&d, true, base, out, map);
            }
        }
        if capped {
            ModuleOutcome::BudgetExhausted
        } else {
            ModuleOutcome::Complete
        }
    }

    /// The URLs of `s` as a client that removes tabs, line feeds and carriage returns reads them
    /// (`http://loc\talhost/`). `map` turns a span of `s` into one of the original text. Returns true when the
    /// finding cap was reached.
    fn scan_joined(
        &self,
        s: &str,
        decoded: bool,
        base: usize,
        out: &mut Vec<ModFinding>,
        map: impl Fn(usize, usize) -> (usize, usize),
    ) -> bool {
        let Some((joined, breaks)) = join_breaks(s) else {
            return false;
        };
        let mut more = Vec::new();
        let capped = self.scan_text(&joined, decoded, &breaks, &mut more);
        // The end is mapped from the last byte, so a break after the URL is not part of it.
        merge(out, base, &more, |start, end| {
            map(unjoin(&breaks, start), unjoin(&breaks, end - 1) + 1)
        }) || capped
    }

    /// Both passes over `s`. `decoded`: `s` has had its JSON escapes decoded, so a backslash in it is literal.
    /// `breaks`: where `join_breaks` removed characters from `s` (empty when it did not); only URLs are reported
    /// then, as bare hosts on two lines are not one host. Returns true when the finding cap was reached before the
    /// end of the text.
    fn scan_text(&self, s: &str, decoded: bool, breaks: &[u32], out: &mut Vec<ModFinding>) -> bool {
        let b = s.as_bytes();
        let base = out.len();

        // Pass 1: scheme://authority URLs.
        let mut from = 0usize;
        while from < b.len() && out.len() - base < MAX_FINDINGS {
            let Some(rel) = memchr::memmem::find(&b[from..], b"://") else {
                break;
            };
            let at = from + rel;
            from = at + 3;
            let st = scheme_start(b, 0, at, !decoded);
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
            let mut hit = bad_scheme
                || self.flagged(&s[h_start..a_end], false, false)
                || self.flagged_netloc(s, a_start, h_start);
            // With line breaks removed, the next line is read as userinfo only when the URL opens the text or a JSON
            // string.
            if !hit && (breaks.is_empty() || st == 0 || b[st - 1] == b'"') {
                if let Some(he) = self.flagged_past_delim(s, st, w_end, decoded) {
                    a_end = he;
                    hit = true;
                }
            }
            if !hit || !joins_scheme(b, breaks, st, at, a_start) {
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
        let n1 = out.len();

        // Pass 2: bare host[:port] values, and URLs without a literal `://`.
        let mut k = base;
        let mut i = 0usize;
        while i < b.len() && out.len() - base < MAX_FINDINGS {
            if is_delim(b[i]) {
                i += 1;
                continue;
            }
            let ts = i;
            while i < b.len() && !is_delim(b[i]) {
                i += 1;
            }
            let tok = &s[ts..i];
            // A token holding a URL pass 1 reported is done (pass 1 findings are in text order).
            while k < n1 && out[k].end <= ts {
                k += 1;
            }
            if k < n1 && out[k].start < i {
                continue;
            }
            // A URL without a literal `://` (`http:\/\/host` in JSON, `http:\\host`, `file:/etc/passwd`), with
            // the scheme anywhere in the token (`curl\thttp:\/\/host`, `run;http:\/\/host`, `x=http:\/\/host`),
            // also next to a `://` URL that pass 1 found clean (`http:\\169.254.169.254/?r=http://example.com`).
            let te = ts + trim_tail(tok).len();
            if self.scheme_forms(s, ts, te, !decoded, breaks, out) || !breaks.is_empty() {
                continue;
            }
            // A bare host at the start of the token (`10.0.0.5:6379/?u=http://a`).
            if self.bare(s, ts, tok, true, out) {
                continue;
            }
            // Else the values of its `key=value` pairs. Those in the query of a clean URL are the URL's, so only
            // the pairs before the first URL count (`target=10.0.0.5&cb=https://a`).
            let head = match memchr::memmem::find(tok.as_bytes(), b"://") {
                Some(p) => scheme_start(b, ts, ts + p, !decoded),
                None => i,
            };
            self.pairs(s, ts, &s[ts..head], base + MAX_FINDINGS, out);
        }
        out.len() - base >= MAX_FINDINGS
    }

    /// The values of the `key=value` pairs of `part` (at `ps` in `s`), split at `&` and `;`: each internal one is
    /// reported, up to `cap` findings in `out`.
    fn pairs(&self, s: &str, ps: usize, part: &str, cap: usize, out: &mut Vec<ModFinding>) {
        let single = !part.contains(['&', ';']);
        let mut at = ps;
        for (k, pair) in part.split(['&', ';']).enumerate() {
            if out.len() >= cap {
                return;
            }
            if let Some(p) = pair.find('=') {
                let v = &pair[p + 1..];
                // A host that its own path, query or fragment follows is a target even among other pairs
                // (`host=metadata?a=1&b=2`). Past the first pair a `\` is more likely a JSON escape after a word.
                let lone = single || v.contains(['/', '?', '#']) || (k == 0 && v.contains('\\'));
                self.bare(s, at + p + 1, v, lone, out);
            }
            at += pair.len() + 1;
        }
    }

    /// A bare `host[:port]` at the start of `cand` (at `cs` in `s`), after an optional `//`: reported, and
    /// true, when it is an internal target. `lone`: a value after `=` may be a single-label metadata alias.
    fn bare(&self, s: &str, cs: usize, cand: &str, lone: bool, out: &mut Vec<ModFinding>) -> bool {
        let (mut cs, mut cand) = (cs, cand);
        if let Some(rest) = cand.strip_prefix("//") {
            cs += 2;
            cand = rest;
        }
        let c = trim_tail(cand);
        if c.is_empty() {
            return false;
        }
        let auth_len = c.find(['/', '?', '#', '\\']).unwrap_or(c.len());
        let has_slash_path = c.as_bytes().get(auth_len) == Some(&b'/') && auth_len + 1 < c.len();
        let sb = s.as_bytes();
        let tok_end = cs + cand.len();
        let json_value = cs > 0
            && tok_end < sb.len()
            && sb[cs - 1] == b'"'
            && sb[tok_end] == b'"'
            && sb[tok_end + 1..]
                .iter()
                .find(|&&b| !b.is_ascii_whitespace())
                .is_none_or(|&b| b != b':');
        let standalone = (cs == 0 && tok_end == sb.len())
            || json_value
            || (lone && cs > 0 && sb[cs - 1] == b'=');
        if auth_len == 0 || !self.flagged(&c[..auth_len], true, has_slash_path || standalone) {
            return false;
        }
        push(out, "host", cs, cs + c.len(), 0.9);
        true
    }

    /// `scheme:` URLs without a literal `://` in the token `ts..te` of `s`. The scheme may follow any
    /// delimiter-free prefix (a JSON escape when `esc`, `;`, `key=`). Reports a forbidden scheme followed by `/` or
    /// `\`, or a special scheme whose authority is internal, and returns true when it reported one. Each authority
    /// is read once, so the work stays linear in the token.
    fn scheme_forms(
        &self,
        s: &str,
        ts: usize,
        te: usize,
        esc: bool,
        breaks: &[u32],
        out: &mut Vec<ModFinding>,
    ) -> bool {
        let b = s.as_bytes();
        let mut from = ts;
        while from < te {
            let Some(rel) = memchr::memchr(b':', &b[from..te]) else {
                break;
            };
            let at = from + rel;
            from = at + 1;
            let st = scheme_start(b, ts, at, esc);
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
                if a > at + 1 && joins_scheme(b, breaks, st, at, a) {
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
            if a_end > a
                && self.flagged(&s[a..a_end], false, false)
                && joins_scheme(b, breaks, st, at, a)
            {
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
            meta: false,
            decoded: text,
            continued: false,
            open: false,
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
    fn backslash_in_userinfo_is_read_the_rfc3986_way_too() {
        // Python clients (urlsplit, urllib3) end the netloc only at `/?#` and take the host after the last `@`.
        let t = r"http://example.com\@169.254.169.254/latest/meta-data/iam/security-credentials/";
        let got = scan(t.as_bytes());
        assert!(has(&got, "url", t), "{got:?}");
        // As JSON tool arguments, with the backslash escaped.
        let t = r#"{"url":"http://example.com\\@169.254.169.254/latest/meta-data/"}"#;
        let got = scan(t.as_bytes());
        assert!(
            has(
                &got,
                "url",
                r"http://example.com\\@169.254.169.254/latest/meta-data/"
            ),
            "{got:?}"
        );
        // Both readings external: nothing reported.
        let t = r"http://example.com\@example.org/x";
        assert!(scan(t.as_bytes()).is_empty());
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

    #[test]
    fn long_letter_host_is_reported_unread() {
        let t = format!("http://{}.example.com/", "a".repeat(2000));
        let got = scan(t.as_bytes());
        assert!(has(&got, "url", &t), "{got:?}");
        // A long bare word is still left alone.
        assert!(scan("a".repeat(2000).as_bytes()).is_empty());
    }

    #[test]
    fn forms_next_to_a_clean_url_in_one_token() {
        for (t, variant) in [
            (
                r"http:\\169.254.169.254/latest/meta-data/?r=http://example.com",
                "url",
            ),
            ("http:/127.0.0.1:8080/admin?x=http://a", "url"),
            ("10.0.0.5:6379/?u=http://a", "host"),
            // A host before a `key=value` query.
            ("127.0.0.1:8080/admin?a=b", "host"),
        ] {
            let got = scan(t.as_bytes());
            assert!(has(&got, variant, t), "{t}: {got:?}");
        }
        // A clean URL's own query values are still not bare hosts.
        assert!(scan(b"https://example.com/?q=localhost").is_empty());
    }

    #[test]
    fn json_escapes_in_the_url_are_decoded() {
        // The escape prefix is built at run time so the escapes stay literal in this source.
        let u = "\\u";
        let cases = [
            (
                format!(r#"{{"url":"http://{u}0031{u}0032{u}0037.0.0.1/"}}"#),
                format!("http://{u}0031{u}0032{u}0037.0.0.1/"),
            ),
            (
                format!(r#"{{"url":"http://{u}006cocalhost/"}}"#),
                format!("http://{u}006cocalhost/"),
            ),
            (
                format!(r#"{{"url":"http:{u}002f{u}002f169.254.169.254/"}}"#),
                format!("http:{u}002f{u}002f169.254.169.254/"),
            ),
            (
                format!(r#"{{"url":"http://127{u}002e0{u}002e0{u}002e1"}}"#),
                format!("http://127{u}002e0{u}002e0{u}002e1"),
            ),
        ];
        for (t, m) in &cases {
            let got = scan(t.as_bytes());
            assert!(has(&got, "url", m), "{t}: {got:?}");
        }
        // Escapes that decode to a public URL stay clean.
        let public = format!(r#"{{"url":"http://{u}0065xample.com/"}}"#);
        assert!(scan(public.as_bytes()).is_empty());
        // A WHATWG client removes tabs, line feeds and carriage returns before it parses, so a URL holding one
        // (literal or escaped) reads as the uninterrupted URL, over the whole of its original text.
        let tab = format!("{u}0009");
        for brk in ["\t", "\n", "\r", r"\t", r"\n", r"\r", tab.as_str()] {
            for (variant, head, tail) in [
                ("url", "http://loc", "alhost/admin"),
                ("scheme", "fi", "le:///etc/passwd"),
                ("scheme", "gopher", "://example.com/_x"),
            ] {
                let whole = format!("{head}{tail}");
                let got = scan(whole.as_bytes());
                assert_eq!(got, [(variant.to_owned(), whole)]);
                let m = format!("{head}{brk}{tail}");
                let args = format!(r#"{{"a":"x\ny","url":"{m}"}}"#);
                for t in [&m, &args] {
                    let got = scan(t.as_bytes());
                    assert_eq!(got, [(variant.to_owned(), m.clone())], "{t:?}");
                }
            }
            // A public host stays clean, and so does a line break after a word that ends in a colon.
            for t in [
                format!("http://exam{brk}ple.com/"),
                format!(r#"{{"url":"http://exam{brk}ple.com/"}}"#),
                format!("steps for http:{brk}1. open the page"),
            ] {
                let got = scan(t.as_bytes());
                assert!(got.is_empty(), "{t:?}: {got:?}");
            }
        }
        assert!(scan(b"edit this file:\n/src/main.rs").is_empty());
        // Clients keep spaces: words separated by them are not joined.
        assert!(scan(b"http://loc alhost/ and fi le:///etc/passwd").is_empty());
        let raw = format!(r"a{u}0031\/\\b{u}d83d{u}de00{u}d800");
        let d = unescape(&raw).expect("escapes");
        assert_eq!(d, "a1/\\b\u{1F600}\u{FFFD}");
        let runs = unescape_runs(&raw);
        assert_eq!(
            crate::json::raw_at_escapes(&runs, d.len() as u32),
            raw.len() as u32
        );
        assert!(unescape("no escapes").is_none());
    }

    #[test]
    fn past_the_finding_cap_keeps_findings_and_reports_budget_exhausted() {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let m = open(&OpenCx {
            guardrail: "agent.ssrf",
            params: &serde_json::Value::Null,
            scope: &scope,
        })
        .expect("open");
        let mut t = "file:///etc/passwd ".repeat(MAX_FINDINGS);
        t.push_str("file:///etc/shadow");
        let cx = ScanCx {
            kind: SpanKind::ToolArgs,
            direction: Direction::Send,
            path: "/",
            history: false,
            meta: false,
            decoded: t.as_bytes(),
            continued: false,
            open: false,
        };
        let mut out = Vec::new();
        assert_eq!(
            m.scan_with_host_checked(t.as_bytes(), &cx, None, false, &mut out),
            ModuleOutcome::BudgetExhausted
        );
        assert_eq!(out.len(), MAX_FINDINGS);
        assert!(out.iter().all(|f| f.variant == "scheme"));

        // Under the cap, each target is its own finding and completes cleanly.
        let t = "http://localhost/x ".repeat(3);
        let mut out3 = Vec::new();
        assert_eq!(
            m.scan_with_host_checked(t.as_bytes(), &cx, None, false, &mut out3),
            ModuleOutcome::Complete
        );
        assert_eq!(out3.len(), 3);
    }

    #[test]
    fn this_network_multicast_reserved_and_special_v6_are_blocked() {
        for url in [
            "http://0.0.0.1/",
            "http://0.1.2.3:8080/",
            "http://224.0.0.1/",
            "http://240.0.0.1/",
            "http://255.255.255.255/",
            "http://[ff02::1]/",
            "http://[fec0::1]/",
            "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
        ] {
            let got = scan(url.as_bytes());
            assert!(has(&got, "url", url), "{url}: {got:?}");
        }
        // Public IPv6 outside 2001::/32 stays clean.
        assert!(scan(b"http://[2001:4860:4860::8888]/").is_empty());
    }

    #[test]
    fn g3_nat64_local_use_prefix_is_blocked() {
        let url = "http://[64:ff9b:1::a9fe:a9fe]/";
        let got = scan(url.as_bytes());
        assert!(has(&got, "url", url), "{got:?}");
        assert!(scan(b"http://[64:ff9b::808:808]/").is_empty());
    }

    #[test]
    fn g3_userinfo_characters_that_end_text_do_not_hide_the_host() {
        for t in [
            "http://x<@2130706433/admin",
            "http://x>@2130706433/admin",
            "http://x`@2852039166/",
            "http://x @2130706433/",
        ] {
            let got = scan(t.as_bytes());
            assert!(has(&got, "url", t), "{t}: {got:?}");
        }
        for t in [
            r#"{"url":"http://x @2130706433/"}"#,
            r#"{"url":"http://x\"@2130706433/"}"#,
            r#"{"url":"http:\/\/x\"@2130706433\/"}"#,
        ] {
            let got = scan(t.as_bytes());
            assert!(got.iter().any(|(v, _)| v == "url"), "{t}: {got:?}");
        }
        for t in [
            "<http://example.com> 2130706433",
            "<http://example.com> @2130706433/",
            "http://a<@example.org/",
            "`http://example.com`@2130706433/",
            "see http://example.com today @3",
            r#"{"c":"<a href=\"http://example.com\">@3</a>"}"#,
        ] {
            let got = scan(t.as_bytes());
            assert!(got.is_empty(), "{t}: {got:?}");
        }
    }

    #[test]
    fn g3_bracketed_url_is_checked() {
        assert_eq!(
            scan(b"[http://127.0.0.1]"),
            vec![("url".to_owned(), "http://127.0.0.1".to_owned())]
        );
        let got = scan(b"urls: [http://169.254.169.254]");
        assert!(has(&got, "url", "http://169.254.169.254"), "{got:?}");
        assert!(scan(b"[http://example.com]").is_empty());
        assert!(has(
            &scan(b"http://[::1]:9000/"),
            "url",
            "http://[::1]:9000/"
        ));
    }

    #[test]
    fn g3_each_value_of_a_query_string_is_checked() {
        for t in [
            "target=169.254.169.254&cb=https://example.com",
            "target=169.254.169.254&x=1",
            "x=1;target=169.254.169.254",
        ] {
            let got = scan(t.as_bytes());
            assert_eq!(
                got,
                vec![("host".to_owned(), "169.254.169.254".to_owned())],
                "{t}"
            );
        }
        // The query of a clean URL stays the URL's, and a metadata alias needs the whole value.
        assert!(scan(b"https://example.com/?q=localhost&r=127.0.0.1").is_empty());
        assert!(scan(b"part=snippet&fields=metadata").is_empty());
        // One token of many pairs stays under the finding cap.
        assert!(scan("a=10.0.0.1&".repeat(1000).as_bytes()).len() <= MAX_FINDINGS);
    }

    #[test]
    fn g3_metadata_alias_with_its_own_query_is_reported() {
        for (t, m) in [
            ("host=metadata?a=1&b=2", "metadata?a=1"),
            ("host=metadata#a&b=2", "metadata#a"),
            ("host=metadata/&b=2", "metadata/"),
            ("b=2&host=metadata?a=1", "metadata?a=1"),
        ] {
            let got = scan(t.as_bytes());
            assert_eq!(got, vec![("host".to_owned(), m.to_owned())], "{t}");
        }
        // A plain word among other pairs stays clean, also next to an escaped quote or line break.
        for t in [
            "part=snippet&fields=metadata",
            "fields=metadata&part=snippet",
            "/list?part=snippet&fields=metadata",
            r#"{"q":"{\"u\":\"part=snippet&fields=metadata\"}"}"#,
            r#"{"q":"part=snippet&fields=metadata\nnext"}"#,
        ] {
            let got = scan(t.as_bytes());
            assert!(got.is_empty(), "{t}: {got:?}");
        }
    }
}
