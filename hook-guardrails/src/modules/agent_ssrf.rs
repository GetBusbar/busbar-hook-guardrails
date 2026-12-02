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
/// Longest authority (userinfo, host and port) that is parsed.
const MAX_AUTHORITY: usize = 512;
/// Longest bare token that is looked at.
const MAX_TOKEN: usize = 4096;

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
        if hp.is_empty() {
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
        let Ok(s) = std::str::from_utf8(text) else {
            return;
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
            while st < at && !b[st].is_ascii_alphabetic() {
                st += 1;
            }
            if st == at {
                continue;
            }
            let scheme = s[st..at].to_ascii_lowercase();
            let a_start = at + 3;
            let mut a_end = a_start;
            while a_end < b.len()
                && a_end - a_start <= MAX_AUTHORITY
                && !is_delim(b[a_end])
                && !matches!(b[a_end], b'/' | b'?' | b'#' | b'\\')
            {
                a_end += 1;
            }
            let too_long = a_end - a_start > MAX_AUTHORITY;
            let bad_scheme = BAD_SCHEMES.contains(&scheme.as_str());
            let hit = bad_scheme || (!too_long && self.flagged(&s[a_start..a_end], false));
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
            if i - ts > MAX_TOKEN {
                continue;
            }
            let tok = &s[ts..i];
            if memchr::memmem::find(tok.as_bytes(), b"://").is_some() {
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
            let mut c = cand.trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
            if c.ends_with(']') && !c.contains('[') {
                c = &c[..c.len() - 1];
            }
            if c.is_empty() {
                continue;
            }
            let auth_len = c.find(['/', '?', '#', '\\']).unwrap_or(c.len());
            if auth_len == 0 || auth_len > 300 {
                continue;
            }
            if self.flagged(&c[..auth_len], true) {
                push(out, "host", cs, cs + c.len(), 0.9);
            }
        }
    }
}
