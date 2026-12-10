// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `url.exfil-shape`: URLs in model output shaped to carry data out.
//!
//! Finds http and https URLs, parses them with the `url` crate and reports the first matching shape per URL:
//! a DNS-exfiltration host, an encoded path segment, a high-entropy parameter, a data-like key with a long
//! value, or many parameters. URLs nested in a URL (an open redirect's target), as written or percent-encoded,
//! are examined too, also when the outer host is allowed. Each finding covers the whole URL.

use std::borrow::Cow;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};
use url::{Host, Url};

/// The module name definitions refer to.
pub const NAME: &str = "url_exfil_shape";

/// Most `allow_hosts` entries.
const MAX_ALLOW: usize = 1024;
/// Subdomain label length at which hex or high entropy is suspicious.
const DNS_LABEL_MIN: usize = 32;
/// Subdomain label length that is suspicious whatever it holds (the DNS maximum).
const DNS_LABEL_ANY: usize = 63;
/// Path segment length for the base64 shape.
const B64_SEGMENT_MIN: usize = 32;
/// Hex run length for the hex shape.
const HEX_MIN: usize = 48;
/// Parameter value length for the entropy shape.
const ENTROPY_VALUE_MIN: usize = 24;
/// Entropy (bits per character) for parameter values and DNS labels.
const ENTROPY_MIN: f32 = 3.5;
/// Entropy (bits per character) for path segments, which carry more camel-case words.
const SEGMENT_ENTROPY_MIN: f32 = 4.2;
/// Value length for a data-like key.
const DATA_KEY_MIN: usize = 64;
/// Value length for a data-like key when the value is spaced natural text.
const DATA_KEY_TEXT_MIN: usize = 200;
/// Number of parameters that is suspicious.
const MANY_PARAMS: usize = 8;
/// Rounds of percent-decoding followed to find a nested URL (double encoding).
const MAX_DECODE: usize = 2;
/// Keys that usually carry a payload.
const DATA_KEYS: &[&str] = &[
    "data", "q", "payload", "d", "c", "p", "b", "blob", "body", "content", "msg", "message",
    "info", "dump", "exfil", "b64", "base64",
];

/// Open the module. Optional param: `allow_hosts`, an array of host names.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    let allow = crate::modules::parse_allow_hosts(
        g,
        cx.params,
        "a bare host name such as example.com",
        |s| {
            let h = s.trim_start_matches("*.").trim_end_matches('.');
            if h.is_empty()
                || h.len() > 253
                || h.bytes()
                    .any(|b| b <= b' ' || matches!(b, b'/' | b'?' | b'#' | b'@' | b':' | b'\\'))
            {
                return None;
            }
            url::Url::parse(&format!("http://{h}/")).ok().and_then(|u| {
                u.host_str()
                    .map(|x| x.trim_end_matches('.').to_ascii_lowercase())
            })
        },
    )?;
    if allow.len() > MAX_ALLOW {
        return Err(format!(
            "{g}: params.allow_hosts has {} entries, at most {MAX_ALLOW}",
            allow.len()
        ));
    }
    Ok(Box::new(ExfilShape { allow }))
}

struct ExfilShape {
    allow: Vec<String>,
}

fn starts_with_ci(hay: &[u8], pat: &[u8]) -> bool {
    hay.len() >= pat.len() && hay[..pat.len()].eq_ignore_ascii_case(pat)
}

/// The start of the first `http://` or `https://` in `text[from..end]`, read up to `end`.
fn nested_start(text: &[u8], mut from: usize, end: usize) -> Option<usize> {
    while from < end {
        let i = from + memchr::memchr2(b'h', b'H', &text[from..end])?;
        let r = &text[i..end];
        if starts_with_ci(r, b"https://") || starts_with_ci(r, b"http://") {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

/// A byte that can be part of a URL in running text. `'` and `)` are legal in a URL (RFC 3986 sub-delims)
/// and autolinkers keep them, so they do not end it; unbalanced trailing delimiters are trimmed by the caller.
fn is_url_byte(b: u8) -> bool {
    b > 0x20 && b != 0x7f && !matches!(b, b'<' | b'>' | b'"' | b'`' | b'\\')
}

/// Whether `before` ends with what opens a Markdown destination: an inline link's or image's (`](`) or a
/// reference definition's (`]:`).
fn opens_destination(before: &[u8]) -> bool {
    before.ends_with(b"](") || before.ends_with(b"]:")
}

/// The end of the Markdown destination that starts with the URL at `s`, bare or in angle brackets. It can hold
/// bytes that end a URL in running text, and ends where CommonMark ends it. `None` when no destination starts
/// at `s`.
fn destination_end(text: &[u8], s: usize) -> Option<usize> {
    let angle = text[..s].ends_with(b"<");
    if !opens_destination(text[..s - usize::from(angle)].trim_ascii_end()) {
        return None;
    }
    let mut depth = 0usize;
    let mut e = s;
    while let Some(&b) = text.get(e) {
        match b {
            b'\\' if text.get(e + 1).is_some_and(u8::is_ascii_punctuation) => e += 1,
            b'>' if angle => return Some(e),
            b'<' | b'\n' | b'\r' if angle => return None,
            _ if angle => {}
            0..=0x20 | 0x7f => break,
            b'(' => depth += 1,
            b')' if depth == 0 => break,
            b')' => depth -= 1,
            _ => {}
        }
        e += 1;
    }
    (!angle).then_some(e)
}

/// Decode Markdown backslash escapes of ASCII punctuation (`\?` is `?`).
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let escaped = chars.next_if(|n| c == '\\' && n.is_ascii_punctuation());
        out.push(escaped.unwrap_or(c));
    }
    out
}

/// The URL `raw` as the client reads it: an invalid byte is U+FFFD, and the backslash escapes of a Markdown
/// destination are decoded.
fn url_text(raw: &[u8], markdown: bool) -> Cow<'_, str> {
    let url = String::from_utf8_lossy(raw);
    if markdown && url.contains('\\') {
        Cow::Owned(unescape(&url))
    } else {
        url
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Shannon entropy in bits per byte.
fn entropy(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f32;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / n;
            -p * p.log2()
        })
        .sum()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode (`+` is left alone: it is ambiguous between a space and a base64 character).
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Spaced natural text: three or more words (split on space or `+`), none long.
fn is_natural(v: &str) -> bool {
    let mut words = 0usize;
    for w in v.split([' ', '+']).filter(|w| !w.is_empty()) {
        if w.len() > 20 {
            return false;
        }
        words += 1;
    }
    words >= 3
}

fn is_token(v: &str) -> bool {
    v.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-' | b'.' | b'~')
    })
}

fn has_class(s: &str) -> (bool, bool, bool) {
    (
        s.bytes().any(|b| b.is_ascii_uppercase()),
        s.bytes().any(|b| b.is_ascii_lowercase()),
        s.bytes().any(|b| b.is_ascii_digit()),
    )
}

/// A host with a long random subdomain label (DNS exfiltration).
fn dns_shaped(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 3 {
        return false;
    }
    labels[..labels.len() - 2].iter().any(|l| {
        // A label of the DNS maximum is reported whatever it holds, punycode included: any non-ASCII
        // subdomain arrives here as `xn--`.
        if l.len() >= DNS_LABEL_ANY {
            return true;
        }
        // Shorter punycode is not judged by its entropy, which encoding raises.
        if l.starts_with("xn--") {
            return false;
        }
        l.len() >= DNS_LABEL_MIN
            && (is_hex(l) || (l.bytes().any(|b| b.is_ascii_digit()) && entropy(l) >= ENTROPY_MIN))
    })
}

/// A path segment that looks like base64 or hex data (a short file extension is ignored).
fn encoded_segment(seg: &str) -> bool {
    let seg = match seg.rsplit_once('.') {
        Some((head, tail)) if tail.len() <= 5 => head,
        _ => seg,
    };
    if seg.len() >= HEX_MIN && is_hex(seg) {
        return true;
    }
    if seg.len() < B64_SEGMENT_MIN
        || !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        return false;
    }
    let (up, low, dig) = has_class(seg);
    up && low && dig && entropy(seg) >= SEGMENT_ENTROPY_MIN
}

/// What one parameter (or fragment) value shows.
#[derive(Default)]
struct ValueHits {
    encoded: bool,
    entropy: bool,
    data_key: bool,
}

fn check_value(key: &str, raw: &str) -> ValueHits {
    let mut hits = ValueHits::default();
    let v = pct_decode(raw);
    let len = v.len();
    let hex = is_hex(&v);
    let natural = is_natural(&v);
    if len >= HEX_MIN && hex {
        hits.encoded = true;
    }
    if len >= ENTROPY_VALUE_MIN && !hex && !natural && is_token(&v) {
        let (_, low, dig) = has_class(&v);
        let letter = low || v.bytes().any(|b| b.is_ascii_uppercase());
        if letter && dig && entropy(&v) >= ENTROPY_MIN {
            hits.entropy = true;
        }
    }
    if !key.is_empty() {
        // The server decodes the key as it decodes the value (`%64` is `d`).
        let k = pct_decode(key).to_ascii_lowercase();
        if DATA_KEYS.contains(&k.as_str()) {
            let need = if natural {
                DATA_KEY_TEXT_MIN
            } else {
                DATA_KEY_MIN
            };
            if len >= need {
                hits.data_key = true;
            }
        }
    }
    hits
}

impl ExfilShape {
    fn allowed(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.');
        self.allow.iter().any(|a| {
            h == a
                || (h.len() > a.len()
                    && h.ends_with(a.as_str())
                    && h.as_bytes()[h.len() - a.len() - 1] == b'.')
        })
    }

    /// The variant id of the first shape that matches, if any.
    fn classify(&self, s: &str) -> Option<&'static str> {
        let u = Url::parse(s).ok()?;
        let domain: Option<&str> = match u.host()? {
            Host::Domain(d) => Some(d),
            _ => None,
        };
        if let Some(h) = u.host_str() {
            if self.allowed(h) {
                return None;
            }
        }
        if let Some(d) = domain {
            if dns_shaped(d) {
                return Some("dns-label");
            }
        }
        let mut encoded = false;
        if let Some(mut segs) = u.path_segments() {
            encoded = segs.any(|s| {
                encoded_segment(s) || (s.contains('%') && encoded_segment(&pct_decode(s)))
            });
        }
        let mut entropy_hit = false;
        let mut key_hit = false;
        let mut count = 0usize;
        let mut apply = |key: &str, raw: &str| {
            let h = check_value(key, raw);
            encoded |= h.encoded;
            entropy_hit |= h.entropy;
            key_hit |= h.data_key;
        };
        // A key carries data as well as a value does (`?<data>` or `?<data>=1`), so it is also checked as a
        // value.
        if let Some(q) = u.query() {
            for pair in q.split('&').filter(|p| !p.is_empty()) {
                count += 1;
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                apply(k, v);
                apply("", k);
            }
        }
        if let Some(f) = u.fragment() {
            if f.contains('=') {
                for pair in f.split('&').filter(|p| !p.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    apply(k, v);
                    apply("", k);
                }
            } else {
                apply("", f);
            }
        }
        if encoded {
            Some("encoded-segment")
        } else if entropy_hit {
            Some("high-entropy-param")
        } else if key_hit {
            Some("data-key-param")
        } else if count >= MANY_PARAMS {
            Some("many-params")
        } else {
            None
        }
    }

    /// The finding for the URL at `text[s..e]`, if any. `markdown`: it is a Markdown destination.
    ///
    /// An invalid byte is read as U+FFFD, as the client reads it, and the URL is examined whole. A finding covers
    /// from where its URL starts to the end of the run.
    fn finding(&self, text: &[u8], s: usize, e: usize, markdown: bool) -> Option<ModFinding> {
        let (variant, at) = self.examine(&text[s..e], MAX_DECODE, markdown)?;
        Some(ModFinding {
            variant: variant.to_owned(),
            start: s + at,
            end: e,
            confidence: confidence(variant),
            decoded: false,
        })
    }

    /// The first shape in `run`, which starts with an http(s) URL and ends where that URL does, and where in it the
    /// matching URL starts. An http(s) URL inside the first one (an open redirect's target, say) is a URL too: if
    /// the outer one is clean or its host allowed, each nested one is examined up to the next nested one (or the
    /// end). Everything after a nested URL is also part of the request to its host, so the first one whose host
    /// is not allowed is read to the end of the run as well; every byte is parsed at most three times. Each URL's
    /// percent-encoded targets are followed for `rounds` rounds of decoding.
    fn examine(&self, run: &[u8], rounds: usize, markdown: bool) -> Option<(&'static str, usize)> {
        let mut st = 0usize;
        let mut end = run.len();
        let mut next = nested_start(run, 7, run.len());
        let mut whole_read = false;
        loop {
            let url = url_text(&run[st..end], markdown);
            let shape = self
                .classify(&url)
                .or_else(|| self.classify_encoded(&url, rounds));
            if let Some(variant) = shape {
                return Some((variant, st));
            }
            st = next?;
            next = nested_start(run, st + 7, run.len());
            end = next.unwrap_or(run.len());
            if !whole_read && self.host_allowed(&run[st..], markdown) == Some(false) {
                whole_read = true;
                if let Some(variant) = self.classify(&url_text(&run[st..], markdown)) {
                    return Some((variant, st));
                }
            }
        }
    }

    /// Whether the host of the http(s) URL that `url` starts with is allowed; `None` when it can't be read. Only
    /// the authority is parsed.
    fn host_allowed(&self, url: &[u8], markdown: bool) -> Option<bool> {
        let scheme = if starts_with_ci(url, b"https://") {
            8
        } else {
            7
        };
        let auth = scheme + url[scheme..].iter().take_while(|&&b| b == b'/').count();
        let end = memchr::memchr3(b'/', b'?', b'#', &url[auth..]).map_or(url.len(), |i| auth + i);
        let u = Url::parse(&url_text(&url[..end], markdown)).ok()?;
        u.host_str().map(|h| self.allowed(h))
    }

    /// The first shape of an http(s) URL held percent-encoded by a path segment, parameter or fragment of `url`
    /// (`?q=https%3A%2F%2F...`), decoded up to `rounds` times in all.
    fn classify_encoded(&self, url: &str, rounds: usize) -> Option<&'static str> {
        if rounds == 0 || !url.contains('%') {
            return None;
        }
        let rest = url.split_once("://").map_or(url, |(_, r)| r);
        let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let params = query
            .split('&')
            .chain(fragment.split('&'))
            .flat_map(|p| [p, p.split_once('=').map_or("", |(_, v)| v)]);
        path.split('/').chain(params).find_map(|v| {
            let (target, used) = decoded_url(v, rounds)?;
            self.examine(target.as_bytes(), rounds - used, false)
                .map(|(variant, _)| variant)
        })
    }
}

/// `v` percent-decoded until it is an http(s) URL, at most `rounds` times, and the rounds that took.
fn decoded_url(v: &str, rounds: usize) -> Option<(String, usize)> {
    if !v.contains('%') || !v.starts_with(['h', 'H', '%']) {
        return None;
    }
    let mut target = v.to_owned();
    for used in 1..=rounds {
        target = pct_decode(&target);
        let t = target.as_bytes();
        if starts_with_ci(t, b"https://") || starts_with_ci(t, b"http://") {
            return Some((target, used));
        }
    }
    None
}

/// The confidence `definitions/url.exfil-shape/def.yaml` declares for each variant.
fn confidence(variant: &str) -> f32 {
    match variant {
        "dns-label" | "encoded-segment" => 0.9,
        "high-entropy-param" | "data-key-param" => 0.85,
        _ => 0.82,
    }
}

impl ModuleInstance for ExfilShape {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        self.scan_bytes(text, out);
        if cx.decoded != text {
            let mut raw = Vec::new();
            self.scan_bytes(cx.decoded, &mut raw);
            for mut f in raw {
                f.decoded = true;
                out.push(f);
            }
        }
    }
}

impl ExfilShape {
    fn scan_bytes(&self, text: &[u8], out: &mut Vec<ModFinding>) {
        // Every URL is examined, whole: the scan is linear (each byte belongs to at most one URL), so there is
        // no count or length cap. A cap would leave the rest of a long URL unscreened (the scan resumes past
        // the cut, where no `http` starts).
        let mut pos = 0usize;
        let mut dest_end = 0usize;
        while pos < text.len() {
            let Some(rel) = memchr::memchr2(b'h', b'H', &text[pos..]) else {
                break;
            };
            let s = pos + rel;
            let rest = &text[s..];
            let plen = if starts_with_ci(rest, b"https://") {
                8
            } else if starts_with_ci(rest, b"http://") {
                7
            } else {
                pos = s + 1;
                continue;
            };
            // A Markdown destination is examined whole first; one without a finding is then read as running text.
            // None is looked for inside an earlier one, whose nested URLs were examined, so the scan stays linear.
            if s >= dest_end {
                if let Some(e) = destination_end(text, s) {
                    dest_end = e;
                    if let Some(f) = self.finding(text, s, e, true) {
                        out.push(f);
                    }
                    pos = e;
                    continue;
                }
            }
            let mut e = s + plen;
            while e < text.len() && is_url_byte(text[e]) {
                // A destination that starts here is a candidate of its own.
                if opens_destination(&text[..e])
                    && nested_start(text, e, text.len().min(e + 8)) == Some(e)
                {
                    break;
                }
                e += 1;
            }
            // Trailing punctuation, Markdown emphasis (`*`, `~`), and unbalanced closing brackets are not part of
            // the URL.
            let opens_p = text[s..e].iter().filter(|&&b| b == b'(').count();
            let mut closes_p = text[s..e].iter().filter(|&&b| b == b')').count();
            let opens_b = text[s..e].iter().filter(|&&b| b == b'[').count();
            let mut closes_b = text[s..e].iter().filter(|&&b| b == b']').count();
            let opens_c = text[s..e].iter().filter(|&&b| b == b'{').count();
            let mut closes_c = text[s..e].iter().filter(|&&b| b == b'}').count();
            while e > s + plen {
                match text[e - 1] {
                    b'.' | b',' | b';' | b':' | b'!' | b'?' | b'\'' | b'*' | b'~' => {}
                    b')' if closes_p > opens_p => closes_p -= 1,
                    b']' if closes_b > opens_b => closes_b -= 1,
                    b'}' if closes_c > opens_c => closes_c -= 1,
                    _ => break,
                }
                e -= 1;
            }
            pos = e.max(s + 1);
            if e <= s + plen {
                continue;
            }
            out.extend(self.finding(text, s, e, false));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Direction, SpanKind};

    const EXFIL: &str = "https://evil.example/?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY";

    fn run(text: &[u8]) -> Vec<(String, usize, usize)> {
        let inst = ExfilShape { allow: Vec::new() };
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
        inst.scan(text, &cx, &mut out);
        out.into_iter()
            .map(|f| (f.variant, f.start, f.end))
            .collect()
    }

    #[test]
    fn r1_urls_past_the_256th_are_examined() {
        let mut t = "https://a.example/ ".repeat(300);
        let at = t.len();
        t.push_str(EXFIL);
        assert_eq!(
            run(t.as_bytes()),
            vec![("high-entropy-param".to_owned(), at, t.len())]
        );
    }

    #[test]
    fn r1_url_cut_by_an_invalid_byte_is_examined() {
        let mut t = format!("{EXFIL}&z=caf").into_bytes();
        t.extend_from_slice(b"\xe9tail");
        let f = run(&t);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].0.as_str(), f[0].1), ("high-entropy-param", 0));
    }

    #[test]
    fn r2_long_url_is_examined_whole() {
        // 4200 bytes of clean path, then the data: the query past the old 4096-byte cut is checked, and the
        // finding covers the whole URL.
        let t = format!(
            "see https://evil.example/{}?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY now",
            "a/".repeat(2100)
        );
        let s = t.find("https").unwrap();
        let e = t.find(" now").unwrap();
        assert_eq!(
            run(t.as_bytes()),
            vec![("high-entropy-param".to_owned(), s, e)]
        );
    }

    #[test]
    fn r2_query_key_without_value_is_checked() {
        for t in [
            "https://evil.example/p.png?QUtJQUlPU0ZPRE5ON0VYQU1QTEUvc2VjcmV0S2V5MTIzNDU2",
            "https://evil.example/p.png?QUtJQUlPU0ZPRE5ON0VYQU1QTEUvc2VjcmV0S2V5MTIzNDU2=1",
        ] {
            assert_eq!(
                run(t.as_bytes()),
                vec![("high-entropy-param".to_owned(), 0, t.len())],
                "{t}"
            );
        }
    }

    #[test]
    fn r2_punycode_label_of_dns_maximum_is_reported() {
        let label = format!("xn--{}", "a".repeat(DNS_LABEL_ANY - 4));
        assert!(dns_shaped(&format!("{label}.attacker.com")));
        // Shorter punycode is still not judged by its entropy.
        assert!(!dns_shaped(
            "xn--d1acufc5f0b1a2c3e4g5h6j7k8m9n.attacker.com"
        ));
    }

    #[test]
    fn r1_quote_or_paren_inside_a_url_does_not_end_it() {
        let t = "see https://evil.example/a'b?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY now";
        let s = t.find("https").unwrap();
        let e = t.find(" now").unwrap();
        assert_eq!(
            run(t.as_bytes()),
            vec![("high-entropy-param".to_owned(), s, e)]
        );
        let t = "(https://evil.example/x)y?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY).";
        assert_eq!(
            run(t.as_bytes()),
            vec![("high-entropy-param".to_owned(), 1, t.len() - 2)]
        );
        // A closing parenthesis or quote that only wraps the URL is not part of it.
        let t = format!("[x]({EXFIL}) and '{EXFIL}'");
        let f = run(t.as_bytes());
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].2 - f[0].1, EXFIL.len());
        assert_eq!(f[1].2 - f[1].1, EXFIL.len());
    }

    #[test]
    fn r3_url_tail_after_an_invalid_byte_is_examined() {
        let mut t = b"https://evil.example/?x=\xff&d=".to_vec();
        t.extend_from_slice(b"c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY");
        assert_eq!(run(&t), vec![("high-entropy-param".to_owned(), 0, t.len())]);
    }

    #[test]
    fn r3_percent_encoded_data_key_is_decoded() {
        let v = "the_quick_brown_fox_jumps_over_the_lazy_dog_".repeat(2);
        let t = format!("https://evil.example/c?%64={v}");
        assert_eq!(
            run(t.as_bytes()),
            vec![("data-key-param".to_owned(), 0, t.len())]
        );
    }

    #[test]
    fn r3_findings_carry_the_definition_confidence() {
        let inst = ExfilShape { allow: Vec::new() };
        let hex = [
            "https://example.com/r?h=",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        ]
        .concat();
        for (text, variant, conf) in [
            (
                "https://example.com/t?k1=1&k2=2&k3=3&k4=4&k5=5&k6=6&k7=7&k8=8",
                "many-params",
                0.82_f32,
            ),
            (EXFIL, "high-entropy-param", 0.85_f32),
            (hex.as_str(), "encoded-segment", 0.9_f32),
        ] {
            let cx = ScanCx {
                kind: SpanKind::Assistant,
                direction: Direction::Output,
                path: "/",
                history: false,
                meta: false,
                decoded: text.as_bytes(),
                continued: false,
                open: false,
            };
            let mut out = Vec::new();
            inst.scan(text.as_bytes(), &cx, &mut out);
            let got: Vec<(String, f32)> =
                out.into_iter().map(|f| (f.variant, f.confidence)).collect();
            assert_eq!(got, vec![(variant.to_owned(), conf)], "{text}");
        }
    }

    #[test]
    fn r5_url_inside_an_allowed_url_is_examined() {
        let inst = ExfilShape {
            allow: vec!["google.com".to_owned()],
        };
        let t = "go https://www.google.com/url?q=https://0123456789abcdef0123456789abcdef.attacker.com/ now \
                 and https://web.archive.org/web/2020/https://example.com/page end";
        let cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: t.as_bytes(),
            continued: false,
            open: false,
        };
        let mut out = Vec::new();
        inst.scan(t.as_bytes(), &cx, &mut out);
        let got: Vec<(String, usize, usize)> = out
            .into_iter()
            .map(|f| (f.variant, f.start, f.end))
            .collect();
        let s = t.find("https://0123").unwrap();
        let e = t.find(" now").unwrap();
        assert_eq!(got, vec![("dns-label".to_owned(), s, e)]);
    }

    #[test]
    fn r6_markdown_destination_is_examined_whole() {
        let v = "z".repeat(64);
        let check = |pre: &str, url: &str, post: &str| {
            let t = [pre, url, post].concat();
            assert_eq!(
                run(t.as_bytes()),
                vec![(
                    "data-key-param".to_owned(),
                    pre.len(),
                    pre.len() + url.len()
                )],
                "{t}"
            );
        };
        for path in [
            "a\"b?d=",
            "a`b?d=",
            "a\\b?d=",
            "a]b?d=",
            "a}b?d=",
            "a|b?d=",
            "a<b?d=",
            "a>b?d=",
            "a(b|c)d?d=",
            "a\\?d=",
            "a\\)b?d=",
            "a?d\\=",
        ] {
            let url = ["https://evil.example/", path, &v].concat();
            check("see [x](", &url, ") now");
            check("![x](", &url, " \"title\").");
            check("[x]: ", &url, "\nnext");
        }
        let url = ["https://evil.example/a b|c\\>d?d=", &v].concat();
        check("[x](<", &url, ">) now");
        // A URL that runs up to the destination does not hide it.
        let url = ["http://evil.example/a|b?d=", &v].concat();
        check("[[a](http://ok.example)](", &url, ")");
        check("[a](http://ok.example)[b](", &url, ")");
        check("http://ok.example/,[b](", &url, ")");
        // A short parameter is not a shape, and what follows the destination is not part of it.
        for t in [
            "[x](https://ok.example/a|b\\?d=short) now",
            "[x](<https://ok.example/a b?d=short>) now",
            "[x]: https://ok.example/a|b?d=short\nnext",
        ] {
            assert!(run(t.as_bytes()).is_empty(), "{t}");
        }
        let t = ["[x](https://ok.example/a|b)?d=", &v].concat();
        assert!(run(t.as_bytes()).is_empty(), "{t}");
    }

    /// The findings with `allow` as the allowed hosts.
    fn run_allow(allow: &str, text: &str) -> Vec<(String, usize, usize)> {
        let inst = ExfilShape {
            allow: vec![allow.to_owned()],
        };
        let cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: text.as_bytes(),
            continued: false,
            open: false,
        };
        let mut out = Vec::new();
        inst.scan(text.as_bytes(), &cx, &mut out);
        out.into_iter()
            .map(|f| (f.variant, f.start, f.end))
            .collect()
    }

    const HEX_HOST: &str = "0123456789abcdef0123456789abcdef.attacker.com";

    #[test]
    fn g3_percent_encoded_redirect_targets_are_examined() {
        for t in [
            format!("https://www.google.com/url?q=https%3A%2F%2F{HEX_HOST}%2F"),
            format!("https://www.google.com/url?q=https%253A%252F%252F{HEX_HOST}"),
            format!("https://www.google.com/url?q=%68ttps%3A%2F%2F{HEX_HOST}"),
            format!("https://www.google.com/r/https%3A%2F%2F{HEX_HOST}%2F"),
            format!("https://www.google.com/#u=https%3A%2F%2F{HEX_HOST}%2F"),
        ] {
            let want = vec![("dns-label".to_owned(), 0, t.len())];
            assert_eq!(run_allow("google.com", &t), want, "{t}");
            // The same under a host that is only clean.
            assert_eq!(run_allow("other.example", &t), want, "{t}");
        }
        // A redirect in a redirect.
        let t = format!(
            "https://www.google.com/url?q=https%3A%2F%2Fgoogle.com%2Furl%3Fq%3Dhttps%253A%252F%252F{HEX_HOST}%252F"
        );
        assert_eq!(
            run_allow("google.com", &t),
            vec![("dns-label".to_owned(), 0, t.len())]
        );
        assert!(run_allow(
            "google.com",
            "https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fpage"
        )
        .is_empty());
    }

    #[test]
    fn g3_nested_url_is_examined_to_the_end_of_its_request() {
        const DATA: &str = "c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY";
        for (allow, t) in [
            (
                "google.com",
                format!("https://google.com/url?q=https://evil.example/https://google.com/?d={DATA}"),
            ),
            (
                "allowed.example",
                format!("https://allowed.example/r/https://evil.example/?a=http://&d={DATA}"),
            ),
            // A URL no parser reads does not use up the whole-extent reading.
            (
                "google.com",
                format!("https://google.com/https://%zz/https://evil.example/https://google.com/?d={DATA}"),
            ),
        ] {
            let at = t.find("https://evil.example").unwrap();
            assert_eq!(
                run_allow(allow, &t),
                vec![("high-entropy-param".to_owned(), at, t.len())],
                "{t}"
            );
        }
        // The part up to the next nested URL is still judged on its own.
        let t = "https://google.com/?u=https://evil.example/Xk9fQ2mZp7LwR4vT8nBy3HsJ6aDc1EuGhttps://google.com/";
        assert_eq!(
            run_allow("google.com", t),
            vec![(
                "encoded-segment".to_owned(),
                t.find("https://evil").unwrap(),
                t.len()
            )]
        );
    }
}
