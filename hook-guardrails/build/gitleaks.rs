// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Build-time Gitleaks conversion (W0g). Reads `third_party/gitleaks/gitleaks.toml` (Gitleaks v8.30.1, MIT) and
//! emits one `GitleaksRule { .. },` row per kept rule (see `src/gitleaks.rs` for the row type, GUARDRAILS §4.2 for
//! which rules are kept, moved or dropped, and `third_party/gitleaks/README.md` for every parity difference).
//!
//! * 222 rules in, 220 rows out: `generic-api-key` moves to `secrets.entropy`, `pkcs12-file` (path only) is dropped.
//! * The four rules that also need a path match are kept regex-only and default to `log`.
//! * Regexes are translated from Go RE2 syntax to regex-automata: ASCII Perl classes (`\s` without `\v`, as in Go),
//!   ASCII `\b`, positive ASCII classes compiled as `(?-u:[..])`, literal braces escaped, and huge finite
//!   repeats collapsed to `{n,}` (see [`max_unroll_for`]).
//! * Per-rule allowlists keep `regexTarget` (differing targets fold to `match`); path entries are dropped, and so
//!   is an `AND` allowlist with paths (the build fails on one without), so every row's allowlist is `OR`. The
//!   global allowlist's stopwords are folded into every rule's allowlist (they are checked against the secret,
//!   as in Gitleaks).
//!
//! The build fails if the vendored file stops matching these counts, so a vendor bump is a deliberate change.

use std::fmt::Write as _;

use serde::Deserialize;

/// Rules moved to another guardrail (GUARDRAILS §4.2): `generic-api-key` lives in `secrets.entropy`.
const MOVED: &[&str] = &["generic-api-key"];

/// Rules Gitleaks matches by path as well as by regex. Kept regex-only, so they default to `log`.
const PATH_RULES: &[&str] = &[
    "freemius-secret-key",
    "hashicorp-tf-password",
    "kubernetes-secret-yaml",
    "nuget-config-password",
];

/// Rules without a regex (path-only): dropped.
const DROPPED: &[&str] = &["pkcs12-file"];

/// Rules in the vendored config, and rows emitted.
const TOTAL: usize = 222;
const KEPT: usize = 220;

/// The curated family map (GUARDRAILS §3, Gitleaks addressing): rule-id prefix → family. The longest prefix that
/// matches a whole id or an id followed by `-` wins. Every kept rule must map.
const FAMILIES: &[(&str, &str)] = &[
    // AI providers.
    ("anthropic", "ai"),
    ("aws-amazon-bedrock", "ai"),
    ("cohere", "ai"),
    ("huggingface", "ai"),
    // Gitleaks' `nytimes-access-token` matches Perplexity `pplx-` keys.
    ("nytimes", "ai"),
    ("openai", "ai"),
    ("perplexity", "ai"),
    ("privateai", "ai"),
    // Cloud and infrastructure.
    ("alibaba", "cloud"),
    ("aws", "cloud"),
    ("azure", "cloud"),
    ("clickhouse", "cloud"),
    ("cloudflare", "cloud"),
    ("confluent", "cloud"),
    ("databricks", "cloud"),
    ("defined-networking", "cloud"),
    ("digitalocean", "cloud"),
    ("fastly", "cloud"),
    ("flyio", "cloud"),
    ("gcp", "cloud"),
    ("hashicorp", "cloud"),
    ("heroku", "cloud"),
    ("kubernetes", "cloud"),
    ("netlify", "cloud"),
    ("openshift", "cloud"),
    ("planetscale", "cloud"),
    ("pulumi", "cloud"),
    ("scalingo", "cloud"),
    ("vault", "cloud"),
    ("yandex", "cloud"),
    // Source control, CI/CD and code quality.
    ("bitbucket", "scm"),
    ("codecov", "scm"),
    ("droneci", "scm"),
    ("github", "scm"),
    ("gitlab", "scm"),
    ("harness", "scm"),
    ("octopus-deploy", "scm"),
    ("snyk", "scm"),
    ("sonar", "scm"),
    ("sourcegraph", "scm"),
    ("travisci", "scm"),
    // Package registries.
    ("artifactory", "registry"),
    ("clojars", "registry"),
    ("jfrog", "registry"),
    ("npm", "registry"),
    ("nuget", "registry"),
    ("pypi", "registry"),
    ("rubygems", "registry"),
    ("sidekiq", "registry"),
    // Payments, banking and crypto exchanges.
    ("bittrex", "payments"),
    ("coinbase", "payments"),
    ("finicity", "payments"),
    ("flutterwave", "payments"),
    ("gocardless", "payments"),
    ("kraken", "payments"),
    ("kucoin", "payments"),
    ("plaid", "payments"),
    ("square-access-token", "payments"),
    ("stripe", "payments"),
    // Messaging, email and social.
    ("discord", "comms"),
    ("facebook", "comms"),
    ("gitter", "comms"),
    ("intercom", "comms"),
    ("linkedin", "comms"),
    ("mailchimp", "comms"),
    ("mailgun", "comms"),
    ("mattermost", "comms"),
    ("messagebird", "comms"),
    ("microsoft-teams", "comms"),
    ("sendbird", "comms"),
    ("sendgrid", "comms"),
    ("sendinblue", "comms"),
    ("slack", "comms"),
    ("telegram", "comms"),
    ("twilio", "comms"),
    ("twitter", "comms"),
    // Other SaaS.
    ("1password", "saas"),
    ("adafruit", "saas"),
    ("adobe", "saas"),
    ("airtable", "saas"),
    ("algolia", "saas"),
    ("asana", "saas"),
    ("atlassian", "saas"),
    ("authress", "saas"),
    ("beamer", "saas"),
    ("cisco-meraki", "saas"),
    ("contentful", "saas"),
    ("datadog", "saas"),
    ("doppler", "saas"),
    ("dropbox", "saas"),
    ("duffel", "saas"),
    ("dynatrace", "saas"),
    ("easypost", "saas"),
    ("etsy", "saas"),
    ("finnhub", "saas"),
    ("flickr", "saas"),
    ("frameio", "saas"),
    ("freemius", "saas"),
    ("freshbooks", "saas"),
    ("grafana", "saas"),
    ("hubspot", "saas"),
    ("infracost", "saas"),
    ("intra42", "saas"),
    ("launchdarkly", "saas"),
    ("linear", "saas"),
    ("lob", "saas"),
    ("looker", "saas"),
    ("mapbox", "saas"),
    ("maxmind", "saas"),
    ("new-relic", "saas"),
    ("notion", "saas"),
    ("okta", "saas"),
    ("postman", "saas"),
    ("prefect", "saas"),
    ("rapidapi", "saas"),
    ("readme", "saas"),
    ("sentry", "saas"),
    ("settlemint", "saas"),
    ("shippo", "saas"),
    ("shopify", "saas"),
    ("squarespace", "saas"),
    ("sumologic", "saas"),
    ("twitch", "saas"),
    ("typeform", "saas"),
    ("zendesk", "saas"),
    // Generic formats: keys, tokens and credentials in commands.
    ("age-secret-key", "other"),
    ("curl", "other"),
    ("jwt", "other"),
    ("private-key", "other"),
];

#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    allowlist: Option<Allow>,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    id: String,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    secret_group: Option<usize>,
    #[serde(default)]
    entropy: Option<f64>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    allowlists: Vec<Allow>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Allow {
    #[serde(default)]
    regexes: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    stopwords: Vec<String>,
    #[serde(default)]
    regex_target: Option<String>,
    #[serde(default)]
    condition: Option<String>,
}

/// What a repeated atom can match, which decides its cap.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Atom {
    /// Nothing repeatable (start, after `(`, `|` or a quantifier).
    None,
    /// Whitespace only.
    Space,
    /// One ASCII character class or literal.
    Ascii,
    /// Any character, or a negated class (spans multi-byte UTF-8).
    Any,
    /// A group.
    Group,
}

/// Maximum finite repeat span (`max - min`) allowed to unroll in the NFA. `regex-automata` compiles
/// unbounded repeats (`*`, `+`, `{n,}`) into O(1) Thompson NFA states, whereas huge finite caps like
/// `{64,8192}` unroll thousands of NFA states and inflate compile time and memory.
fn max_unroll_for(atom: Atom) -> usize {
    match atom {
        Atom::Space | Atom::Ascii => 256,
        Atom::Any | Atom::Group | Atom::None => 64,
    }
}

/// A translated regex.
struct Translated {
    re: String,
    groups: usize,
    /// Capture group 1 always participates: it opens at depth 0, is not quantified, and there is no top-level `|`.
    group1_always: bool,
}

/// Characters regex-syntax treats as meta (escaping them is always valid, in or out of a class).
fn is_meta(c: char) -> bool {
    matches!(
        c,
        '\\' | '.'
            | '+'
            | '*'
            | '?'
            | '('
            | ')'
            | '|'
            | '['
            | ']'
            | '{'
            | '}'
            | '^'
            | '$'
            | '#'
            | '&'
            | '-'
            | '~'
    )
}

/// Go's `\s`: `[\t\n\f\r ]` (no `\v`).
fn is_go_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' ')
}

/// One character, escaped for use inside a class.
fn class_lit(c: char) -> String {
    match c {
        '\t' => "\\t".to_owned(),
        '\n' => "\\n".to_owned(),
        '\r' => "\\r".to_owned(),
        c if is_meta(c) => format!("\\{c}"),
        c if (c as u32) < 0x20 || c == '\x7F' => format!("\\x{{{:X}}}", c as u32),
        c => c.to_string(),
    }
}

fn hex_char(src: &str, digits: &str) -> char {
    u32::from_str_radix(digits, 16)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or_else(|| panic!("gitleaks: bad hex escape {digits:?} in {src}"))
}

/// Parse `\x41` or `\x{41}` at `s[i]` (the backslash). Returns the character and the length consumed.
fn hex_escape(src: &str, s: &[char], i: usize) -> (char, usize) {
    if s.get(i + 2) == Some(&'{') {
        let end = (i + 3..s.len())
            .find(|&k| s[k] == '}')
            .unwrap_or_else(|| panic!("gitleaks: unterminated \\x{{ in {src}"));
        let digits: String = s[i + 3..end].iter().collect();
        (hex_char(src, &digits), end + 1 - i)
    } else {
        let digits: String = s.get(i + 2..i + 4).unwrap_or(&[]).iter().collect();
        (hex_char(src, &digits), 4)
    }
}

/// Copy `\pL` / `\p{Greek}` at `s[i]`. Returns the text and the length consumed.
fn unicode_class(src: &str, s: &[char], i: usize) -> (String, usize) {
    if s.get(i + 2) == Some(&'{') {
        let end = (i + 3..s.len())
            .find(|&k| s[k] == '}')
            .unwrap_or_else(|| panic!("gitleaks: unterminated \\p{{ in {src}"));
        (s[i..=end].iter().collect(), end + 1 - i)
    } else {
        (s[i..(i + 3).min(s.len())].iter().collect(), 3)
    }
}

/// One class member character at `s[i]` (Go class syntax). Returns the character and the length consumed.
fn class_char(src: &str, s: &[char], i: usize) -> (char, usize) {
    if s[i] != '\\' {
        return (s[i], 1);
    }
    let c = *s
        .get(i + 1)
        .unwrap_or_else(|| panic!("gitleaks: trailing backslash in {src}"));
    match c {
        't' => ('\t', 2),
        'n' => ('\n', 2),
        'r' => ('\r', 2),
        'f' => ('\x0C', 2),
        'v' => ('\x0B', 2),
        'a' => ('\x07', 2),
        'x' => hex_escape(src, s, i),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => (c, 2),
        c => panic!("gitleaks: unsupported class escape \\{c} in {src}"),
    }
}

/// Translate the class starting at `s[i]` (`[`). Returns the text, its atom kind and the length consumed.
fn class(src: &str, s: &[char], i: usize) -> (String, Atom, usize) {
    let mut j = i + 1;
    let negated = s.get(j) == Some(&'^');
    if negated {
        j += 1;
    }
    let mut items = String::new();
    let mut ascii = true;
    let mut space_only = true;
    let mut first = true;
    loop {
        let c = *s
            .get(j)
            .unwrap_or_else(|| panic!("gitleaks: unterminated class in {src}"));
        if c == ']' && !first {
            j += 1;
            break;
        }
        first = false;
        // POSIX class, e.g. `[:alnum:]` (ASCII in both engines).
        if c == '[' && s.get(j + 1) == Some(&':') {
            let end = (j + 2..s.len().saturating_sub(1))
                .find(|&k| s[k] == ':' && s[k + 1] == ']')
                .unwrap_or_else(|| panic!("gitleaks: unterminated POSIX class in {src}"));
            items.extend(&s[j..end + 2]);
            space_only = false;
            j = end + 2;
            continue;
        }
        if c == '\\' {
            let perl = match s.get(j + 1) {
                Some('d') => Some(("0-9", true)),
                Some('w') => Some(("0-9A-Za-z_", true)),
                Some('s') => Some(("\\t\\n\\x0C\\r ", true)),
                Some('D') => Some(("[^0-9]", false)),
                Some('W') => Some(("[^0-9A-Za-z_]", false)),
                Some('S') => Some(("[^\\t\\n\\x0C\\r ]", false)),
                _ => None,
            };
            if let Some((text, is_ascii)) = perl {
                items.push_str(text);
                ascii &= is_ascii;
                space_only &= s[j + 1] == 's';
                j += 2;
                continue;
            }
            if matches!(s.get(j + 1), Some('p') | Some('P')) {
                let (text, n) = unicode_class(src, s, j);
                items.push_str(&text);
                ascii = false;
                space_only = false;
                j += n;
                continue;
            }
        }
        let (lo, n) = class_char(src, s, j);
        j += n;
        // `a-z` is a range unless the `-` is last (`[a-]`).
        let hi = if s.get(j) == Some(&'-') && s.get(j + 1).is_some_and(|&c| c != ']') {
            let (hi, n) = class_char(src, s, j + 1);
            j += 1 + n;
            Some(hi)
        } else {
            None
        };
        items.push_str(&class_lit(lo));
        if let Some(hi) = hi {
            items.push('-');
            items.push_str(&class_lit(hi));
            ascii &= hi.is_ascii();
        }
        ascii &= lo.is_ascii();
        space_only &= hi.is_none() && is_go_space(lo);
    }
    let body = format!("[{}{items}]", if negated { "^" } else { "" });
    if negated || !ascii {
        (body, Atom::Any, j - i)
    } else {
        let atom = if space_only { Atom::Space } else { Atom::Ascii };
        (format!("(?-u:{body})"), atom, j - i)
    }
}

/// An escape outside a class at `s[i]` (the backslash). Returns the text, its atom kind and the length consumed.
fn escape(src: &str, s: &[char], i: usize) -> (String, Atom, usize) {
    let c = *s
        .get(i + 1)
        .unwrap_or_else(|| panic!("gitleaks: trailing backslash in {src}"));
    let fixed = |t: &str, a: Atom| (t.to_owned(), a, 2);
    match c {
        'd' => fixed("(?-u:\\d)", Atom::Ascii),
        'w' => fixed("(?-u:\\w)", Atom::Ascii),
        's' => fixed("(?-u:[\\t\\n\\x0C\\r ])", Atom::Space),
        'D' => fixed("[^0-9]", Atom::Any),
        'W' => fixed("[^0-9A-Za-z_]", Atom::Any),
        'S' => fixed("[^\\t\\n\\x0C\\r ]", Atom::Any),
        'b' => fixed("(?-u:\\b)", Atom::None),
        // regex-syntax refuses ASCII `\B` when matching UTF-8 (it can split a code point): keep it Unicode.
        'B' => fixed("\\B", Atom::None),
        'A' => fixed("\\A", Atom::None),
        'z' => fixed("\\z", Atom::None),
        't' | 'n' | 'r' | 'f' | 'v' => fixed(&format!("\\{c}"), Atom::Space),
        'a' => fixed("\\a", Atom::Ascii),
        'x' => {
            let (ch, n) = hex_escape(src, s, i);
            let atom = if is_go_space(ch) {
                Atom::Space
            } else {
                Atom::Ascii
            };
            (s[i..i + n].iter().collect(), atom, n)
        }
        'p' | 'P' => {
            let (text, n) = unicode_class(src, s, i);
            (text, Atom::Any, n)
        }
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => {
            let text = if is_meta(c) {
                format!("\\{c}")
            } else {
                c.to_string()
            };
            (text, Atom::Ascii, 2)
        }
        c => panic!("gitleaks: unsupported escape \\{c} in {src}"),
    }
}

/// Parse a Go counted repetition at `s[i]` (`{`): `{n}`, `{n,}` or `{n,m}`. Anything else is a literal `{` in Go.
/// Returns (min, max or `None` when open-ended, length consumed).
fn repetition(s: &[char], i: usize) -> Option<(usize, Option<usize>, usize)> {
    let digits = |from: usize| -> (Option<usize>, usize) {
        let mut k = from;
        while s.get(k).is_some_and(char::is_ascii_digit) {
            k += 1;
        }
        let v: String = s[from..k].iter().collect();
        (v.parse().ok(), k)
    };
    let (min, mut k) = digits(i + 1);
    let min = min?;
    match s.get(k) {
        Some('}') => Some((min, Some(min), k + 1 - i)),
        Some(',') => {
            let (max, k2) = digits(k + 1);
            k = k2;
            (s.get(k) == Some(&'}')).then_some((min, max, k + 1 - i))
        }
        _ => None,
    }
}

/// Translate a Gitleaks (Go RE2) regex to regex-automata syntax. With `cap`, unbounded repeats are capped (scan
/// patterns); allowlist patterns only run on a candidate's secret, match or line and keep their repeats.
fn translate(src: &str, cap: bool) -> Translated {
    let s: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len() + 32);
    let mut i = 0;
    let mut last = Atom::None;
    let mut depth = 0usize;
    // One entry per open group: whether it is capture group 1.
    let mut stack: Vec<bool> = Vec::new();
    let mut groups = 0usize;
    let mut g1_depth: Option<usize> = None;
    let mut g1_quantified = false;
    let mut top_bar = false;
    let mut after_g1 = false;
    while i < s.len() {
        let c = s[i];
        let mut closed_g1 = false;
        match c {
            '\\' => {
                let (text, atom, n) = escape(src, &s, i);
                out.push_str(&text);
                last = atom;
                i += n;
            }
            '[' => {
                let (text, atom, n) = class(src, &s, i);
                out.push_str(&text);
                last = atom;
                i += n;
            }
            '(' => {
                let named = s.get(i + 1) == Some(&'?')
                    && (s.get(i + 2) == Some(&'<')
                        || (s.get(i + 2) == Some(&'P') && s.get(i + 3) == Some(&'<')));
                if s.get(i + 1) == Some(&'?') && !named {
                    // Flags: `(?i)` sets them for the rest of the group; `(?i:` opens a non-capturing group.
                    let j = (i + 2..s.len())
                        .find(|&k| s[k] == ':' || s[k] == ')')
                        .unwrap_or_else(|| panic!("gitleaks: unterminated group in {src}"));
                    out.extend(&s[i..=j]);
                    if s[j] == ':' {
                        stack.push(false);
                        depth += 1;
                    }
                    i = j + 1;
                } else {
                    groups += 1;
                    if groups == 1 {
                        g1_depth = Some(depth);
                    }
                    stack.push(groups == 1);
                    depth += 1;
                    if named {
                        let j = (i..s.len()).find(|&k| s[k] == '>').unwrap_or_else(|| {
                            panic!("gitleaks: unterminated group name in {src}")
                        });
                        out.extend(&s[i..=j]);
                        i = j + 1;
                    } else {
                        out.push('(');
                        i += 1;
                    }
                }
                last = Atom::None;
            }
            ')' => {
                closed_g1 = stack
                    .pop()
                    .unwrap_or_else(|| panic!("gitleaks: unbalanced ) in {src}"));
                depth -= 1;
                out.push(')');
                last = Atom::Group;
                i += 1;
            }
            '|' => {
                if depth == 0 {
                    top_bar = true;
                }
                out.push('|');
                last = Atom::None;
                i += 1;
            }
            '*' | '+' | '?' | '{' => {
                let rep = if c == '{' { repetition(&s, i) } else { None };
                if c == '{' && rep.is_none() {
                    // Not a repetition in Go: a literal brace.
                    out.push_str("\\{");
                    last = Atom::Ascii;
                    i += 1;
                } else {
                    if last == Atom::None {
                        panic!("gitleaks: repetition without operand in {src}");
                    }
                    if after_g1 {
                        g1_quantified = true;
                    }
                    let (min, max, n) = match c {
                        '*' => (0, None, 1),
                        '+' => (1, None, 1),
                        '?' => (0, Some(1), 1),
                        _ => rep.unwrap_or((0, None, 1)),
                    };
                    if cap {
                        // Keep unbounded repeats (`*`, `+`, `{n,}`) un-unrolled: regex-automata executes them
                        // in linear time with O(1) NFA states. Collapse huge finite spans (`{n,m}` where
                        // `m - n > max_unroll_for(last)`) into `{n,}` so they never explode the NFA.
                        match max {
                            Some(m) if m.saturating_sub(min) > max_unroll_for(last) => {
                                let _ = write!(out, "{{{min},}}");
                            }
                            _ => out.extend(&s[i..i + n]),
                        }
                    } else {
                        out.extend(&s[i..i + n]);
                    }
                    i += n;
                    // Lazy marker.
                    if s.get(i) == Some(&'?') {
                        out.push('?');
                        i += 1;
                    }
                    last = Atom::None;
                }
            }
            '}' | ']' => {
                out.push('\\');
                out.push(c);
                last = Atom::Ascii;
                i += 1;
            }
            '.' => {
                out.push('.');
                last = Atom::Any;
                i += 1;
            }
            '^' | '$' => {
                out.push(c);
                last = Atom::None;
                i += 1;
            }
            c => {
                out.push(c);
                last = if is_go_space(c) {
                    Atom::Space
                } else {
                    Atom::Ascii
                };
                i += 1;
            }
        }
        after_g1 = closed_g1;
    }
    assert!(stack.is_empty(), "gitleaks: unbalanced ( in {src}");
    Translated {
        re: out,
        groups,
        group1_always: groups >= 1 && g1_depth == Some(0) && !g1_quantified && !top_bar,
    }
}

fn family(id: &str) -> &'static str {
    FAMILIES
        .iter()
        .filter(|(p, _)| {
            id == *p || (id.starts_with(p) && id.as_bytes().get(p.len()) == Some(&b'-'))
        })
        .max_by_key(|(p, _)| p.len())
        .map(|(_, f)| *f)
        .unwrap_or_else(|| panic!("gitleaks: rule {id} has no family in build/gitleaks.rs"))
}

fn str_pool_intern(
    pool: &mut Vec<u8>,
    index: &mut std::collections::HashMap<String, (u32, u16)>,
    s: &str,
) -> (u32, u16) {
    if let Some(&span) = index.get(s) {
        return span;
    }
    let off = u32::try_from(pool.len()).expect("gitleaks string pool offset fits u32");
    let len = u16::try_from(s.len()).expect("gitleaks string length fits u16");
    pool.extend_from_slice(s.as_bytes());
    index.insert(s.to_owned(), (off, len));
    (off, len)
}

fn push_span_slice(
    pool: &mut Vec<u8>,
    index: &mut std::collections::HashMap<String, (u32, u16)>,
    spans: &mut Vec<(u32, u16)>,
    values: &[String],
) -> (u16, u16) {
    let start = u16::try_from(spans.len()).expect("gitleaks slice index fits u16");
    for s in values {
        let sp = str_pool_intern(pool, index, s);
        spans.push(sp);
    }
    let len = u16::try_from(values.len()).expect("gitleaks slice length fits u16");
    (start, len)
}

/// Generated output for `gitleaks.lz` + `gitleaks_gen.rs`.
pub struct Emitted {
    /// Uncompressed deduplicated UTF-8 string pool.
    pub pool: Vec<u8>,
    /// Rust source declaring `GITLEAKS_POOL_LZ`, `GITLEAKS_POOL_RAW_LEN`, `GITLEAKS_SPANS`,
    /// `GLOBAL_STOPWORDS_RANGE`, and `RULES`.
    pub rust_src: String,
}

/// Convert the TOML into a deduplicated string pool and compact zero-pointer `GitleaksRule` rows.
pub fn convert(toml: &str) -> Emitted {
    let cfg: Config = toml::from_str(toml).expect("gitleaks.toml: parse");
    assert_eq!(cfg.rules.len(), TOTAL, "gitleaks.toml: rule count changed");
    let global_stopwords: Vec<String> = cfg
        .allowlist
        .as_ref()
        .map(|a| a.stopwords.clone())
        .unwrap_or_default();

    let mut pool: Vec<u8> = Vec::new();
    let mut index: std::collections::HashMap<String, (u32, u16)> = std::collections::HashMap::new();
    let mut spans: Vec<(u32, u16)> = Vec::new();

    let global_stopwords_range =
        push_span_slice(&mut pool, &mut index, &mut spans, &global_stopwords);

    let mut rows = String::new();
    let mut kept = 0usize;
    let mut dropped: Vec<&str> = Vec::new();
    let mut path_rules: Vec<&str> = Vec::new();
    for rule in &cfg.rules {
        if MOVED.contains(&rule.id.as_str()) {
            continue;
        }
        let Some(regex) = &rule.regex else {
            dropped.push(&rule.id);
            continue;
        };
        if rule.path.is_some() {
            path_rules.push(&rule.id);
        }
        kept += 1;

        let t = translate(regex, true);
        // Gitleaks takes `secretGroup`, else the first non-empty capture group. The engine reports one fixed
        // group: group 1 when it always participates, else the whole match (parity note).
        let secret_group = rule
            .secret_group
            .unwrap_or(if t.group1_always { 1 } else { 0 });
        assert!(
            secret_group <= t.groups,
            "gitleaks: {}: secretGroup {secret_group} > {} groups",
            rule.id,
            t.groups
        );
        let secret_group_u8 = u8::try_from(secret_group).expect("gitleaks secret_group fits u8");

        let mut allow_regexes: Vec<String> = Vec::new();
        let mut allow_stopwords: Vec<String> = Vec::new();
        let mut target: Option<&str> = None;
        let mut mixed = false;
        for a in &rule.allowlists {
            let and = a
                .condition
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("and"));
            if !a.paths.is_empty() && (and || (a.regexes.is_empty() && a.stopwords.is_empty())) {
                // Needs a path to match: without paths it can never allow (stricter than Gitleaks).
                continue;
            }
            assert!(
                !and,
                "gitleaks: {}: AND allowlist without paths is not converted",
                rule.id
            );
            if !a.regexes.is_empty() {
                let t = a.regex_target.as_deref().unwrap_or("secret");
                match target {
                    None => target = Some(t),
                    Some(p) if p != t => mixed = true,
                    Some(_) => {}
                }
            }
            allow_regexes.extend(a.regexes.iter().map(|r| translate(r, false).re));
            allow_stopwords.extend(a.stopwords.iter().cloned());
        }
        // Global stopwords are stored once in GLOBAL_STOPWORDS_RANGE and appended at load time.
        // Two allowlists with different targets fold into one `match` allowlist (the match contains the secret).
        let target = if mixed {
            "RegexTarget::Match"
        } else {
            match target.unwrap_or("secret") {
                "secret" => "RegexTarget::Secret",
                "match" => "RegexTarget::Match",
                "line" => "RegexTarget::Line",
                other => panic!("gitleaks: {}: unknown regexTarget {other}", rule.id),
            }
        };
        let keywords: Vec<String> = rule
            .keywords
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        let entropy_bits = match rule.entropy {
            Some(e) => {
                let bits = (e as f32).to_bits();
                assert_ne!(bits, 0, "gitleaks: {}: entropy must be non-zero", rule.id);
                bits
            }
            None => 0u32,
        };
        let action = if rule.path.is_some() {
            "Action::Audit"
        } else {
            "Action::Block"
        };

        let id_span = str_pool_intern(&mut pool, &mut index, &rule.id);
        let regex_span = str_pool_intern(&mut pool, &mut index, &t.re);
        let fam_span = str_pool_intern(&mut pool, &mut index, family(&rule.id));
        let kw_range = push_span_slice(&mut pool, &mut index, &mut spans, &keywords);
        let ar_range = push_span_slice(&mut pool, &mut index, &mut spans, &allow_regexes);
        let as_range = push_span_slice(&mut pool, &mut index, &mut spans, &allow_stopwords);

        let _ = writeln!(
            rows,
            "    GitleaksRule {{\n        id: ({}, {}),\n        regex: ({}, {}),\n        secret_group: {secret_group_u8},\n        \
             entropy_bits: {entropy_bits},\n        keywords: ({}, {}),\n        family: ({}, {}),\n        \
             allow_regexes: ({}, {}),\n        allow_stopwords: ({}, {}),\n        allow_target: {target},\n        \
             allow_condition: Condition::Or,\n        default_action: {action},\n    }},",
            id_span.0,
            id_span.1,
            regex_span.0,
            regex_span.1,
            kw_range.0,
            kw_range.1,
            fam_span.0,
            fam_span.1,
            ar_range.0,
            ar_range.1,
            as_range.0,
            as_range.1,
        );
    }
    assert_eq!(kept, KEPT, "gitleaks.toml: kept rule count changed");
    assert_eq!(dropped, DROPPED, "gitleaks.toml: path-only rules changed");
    assert_eq!(
        path_rules, PATH_RULES,
        "gitleaks.toml: path-dependent rules changed"
    );

    let mut rust_src = String::new();
    let _ = writeln!(
        rust_src,
        "/// Compressed UTF-8 string pool backing [`RULES`].\n\
         const GITLEAKS_POOL_LZ: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/gitleaks.lz\"));\n\
         /// Exact uncompressed byte length of [`GITLEAKS_POOL_LZ`].\n\
         const GITLEAKS_POOL_RAW_LEN: usize = {};\n\
         /// Range in [`GITLEAKS_SPANS`] holding the global Gitleaks stopwords.\n\
         const GLOBAL_STOPWORDS_RANGE: (u16, u16) = ({}, {});\n\
         /// Flat `(offset, len)` string-span table indexed by [`GitleaksRule`] ranges.\n\
         const GITLEAKS_SPANS: &[(u32, u16)] = &[",
        pool.len(),
        global_stopwords_range.0,
        global_stopwords_range.1,
    );
    for (off, len) in &spans {
        let _ = writeln!(rust_src, "    ({off}, {len}),");
    }
    rust_src.push_str(
        "];\n\
         /// Gitleaks rules as compact zero-pointer variant rows.\n\
         pub static RULES: &[GitleaksRule] = &[\n",
    );
    rust_src.push_str(&rows);
    rust_src.push_str("];\n");

    Emitted { pool, rust_src }
}
