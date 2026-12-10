// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `pii.phone`: telephone numbers.
//!
//! Busbar's own matcher with compact embedded numbering rules (no libphonenumber dependency).
//!
//! * `e164`: a `+` followed by a valid country calling code and 8 to 15 digits in total. Separators (space,
//!   dash, dot, one pair of parentheses, brackets around the country code, a `(0)` trunk marker) are allowed. For
//!   the countries with an embedded rule (US/CA, GB, DE, FR, ES, IT, NL, IN, AU, SG, JP, BR, MX) the national
//!   part must also fit that rule.
//! * `national`: numbers without `+`, only for the regions in the scope's `default_region` list. The number
//!   must fit the region's rule (trunk prefix, length, leading digits). A number with no separators at all, or
//!   one shaped like a decimal number (`0.123456`), needs a context word (phone, tel, call, mobile...) nearby.

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name.
pub const NAME: &str = "pii_phone";

/// Embedded numbering rule for one region.
struct Rule {
    region: &'static str,
    cc: &'static str,
    trunk: &'static str,
    trunk_required: bool,
    min: usize,
    max: usize,
    first: &'static str,
}

const fn rule(
    region: &'static str,
    cc: &'static str,
    trunk: &'static str,
    trunk_required: bool,
    min: usize,
    max: usize,
    first: &'static str,
) -> Rule {
    Rule {
        region,
        cc,
        trunk,
        trunk_required,
        min,
        max,
        first,
    }
}

// Lengths are of the significant (national) number, without the trunk prefix.
static RULES: &[Rule] = &[
    rule("US", "1", "1", false, 10, 10, "23456789"),
    rule("CA", "1", "1", false, 10, 10, "23456789"),
    rule("GB", "44", "0", true, 9, 10, "1235789"),
    rule("DE", "49", "0", true, 6, 13, "123456789"),
    rule("FR", "33", "0", true, 9, 9, "123456789"),
    rule("ES", "34", "", false, 9, 9, "6789"),
    rule("IT", "39", "", false, 6, 11, "038"),
    rule("NL", "31", "0", true, 9, 9, "123456789"),
    // Fixed lines may start with 1 (Delhi 11, Gurgaon 124); a number without its trunk prefix must be a
    // mobile (see `national_ok`).
    rule("IN", "91", "0", false, 10, 10, "123456789"),
    rule("AU", "61", "0", true, 9, 9, "23478"),
    rule("SG", "65", "", false, 8, 8, "3689"),
    rule("JP", "81", "0", true, 9, 10, "123456789"),
    rule("BR", "55", "0", false, 10, 11, "123456789"),
    rule("MX", "52", "", false, 10, 11, "123456789"),
];

const TWO_DIGIT_CC: &[&[u8; 2]] = &[
    b"20", b"27", b"30", b"31", b"32", b"33", b"34", b"36", b"39", b"40", b"41", b"43", b"44",
    b"45", b"46", b"47", b"48", b"49", b"51", b"52", b"53", b"54", b"55", b"56", b"57", b"58",
    b"60", b"61", b"62", b"63", b"64", b"65", b"66", b"81", b"82", b"84", b"86", b"90", b"91",
    b"92", b"93", b"94", b"95", b"98",
];

fn three_digit_cc(n: u32) -> bool {
    matches!(n,
        211..=213 | 216 | 218 | 220..=258 | 260..=269 | 290 | 291 | 297..=299
        | 350..=359 | 370..=383 | 385..=387 | 389 | 420 | 421 | 423
        | 500..=509 | 590..=599 | 670..=683 | 685..=692
        | 800 | 808 | 850 | 852 | 853 | 855 | 856 | 870 | 878 | 880..=883 | 886 | 888
        | 960..=968 | 970..=977 | 979 | 992..=996 | 998)
}

/// Length of the country calling code at the start of `d`, if it is an assigned code.
fn cc_len(d: &[u8]) -> Option<usize> {
    let first = *d.first()?;
    if first == b'1' || first == b'7' {
        return Some(1);
    }
    if d.len() >= 2 && TWO_DIGIT_CC.iter().any(|s| s[..] == d[..2]) {
        return Some(2);
    }
    if d.len() >= 3 {
        let n = (d[0] - b'0') as u32 * 100 + (d[1] - b'0') as u32 * 10 + (d[2] - b'0') as u32;
        if three_digit_cc(n) {
            return Some(3);
        }
    }
    None
}

/// Does the significant number `sig` fit the region rule? `had_trunk`: a trunk prefix was written (or the
/// number is international), which relaxes the optional-trunk regions.
fn national_ok(r: &Rule, sig: &[u8], had_trunk: bool) -> bool {
    if sig.len() < r.min || sig.len() > r.max || !sig.iter().all(u8::is_ascii_digit) {
        return false;
    }
    if !r.first.as_bytes().contains(&sig[0]) {
        return false;
    }
    match r.region {
        "US" | "CA" => sig[3] >= b'2',
        "IN" => had_trunk || (b'6'..=b'9').contains(&sig[0]),
        "BR" => {
            if sig[1] == b'0' {
                return false;
            }
            if sig.len() == 11 {
                sig[2] == b'9'
            } else {
                (b'2'..=b'5').contains(&sig[2])
            }
        }
        "IT" => match sig[0] {
            b'3' => (9..=10).contains(&sig.len()),
            b'8' => sig.len() <= 10,
            _ => true,
        },
        "MX" => sig.len() == 10 || (had_trunk && sig.len() == 11 && sig[0] == b'1'),
        _ => true,
    }
}

/// A valid international number (digits after the `+`).
fn e164_ok(d: &[u8]) -> bool {
    if !(8..=15).contains(&d.len()) {
        return false;
    }
    let Some(n) = cc_len(d) else {
        return false;
    };
    let cc = &d[..n];
    let sig = &d[n..];
    match RULES.iter().find(|r| r.cc.as_bytes() == cc) {
        Some(r) => national_ok(r, sig, true),
        None => sig.len() >= 5,
    }
}

/// A national number (digits only) for `r`.
fn region_ok(r: &Rule, d: &[u8]) -> bool {
    let t = r.trunk.as_bytes();
    if !t.is_empty() && d.starts_with(t) && national_ok(r, &d[t.len()..], true) {
        return true;
    }
    !r.trunk_required && national_ok(r, d, false)
}

const CONTEXT_WORDS: &[&str] = &[
    "phone", "tel", "call", "mobile", "cell", "fax", "whatsapp", "sms", "contact", "mob", "ring",
    "dial", "text me",
];

fn has_context(t: &[u8], start: usize, end: usize) -> bool {
    let a = start.saturating_sub(40);
    let b = (end + 12).min(t.len());
    let w: Vec<u8> = t[a..b].iter().map(u8::to_ascii_lowercase).collect();
    // A word starts the match: `tel` in `hotel` or `cell` in `excellent` is not a context word.
    CONTEXT_WORDS.iter().any(|c| {
        w.windows(c.len()).enumerate().any(|(k, x)| {
            let p = a + k;
            x == c.as_bytes() && (p == 0 || !t[p - 1].is_ascii_alphanumeric())
        })
    })
}

/// Dates (2024-01-15, 15.01.2024), timestamps (2026-12-24 10:30) and dotted quads (10.1.2.3) are not phone numbers.
fn shape_rejected(s: &[u8]) -> bool {
    let mut lens = [0usize; 8];
    let mut vals = [0u32; 8];
    let mut seps = [0u8; 8];
    let mut n = 0;
    let mut cur = 0;
    let mut cur_val = 0u32;
    let mut only_dots = true;
    for &c in s {
        if c.is_ascii_digit() {
            cur += 1;
            cur_val = cur_val.saturating_mul(10).saturating_add((c - b'0') as u32);
        } else {
            if cur > 0 {
                if n == lens.len() {
                    return false;
                }
                lens[n] = cur;
                vals[n] = cur_val;
                seps[n] = c;
                n += 1;
                cur = 0;
                cur_val = 0;
            }
            if c != b'.' {
                only_dots = false;
            }
        }
    }
    if cur > 0 {
        if n == lens.len() {
            return false;
        }
        lens[n] = cur;
        vals[n] = cur_val;
        n += 1;
    }
    let g = &lens[..n];
    if (n == 4 && only_dots && g.iter().all(|&l| l <= 3)) || g == [4, 2, 2] || g == [2, 2, 4] {
        return true;
    }
    // Date-prefixed timestamp (e.g. `2026-12-24 10` before `:30`, or `24-12-2026 10`).
    if n >= 4 && matches!(seps[0], b'-' | b'/' | b'.') && seps[0] == seps[1] {
        if g[..3] == [4, 2, 2]
            && (1900..=2099).contains(&vals[0])
            && (1..=12).contains(&vals[1])
            && (1..=31).contains(&vals[2])
        {
            return true;
        }
        if g[..3] == [2, 2, 4]
            && (1900..=2099).contains(&vals[2])
            && ((1..=12).contains(&vals[1]) && (1..=31).contains(&vals[0])
                || (1..=12).contains(&vals[0]) && (1..=31).contains(&vals[1]))
        {
            return true;
        }
    }
    false
}

/// Whether the only formatting in `s` is that of decimal numbers (`0.123456`, `37.77492950`, `0.25 0.50 0.75`), which
/// use the dot as a phone number does. That is two digit groups joined by one dot and nothing else, unless the first
/// starts with the zero of a trunk prefix (`0171.1234567`), or any piece between spaces and dashes that has a single
/// digit before its only dot.
fn decimal_shaped(s: &[u8]) -> bool {
    // The digits before the dot, when `p` is two digit groups joined by one dot.
    fn integer_part(p: &[u8]) -> Option<&[u8]> {
        let dot = p.iter().position(|&c| c == b'.')?;
        let (int, frac) = (&p[..dot], &p[dot + 1..]);
        let digits = |g: &[u8]| !g.is_empty() && g.iter().all(u8::is_ascii_digit);
        (digits(int) && digits(frac)).then_some(int)
    }
    integer_part(s).is_some_and(|int| int[0] != b'0')
        || s.split(|&c| c == b' ' || c == b'-')
            .any(|p| integer_part(p).is_some_and(|int| int.len() == 1))
}

struct Phone {
    regions: Vec<&'static Rule>,
}

/// Open the module. It takes no parameters (the regions are the scope's `default_region`), and refuses
/// `default_region` entries it has no rule for.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    match cx.params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) if m.is_empty() => {}
        _ => {
            return Err(format!(
                "{}: this guardrail takes no params (set `default_region` for national formats)",
                cx.guardrail
            ))
        }
    }
    let mut regions = Vec::new();
    for s in &cx.scope.default_region {
        let up = s.trim().to_ascii_uppercase();
        match RULES.iter().find(|r| r.region == up) {
            Some(r) => {
                if !regions.iter().any(|x: &&'static Rule| x.region == r.region) {
                    regions.push(r);
                }
            }
            None => {
                let known: Vec<&str> = RULES.iter().map(|r| r.region).collect();
                return Err(format!(
                    "{}: unsupported default_region {s:?}; supported: {}",
                    cx.guardrail,
                    known.join(", ")
                ));
            }
        }
    }
    Ok(Box::new(Phone { regions }))
}

fn is_sep(c: u8) -> bool {
    c == b' ' || c == b'-' || c == b'.'
}

impl Phone {
    fn start_ok(t: &[u8], i: usize, last_end: usize) -> bool {
        if i == 0 {
            return true;
        }
        let p = t[i - 1];
        if p.is_ascii_alphanumeric() || matches!(p, b'_' | b'/' | b'\\' | b'@' | b'#' | b'$' | b'+')
        {
            return false;
        }
        // A number wholly in parentheses, `(+44 20 7946 0958)`, starts after the `(`; a `(` attached to a word
        // (`f(4155552671)`) is not an opening bracket around a number.
        if p == b'(' {
            return i < 2 || !(t[i - 2].is_ascii_alphanumeric() || t[i - 2] == b'_');
        }
        // A digit after a digit group and a separator continues that group (`1234 5678`). A `+` or `(` opens a
        // new number: `try_at` never reads a `+` into a number, and one that read a `(` from the group before has
        // already failed there.
        if t[i].is_ascii_digit()
            && is_sep(p)
            && i >= 2
            && t[i - 2].is_ascii_digit()
            && i - 1 != last_end
        {
            return false;
        }
        true
    }

    /// Try a number starting at `i`: the longest valid prefix wins.
    fn try_at(&self, t: &[u8], i: usize) -> Option<(usize, &'static str, f32)> {
        let n = t.len();
        let plus = t[i] == b'+';
        let mut digits = [0u8; 16];
        let mut nd = 0usize;
        let mut ends = [(0usize, 0usize, false); 16];
        let mut ne = 0usize;
        let (mut opens, mut closes) = (0u8, 0u8);
        // Whether the bracket around the country code (`(+44)`) was closed.
        let mut cc_closed = false;
        let mut prev_sep = false;
        let mut j = if plus { i + 1 } else { i };
        let limit = (i + 48).min(n);
        while j < limit {
            let c = t[j];
            if c.is_ascii_digit() {
                if nd == 15 {
                    break;
                }
                digits[nd] = c;
                nd += 1;
                j += 1;
                prev_sep = false;
                ends[ne] = (j, nd, opens == closes);
                ne += 1;
            } else if is_sep(c) {
                if prev_sep || nd == 0 {
                    break;
                }
                prev_sep = true;
                j += 1;
            } else if c == b'(' {
                if plus && nd > 0 && nd <= 3 && j + 2 < n && t[j + 1] == b'0' && t[j + 2] == b')' {
                    j += 3;
                    prev_sep = false;
                    continue;
                }
                if opens >= 1 {
                    break;
                }
                opens += 1;
                prev_sep = true;
                j += 1;
            } else if c == b')' {
                if closes >= opens {
                    // `(+44) 20 ...`: a bracket opened before the `+` closes right after the country code.
                    if plus && !cc_closed && i > 0 && t[i - 1] == b'(' && (1..=3).contains(&nd) {
                        cc_closed = true;
                        prev_sep = false;
                        j += 1;
                        continue;
                    }
                    break;
                }
                closes += 1;
                prev_sep = false;
                j += 1;
            } else {
                break;
            }
        }
        for &(e, nde, balanced) in ends[..ne].iter().rev() {
            if !balanced {
                continue;
            }
            let nx = if e < n { t[e] } else { 0 };
            if nx.is_ascii_alphanumeric() || nx == b'_' {
                continue;
            }
            // A short digit group after a national number may be the rest of a longer one (a card's
            // `3782 822463 10005`), unless a separator the number itself does not use sets it apart
            // (`415-555-2671 24/7`). An international number ends where its country's rule says.
            if !plus
                && is_sep(nx)
                && t[i..e].contains(&nx)
                && e + 1 < n
                && t[e + 1].is_ascii_digit()
            {
                let run = t[e + 1..]
                    .iter()
                    .take(8)
                    .take_while(|c| c.is_ascii_digit())
                    .count();
                if run < 7 {
                    continue;
                }
            }
            let d = &digits[..nde];
            if plus {
                if e164_ok(d) {
                    return Some((e, "e164", 0.9));
                }
                continue;
            }
            if self.regions.is_empty() || shape_rejected(&t[i..e]) {
                continue;
            }
            if self.regions.iter().any(|r| region_ok(r, d)) {
                let formatted = e - i > nde && !decimal_shaped(&t[i..e]);
                if formatted || has_context(t, i, e) {
                    return Some((e, "national", 0.85));
                }
            }
        }
        None
    }
}

impl ModuleInstance for Phone {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let n = text.len();
        let mut i = 0usize;
        let mut last_end = usize::MAX;
        while i < n {
            let b = text[i];
            let next_digit = i + 1 < n && text[i + 1].is_ascii_digit();
            let starts = b.is_ascii_digit() || ((b == b'+' || b == b'(') && next_digit);
            if !starts || !Self::start_ok(text, i, last_end) {
                i += 1;
                continue;
            }
            match self.try_at(text, i) {
                Some((end, variant, confidence)) => {
                    out.push(ModFinding {
                        variant: variant.to_owned(),
                        start: i,
                        end,
                        confidence,
                        decoded: false,
                    });
                    last_end = end;
                    i = end;
                }
                None => i += 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::{Direction, SpanKind};

    fn run(regions: &[&str], text: &str) -> Vec<(String, String)> {
        let scope = Scope::resolve(
            &ScopeSettings {
                default_region: Some(regions.iter().map(|s| s.to_string()).collect()),
                ..ScopeSettings::default()
            },
            None,
        );
        let null = serde_json::Value::Null;
        let m = open(&OpenCx {
            guardrail: "pii.phone",
            params: &null,
            scope: &scope,
        })
        .expect("open");
        let cx = ScanCx {
            kind: SpanKind::User,
            direction: Direction::Send,
            path: "/",
            history: false,
            meta: false,
            decoded: text.as_bytes(),
            continued: false,
            open: false,
        };
        let mut out = Vec::new();
        m.scan(text.as_bytes(), &cx, &mut out);
        out.into_iter()
            .filter(|f| f.confidence >= 0.8)
            .map(|f| (f.variant, text[f.start..f.end].to_owned()))
            .collect()
    }

    fn one(v: &str, m: &str) -> Vec<(String, String)> {
        vec![(v.to_owned(), m.to_owned())]
    }

    #[test]
    fn national_us_and_gb() {
        let r = ["US", "GB"];
        assert_eq!(
            run(&r, "call (415) 555-2671 now"),
            one("national", "(415) 555-2671")
        );
        assert_eq!(
            run(&r, "ring 415-555-2671."),
            one("national", "415-555-2671")
        );
        assert_eq!(
            run(&r, "tel 020 7946 0958 ok"),
            one("national", "020 7946 0958")
        );
        assert_eq!(
            run(&r, "mobile 07911 123456"),
            one("national", "07911 123456")
        );
        // Bare digits need a context word.
        assert_eq!(run(&r, "phone 4155552671"), one("national", "4155552671"));
        assert!(run(&r, "order 4155552671").is_empty());
        // NANP: area code and exchange cannot start with 0 or 1.
        assert!(run(&["US"], "call 015-555-2671").is_empty());
        assert!(run(&r, "call 415-155-2671").is_empty());
        // Dates and card numbers are not phones.
        assert!(run(&r, "on 2024-01-15 we").is_empty());
        assert!(run(&r, "card 4111 1111 1111 1111").is_empty());
    }

    #[test]
    fn national_needs_its_region() {
        assert!(run(&["GB"], "call (415) 555-2671").is_empty());
        assert!(run(&[], "call (415) 555-2671").is_empty());
        assert_eq!(
            run(&["DE"], "Tel 030 123456 ok"),
            one("national", "030 123456")
        );
        assert_eq!(
            run(&["FR"], "au 01 23 45 67 89 merci"),
            one("national", "01 23 45 67 89")
        );
    }

    #[test]
    fn e164_always() {
        assert_eq!(
            run(&[], "me +1 (415) 555-2671 ok"),
            one("e164", "+1 (415) 555-2671")
        );
        assert_eq!(
            run(&[], "+44 (0)20 7946 0958"),
            one("e164", "+44 (0)20 7946 0958")
        );
        assert!(run(&[], "+999 123 456 789").is_empty());
        assert!(run(&[], "+1 415 055 2671").is_empty());
    }

    #[test]
    fn context_word_must_start_a_word() {
        let r = ["US"];
        for text in [
            "hotel 4155552671",
            "string 4155552671",
            "during 4155552671",
            "excellent 4155552671",
            "recall 4155552671",
        ] {
            assert!(run(&r, text).is_empty(), "{text}");
        }
        assert_eq!(run(&r, "Tel: 4155552671"), one("national", "4155552671"));
        assert_eq!(
            run(&r, "telephone 4155552671"),
            one("national", "4155552671")
        );
    }

    #[test]
    fn south_sudan_calling_code() {
        assert_eq!(
            run(&[], "call +211 912 345 678 now"),
            one("e164", "+211 912 345 678")
        );
    }

    #[test]
    fn dates_and_dotted_quads_rejected_with_a_region() {
        // These fit the region rule, so only the shape check keeps them out.
        assert!(run(&["US"], "host 255.255.255.1 up").is_empty());
        assert!(run(&["DE"], "am 01.02.2024 um").is_empty());
    }

    #[test]
    fn r2_indian_fixed_lines_starting_with_1() {
        // Delhi (STD 11) and Gurgaon (STD 124) landlines.
        assert_eq!(
            run(&[], "call +91 11 2345 6789 now"),
            one("e164", "+91 11 2345 6789")
        );
        assert_eq!(
            run(&[], "office +91 124 456 7890"),
            one("e164", "+91 124 456 7890")
        );
        assert_eq!(
            run(&["IN"], "tel 011 2345 6789 ok"),
            one("national", "011 2345 6789")
        );
        // Without the trunk prefix a national number must still be a mobile.
        assert!(run(&["IN"], "tel 1123456789 ok").is_empty());
    }

    #[test]
    fn r2_number_wholly_in_parentheses() {
        assert_eq!(
            run(&[], "Contact our office (+44 20 7946 0958) today"),
            one("e164", "+44 20 7946 0958")
        );
        assert_eq!(
            run(&["GB"], "Phone (020 7946 0958) today"),
            one("national", "020 7946 0958")
        );
        // A bracket attached to a word is a call or an index, not a bracket around a number.
        assert!(run(&[], "f(+442079460958)").is_empty());
    }

    #[test]
    fn r3_number_after_a_short_digit_group() {
        assert_eq!(
            run(&[], "Order 12 +14155552671"),
            one("e164", "+14155552671")
        );
        assert_eq!(
            run(&[], "Tel 07 +44 20 7946 0958"),
            one("e164", "+44 20 7946 0958")
        );
        assert_eq!(
            run(&["US"], "Apt 4 (415) 555-2671"),
            one("national", "(415) 555-2671")
        );
        // A digit group after another is still not a number of its own.
        assert!(run(&["US"], "id 1234 4155552671").is_empty());
    }

    #[test]
    fn bare_national_number_without_context_emits_no_finding_at_any_threshold() {
        let scope = Scope::resolve(
            &ScopeSettings {
                default_region: Some(vec!["US".to_owned()]),
                ..ScopeSettings::default()
            },
            None,
        );
        let null = serde_json::Value::Null;
        let m = open(&OpenCx {
            guardrail: "pii.phone",
            params: &null,
            scope: &scope,
        })
        .expect("open");
        let text = b"order 4155552671";
        let cx = ScanCx {
            kind: SpanKind::User,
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
        assert!(
            out.is_empty(),
            "context-free bare national number must not emit a low-confidence finding: {out:?}"
        );
    }

    #[test]
    fn bad_region_refused() {
        let scope = Scope::resolve(
            &ScopeSettings {
                default_region: Some(vec!["ZZ".to_owned()]),
                ..ScopeSettings::default()
            },
            None,
        );
        let null = serde_json::Value::Null;
        assert!(open(&OpenCx {
            guardrail: "pii.phone",
            params: &null,
            scope: &scope,
        })
        .is_err());
    }

    #[test]
    fn country_code_in_parentheses() {
        assert_eq!(
            run(&[], "call (+44) 20 7946 0958 now"),
            one("e164", "+44) 20 7946 0958")
        );
        assert_eq!(
            run(&[], "call (+1) (415) 555-2671 now"),
            one("e164", "+1) (415) 555-2671")
        );
        // Only one bracket around the country code is closed.
        assert!(run(&[], "call (+44)) 20 7946 0958 now").is_empty());
        assert!(run(&[], "f(+44) 20 7946 0958").is_empty());
    }

    #[test]
    fn short_digit_group_after_a_number_does_not_hide_it() {
        assert_eq!(
            run(&[], "+44 20 7946 0958 24 hours"),
            one("e164", "+44 20 7946 0958")
        );
        assert_eq!(run(&[], "+14155552671 2"), one("e164", "+14155552671"));
        assert_eq!(
            run(&["US"], "call 415-555-2671 24/7"),
            one("national", "415-555-2671")
        );
        let mut both = one("national", "415-555-2671");
        both.extend(one("national", "415-555-2672"));
        assert_eq!(run(&["US"], "415-555-2671 415-555-2672"), both);
        // The same separator before the next group: the groups may be one longer number.
        assert!(run(&["US"], "card 3782 822463 10005").is_empty());
        assert!(run(&["US"], "card 3782-822463-10005").is_empty());
        assert!(run(&["US"], "id 1234 4155552671").is_empty());
    }
}
