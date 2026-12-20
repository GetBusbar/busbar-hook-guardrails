// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.keywords`: operator word lists plus an optional toxicity starter list.
//!
//! Params: `{"lists": {"<list id>": ["word", …]}, "starter": bool}`. With no params the module is a no-op.
//!
//! Matching:
//! * whole word: a match whose first (last) character is a letter, digit or `_` must not touch another such
//!   character on that side. Terms with other edge characters (`s&m`, emoji) only need the other side checked.
//!   Chinese, Japanese and Korean text has no word spaces, so those characters never count as word characters;
//! * case-insensitive: ASCII is folded by the matcher, other scripts by Unicode lowercasing (terms are
//!   normalised as the engine normalises the text: NFKC across combining sequences, invisible characters
//!   dropped, decimal digits folded; both NFKC and NFD forms are kept so direct unit-test scans on
//!   unnormalised text also match);
//! * a term containing spaces matches only with the same single spaces in the text.
//!
//! Variants: `operator` (the operator's lists) and `starter` (the bundled CC-BY list, see
//! `third_party/keywords/README.md`). Overlapping matches within one variant keep the earliest, longest.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use unicode_normalization::char::canonical_combining_class;
use unicode_normalization::UnicodeNormalization;

use super::{ModFinding, ModuleInstance, ModuleOutcome, OpenCx, ScanCx, Sha256Fn};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_keywords";

const MAX_LISTS: usize = 64;
const MAX_WORDS: usize = 20_000;
const MAX_WORD_BYTES: usize = 128;
const MAX_ID_BYTES: usize = 64;
const MAX_FINDINGS: usize = 1024;
const MAX_RAW_HITS: usize = 4096;

/// The bundled starter list (Shutterstock LDNOOBW, English, CC-BY-4.0).
const STARTER: &str = include_str!("../../third_party/keywords/ldnoobw_en.txt");

struct Keywords {
    operator: Option<AhoCorasick>,
    starter: Option<AhoCorasick>,
}

/// Normalise a term as the engine normalises the text (NFKC, invisible characters dropped, decimal digits
/// folded), lowercase, whitespace runs collapsed to one space, trimmed. Keep both composed (NFKC) and
/// decomposed (NFD) forms so direct unit-test scans on unnormalised text also match.
fn norm_term(s: &str) -> [String; 2] {
    let n = norm_form(s);
    let decomposed: String = n.nfd().collect();
    [n, decomposed]
}

fn norm_form(s: &str) -> String {
    let n = crate::modules::scan_form(s);
    // Per character, as the text is lowered in `lower_with_map` (`str::to_lowercase` would give a word-final
    // capital sigma a different form).
    let lower: String = n.chars().flat_map(fold).collect();
    lower.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn build(g: &str, what: &str, mut pats: Vec<String>) -> Result<Option<AhoCorasick>, String> {
    pats.sort();
    pats.dedup();
    if pats.is_empty() {
        return Ok(None);
    }
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .build(&pats)
        .map(Some)
        .map_err(|e| format!("{g}: cannot build {what} matcher: {e}"))
}

/// Open the module from `params`: `{"lists": {"<id>": ["word", …]}, "starter": bool}`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    let mut operator_pats: Vec<String> = Vec::new();
    let mut total_words = 0usize;
    let mut want_starter = false;
    if !cx.params.is_null() {
        let obj = cx
            .params
            .as_object()
            .ok_or_else(|| format!("{g}: params must be an object"))?;
        for (k, v) in obj {
            match k.as_str() {
                "starter" => {
                    want_starter = v
                        .as_bool()
                        .ok_or_else(|| format!("{g}: params.starter must be true or false"))?;
                }
                "lists" => {
                    let lists = v.as_object().ok_or_else(|| {
                        format!("{g}: params.lists must be an object of list id to array of words")
                    })?;
                    if lists.len() > MAX_LISTS {
                        return Err(format!(
                            "{g}: params.lists has {} lists, at most {MAX_LISTS}",
                            lists.len()
                        ));
                    }
                    for (id, words) in lists {
                        if id.is_empty() || id.len() > MAX_ID_BYTES {
                            return Err(format!(
                                "{g}: params.lists id {id:?} must be 1..={MAX_ID_BYTES} bytes"
                            ));
                        }
                        let words = words.as_array().ok_or_else(|| {
                            format!("{g}: params.lists.{id} must be an array of strings")
                        })?;
                        for (i, w) in words.iter().enumerate() {
                            let s = w.as_str().ok_or_else(|| {
                                format!("{g}: params.lists.{id}[{i}] must be a string")
                            })?;
                            if s.len() > MAX_WORD_BYTES {
                                return Err(format!(
                                    "{g}: params.lists.{id}[{i}] is {} bytes, at most {MAX_WORD_BYTES}",
                                    s.len()
                                ));
                            }
                            let t = norm_term(s);
                            if t[0].is_empty() {
                                return Err(format!("{g}: params.lists.{id}[{i}] is empty"));
                            }
                            operator_pats.extend(t);
                            total_words += 1;
                            if total_words > MAX_WORDS {
                                return Err(format!(
                                    "{g}: params.lists has more than {MAX_WORDS} words in total"
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "{g}: unknown param {other:?} (expected \"lists\" and \"starter\")"
                    ));
                }
            }
        }
    }
    let operator = build(g, "operator", operator_pats)?;
    let starter = if want_starter {
        let pats: Vec<String> = STARTER
            .lines()
            .flat_map(norm_term)
            .filter(|t| !t.is_empty())
            .collect();
        build(g, "starter", pats)?
    } else {
        None
    };
    Ok(Box::new(Keywords { operator, starter }))
}

/// A Chinese, Japanese or Korean letter or ideograph: Hangul Jamo, the ideographic iteration and number marks,
/// kana, Bopomofo, the CJK ideograph blocks (supplementary planes included), Hangul syllables and kana
/// supplements.
fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x1100..=0x11FF
            | 0x3005..=0x3007
            | 0x3021..=0x3029
            | 0x3031..=0x3035
            | 0x3038..=0x303C
            | 0x3040..=0x30FF
            | 0x3100..=0x312F
            | 0x3130..=0x318F
            | 0x31A0..=0x31BF
            | 0x31F0..=0x31FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA960..=0xA97F
            | 0xAC00..=0xD7FF
            | 0xF900..=0xFAFF
            | 0x1AFF0..=0x1B16F
            | 0x20000..=0x323AF
    )
}

/// A word character: a letter, digit or `_` (not CJK), or a combining mark (part of the letter before it, so a
/// decomposed accent does not end a word).
fn is_word(c: Option<char>) -> bool {
    match c {
        Some(c) => {
            ((c.is_alphanumeric() || c == '_') && !is_cjk(c)) || canonical_combining_class(c) != 0
        }
        None => false,
    }
}

/// The character ending just before byte `end`.
fn char_before(text: &[u8], end: usize) -> Option<char> {
    let mut i = end;
    while i > 0 && end - i < 4 {
        i -= 1;
        if text[i] & 0xC0 != 0x80 {
            break;
        }
    }
    std::str::from_utf8(&text[i..end]).ok()?.chars().next()
}

/// The character starting at byte `start`.
fn char_at(text: &[u8], start: usize) -> Option<char> {
    let sl = &text[start.min(text.len())..(start + 4).min(text.len())];
    let valid = match std::str::from_utf8(sl) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&sl[..e.valid_up_to()]).ok()?,
    };
    valid.chars().next()
}

/// Lowercase one character for matching. Per character (no context), with the final sigma folded to `σ`, so a
/// term and the text agree whatever their case and word position.
fn fold(c: char) -> impl Iterator<Item = char> {
    c.to_lowercase()
        .map(|l| if l == '\u{3C2}' { '\u{3C3}' } else { l })
}

/// Lowercase `text` (not all ASCII) into `out` without allocating an offset map up front.
/// Invalid bytes pass through unchanged so valid text around a cut boundary is still folded.
fn lower_bytes(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut buf = [0u8; 4];
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            for lc in fold(c) {
                out.extend_from_slice(lc.encode_utf8(&mut buf).as_bytes());
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    out
}

/// Build the per-character `(lowered_start, src_start, src_end)` offset table lazily, only when at least one
/// keyword matched on non-ASCII text. Lookup uses binary search so memory stays proportional to characters
/// rather than 16 bytes per lowered byte on every clean scan.
fn build_char_map(text: &[u8]) -> Vec<(usize, usize, usize)> {
    let mut table = Vec::new();
    let mut buf = [0u8; 4];
    let mut low = 0usize;
    let mut src = 0usize;
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            let src_end = src + c.len_utf8();
            let low_start = low;
            for lc in fold(c) {
                low += lc.encode_utf8(&mut buf).len();
            }
            table.push((low_start, src, src_end));
            src = src_end;
        }
        for _ in chunk.invalid() {
            table.push((low, src, src + 1));
            low += 1;
            src += 1;
        }
    }
    table
}

fn map_lowered_byte(table: &[(usize, usize, usize)], pos: usize) -> Option<(usize, usize)> {
    let idx = table.partition_point(|&(low_start, _, _)| low_start <= pos);
    idx.checked_sub(1).map(|i| (table[i].1, table[i].2))
}

/// Whole-word matches of `ac` in `text`, as byte ranges of `text`, earliest-longest, non-overlapping,
/// capped at `limit` kept matches (and `MAX_RAW_HITS` raw overlapping candidates). `lowered` is
/// `lower_bytes(text)` when the text is not all ASCII. Returns `(matches, budget_exhausted)`.
fn find_words(
    ac: &AhoCorasick,
    text: &[u8],
    lowered: Option<&[u8]>,
    char_map: &mut Option<Vec<(usize, usize, usize)>>,
    limit: usize,
) -> (Vec<(usize, usize)>, bool) {
    let mut hits: Vec<(usize, usize)> = Vec::new();
    let mut exhausted = false;
    let mut check = |s: usize, e: usize| -> bool {
        if s >= e || e > text.len() {
            return true;
        }
        let first = char_at(text, s);
        let last = char_before(text, e);
        if is_word(first) && is_word(char_before(text, s)) {
            return true;
        }
        if is_word(last) && is_word(char_at(text, e)) {
            return true;
        }
        if hits.len() >= MAX_RAW_HITS {
            return false;
        }
        hits.push((s, e));
        true
    };
    match lowered {
        Some(low) => {
            for m in ac.find_overlapping_iter(low) {
                if m.start() < m.end() && m.end() <= low.len() {
                    let table = char_map.get_or_insert_with(|| build_char_map(text));
                    if let (Some((s, _)), Some((_, e))) = (
                        map_lowered_byte(table, m.start()),
                        map_lowered_byte(table, m.end() - 1),
                    ) {
                        if !check(s, e) {
                            exhausted = true;
                            break;
                        }
                    }
                }
            }
        }
        None => {
            for m in ac.find_overlapping_iter(text) {
                if !check(m.start(), m.end()) {
                    exhausted = true;
                    break;
                }
            }
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    hits.dedup();
    let mut kept: Vec<(usize, usize)> = Vec::with_capacity(hits.len().min(limit));
    let mut last_end = 0usize;
    for (s, e) in hits {
        if kept.is_empty() || s >= last_end {
            if kept.len() >= limit {
                exhausted = true;
                break;
            }
            kept.push((s, e));
            last_end = e;
        }
    }
    (kept, exhausted)
}

impl Keywords {
    fn scan_checked(&self, text: &[u8], out: &mut Vec<ModFinding>) -> ModuleOutcome {
        if self.operator.is_none() && self.starter.is_none() {
            return ModuleOutcome::Complete;
        }
        // Lowered once, shared by both matchers; char map is built lazily only on match.
        let lowered = (!text.is_ascii()).then(|| lower_bytes(text));
        let mut char_map = None;
        let mut remaining = MAX_FINDINGS;
        let mut exhausted = false;
        for (variant, ac) in [("operator", &self.operator), ("starter", &self.starter)] {
            let Some(ac) = ac else { continue };
            if remaining == 0 {
                // Only exhaust if the second matcher also matches at least once.
                let (more, more_exhausted) =
                    find_words(ac, text, lowered.as_deref(), &mut char_map, 1);
                if more_exhausted || !more.is_empty() {
                    exhausted = true;
                }
                break;
            }
            let (words, capped) =
                find_words(ac, text, lowered.as_deref(), &mut char_map, remaining);
            remaining = remaining.saturating_sub(words.len());
            exhausted |= capped;
            for (start, end) in words {
                out.push(ModFinding {
                    variant: variant.to_owned(),
                    start,
                    end,
                    confidence: 1.0,
                    decoded: false,
                });
            }
        }
        if exhausted {
            ModuleOutcome::BudgetExhausted
        } else {
            ModuleOutcome::Complete
        }
    }
}

impl ModuleInstance for Keywords {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::{Direction, SpanKind};

    fn found(terms: &[&str], text: &[u8]) -> Vec<(usize, usize)> {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let params = serde_json::json!({ "lists": { "l": terms } });
        let m = open(&OpenCx {
            guardrail: "content.keywords",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let cx = ScanCx {
            kind: SpanKind::User,
            direction: Direction::Send,
            path: "/",
            history: false,
            meta: false,
            decoded: text,
            continued: false,
        };
        let mut out = Vec::new();
        m.scan(text, &cx, &mut out);
        out.into_iter().map(|f| (f.start, f.end)).collect()
    }

    #[test]
    fn greek_final_sigma_matches_in_any_case() {
        let text = "ΟΔΟΣ οδος Οδος";
        let want: Vec<(usize, usize)> = text
            .split(' ')
            .scan(0usize, |at, w| {
                let s = *at;
                *at += w.len() + 1;
                Some((s, s + w.len()))
            })
            .collect();
        assert_eq!(found(&["ΟΔΟΣ"], text.as_bytes()), want);
        assert_eq!(found(&["οδος"], text.as_bytes()), want);
    }

    #[test]
    fn r2_composed_term_matches_decomposed_text() {
        // The engine normalises combining sequences with NFKC, and keeping both NFKC and NFD forms
        // ensures composed and decomposed terms also match unnormalised text in direct module scans.
        assert_eq!(
            found(&["café"], "un cafe\u{301} noir".as_bytes()),
            vec![(3, 9)]
        );
        assert_eq!(
            found(&["cafe\u{301}"], "un café noir".as_bytes()),
            vec![(3, 8)]
        );
        // A decomposed accent is part of its word.
        assert!(found(&["cafe"], "un cafe\u{301} noir".as_bytes()).is_empty());
        assert!(found(&["café"], "les cafe\u{301}s".as_bytes()).is_empty());
    }

    #[test]
    fn r2_terms_normalised_as_the_engine_normalises_the_text() {
        // The engine drops the ZWNJ from the text and folds non-ASCII decimal digits.
        let text = crate::modules::scan_form("x تو\u{200C}کن y");
        assert_eq!(found(&["تو\u{200C}کن"], text.as_bytes()), vec![(2, 10)]);
        assert_eq!(found(&["agent\u{667}"], b"x agent7 y"), vec![(2, 8)]);
    }

    #[test]
    fn r3_supplementary_ideographs_and_iteration_marks_are_cjk() {
        // U+20BB7 (Extension B, 4 bytes), U+3005 (iteration mark, 3 bytes), U+3105 (Bopomofo, 3 bytes).
        assert_eq!(
            found(&["Globex"], "\u{20BB7}Globex".as_bytes()),
            vec![(4, 10)]
        );
        assert_eq!(
            found(&["Globex"], "Globex\u{3005}".as_bytes()),
            vec![(0, 6)]
        );
        assert_eq!(
            found(&["Globex"], "\u{3105}Globex".as_bytes()),
            vec![(3, 9)]
        );
        // Latin letters still end a word.
        assert!(found(&["Globex"], "xGlobex".as_bytes()).is_empty());
    }

    #[test]
    fn non_ascii_term_found_beside_an_invalid_byte() {
        // A window cut mid-character leaves invalid bytes; the valid text is still lowered.
        let mut text = "our ZÜRICH office ".as_bytes().to_vec();
        text.push(0xC3);
        assert_eq!(found(&["Zürich"], &text), vec![(4, 11)]);
    }

    #[test]
    fn findings_cap_returns_budget_exhausted() {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let params = serde_json::json!({ "lists": { "l": ["damn"] } });
        let m = open(&OpenCx {
            guardrail: "content.keywords",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let text = "damn ".repeat(MAX_FINDINGS + 50);
        let cx = ScanCx {
            kind: SpanKind::User,
            direction: Direction::Send,
            path: "/",
            history: false,
            meta: false,
            decoded: text.as_bytes(),
            continued: false,
        };
        let mut out = Vec::new();
        assert_eq!(
            m.scan_with_host_checked(text.as_bytes(), &cx, None, false, &mut out),
            ModuleOutcome::BudgetExhausted
        );
        assert_eq!(out.len(), MAX_FINDINGS);
    }
}
