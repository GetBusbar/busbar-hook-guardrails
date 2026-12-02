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
//! * case-insensitive: ASCII is folded by the matcher, other scripts by Unicode lowercasing (text and terms
//!   are NFKC-normalised first, the engine already did so for the text);
//! * a term containing spaces matches only with the same single spaces in the text.
//!
//! Variants: `operator` (the operator's lists) and `starter` (the bundled CC-BY list, see
//! `third_party/keywords/README.md`). Overlapping matches within one variant keep the earliest, longest.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use unicode_normalization::UnicodeNormalization;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_keywords";

const MAX_LISTS: usize = 64;
const MAX_WORDS: usize = 20_000;
const MAX_WORD_BYTES: usize = 128;
const MAX_ID_BYTES: usize = 64;

/// The bundled starter list (Shutterstock LDNOOBW, English, CC-BY-4.0).
const STARTER: &str = include_str!("../../third_party/keywords/ldnoobw_en.txt");

struct Keywords {
    operator: Option<AhoCorasick>,
    starter: Option<AhoCorasick>,
}

/// Normalise a term: NFKC, lowercase, whitespace runs collapsed to one space, trimmed.
fn norm_term(s: &str) -> String {
    let n: String = s.nfkc().collect();
    let lower = n.to_lowercase();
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
                            if t.is_empty() {
                                return Err(format!("{g}: params.lists.{id}[{i}] is empty"));
                            }
                            operator_pats.push(t);
                            if operator_pats.len() > MAX_WORDS {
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
            .map(norm_term)
            .filter(|t| !t.is_empty())
            .collect();
        build(g, "starter", pats)?
    } else {
        None
    };
    Ok(Box::new(Keywords { operator, starter }))
}

fn is_cjk(c: char) -> bool {
    matches!(c as u32, 0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF | 0xF900..=0xFAFF)
}

fn is_word(c: Option<char>) -> bool {
    match c {
        Some(c) => (c.is_alphanumeric() || c == '_') && !is_cjk(c),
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

/// Lowercase `text` (valid UTF-8, not all ASCII), mapping each lowered byte to its source character's range.
fn lower_with_map(s: &str) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut out = Vec::with_capacity(s.len());
    let mut map = Vec::with_capacity(s.len());
    let mut buf = [0u8; 4];
    for (i, c) in s.char_indices() {
        let end = i + c.len_utf8();
        for lc in c.to_lowercase() {
            for &b in lc.encode_utf8(&mut buf).as_bytes() {
                out.push(b);
                map.push((i, end));
            }
        }
    }
    (out, map)
}

/// Whole-word matches of `ac` in `text`, as byte ranges of `text`, earliest-longest, non-overlapping.
fn find_words(ac: &AhoCorasick, text: &[u8]) -> Vec<(usize, usize)> {
    let mut hits: Vec<(usize, usize)> = Vec::new();
    let mut check = |s: usize, e: usize| {
        if s >= e || e > text.len() {
            return;
        }
        let first = char_at(text, s);
        let last = char_before(text, e);
        if is_word(first) && is_word(char_before(text, s)) {
            return;
        }
        if is_word(last) && is_word(char_at(text, e)) {
            return;
        }
        hits.push((s, e));
    };
    match std::str::from_utf8(text) {
        Ok(s) if !text.is_ascii() => {
            let (low, map) = lower_with_map(s);
            for m in ac.find_overlapping_iter(&low) {
                if m.start() < m.end() && m.end() <= map.len() {
                    check(map[m.start()].0, map[m.end() - 1].1);
                }
            }
        }
        _ => {
            for m in ac.find_overlapping_iter(text) {
                check(m.start(), m.end());
            }
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    hits.dedup();
    let mut kept: Vec<(usize, usize)> = Vec::with_capacity(hits.len());
    let mut last_end = 0usize;
    for (s, e) in hits {
        if kept.is_empty() || s >= last_end {
            kept.push((s, e));
            last_end = e;
        }
    }
    kept
}

impl ModuleInstance for Keywords {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        for (variant, ac) in [("operator", &self.operator), ("starter", &self.starter)] {
            let Some(ac) = ac else { continue };
            for (start, end) in find_words(ac, text) {
                out.push(ModFinding {
                    variant: variant.to_owned(),
                    start,
                    end,
                    confidence: 1.0,
                    decoded: false,
                });
            }
        }
    }
}
