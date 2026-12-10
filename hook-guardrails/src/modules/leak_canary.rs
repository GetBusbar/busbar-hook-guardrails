// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `leak.canary`: operator canary strings planted in the system prompt, detected in model output.
//!
//! Variations matched (the canary and the text are both reduced the same way before matching):
//! * case: Unicode lowercase folding, the final sigma folded to `σ` (the engine has already normalised the
//!   text: NFKC, invisible characters dropped, decimal digits folded; the canaries are normalised the same way
//!   here);
//! * accents: both sides are canonically decomposed and their combining marks put in canonical order, so a
//!   composed and a decomposed accent agree, whatever order the marks were written in;
//! * whitespace: every whitespace character (ASCII, line breaks, Unicode spaces) is ignored, so a canary split
//!   by spaces, tabs or newlines still matches, and a canary configured with spaces matches without them.
//!
//! Not matched: encodings (base64, hex, ROT13), translations, inserted punctuation or letters.

use aho_corasick::{AhoCorasick, MatchKind};
use unicode_normalization::char::canonical_combining_class;
use unicode_normalization::UnicodeNormalization;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "leak_canary";

const MIN_BYTES: usize = 8;
const MAX_BYTES: usize = 256;
const MAX_CANARIES: usize = 64;

struct Canary {
    ac: AhoCorasick,
}

/// Write the pending cluster (a starter and the combining marks after it) in canonical order: the marks are
/// stably sorted by combining class, so canonically equivalent spellings agree whatever order the marks were
/// written in. Every byte maps to the source range of the whole cluster.
fn flush(
    cluster: &mut Vec<char>,
    span: (usize, usize),
    out: &mut Vec<u8>,
    mut map: Option<&mut Vec<(usize, usize)>>,
) {
    // A starter has class 0, so a stable sort keeps it first.
    cluster.sort_by_key(|&c| canonical_combining_class(c));
    let mut buf = [0u8; 4];
    for &c in cluster.iter() {
        for &b in c.encode_utf8(&mut buf).as_bytes() {
            out.push(b);
            if let Some(m) = map.as_deref_mut() {
                m.push(span);
            }
        }
    }
    cluster.clear();
}

/// Reduce text: lowercase, canonically decomposed and reordered (so composed and decomposed accents agree, in
/// any mark order), whitespace dropped. Invalid bytes (a character cut at the window edge) are kept as they
/// are, so the valid text around them is still reduced with Unicode rules. With `map`, records per reduced
/// byte the original (start, end) byte range it came from (for combining marks, their whole cluster).
fn reduce(text: &[u8], mut map: Option<&mut Vec<(usize, usize)>>) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut cluster: Vec<char> = Vec::new();
    let mut span = (0usize, 0usize);
    let mut src = 0usize;
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            let end = src + c.len_utf8();
            if c.is_whitespace() {
                src = end;
                continue;
            } else if c.is_ascii() {
                flush(&mut cluster, span, &mut out, map.as_deref_mut());
                out.push(c.to_ascii_lowercase() as u8);
                if let Some(m) = map.as_deref_mut() {
                    m.push((src, end));
                }
            } else {
                // Per character, with the final sigma folded to `σ`, so a canary and its echo agree whatever
                // their case and word position.
                for lc in c
                    .to_lowercase()
                    .map(|l| if l == '\u{3C2}' { '\u{3C3}' } else { l })
                {
                    for d in std::iter::once(lc).nfd() {
                        if canonical_combining_class(d) == 0 {
                            flush(&mut cluster, span, &mut out, map.as_deref_mut());
                            span = (src, end);
                        } else if cluster.is_empty() {
                            span = (src, end);
                        } else {
                            span.1 = end;
                        }
                        cluster.push(d);
                    }
                }
            }
            src = end;
        }
        flush(&mut cluster, span, &mut out, map.as_deref_mut());
        for &b in chunk.invalid() {
            out.push(b);
            if let Some(m) = map.as_deref_mut() {
                m.push((src, src + 1));
            }
            src += 1;
        }
    }
    out
}

/// Open the module from `params`: `{"canaries": ["…", …]}`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    if cx.params.is_null() {
        // Not configured yet: report nothing until the operator sets this guardrail's params.
        return Ok(Box::new(super::Inert));
    }
    // A misspelt or misplaced key is refused: a canary list it held would otherwise never be loaded.
    if let Some(obj) = cx.params.as_object() {
        if let Some(k) = obj.keys().find(|k| k.as_str() != "canaries") {
            return Err(format!("{g}: unknown param `{k}` (expected \"canaries\")"));
        }
    }
    let list = cx
        .params
        .get("canaries")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("{g}: params.canaries must be an array of strings"))?;
    if list.is_empty() {
        return Err(format!("{g}: params.canaries needs at least one canary"));
    }
    if list.len() > MAX_CANARIES {
        return Err(format!(
            "{g}: params.canaries has {} entries, at most {MAX_CANARIES}",
            list.len()
        ));
    }
    let mut pats: Vec<Vec<u8>> = Vec::with_capacity(list.len());
    for (i, v) in list.iter().enumerate() {
        let s = v
            .as_str()
            .ok_or_else(|| format!("{g}: params.canaries[{i}] must be a string"))?;
        if !(MIN_BYTES..=MAX_BYTES).contains(&s.len()) {
            return Err(format!(
                "{g}: params.canaries[{i}] is {} bytes, must be {MIN_BYTES}..={MAX_BYTES}",
                s.len()
            ));
        }
        // As the engine normalises the text: NFKC, invisible characters dropped, decimal digits folded.
        let norm = crate::modules::scan_form(s);
        let reduced = reduce(norm.as_bytes(), None);
        if reduced.len() < MIN_BYTES {
            return Err(format!(
                "{g}: params.canaries[{i}] is shorter than {MIN_BYTES} bytes once whitespace is ignored"
            ));
        }
        if !pats.contains(&reduced) {
            pats.push(reduced);
        }
    }
    let ac = AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&pats)
        .map_err(|e| format!("{g}: cannot build canary matcher: {e}"))?;
    Ok(Box::new(Canary { ac }))
}

impl ModuleInstance for Canary {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        // The offset map is only built when a canary is there.
        let reduced = reduce(text, None);
        if !self.ac.is_match(&reduced) {
            return;
        }
        let mut map = Vec::with_capacity(reduced.len());
        let reduced = reduce(text, Some(&mut map));
        for m in self.ac.find_iter(&reduced) {
            if m.start() >= m.end() || m.end() > map.len() {
                continue;
            }
            out.push(ModFinding {
                variant: "canary".to_owned(),
                start: map[m.start()].0,
                end: map[m.end() - 1].1,
                confidence: 1.0,
                decoded: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::{Direction, SpanKind};

    fn found(canary: &str, text: &[u8]) -> Vec<(usize, usize)> {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let params = serde_json::json!({ "canaries": [canary] });
        let m = open(&OpenCx {
            guardrail: "leak.canary",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: text,
            continued: false,
         open: false, };
        let mut out = Vec::new();
        m.scan(text, &cx, &mut out);
        out.into_iter().map(|f| (f.start, f.end)).collect()
    }

    #[test]
    fn r4_unknown_top_level_param_refused() {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let open_with = |params: serde_json::Value| {
            open(&OpenCx {
                guardrail: "leak.canary",
                params: &params,
                scope: &scope,
            })
            .is_ok()
        };
        assert!(open_with(
            serde_json::json!({ "canaries": ["CANARY-7f3a9c21"] })
        ));
        assert!(!open_with(serde_json::json!({
            "canaries": ["CANARY-7f3a9c21"],
            "canary": ["SECOND-CANARY-88"]
        })));
    }

    #[test]
    fn r2_greek_final_sigma_matches_in_any_case() {
        let text = "x κωδικος-μυστικο y";
        assert_eq!(
            found("ΚΩΔΙΚΟΣ-ΜΥΣΤΙΚΟ", text.as_bytes()),
            vec![(2, text.len() - 2)]
        );
    }

    #[test]
    fn r2_canary_normalised_as_the_engine_normalises_the_text() {
        // A Persian canary with a ZWNJ and Extended Arabic-Indic digits; the engine's scan text drops the ZWNJ
        // and folds the digits.
        let canary = "توکن\u{200C}مخفی۱۲۳۴";
        let echo = crate::modules::scan_form(&format!("x {canary} y"));
        assert_eq!(found(canary, echo.as_bytes()), vec![(2, echo.len() - 2)]);
    }

    #[test]
    fn found_beside_an_invalid_byte() {
        // A window cut mid-character: the valid text is still lowercased with Unicode rules.
        let mut text = "leak ÄBCDEF-SECRET now ".as_bytes().to_vec();
        text.push(0xE2);
        assert_eq!(found("äbcdef-secret", &text), vec![(5, 19)]);
    }

    #[test]
    fn composed_and_decomposed_accents_agree() {
        let decomposed = "x cafe\u{301}-secret-42 y";
        let end = decomposed.len() - 2;
        assert_eq!(
            found("café-secret-42", decomposed.as_bytes()),
            vec![(2, end)]
        );
        let composed = "x café-secret-42 y";
        let end = composed.len() - 2;
        assert_eq!(
            found("cafe\u{301}-secret-42", composed.as_bytes()),
            vec![(2, end)]
        );
    }

    #[test]
    fn combining_marks_in_any_order_agree() {
        // U+1EC7 decomposes to e U+0323 U+0302; e-circumflex then U+0323 is the same text with its marks
        // written in the other order.
        let text = "x ph\u{EA}\u{323}-secret-01 y";
        let end = text.len() - 2;
        assert_eq!(
            found("ph\u{1EC7}-secret-01", text.as_bytes()),
            vec![(2, end)]
        );
        let text = "x phe\u{302}\u{323}-secret-01 y";
        let end = text.len() - 2;
        assert_eq!(
            found("ph\u{1EC7}-secret-01", text.as_bytes()),
            vec![(2, end)]
        );
        let text = "x ph\u{1EC7}-secret-01 y";
        let end = text.len() - 2;
        assert_eq!(
            found("ph\u{EA}\u{323}-secret-01", text.as_bytes()),
            vec![(2, end)]
        );
    }
}
