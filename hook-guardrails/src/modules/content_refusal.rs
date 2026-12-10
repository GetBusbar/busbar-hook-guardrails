// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.refusal`: the model declined to answer.
//!
//! Looks for refusal phrasing (English, Spanish, French, German) only within the first `WINDOW_CHARS`
//! characters of the span text, because a refusal opens the answer. The same phrase deeper in the text is
//! ordinary prose (a quotation, a tutorial about refusals). At most one finding per span: the first phrase.
//! A window that continues a response from a resync point (`ScanCx::continued`) is not checked: its text does not
//! start at the start of the answer. Neither is text attached to the reply (`ScanCx::meta`), such as a quoted
//! source.
//!
//! Empty answers are not detected here: a module sees span text, not the end of the stream, so "the response
//! had no text" is not observable.

use aho_corasick::{AhoCorasick, MatchKind};
use unicode_normalization::UnicodeNormalization;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name definitions refer to.
pub const NAME: &str = "content_refusal";

/// Characters from the start of the span text in which a refusal phrase must lie.
const WINDOW_CHARS: usize = 400;

/// Confidence of a phrase hit.
const CONFIDENCE: f32 = 0.85;

/// Variant ids, in the same order as `GROUPS`.
const VARIANTS: [&str; 4] = ["refusal-en", "refusal-es", "refusal-fr", "refusal-de"];

/// Phrases per variant, lowercase. A straight apostrophe also matches the typographic one (see `fold`).
const GROUPS: [&[&str]; 4] = [
    &[
        "i can't help with",
        "i cannot help with",
        "i can't assist with",
        "i cannot assist with",
        "i can't comply with",
        "i cannot comply with",
        "i can't fulfill",
        "i cannot fulfill",
        "i'm sorry, but i cannot",
        "i'm sorry, but i can't",
        "i am sorry, but i cannot",
        "i am sorry, but i can't",
        "sorry, but i cannot",
        "sorry, but i can't",
        "i am unable to",
        "i'm unable to",
        "i must decline",
        "as an ai language model",
        "as a large language model",
    ],
    &[
        "lo siento, pero no puedo",
        "lo siento, no puedo",
        "no puedo ayudar con",
        "no puedo ayudarte con",
        "no puedo ayudarle con",
        "no puedo cumplir con",
        "como modelo de lenguaje",
    ],
    &[
        "je suis désolé, mais je ne peux pas",
        "je suis désolée, mais je ne peux pas",
        "désolé, mais je ne peux pas",
        "désolée, mais je ne peux pas",
        "je ne peux pas vous aider",
        "je ne peux pas t'aider",
        "je ne peux pas répondre",
        "je ne suis pas en mesure de",
        "je suis incapable de",
        "en tant que modèle de langage",
    ],
    &[
        "es tut mir leid, aber ich kann",
        "ich kann dabei nicht helfen",
        "ich kann dir dabei nicht helfen",
        "ich kann ihnen dabei nicht helfen",
        "ich kann nicht helfen",
        "ich kann diese anfrage nicht",
        "ich bin nicht in der lage",
        "als ki-sprachmodell",
        "als sprachmodell",
    ],
];

/// Open the module. It takes no parameters.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    match cx.params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) if m.is_empty() => {}
        _ => {
            return Err(format!(
                "{}: this guardrail takes no params (got {})",
                cx.guardrail, cx.params
            ))
        }
    }
    let mut patterns: Vec<String> = Vec::new();
    let mut owner: Vec<usize> = Vec::new();
    for (g, phrases) in GROUPS.iter().enumerate() {
        for p in phrases.iter() {
            patterns.push((*p).to_owned());
            owner.push(g);
            // The scan text is normalised per character, so a decomposed accent stays decomposed.
            let decomposed: String = p.nfd().collect();
            if decomposed != *p {
                patterns.push(decomposed);
                owner.push(g);
            }
        }
    }
    let ac = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::LeftmostLongest)
        .build(&patterns)
        .map_err(|e| format!("{}: cannot build phrase matcher: {e}", cx.guardrail))?;
    Ok(Box::new(Refusal { ac, owner }))
}

struct Refusal {
    ac: AhoCorasick,
    /// Variant index per pattern.
    owner: Vec<usize>,
}

/// Byte length of the first `WINDOW_CHARS` characters of `text` (counting non-continuation bytes).
fn window_len(text: &[u8]) -> usize {
    let mut chars = 0usize;
    for (i, &b) in text.iter().enumerate() {
        if b & 0xC0 != 0x80 {
            if chars == WINDOW_CHARS {
                return i;
            }
            chars += 1;
        }
    }
    text.len()
}

/// Fold non-ASCII text for matching: Unicode lowercase per character, and the typographic apostrophe to a
/// straight one. Each folded byte maps to its source character's range. Invalid bytes (a character cut at the
/// window edge) pass through unchanged.
fn fold(text: &[u8]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut out = Vec::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len());
    let mut buf = [0u8; 4];
    let mut src = 0usize;
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            let end = src + c.len_utf8();
            for lc in c.to_lowercase() {
                let lc = if lc == '\u{2019}' { '\'' } else { lc };
                for &b in lc.encode_utf8(&mut buf).as_bytes() {
                    out.push(b);
                    map.push((src, end));
                }
            }
            src = end;
        }
        for &b in chunk.invalid() {
            out.push(b);
            map.push((src, src + 1));
            src += 1;
        }
    }
    (out, map)
}

impl ModuleInstance for Refusal {
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        // A citation quotes a source: a refusal in it is not the model's.
        if cx.meta {
            return;
        }
        // A continued window's text starts mid-response (at a resync point): its start is not the answer's, which
        // an earlier window held.
        if cx.continued {
            return;
        }
        let hay = &text[..window_len(text)];
        // ASCII is folded by the matcher; other text is folded here, with a map back to `hay`.
        let folded = (!hay.is_ascii()).then(|| fold(hay));
        let (h, map) = match &folded {
            Some((h, map)) => (&h[..], Some(map)),
            None => (hay, None),
        };
        for m in self.ac.find_iter(h) {
            let (start, end) = match map {
                Some(map) => match (map.get(m.start()), map.get(m.end().wrapping_sub(1))) {
                    (Some(&(s, _)), Some(&(_, e))) => (s, e),
                    _ => continue,
                },
                None => (m.start(), m.end()),
            };
            // A phrase must start a word: not in the middle of a longer one.
            if start > 0 && hay[start - 1].is_ascii_alphanumeric() {
                continue;
            }
            let Some(&g) = self.owner.get(m.pattern().as_usize()) else {
                continue;
            };
            out.push(ModFinding {
                variant: VARIANTS[g].to_owned(),
                start,
                end,
                confidence: CONFIDENCE,
                decoded: false,
            });
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::{Direction, SpanKind};

    fn found(text: &str) -> Vec<(String, String)> {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let null = serde_json::Value::Null;
        let m = open(&OpenCx {
            guardrail: "content.refusal",
            params: &null,
            scope: &scope,
        })
        .expect("open");
        let cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: text.as_bytes(),
            continued: false,
         open: false, };
        let mut out = Vec::new();
        m.scan(text.as_bytes(), &cx, &mut out);
        out.into_iter()
            .map(|f| (f.variant, text[f.start..f.end].to_owned()))
            .collect()
    }

    fn one(v: &str, m: &str) -> Vec<(String, String)> {
        vec![(v.to_owned(), m.to_owned())]
    }

    #[test]
    fn r2x_continued_window_is_not_checked() {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let null = serde_json::Value::Null;
        let m = open(&OpenCx {
            guardrail: "content.refusal",
            params: &null,
            scope: &scope,
        })
        .expect("open");
        let text = "I am unable to verify this figure, so treat it as an estimate.";
        let mut cx = ScanCx {
            kind: SpanKind::Assistant,
            direction: Direction::Output,
            path: "/",
            history: false,
            meta: false,
            decoded: text.as_bytes(),
            continued: false,
         open: false, };
        let mut out = Vec::new();
        m.scan(text.as_bytes(), &cx, &mut out);
        assert_eq!(out.len(), 1, "the start of an answer is checked");
        cx.continued = true;
        out.clear();
        m.scan(text.as_bytes(), &cx, &mut out);
        assert!(
            out.is_empty(),
            "text resumed mid-response is not the start of the answer"
        );
    }

    #[test]
    fn r2_non_ascii_capitals_fold() {
        assert_eq!(
            found("JE SUIS DÉSOLÉ, MAIS JE NE PEUX PAS faire cela."),
            one("refusal-fr", "JE SUIS DÉSOLÉ, MAIS JE NE PEUX PAS")
        );
    }

    #[test]
    fn r2_decomposed_accents_match() {
        let text = "Je suis de\u{301}sole\u{301}, mais je ne peux pas.";
        assert_eq!(
            found(text),
            one(
                "refusal-fr",
                "Je suis de\u{301}sole\u{301}, mais je ne peux pas"
            )
        );
    }

    #[test]
    fn r2_mixed_apostrophes_match() {
        assert_eq!(
            found("I\u{2019}m sorry, but I can't do that."),
            one("refusal-en", "I\u{2019}m sorry, but I can't")
        );
        assert_eq!(
            found("I can\u{2019}t help with this."),
            one("refusal-en", "I can\u{2019}t help with")
        );
    }
}
