// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.refusal`: the model declined to answer.
//!
//! Looks for refusal phrasing (English, Spanish, French, German) only within the first `WINDOW_CHARS`
//! characters of the span text, because a refusal opens the answer. The same phrase deeper in the text is
//! ordinary prose (a quotation, a tutorial about refusals). At most one finding per span: the first phrase.
//!
//! Empty answers are not detected here: a module sees span text, not the end of the stream, so "the response
//! had no text" is not observable.

use aho_corasick::{AhoCorasick, MatchKind};

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name definitions refer to.
pub const NAME: &str = "content_refusal";

/// Characters from the start of the span text in which a refusal phrase must lie.
const WINDOW_CHARS: usize = 400;

/// Confidence of a phrase hit.
const CONFIDENCE: f32 = 0.85;

/// Variant ids, in the same order as `GROUPS`.
const VARIANTS: [&str; 4] = ["refusal-en", "refusal-es", "refusal-fr", "refusal-de"];

/// Phrases per variant, lowercase. A straight apostrophe also matches the typographic one.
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
            if p.contains('\'') {
                patterns.push(p.replace('\'', "\u{2019}"));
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

impl ModuleInstance for Refusal {
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let hay = &text[..window_len(text)];
        for m in self.ac.find_iter(hay) {
            // A phrase must start a word: not in the middle of a longer one.
            if m.start() > 0 && hay[m.start() - 1].is_ascii_alphanumeric() {
                continue;
            }
            let Some(&g) = self.owner.get(m.pattern().as_usize()) else {
                continue;
            };
            out.push(ModFinding {
                variant: VARIANTS[g].to_owned(),
                start: m.start(),
                end: m.end(),
                confidence: CONFIDENCE,
                decoded: false,
            });
            return;
        }
    }
}
