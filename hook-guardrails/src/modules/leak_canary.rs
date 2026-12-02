// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `leak.canary`: operator canary strings planted in the system prompt, detected in model output.
//!
//! Variations matched (the canary and the text are both reduced the same way before matching):
//! * case: Unicode lowercase folding (the text has already been NFKC-normalised by the engine, and the
//!   canaries are NFKC-normalised here);
//! * whitespace: every whitespace character (ASCII, line breaks, Unicode spaces) is ignored, so a canary split
//!   by spaces, tabs or newlines still matches, and a canary configured with spaces matches without them.
//!
//! Not matched: encodings (base64, hex, ROT13), translations, inserted punctuation or letters.

use aho_corasick::{AhoCorasick, MatchKind};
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

/// Reduce text: lowercase, whitespace dropped. Returns the reduced bytes and, per reduced byte, the original
/// (start, end) byte range of the character it came from.
fn reduce(text: &[u8]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut out = Vec::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len());
    match std::str::from_utf8(text) {
        Ok(s) => {
            let mut buf = [0u8; 4];
            for (i, c) in s.char_indices() {
                if c.is_whitespace() {
                    continue;
                }
                let end = i + c.len_utf8();
                for lc in c.to_lowercase() {
                    for &b in lc.encode_utf8(&mut buf).as_bytes() {
                        out.push(b);
                        map.push((i, end));
                    }
                }
            }
        }
        Err(_) => {
            for (i, &b) in text.iter().enumerate() {
                if b.is_ascii_whitespace() {
                    continue;
                }
                out.push(b.to_ascii_lowercase());
                map.push((i, i + 1));
            }
        }
    }
    (out, map)
}

/// Open the module from `params`: `{"canaries": ["…", …]}`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    if cx.params.is_null() {
        // Not configured yet: report nothing until the operator sets this guardrail's params.
        return Ok(Box::new(super::Inert));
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
        if s.len() < MIN_BYTES || s.len() > MAX_BYTES {
            return Err(format!(
                "{g}: params.canaries[{i}] is {} bytes, must be {MIN_BYTES}..={MAX_BYTES}",
                s.len()
            ));
        }
        let norm: String = s.nfkc().collect();
        let (reduced, _) = reduce(norm.as_bytes());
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
    fn scan(&self, text: &[u8], _cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let (reduced, map) = reduce(text);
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
