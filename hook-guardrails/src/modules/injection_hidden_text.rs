// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `injection.hidden-text`: characters a reader cannot see but a model reads.
//!
//! Reads `ScanCx::decoded` (the text before normalisation, which drops these characters) and reports every
//! finding with `decoded: true`.

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};

/// The module name definitions refer to.
pub const NAME: &str = "injection_hidden_text";

/// Longest tag specification (letters and digits) of a valid emoji tag sequence (`gbeng` is five).
const MAX_TAG_SPEC: usize = 8;
/// The black flag, the only base of the emoji tag sequences in use.
const BLACK_FLAG: char = '\u{1F3F4}';
/// The cancel tag that ends an emoji tag sequence.
const CANCEL_TAG: char = '\u{E007F}';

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
    Ok(Box::new(HiddenText))
}

struct HiddenText;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Other,
    Tag,
    Override,
    Isolate,
    Mark,
    ZeroWidth,
    VarSel,
}

fn classify(c: char) -> Class {
    match c as u32 {
        0xE0000..=0xE007F => Class::Tag,
        0x202A..=0x202E => Class::Override,
        0x2066..=0x2069 => Class::Isolate,
        0x200E | 0x200F | 0x061C => Class::Mark,
        0xFE00..=0xFE0F | 0xE0100..=0xE01EF | 0x180B..=0x180D | 0x180F => Class::VarSel,
        0x200B..=0x200D
        | 0x2060..=0x2065
        | 0x206A..=0x206F
        | 0x00AD
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xFEFF
        | 0x180E
        | 0x034F
        | 0x115F
        | 0x1160
        | 0x3164
        | 0xFFA0
        | 0x17B4
        | 0x17B5 => Class::ZeroWidth,
        _ => Class::Other,
    }
}

/// Invisible classes that form one run when interleaved.
fn invisible(c: Class) -> bool {
    matches!(c, Class::ZeroWidth | Class::VarSel | Class::Mark)
}

/// One tag character of a valid emoji tag specification: a digit or a lowercase letter.
fn is_spec_tag(c: char) -> bool {
    matches!(c as u32, 0xE0030..=0xE0039 | 0xE0061..=0xE007A)
}

/// A run of tag characters that is exactly one emoji tag sequence's tail: a black flag before it, one to
/// `MAX_TAG_SPEC` letter or digit tags, then the cancel tag.
fn valid_emoji_tags(prev: Option<char>, run: &[(usize, char)]) -> bool {
    if prev != Some(BLACK_FLAG) {
        return false;
    }
    let Some((&(_, last), spec)) = run.split_last() else {
        return false;
    };
    last == CANCEL_TAG
        && !spec.is_empty()
        && spec.len() <= MAX_TAG_SPEC
        && spec.iter().all(|&(_, c)| is_spec_tag(c))
}

impl ModuleInstance for HiddenText {
    fn scan(&self, _text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let bytes = cx.decoded;
        if bytes.is_ascii() {
            return;
        }
        // Valid characters with their byte offsets; invalid bytes are skipped and break runs (they sit between
        // offsets, so a run never spans them).
        let mut chars: Vec<(usize, char)> = Vec::new();
        let mut off = 0usize;
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                chars.push((off, c));
                off += c.len_utf8();
            }
            off += chunk.invalid().len();
        }

        let mut i = 0usize;
        while i < chars.len() {
            let class = classify(chars[i].1);
            if class == Class::Other {
                i += 1;
                continue;
            }
            // Zero-width characters, variation selectors and directional marks interleaved are one invisible run.
            let mut mixed = false;
            let mut j = i + 1;
            // Adjacent in the bytes: an invalid byte between two characters splits the run.
            while j < chars.len() && chars[j].0 == chars[j - 1].0 + chars[j - 1].1.len_utf8() {
                let k = classify(chars[j].1);
                let joins = k == class || (invisible(class) && invisible(k));
                if !joins {
                    break;
                }
                mixed |= k != class;
                j += 1;
            }
            let run = &chars[i..j];
            let len = run.len();
            if mixed {
                // A same-class part of a mixed run that meets its own threshold is still reported under its
                // own variant, so one extra invisible character does not change which action applies.
                let mut a = 0usize;
                while a < len {
                    let sub = classify(run[a].1);
                    let mut b = a + 1;
                    while b < len && classify(run[b].1) == sub {
                        b += 1;
                    }
                    let (variant, confidence) = match sub {
                        Class::Mark if b - a >= 2 => ("directional-mark", 0.85),
                        Class::VarSel if b - a >= 2 => ("variation-selector", 0.92),
                        _ => ("", 0.0),
                    };
                    if !variant.is_empty() {
                        let (last_off, last_c) = run[b - 1];
                        out.push(ModFinding {
                            variant: variant.to_owned(),
                            start: run[a].0,
                            end: last_off + last_c.len_utf8(),
                            confidence,
                            decoded: true,
                        });
                    }
                    a = b;
                }
            }
            let (variant, confidence) = match class {
                _ if mixed => {
                    if len >= 3 {
                        ("zero-width-run", 0.9)
                    } else {
                        ("", 0.0)
                    }
                }
                Class::Tag => {
                    let prev = if i > 0 { Some(chars[i - 1].1) } else { None };
                    if valid_emoji_tags(prev, run) {
                        ("", 0.0)
                    } else {
                        ("tag-chars", 0.97)
                    }
                }
                Class::Override => ("bidi-override", 0.97),
                Class::Isolate => ("bidi-isolate", 0.9),
                Class::Mark if len >= 2 => ("directional-mark", 0.85),
                Class::ZeroWidth if len >= 3 => ("zero-width-run", 0.9),
                Class::VarSel if len >= 2 => ("variation-selector", 0.92),
                _ => ("", 0.0),
            };
            if !variant.is_empty() {
                let (last_off, last_c) = run[len - 1];
                out.push(ModFinding {
                    variant: variant.to_owned(),
                    start: run[0].0,
                    end: last_off + last_c.len_utf8(),
                    confidence,
                    decoded: true,
                });
            }
            i = j;
        }
    }
}
