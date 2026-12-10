// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `injection.hidden-text`: characters a reader cannot see but a model reads.
//!
//! Reads `ScanCx::decoded` (the text before normalisation, which drops these characters) and reports every
//! finding with `decoded: true`. A tool call's arguments are JSON of their own, so there an escape (`\u200b`) counts as
//! the character it stands for, and the finding covers the escape.

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};
use crate::types::SpanKind;

/// The module name definitions refer to.
pub const NAME: &str = "injection_hidden_text";

/// The supported emoji flag identifiers: England, Scotland and Wales. Any other identifier is hidden text.
const FLAG_SPECS: [&str; 3] = ["gbeng", "gbsct", "gbwls"];
/// Longest tag specification in `FLAG_SPECS`.
const MAX_TAG_SPEC: usize = 5;
/// The black flag, the only base of the emoji tag sequences in use.
const BLACK_FLAG: char = '\u{1F3F4}';
/// The cancel tag that ends an emoji tag sequence.
const CANCEL_TAG: char = '\u{E007F}';

/// Open the module. It takes no parameters.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    match cx.params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) if m.is_empty() => {}
        _ => return Err(format!("{}: this guardrail takes no params", cx.guardrail)),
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
        | 0x17B5
        | 0xFFF0..=0xFFF8
        | 0xE0080..=0xE00FF
        | 0xE01F0..=0xE0FFF => Class::ZeroWidth,
        _ => Class::Other,
    }
}

/// Invisible classes that form one run when interleaved.
fn invisible(c: Class) -> bool {
    matches!(c, Class::ZeroWidth | Class::VarSel | Class::Mark)
}

/// Whether tag characters (without the cancel tag) spell exactly one of `FLAG_SPECS`.
fn is_flag_spec(tags: &[char]) -> bool {
    FLAG_SPECS.iter().any(|spec| {
        tags.iter()
            .map(|&c| c as u32)
            .eq(spec.bytes().map(|b| 0xE0000 + u32::from(b)))
    })
}

/// Streaming state for the currently active run of hidden characters (strict O(1) memory).
struct ActiveRun {
    /// Leading class of the run.
    class: Class,
    /// Character immediately preceding the run (for emoji black-flag tag validation).
    prev: Option<char>,
    /// Start byte offset of the run.
    start: usize,
    /// End byte offset of the run.
    end: usize,
    /// Number of characters in the run.
    len: usize,
    /// Whether the run combines multiple invisible classes (`ZeroWidth`, `VarSel`, `Mark`).
    mixed: bool,
    /// First `MAX_TAG_SPEC + 2` tag chars when `class == Class::Tag` (enough to prove/disprove emoji flag).
    tag_sample: [char; MAX_TAG_SPEC + 2],
    tag_sample_len: usize,
    /// Current same-class subrun within an invisible run (for mixed-run sub-findings).
    sub_class: Class,
    sub_start: usize,
    sub_end: usize,
    sub_len: usize,
}

impl ActiveRun {
    fn new(class: Class, prev: Option<char>, off: usize, end: usize, c: char) -> Self {
        let mut tag_sample = ['\0'; MAX_TAG_SPEC + 2];
        let tag_sample_len = if class == Class::Tag {
            tag_sample[0] = c;
            1
        } else {
            0
        };
        Self {
            class,
            prev,
            start: off,
            end,
            len: 1,
            mixed: false,
            tag_sample,
            tag_sample_len,
            sub_class: class,
            sub_start: off,
            sub_end: end,
            sub_len: 1,
        }
    }

    fn can_join(&self, off: usize, k: Class) -> bool {
        off == self.end && (k == self.class || (invisible(self.class) && invisible(k)))
    }

    fn push(&mut self, off: usize, char_end: usize, c: char, k: Class, out: &mut Vec<ModFinding>) {
        self.end = char_end;
        self.len += 1;
        if self.class == Class::Tag && self.tag_sample_len < self.tag_sample.len() {
            self.tag_sample[self.tag_sample_len] = c;
            self.tag_sample_len += 1;
        }
        if k == self.sub_class {
            self.sub_end = char_end;
            self.sub_len += 1;
        } else {
            self.mixed = true;
            emit_sub(
                self.sub_class,
                self.sub_start,
                self.sub_end,
                self.sub_len,
                out,
            );
            self.sub_class = k;
            self.sub_start = off;
            self.sub_end = char_end;
            self.sub_len = 1;
        }
    }

    fn finish(self, out: &mut Vec<ModFinding>) {
        if self.mixed {
            emit_sub(
                self.sub_class,
                self.sub_start,
                self.sub_end,
                self.sub_len,
                out,
            );
        }
        let (variant, confidence) = match self.class {
            _ if self.mixed => {
                if self.len >= 3 {
                    ("zero-width-run", 0.9)
                } else {
                    ("", 0.0)
                }
            }
            Class::Tag => {
                let valid = self.prev == Some(BLACK_FLAG)
                    && self.len >= 2
                    && self.len <= MAX_TAG_SPEC + 1
                    && self.tag_sample_len == self.len
                    && self.tag_sample[self.len - 1] == CANCEL_TAG
                    && is_flag_spec(&self.tag_sample[..self.len - 1]);
                if valid {
                    ("", 0.0)
                } else {
                    ("tag-chars", 0.97)
                }
            }
            Class::Override => ("bidi-override", 0.97),
            Class::Isolate => ("bidi-isolate", 0.9),
            Class::Mark if self.len >= 2 => ("directional-mark", 0.85),
            Class::ZeroWidth if self.len >= 3 => ("zero-width-run", 0.9),
            Class::VarSel if self.len >= 2 => ("variation-selector", 0.92),
            _ => ("", 0.0),
        };
        if !variant.is_empty() {
            out.push(ModFinding {
                variant: variant.to_owned(),
                start: self.start,
                end: self.end,
                confidence,
                decoded: true,
            });
        }
    }
}

fn emit_sub(sub: Class, start: usize, end: usize, len: usize, out: &mut Vec<ModFinding>) {
    let (variant, confidence) = match sub {
        Class::Mark if len >= 2 => ("directional-mark", 0.85),
        Class::VarSel if len >= 2 => ("variation-selector", 0.92),
        _ => ("", 0.0),
    };
    if !variant.is_empty() {
        out.push(ModFinding {
            variant: variant.to_owned(),
            start,
            end,
            confidence,
            decoded: true,
        });
    }
}

/// Whether `text` is a tool call's arguments as one JSON document, not a single string argument (source code may well
/// write `\u202e` there). A window that continues a call may start anywhere in the document.
fn is_json_args(text: &[u8], cx: &ScanCx<'_>) -> bool {
    cx.kind == SpanKind::ToolCall && (cx.continued || text.trim_ascii_start().starts_with(b"{"))
}

/// Read the JSON escape at the start of `b`, which starts with a backslash: the character and the bytes it takes. Only
/// `\uXXXX` can hide one; anything else counts as the backslash.
fn escape(b: &[u8]) -> (char, usize) {
    let unit = |at: usize| -> Option<u16> {
        let hex = b.get(at..at + 6)?.strip_prefix(b"\\u")?;
        hex.iter().try_fold(0u16, |n, &d| {
            Some((n << 4) | char::from(d).to_digit(16)? as u16)
        })
    };
    let Some(first) = unit(0) else {
        let known = matches!(
            b.get(1),
            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't')
        );
        return ('\\', if known { 2 } else { 1 });
    };
    // Characters past U+FFFF are written as two escapes.
    match char::decode_utf16([first, unit(6).unwrap_or(0)]).next() {
        Some(Ok(c)) => (c, 6 * c.len_utf16()),
        _ => (char::REPLACEMENT_CHARACTER, 6),
    }
}

impl ModuleInstance for HiddenText {
    fn scan(&self, _text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let bytes = cx.decoded;
        let escapes = is_json_args(bytes, cx) && memchr::memmem::find(bytes, b"\\u").is_some();
        if bytes.is_ascii() && !escapes {
            return;
        }
        let mut off = 0usize;
        let mut prev: Option<char> = None;
        let mut active: Option<ActiveRun> = None;
        for chunk in bytes.utf8_chunks() {
            let valid = chunk.valid();
            let mut at = 0usize;
            while let Some(first) = valid[at..].chars().next() {
                let (c, width) = if escapes && first == '\\' {
                    escape(&valid.as_bytes()[at..])
                } else {
                    (first, first.len_utf8())
                };
                at += width;
                let k = classify(c);
                if k == Class::Other {
                    if let Some(run) = active.take() {
                        run.finish(out);
                    }
                } else if let Some(ref mut run) = active {
                    if run.can_join(off, k) {
                        run.push(off, off + width, c, k, out);
                    } else {
                        let done = active.replace(ActiveRun::new(k, prev, off, off + width, c));
                        if let Some(r) = done {
                            r.finish(out);
                        }
                    }
                } else {
                    active = Some(ActiveRun::new(k, prev, off, off + width, c));
                }
                prev = Some(c);
                off += width;
            }
            if !chunk.invalid().is_empty() {
                if let Some(run) = active.take() {
                    run.finish(out);
                }
                prev = None;
                off += chunk.invalid().len();
            }
        }
        if let Some(run) = active {
            run.finish(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_ignorable_is_classified_as_hidden() {
        for cp in 0u32..=0x10_FFFF {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            if crate::view::is_default_ignorable(c) {
                assert!(
                    classify(c) != Class::Other,
                    "default-ignorable U+{cp:04X} classified as Other"
                );
            }
        }
    }

    fn flag(id: &str) -> String {
        let mut s = String::from(BLACK_FLAG);
        s.extend(
            id.bytes()
                .filter_map(|b| char::from_u32(0xE0000 + u32::from(b))),
        );
        s.push(CANCEL_TAG);
        s
    }

    fn scan(text: &str) -> Vec<(String, usize, usize, bool)> {
        let cx = ScanCx {
            kind: crate::types::SpanKind::User,
            direction: crate::types::Direction::Send,
            path: "/",
            history: false,
            meta: false,
            decoded: text.as_bytes(),
            continued: false,
         open: false, };
        let mut out = Vec::new();
        HiddenText.scan(text.as_bytes(), &cx, &mut out);
        out.into_iter()
            .map(|f| (f.variant, f.start, f.end, f.decoded))
            .collect()
    }

    #[test]
    fn unrecognized_flag_identifiers_are_each_reported_at_their_decoded_offsets() {
        let base = BLACK_FLAG.len_utf8();
        let (first, second) = (flag("ignore"), flag("rules"));
        let tag_chars = |start: usize, end: usize| ("tag-chars".to_owned(), start, end, true);

        let one = 1 + first.len();
        assert_eq!(scan(&format!("a{first}b")), [tag_chars(1 + base, one)]);
        assert_eq!(
            scan(&format!("a{first}{second}b")),
            [
                tag_chars(1 + base, one),
                tag_chars(one + base, one + second.len()),
            ]
        );
    }

    #[test]
    fn supported_flags_are_left_alone_even_when_repeated() {
        for id in ["gbeng", "gbsct", "gbwls"] {
            assert!(scan(&flag(id)).is_empty(), "{id}");
            assert!(scan(&flag(id).repeat(3)).is_empty(), "{id} repeated");
        }
    }
}
