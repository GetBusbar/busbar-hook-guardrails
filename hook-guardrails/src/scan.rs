// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Detection over one stream: prefilter → find → stopwords/entropy → validators → allowlists → context.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use regex_automata::{Input, PatternSet};

use crate::compile::{CAllow, CVariant, Compiled};
use crate::def::{Condition, RegexTarget};
use crate::modules::{ModFinding, ScanCx};
use crate::types::Direction;
use crate::view::Stream;

/// One finding, in scan-text coordinates.
#[derive(Clone, Debug)]
pub struct Finding {
    /// Compiled variant index.
    pub var: u32,
    /// Stream index.
    pub stream: u32,
    /// Start in the stream's scan text.
    pub start: usize,
    /// End in the stream's scan text.
    pub end: usize,
    /// Confidence.
    pub confidence: f32,
    /// Offsets are already in decoded coordinates (not scan text).
    pub decoded: bool,
}

/// Reusable per-call buffers.
#[derive(Default)]
pub struct Scratch {
    patset: Option<PatternSet>,
    triggered: Vec<bool>,
    mod_out: Vec<ModFinding>,
    lower: Vec<u8>,
}

/// A module panicked.
#[derive(Clone, Debug)]
pub struct ModuleError {
    /// The guardrail whose module failed.
    pub gid: Arc<str>,
}

/// Scan one stream. Module panics are reported, not propagated.
#[allow(clippy::too_many_arguments)]
pub fn scan_stream(
    c: &Compiled,
    st: &Stream,
    si: u32,
    direction: Direction,
    path: &str,
    scratch: &mut Scratch,
    out: &mut Vec<Finding>,
    errors: &mut Vec<ModuleError>,
) {
    let (text, _) = st.scan_text();
    // A span of only invisible characters normalises to nothing; modules still see `decoded`.
    if text.is_empty() && st.text.is_empty() {
        return;
    }
    let kbit = st.kind.bit();
    let n = c.variants.len();
    scratch.triggered.clear();
    scratch.triggered.resize(n, false);

    if let Some(ac) = &c.kw {
        for m in ac.find_overlapping_iter(text) {
            for &v in &c.kw_owner[m.pattern().as_usize()] {
                scratch.triggered[v as usize] = true;
            }
        }
    }
    if let Some(re) = &c.unkeyed {
        let ps = scratch
            .patset
            .get_or_insert_with(|| PatternSet::new(re.pattern_len()));
        if ps.capacity() != re.pattern_len() {
            *ps = PatternSet::new(re.pattern_len());
        }
        ps.clear();
        re.which_overlapping_matches(&Input::new(text), ps);
        for pid in ps.iter() {
            scratch.triggered[c.unkeyed_ids[pid.as_usize()] as usize] = true;
        }
    }

    for vi in 0..n {
        if !scratch.triggered[vi] {
            continue;
        }
        let v = &c.variants[vi];
        if v.kinds & kbit == 0 {
            continue;
        }
        let Some(re) = &v.regex else { continue };
        if v.secret_group == 0 {
            for m in re.find_iter(text) {
                if let Some(conf) = accept(
                    v,
                    text,
                    m.start(),
                    m.end(),
                    m.start(),
                    m.end(),
                    &mut scratch.lower,
                ) {
                    out.push(Finding {
                        var: vi as u32,
                        stream: si,
                        start: m.start(),
                        end: m.end(),
                        confidence: conf,
                        decoded: false,
                    });
                }
            }
        } else {
            for caps in re.captures_iter(text) {
                let Some(m) = caps.get_match() else { continue };
                let Some(sec) = caps.get_group(v.secret_group) else {
                    continue;
                };
                if let Some(conf) = accept(
                    v,
                    text,
                    m.start(),
                    m.end(),
                    sec.start,
                    sec.end,
                    &mut scratch.lower,
                ) {
                    // The secret is what gets masked.
                    out.push(Finding {
                        var: vi as u32,
                        stream: si,
                        start: sec.start,
                        end: sec.end,
                        confidence: conf,
                        decoded: false,
                    });
                }
            }
        }
    }

    let cx = ScanCx {
        kind: st.kind,
        direction,
        path,
        history: !st.new,
        decoded: &st.text,
    };
    for cm in &c.modules {
        if cm.kinds & kbit == 0 {
            continue;
        }
        scratch.mod_out.clear();
        let mod_out = &mut scratch.mod_out;
        let r = catch_unwind(AssertUnwindSafe(|| cm.instance.scan(text, &cx, mod_out)));
        if r.is_err() {
            errors.push(ModuleError {
                gid: cm.gid.clone(),
            });
            continue;
        }
        for f in scratch.mod_out.drain(..) {
            let Some(&(_, vi)) = cm.variants.iter().find(|(id, _)| **id == *f.variant) else {
                continue;
            };
            let v = &c.variants[vi as usize];
            if v.kinds & kbit == 0
                || f.confidence < v.threshold
                || f.end > if f.decoded { st.text.len() } else { text.len() }
                || f.start > f.end
            {
                continue;
            }
            out.push(Finding {
                var: vi,
                stream: si,
                start: f.start,
                end: f.end,
                confidence: f.confidence,
                decoded: f.decoded,
            });
        }
    }
}

fn lower_into(buf: &mut Vec<u8>, s: &[u8]) {
    buf.clear();
    buf.extend(s.iter().map(u8::to_ascii_lowercase));
}

fn contains_any(hay_lower: &[u8], words: &[Vec<u8>]) -> bool {
    words
        .iter()
        .any(|w| !w.is_empty() && memchr::memmem::find(hay_lower, w).is_some())
}

/// Shannon entropy in bits per byte.
pub fn entropy(s: &[u8]) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s {
        counts[b as usize] += 1;
    }
    let n = s.len() as f32;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / n;
            -p * p.log2()
        })
        .sum()
}

fn line_of(text: &[u8], start: usize, end: usize) -> &[u8] {
    let ls = memchr::memrchr(b'\n', &text[..start]).map_or(0, |i| i + 1);
    let le = memchr::memchr(b'\n', &text[end..]).map_or(text.len(), |i| end + i);
    &text[ls..le]
}

#[allow(clippy::too_many_arguments)]
fn allowed(
    a: &CAllow,
    text: &[u8],
    ms: usize,
    me: usize,
    ss: usize,
    se: usize,
    secret_lower: &[u8],
) -> bool {
    let regex_hit = a.regex.as_ref().map(|re| {
        let target = match a.target {
            RegexTarget::Secret => &text[ss..se],
            RegexTarget::Match => &text[ms..me],
            RegexTarget::Line => line_of(text, ms, me),
        };
        re.is_match(target)
    });
    let stop_hit = (!a.stopwords.is_empty()).then(|| contains_any(secret_lower, &a.stopwords));
    match a.condition {
        Condition::Or => regex_hit.unwrap_or(false) || stop_hit.unwrap_or(false),
        Condition::And => {
            let checks = [regex_hit, stop_hit];
            checks.iter().any(Option::is_some) && checks.iter().flatten().all(|&h| h)
        }
    }
}

/// The candidate's confidence, or `None` when a check rejects it.
#[allow(clippy::too_many_arguments)]
fn accept(
    v: &CVariant,
    text: &[u8],
    ms: usize,
    me: usize,
    ss: usize,
    se: usize,
    lower: &mut Vec<u8>,
) -> Option<f32> {
    if ss >= se {
        return None;
    }
    let secret = &text[ss..se];
    if !v.stopwords.is_empty() || v.allow.iter().any(|a| !a.stopwords.is_empty()) {
        lower_into(lower, secret);
        if contains_any(lower, &v.stopwords) {
            return None;
        }
    } else {
        lower.clear();
    }
    if let Some(min) = v.entropy {
        if entropy(secret) < min {
            return None;
        }
    }
    if !v.validators.iter().all(|f| f(secret)) {
        return None;
    }
    if v.allow
        .iter()
        .any(|a| allowed(a, text, ms, me, ss, se, lower))
    {
        return None;
    }
    let conf = match &v.context {
        None => v.confidence.base,
        Some((ac, w)) => {
            let a = ms.saturating_sub(*w);
            let b = (me + w).min(text.len());
            if ac.is_match(&text[a..b]) {
                v.confidence.with_context
            } else {
                v.confidence.base
            }
        }
    };
    (conf >= v.threshold).then_some(conf)
}
