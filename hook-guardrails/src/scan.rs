// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Detection over one stream: prefilter → find → stopwords/entropy → validators → allowlists → context.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Instant;

use aho_corasick::AhoCorasick;
use regex_automata::{Input, PatternSet};

use crate::compile::{CAllow, CVariant, Compiled};
use crate::def::{Condition, RegexTarget};
use crate::modules::{ModFinding, ModuleOutcome, ScanCx, Sha256Fn};
use crate::types::{Direction, SpanKind};
use crate::view::{build_tool_unescaped_norm, Norm, Stream};

/// Maximum regex findings accepted per `scan_stream` call before recording `BudgetExhausted`.
const MAX_REGEX_FINDINGS: usize = 1024;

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
    regex_budget_used: usize,
}

/// Why a module failed to complete screening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleErrorKind {
    /// The module panicked.
    Panic,
    /// The module exhausted its decode, assembly, or validation work budget before screening the full input.
    BudgetExhausted,
}

/// A module failure or budget exhaustion.
#[derive(Clone, Debug)]
pub struct ModuleError {
    /// The guardrail whose module failed.
    pub gid: Arc<str>,
    /// Why the module could not finish screening.
    pub kind: ModuleErrorKind,
}

/// One stream to scan and the call it belongs to.
#[derive(Clone, Copy)]
pub struct StreamJob<'a> {
    /// The stream.
    pub st: &'a Stream,
    /// Its index in the call.
    pub si: u32,
    /// Which way the content flows.
    pub direction: Direction,
    /// The request path.
    pub path: &'a str,
    /// When the call's deadline passes, if it has one.
    pub deadline: Option<Instant>,
    /// The stream may start mid-response (see `ScanCx::continued`).
    pub continued: bool,
    /// The host's SHA-256, when lent.
    pub sha256: Option<Sha256Fn<'a>>,
}

/// Run compiled regex variants over `text`. When `unesc_map` is `Some`, offsets are mapped through it back
/// to decoded stream coordinates (`Finding::decoded = true`). Returns `false` if `deadline` expired.
fn scan_regex_text(
    c: &Compiled,
    text: &[u8],
    job: StreamJob<'_>,
    scratch: &mut Scratch,
    out: &mut Vec<Finding>,
    errors: &mut Vec<ModuleError>,
    unesc_map: Option<&Norm>,
) -> bool {
    if text.is_empty() || scratch.regex_budget_used >= MAX_REGEX_FINDINGS {
        return true;
    }
    let kbit = job.st.kind.bit();
    let si = job.si;
    let deadline = job.deadline;
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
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
        if expired() {
            return false;
        }
        // Leftmost-first matches, non-overlapping. A candidate a validator rejects (a short digit group
        // absorbed in front of a card number) may hide a valid value starting inside it, so the search resumes
        // one character after its start instead of at its end.
        let mut caps = (v.secret_group != 0).then(|| re.create_captures());
        let mut at = 0usize;
        let mut steps = 0u32;
        while at <= text.len() {
            steps = steps.wrapping_add(1);
            if steps & 63 == 0 && expired() {
                return false;
            }
            let input = Input::new(text).range(at..);
            let (m, sec) = match caps.as_mut() {
                None => match re.find(input) {
                    Some(m) => (m.range(), m.range()),
                    None => break,
                },
                Some(caps) => {
                    re.captures(input, caps);
                    let Some(m) = caps.get_match() else { break };
                    match caps.get_group(v.secret_group) {
                        Some(sec) => (m.range(), sec.range()),
                        None => {
                            at = next_at(text, m.start(), m.end());
                            continue;
                        }
                    }
                }
            };
            match accept(
                v,
                text,
                m.start,
                m.end,
                sec.start,
                sec.end,
                &mut scratch.lower,
            ) {
                Check::Accepted(conf) => {
                    if scratch.regex_budget_used >= MAX_REGEX_FINDINGS {
                        errors.push(ModuleError {
                            gid: v.gid.clone(),
                            kind: ModuleErrorKind::BudgetExhausted,
                        });
                        return true;
                    }
                    scratch.regex_budget_used += 1;
                    let (start, end, decoded) = match unesc_map {
                        Some(norm) => {
                            let (a, b) = norm.to_decoded(sec.start, sec.end);
                            (a, b, true)
                        }
                        None => (sec.start, sec.end, false),
                    };
                    // The secret is what gets masked.
                    out.push(Finding {
                        var: vi as u32,
                        stream: si,
                        start,
                        end,
                        confidence: conf,
                        decoded,
                    });
                    at = next_at(text, m.start, m.end);
                }
                Check::FailedValidator => at = next_char(text, m.start),
                Check::Rejected => at = next_at(text, m.start, m.end),
            }
        }
    }
    true
}

/// Scan one stream. Module panics are reported, not propagated. Returns `false` when the job's `deadline` passed
/// before the scan finished (it is checked before each variant's regex, periodically inside match loops, and
/// before each module).
pub fn scan_stream(
    c: &Compiled,
    job: StreamJob<'_>,
    scratch: &mut Scratch,
    out: &mut Vec<Finding>,
    errors: &mut Vec<ModuleError>,
) -> bool {
    let StreamJob {
        st,
        si: _,
        direction,
        path,
        deadline,
        continued,
        sha256,
    } = job;
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    let (text, _) = st.scan_text();
    let kbit = st.kind.bit();
    scratch.regex_budget_used = 0;
    // Skip keyword and regex matching on empty scan text; modules still see `decoded` (including
    // explicit empty assistant replies for schema validation and invisible-only spans).
    if !scan_regex_text(c, text, job, scratch, out, errors, None) {
        return false;
    }
    // Tool-call arguments are JSON documents inside a JSON string; a single outer decode leaves inner escapes
    // (`\uXXXX`, `\/`) intact. Run regex variants over an inner-unescaped normalised view so regex guardrails
    // (`secrets.*`, `pii.*`, `url.*`, keywords) cannot be evaded with JSON string escapes.
    if st.kind == SpanKind::ToolCall {
        if let Some(unesc) = build_tool_unescaped_norm(&st.text) {
            if !scan_regex_text(c, &unesc.text, job, scratch, out, errors, Some(&unesc)) {
                return false;
            }
        }
    }

    let cx = ScanCx {
        kind: st.kind,
        direction,
        path,
        history: !st.new,
        decoded: &st.text,
        continued,
    };
    for cm in &c.modules {
        if cm.kinds & kbit == 0 {
            continue;
        }
        if st.tap_only && cm.instance.requires_structured(direction) {
            continue;
        }
        if expired() {
            return false;
        }
        scratch.mod_out.clear();
        let mod_out = &mut scratch.mod_out;
        let r = catch_unwind(AssertUnwindSafe(|| {
            cm.instance
                .scan_with_host_checked(text, &cx, sha256, st.from_structured_tool, mod_out)
        }));
        match r {
            Err(_) => {
                errors.push(ModuleError {
                    gid: cm.gid.clone(),
                    kind: ModuleErrorKind::Panic,
                });
                continue;
            }
            Ok(ModuleOutcome::BudgetExhausted) => {
                errors.push(ModuleError {
                    gid: cm.gid.clone(),
                    kind: ModuleErrorKind::BudgetExhausted,
                });
            }
            Ok(ModuleOutcome::Complete) => {}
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
    true
}

/// Where the search continues after the match `start..end`: its end, or one character on for an empty match.
fn next_at(text: &[u8], start: usize, end: usize) -> usize {
    if end > start {
        end
    } else {
        next_char(text, start)
    }
}

/// The offset of the character after the one at `i` (past `text.len()` when `i` is the end).
fn next_char(text: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while j < text.len() && (text[j] & 0xC0) == 0x80 {
        j += 1;
    }
    j
}

/// A candidate's outcome.
enum Check {
    /// Reported, with this confidence.
    Accepted(f32),
    /// A validator (checksum, prefix, structure) rejected it: a valid value may start inside it.
    FailedValidator,
    /// Rejected by anything else (stopwords, entropy, allowlist, confidence).
    Rejected,
}

fn lower_into(buf: &mut Vec<u8>, s: &[u8]) {
    buf.clear();
    buf.extend(s.iter().map(u8::to_ascii_lowercase));
}

fn contains_any(hay_lower: &[u8], words: Option<&AhoCorasick>) -> bool {
    words.is_some_and(|ac| ac.is_match(hay_lower))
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

/// How far a `line`-target allowlist looks either side of the match. Bounding the line keeps the work per
/// candidate constant on text with no newlines (minified JSON, joined deltas).
const LINE_REACH: usize = 1024;

fn line_of(text: &[u8], start: usize, end: usize) -> &[u8] {
    let lo = start.saturating_sub(LINE_REACH);
    let hi = end.saturating_add(LINE_REACH).min(text.len());
    let ls = memchr::memrchr(b'\n', &text[lo..start]).map_or(lo, |i| lo + i + 1);
    let le = memchr::memchr(b'\n', &text[end..hi]).map_or(hi, |i| end + i);
    &text[ls..le]
}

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
    if a.condition == Condition::Or && regex_hit == Some(true) {
        return true;
    }
    let stop_hit = a.stopwords.as_ref().map(|ac| ac.is_match(secret_lower));
    match a.condition {
        Condition::Or => regex_hit.unwrap_or(false) || stop_hit.unwrap_or(false),
        Condition::And => {
            let checks = [regex_hit, stop_hit];
            checks.iter().any(Option::is_some) && checks.iter().flatten().all(|&h| h)
        }
    }
}

/// Whether the candidate is reported, and if not, which kind of check rejected it.
fn accept(
    v: &CVariant,
    text: &[u8],
    ms: usize,
    me: usize,
    ss: usize,
    se: usize,
    lower: &mut Vec<u8>,
) -> Check {
    if ss >= se {
        return Check::Rejected;
    }
    let secret = &text[ss..se];
    if v.stopwords.is_some() || v.allow.iter().any(|a| a.stopwords.is_some()) {
        lower_into(lower, secret);
        if contains_any(lower, v.stopwords.as_deref()) {
            return Check::Rejected;
        }
    } else {
        lower.clear();
    }
    if let Some(min) = v.entropy {
        if entropy(secret) < min {
            return Check::Rejected;
        }
    }
    if !v.validators.iter().all(|f| f(secret)) {
        return Check::FailedValidator;
    }
    if v.allow
        .iter()
        .any(|a| allowed(a, text, ms, me, ss, se, lower))
    {
        return Check::Rejected;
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
    if conf >= v.threshold {
        Check::Accepted(conf)
    } else {
        Check::Rejected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::registry;
    use crate::settings::{Scope, Settings};
    use crate::types::{Role, SpanKind};
    use crate::view::Enc;

    #[test]
    fn line_target_is_bounded_on_text_without_newlines() {
        let text = vec![b'a'; 64 * 1024];
        let l = line_of(&text, 32 * 1024, 32 * 1024 + 10);
        assert!(l.len() <= 2 * LINE_REACH + 10, "line of {} bytes", l.len());
        let text = b"one\ntwo key three\nfour";
        assert_eq!(line_of(text, 8, 11), b"two key three");
    }

    #[test]
    fn an_expired_deadline_stops_the_scan() {
        let cat = registry::catalogue().expect("catalogue");
        let settings: Settings =
            serde_json::from_str(r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#)
                .expect("settings");
        let scope = Scope::resolve(&settings.scope, None);
        let c = compile(
            &cat.definitions,
            &settings,
            None,
            &scope,
            Role::Gate,
            Direction::Send,
        )
        .expect("compile");
        let text = b"card 4111 1111 1111 1111";
        let mut st = Stream::new(SpanKind::User, true, false);
        st.push(0, text.len(), Enc::Raw, text, None);
        st.normalise();
        let (mut s, mut out, mut errs) = (Scratch::default(), Vec::new(), Vec::new());
        let past = Some(Instant::now());
        let job = StreamJob {
            st: &st,
            si: 0,
            direction: Direction::Send,
            path: "/",
            deadline: past,
            continued: false,
            sha256: None,
        };
        assert!(!scan_stream(&c, job, &mut s, &mut out, &mut errs));
        let job = StreamJob {
            deadline: None,
            ..job
        };
        assert!(scan_stream(&c, job, &mut s, &mut out, &mut errs));
        assert!(!out.is_empty());
    }
}
