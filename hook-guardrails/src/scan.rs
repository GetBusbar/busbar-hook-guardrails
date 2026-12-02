// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Detection over one stream: prefilter → find → stopwords/entropy → validators → allowlists → context.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Instant;

use aho_corasick::AhoCorasick;
use regex_automata::{Input, PatternSet};

use crate::compile::{CAllow, CModule, CVariant, Compiled};
use crate::def::{Condition, RegexTarget};
use crate::modules::{ModFinding, ModuleOutcome, ScanCx, Sha256Fn};
use crate::types::Direction;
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
}

impl Scratch {
    /// Wipe and release oversized scratch allocations between calls so peak inputs do not pin
    /// worker memory or leave prompt/answer bytes behind.
    pub(crate) fn shrink(&mut self) {
        if self.mod_out.capacity() > 4096 {
            self.mod_out.clear();
            self.mod_out.shrink_to(1024);
        }
        if !self.lower.is_empty() {
            self.lower.fill(0);
            std::hint::black_box(self.lower.as_slice());
            self.lower.clear();
        }
        if self.lower.capacity() > 16 * 1024 {
            self.lower = Vec::new();
        }
    }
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

/// Sorted, coalesced raw finding ranges in decoded stream coordinates for `O(log R)` dedup.
struct RawRanges {
    non_empty: Vec<(u32, usize, usize)>,
    zero_len: Vec<(u32, usize)>,
}

impl RawRanges {
    fn from_findings(raw: &[Finding], st: &Stream) -> Self {
        let mut non_empty = Vec::new();
        let mut zero_len = Vec::new();
        for f in raw {
            let (s, e) = if f.decoded {
                (f.start, f.end)
            } else {
                st.to_decoded(f.start, f.end)
            };
            if s < e {
                non_empty.push((f.var, s, e));
            } else {
                zero_len.push((f.var, s));
            }
        }
        non_empty.sort();
        let mut w = 0usize;
        for r in 0..non_empty.len() {
            let cur = non_empty[r];
            if w > 0 && non_empty[w - 1].0 == cur.0 && cur.1 < non_empty[w - 1].2 {
                non_empty[w - 1].2 = non_empty[w - 1].2.max(cur.2);
            } else {
                non_empty[w] = cur;
                w += 1;
            }
        }
        non_empty.truncate(w);
        zero_len.sort();
        zero_len.dedup();
        Self {
            non_empty,
            zero_len,
        }
    }

    /// Whether the raw findings of `var` already cover `start..end`, so reporting it again adds nothing. One that
    /// reaches past them is kept: the engine merges overlapping findings into one group. An empty range is
    /// covered by one at the same position, or by a range around it.
    fn covers(&self, var: u32, start: usize, end: usize) -> bool {
        if start == end {
            if self.zero_len.binary_search(&(var, start)).is_ok() {
                return true;
            }
            let p = self
                .non_empty
                .partition_point(|&(v, _, ee)| v < var || (v == var && ee <= start));
            return self
                .non_empty
                .get(p)
                .is_some_and(|&(v, es, ee)| v == var && start < ee && es < end);
        }
        // The ranges of one variant are disjoint and ascending: only the first ending at or after `end` can
        // cover it.
        let p = self
            .non_empty
            .partition_point(|&(v, _, ee)| v < var || (v == var && ee < end));
        self.non_empty
            .get(p)
            .is_some_and(|&(v, es, _)| v == var && es <= start)
    }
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
    unesc: Option<(Option<&Norm>, &RawRanges)>,
) -> bool {
    if text.is_empty() {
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
        const SLICE: usize = 256 * 1024;
        const OVERLAP: usize = 8 * 1024;
        let ps = scratch
            .patset
            .get_or_insert_with(|| PatternSet::new(re.pattern_len()));
        if ps.capacity() != re.pattern_len() {
            *ps = PatternSet::new(re.pattern_len());
        }
        let mut pos = 0usize;
        loop {
            if expired() {
                return false;
            }
            let end = (pos + SLICE).min(text.len());
            ps.clear();
            re.which_overlapping_matches(&Input::new(&text[pos..end]), ps);
            for pid in ps.iter() {
                scratch.triggered[c.unkeyed_ids[pid.as_usize()] as usize] = true;
            }
            if end >= text.len() {
                break;
            }
            pos = end.saturating_sub(OVERLAP);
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
        let mut used = 0usize;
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
                    let (start, end, decoded) = match unesc {
                        Some((Some(norm), _)) => {
                            let (a, b) = norm.to_decoded(sec.start, sec.end);
                            (a, b, true)
                        }
                        Some((None, _)) => (sec.start, sec.end, true),
                        None => (sec.start, sec.end, false),
                    };
                    if unesc.is_some_and(|(_, r)| r.covers(vi as u32, start, end)) {
                        at = next_at(text, m.start, m.end);
                        continue;
                    }
                    if used >= MAX_REGEX_FINDINGS {
                        errors.push(ModuleError {
                            gid: v.gid.clone(),
                            kind: ModuleErrorKind::BudgetExhausted,
                        });
                        break;
                    }
                    used += 1;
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
    scan_stream_with_whole(c, job, !job.continued, scratch, out, errors)
}

pub(crate) fn scan_stream_with_whole(
    c: &Compiled,
    job: StreamJob<'_>,
    is_whole: bool,
    scratch: &mut Scratch,
    out: &mut Vec<Finding>,
    errors: &mut Vec<ModuleError>,
) -> bool {
    scan_stream_with_whole_and_modules(
        c,
        job,
        is_whole,
        c.modules.iter(),
        Some(&job.st.text),
        true,
        scratch,
        out,
        errors,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_stream_with_whole_and_modules<'a>(
    c: &Compiled,
    job: StreamJob<'_>,
    is_whole: bool,
    modules: impl Iterator<Item = &'a CModule>,
    reply: Option<&[u8]>,
    run_regex: bool,
    scratch: &mut Scratch,
    out: &mut Vec<Finding>,
    errors: &mut Vec<ModuleError>,
) -> bool {
    let StreamJob {
        st,
        si,
        direction,
        path,
        deadline,
        continued,
        sha256,
    } = job;
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    let (text, _) = st.scan_text();
    let kbit = st.kind.bit();
    let mut tool_unesc = None;
    if run_regex {
        let reg_raw_start = out.len();
        // Skip keyword and regex matching on empty scan text; modules still see `decoded` (including
        // explicit empty assistant replies for schema validation and invisible-only spans).
        if !scan_regex_text(c, text, job, scratch, out, errors, None) {
            return false;
        }
        // When normalisation changed the text (e.g. NFKC ligatures or stripped invisible characters),
        // also run regex rules over the decoded raw text so values glued by normalisation still match.
        if st.norm.is_some() {
            let reg_raw_ranges = RawRanges::from_findings(&out[reg_raw_start..], st);
            if !scan_regex_text(
                c,
                &st.text,
                job,
                scratch,
                out,
                errors,
                Some((None, &reg_raw_ranges)),
            ) {
                return false;
            }
        }
        let reg_raw_end = out.len();
        // Stringified JSON in any stream (tool calls, tool results, JSON-mode replies) leaves inner
        // escapes (`\n`, `\t`, `\uXXXX`, `\/`) intact after outer decoding. Run regex variants and
        // modules over an inner-unescaped normalised view so guardrails cannot be evaded with escapes.
        tool_unesc = build_tool_unescaped_norm(&st.text);
        if let Some(ref unesc) = tool_unesc {
            let reg_raw_ranges = RawRanges::from_findings(&out[reg_raw_start..reg_raw_end], st);
            if !scan_regex_text(
                c,
                &unesc.text,
                job,
                scratch,
                out,
                errors,
                Some((Some(unesc), &reg_raw_ranges)),
            ) {
                return false;
            }
        }
    }

    let unesc_cx = tool_unesc.as_ref().map(|unesc| ScanCx {
        kind: st.kind,
        direction,
        path,
        history: !st.new,
        meta: st.meta,
        decoded: &unesc.text,
        continued,
        open: st.open,
    });
    for cm in modules {
        if cm.kinds & kbit == 0 {
            continue;
        }
        if st.tap_only && cm.instance.requires_structured(direction) {
            continue;
        }
        if !is_whole && cm.instance.requires_whole_for(direction, path) {
            continue;
        }
        let scans_reply = cm.instance.scans_reply();
        let decoded = if scans_reply {
            let Some(reply) = reply else { continue };
            reply
        } else {
            &st.text
        };
        let cx = ScanCx {
            kind: st.kind,
            direction,
            path,
            history: !st.new,
            meta: st.meta,
            decoded,
            continued,
            open: st.open,
        };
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
        let mod_raw_start = out.len();
        for f in scratch.mod_out.drain(..) {
            let Some(&(_, vi)) = cm.variants.iter().find(|(id, _)| **id == *f.variant) else {
                continue;
            };
            let v = &c.variants[vi as usize];
            if v.kinds & kbit == 0
                || f.confidence < v.threshold
                || f.end > if f.decoded { decoded.len() } else { text.len() }
                || f.start > f.end
            {
                continue;
            }
            let (start, end) = if scans_reply {
                (0, st.text.len())
            } else {
                (f.start, f.end)
            };
            out.push(Finding {
                var: vi,
                stream: si,
                start,
                end,
                confidence: f.confidence,
                decoded: f.decoded,
            });
        }
        let mod_raw_end = out.len();
        if cm.instance.scans_unescaped_tool_call() {
            if let (Some(ref unesc), Some(ref ucx)) = (&tool_unesc, &unesc_cx) {
                if expired() {
                    return false;
                }
                scratch.mod_out.clear();
                let mod_out = &mut scratch.mod_out;
                let r2 = catch_unwind(AssertUnwindSafe(|| {
                    cm.instance.scan_with_host_checked(
                        &unesc.text,
                        ucx,
                        sha256,
                        st.from_structured_tool,
                        mod_out,
                    )
                }));
                match r2 {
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
                let mod_raw_ranges = RawRanges::from_findings(&out[mod_raw_start..mod_raw_end], st);
                for (idx, f) in scratch.mod_out.drain(..).enumerate() {
                    if idx & 63 == 0 && expired() {
                        return false;
                    }
                    let Some(&(_, vi)) = cm.variants.iter().find(|(id, _)| **id == *f.variant)
                    else {
                        continue;
                    };
                    let v = &c.variants[vi as usize];
                    if v.kinds & kbit == 0
                        || f.confidence < v.threshold
                        || f.end > unesc.text.len()
                        || f.start > f.end
                    {
                        continue;
                    }
                    let (start, end) = unesc.to_decoded(f.start, f.end);
                    if end > st.text.len() || start > end {
                        continue;
                    }
                    if mod_raw_ranges.covers(vi, start, end) {
                        continue;
                    }
                    out.push(Finding {
                        var: vi,
                        stream: si,
                        start,
                        end,
                        confidence: f.confidence,
                        decoded: true,
                    });
                }
            }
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
    use crate::types::SpanKind;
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
            serde_json::from_str(r#"{"rules": {"pii.payment-card": {}}}"#).expect("settings");
        let scope = Scope::resolve(&settings.scope, None);
        let c =
            compile(&cat.definitions, &settings, None, &scope, Direction::Send).expect("compile");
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

    #[test]
    fn unescaped_tool_call_dedup_aligns_decoded_coordinates_across_non_ascii() {
        let cat = registry::catalogue().expect("catalogue");
        let settings: Settings =
            serde_json::from_str(r#"{"rules": {"secrets.gitleaks": {}}}"#).expect("settings");
        let scope = Scope::resolve(&settings.scope, None);
        let c =
            compile(&cat.definitions, &settings, None, &scope, Direction::Send).expect("compile");

        // Zero-width padding shifts raw normalised coordinates left relative to decoded coordinates.
        // An escaped key before a raw key must still be emitted distinctly (2 findings, not collapsed),
        // and a single raw key alongside a harmless backslash must be emitted once (not duplicated).
        let zw = "\u{200B}".repeat(10);
        let raw_key = concat!("ghp_", "E6kjING0w94etFuwPYI1i6G10KaX8AWFdOkQ");
        let escaped_and_raw =
            format!(r#"{{"z":"{zw}","b":"\u0041KIALALEMEL33243OLIB","k":"{raw_key}"}}"#);
        let mut st = Stream::new(SpanKind::ToolCall, true, false);
        st.push(
            0,
            escaped_and_raw.len(),
            Enc::Raw,
            escaped_and_raw.as_bytes(),
            None,
        );
        st.normalise();
        let (mut s, mut out, mut errs) = (Scratch::default(), Vec::new(), Vec::new());
        let job = StreamJob {
            st: &st,
            si: 0,
            direction: Direction::Send,
            path: "/",
            deadline: None,
            continued: false,
            sha256: None,
        };
        assert!(scan_stream(&c, job, &mut s, &mut out, &mut errs));
        assert_eq!(out.len(), 2, "expected escaped + raw findings: {out:?}");

        let single_raw = format!(r#"{{"z":"{zw}\n","k":"{raw_key}"}}"#);
        let mut st2 = Stream::new(SpanKind::ToolCall, true, false);
        st2.push(0, single_raw.len(), Enc::Raw, single_raw.as_bytes(), None);
        st2.normalise();
        out.clear();
        let job2 = StreamJob { st: &st2, ..job };
        assert!(scan_stream(&c, job2, &mut s, &mut out, &mut errs));
        assert_eq!(
            out.len(),
            1,
            "expected single deduplicated finding: {out:?}"
        );
    }

    #[test]
    fn raw_ranges_cover_only_what_they_contain() {
        let st = Stream::new(SpanKind::ToolCall, true, false);
        let raw = |var, start, end| Finding {
            var,
            stream: 0,
            start,
            end,
            confidence: 0.9,
            decoded: true,
        };
        let r = RawRanges::from_findings(
            &[raw(0, 10, 20), raw(0, 40, 50), raw(0, 45, 60), raw(1, 5, 5)],
            &st,
        );
        for (start, end) in [(10, 20), (12, 18), (40, 60), (15, 15)] {
            assert!(r.covers(0, start, end), "{start}..{end}");
        }
        for (start, end) in [(10, 30), (5, 20), (5, 30), (20, 40), (15, 45), (30, 30)] {
            assert!(!r.covers(0, start, end), "{start}..{end}");
        }
        // An empty raw finding covers its own position only, and one variant never covers another.
        assert!(r.covers(1, 5, 5));
        assert!(!r.covers(1, 6, 6));
        assert!(!r.covers(1, 4, 8));
        assert!(!r.covers(1, 10, 20));
    }

    /// The range the findings of variant `vid` cover together in the tool-call arguments `args` (ASCII, so scan
    /// text and decoded text share coordinates).
    fn tool_call_cover(rules: &str, dir: Direction, args: &str, vid: &str) -> (usize, usize) {
        let cat = registry::catalogue().expect("catalogue");
        let settings: Settings = serde_json::from_str(rules).expect("settings");
        let scope = Scope::resolve(&settings.scope, None);
        let c = compile(&cat.definitions, &settings, None, &scope, dir).expect("compile");
        let mut st = Stream::new(SpanKind::ToolCall, true, false);
        st.push(0, args.len(), Enc::Raw, args.as_bytes(), None);
        st.normalise();
        let (mut s, mut out, mut errs) = (Scratch::default(), Vec::new(), Vec::new());
        let job = StreamJob {
            st: &st,
            si: 0,
            direction: dir,
            path: "/",
            deadline: None,
            continued: false,
            sha256: None,
        };
        assert!(scan_stream(&c, job, &mut s, &mut out, &mut errs));
        assert!(errs.is_empty(), "{errs:?}");
        let hits: Vec<&Finding> = out
            .iter()
            .filter(|f| *c.variants[f.var as usize].vid == *vid)
            .collect();
        (
            hits.iter().map(|f| f.start).min().expect("a finding"),
            hits.iter().map(|f| f.end).max().expect("a finding"),
        )
    }

    #[test]
    fn a_secret_escaped_after_a_matching_prefix_is_covered_whole() {
        // The raw text already matches up to the backslash; only the unescaped view sees the whole token.
        let token = concat!("xo", "xb-2483910657-4091827365Kd9s", r"\u0041", "mQz7");
        let args = format!(r#"{{"v":"{token}"}}"#);
        let start = args.find(token).expect("token");
        assert_eq!(
            tool_call_cover(
                r#"{"rules": {"secrets.gitleaks": {"action": "block"}}}"#,
                Direction::Send,
                &args,
                "slack-bot-token",
            ),
            (start, start + token.len())
        );
    }

    #[test]
    fn a_url_escaped_after_a_classified_prefix_is_covered_whole() {
        // Raw, the URL ends at the backslash and its path segment is already reported as encoded data. The
        // unescaped view reports the same variant over the whole URL.
        let hex = "0123456789abcdef".repeat(3);
        let url = format!(
            r"https://evil.example/{hex}?a=1\u0026d=c2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MC1hYmNkZWY"
        );
        let args = format!(r#"{{"u":"{url}"}}"#);
        let start = args.find(&url).expect("url");
        assert_eq!(
            tool_call_cover(
                r#"{"rules": {"url.exfil-shape": {"action": "block"}}}"#,
                Direction::Output,
                &args,
                "encoded-segment",
            ),
            (start, start + url.len())
        );
    }
}
