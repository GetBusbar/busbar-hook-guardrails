// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook's door: the `Hook` kind over the logic crate (`M_ON` sync hot path, Hook ABI revision 2).
//!
//! 1.6.0 ships **detect + block / shadow-audit ONLY** (no `VERB_REWRITE` / live redaction):
//! - `STAGE_SEND` / `STAGE_OUTPUT` gates (`Point::ROUTE`) screen wire bytes with `Grant::Ro` and emit
//!   `ABSTAIN` or `REJECT`, plus declared `METRIC` counters.
//! - `STAGE_SEND` / `STAGE_OUTPUT` taps (`Point::NOTIFY`) shadow-audit wire bytes, always emit `ABSTAIN`,
//!   and record `METRIC` counters.
//! - Tool-description pinning (`injection.tool-description`) delegates SHA-256 directly to the Engine's host
//!   FIPS crypto service (`HostExt::digest_into(Hash::Sha256, ...)`).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;

use busbar_hook_guardrails::engine::DocumentReplay;
use busbar_hook_guardrails::modules::Sha256Fn;
use busbar_hook_guardrails::{
    Count, Decision, Direction, FailReason, Grant, Guardrails, Input, Metric, Role, Scratch,
    Unscreened,
};
use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::hook::{
    stage, Hook, HookDescribe, Item, Malformed, Opinion, Point, Signal, View,
};
use busbar_plugin_sdk::typed::{failed, metric_kind, refused, Ctx, Describe, Fail, Plugin};

use crate::cold;

/// Metric declaration IDs (positions in `D_METRIC`).
const M_DETECTED: u32 = 0;
const M_BLOCKED: u32 = 1;
const M_LOGGED: u32 = 2;
const M_ALERTED: u32 = 3;
const M_WOULD_BLOCK: u32 = 4;
const M_WOULD_ALERT: u32 = 5;
const M_UNSCREENED: u32 = 6;

const NO_CONTENT: &str = "guardrails: the call was lent no content (bind it with prompt: ro)";

/// What one Hook revision-2 call was lent in its view.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Call<'a> {
    /// `S_STAGE`, when stated (`STAGE_SEND`, `STAGE_OUTPUT`, etc.).
    pub(crate) stage: Option<u64>,
    /// `S_WIRE_FORMAT` (provider protocol / ingress label).
    pub(crate) wire_format: Option<&'a str>,
    /// `S_CONTENT_TYPE`.
    pub(crate) content_type: Option<&'a str>,
    /// `S_PATH` (request path, query stripped).
    pub(crate) path: Option<&'a str>,
    /// `S_DEADLINE_MS` (milliseconds left before call deadline).
    pub(crate) deadline_ms: Option<u64>,
    /// `S_RELEASE_LEN` (output gates: offset where held-back tail starts).
    pub(crate) release_len: Option<usize>,
    /// `S_FINAL` (1 when this window ends the unit).
    pub(crate) is_final: bool,
    /// `S_RESEND` (1 when this hook already screened this content on an earlier attempt).
    pub(crate) resend: bool,
    /// `CONTENT` wire bytes.
    pub(crate) content: Option<&'a [u8]>,
    /// `PRIOR_TAIL` already-released bytes before this window.
    pub(crate) prior_tail: &'a [u8],
}

impl<'a> Call<'a> {
    /// Read the view's items and optional `PRIOR_TAIL`.
    pub(crate) fn read(view: View<'a>) -> Result<Call<'a>, Malformed> {
        let mut call = Call {
            prior_tail: view.prior_tail()?.unwrap_or(&[]),
            ..Call::default()
        };
        for item in view.items() {
            match item? {
                Item::Fact(Signal::STAGE, v) => call.stage = Some(v),
                Item::Fact(Signal::DEADLINE_MS, v) => call.deadline_ms = Some(v),
                Item::Fact(Signal::RELEASE_LEN, v) => {
                    call.release_len = usize::try_from(v).ok();
                }
                Item::Fact(Signal::FINAL, v) => call.is_final = v != 0,
                Item::Fact(Signal::RESEND, v) => call.resend = v != 0,
                Item::Text(Signal::WIRE_FORMAT, t) => call.wire_format = Some(t),
                Item::Text(Signal::CONTENT_TYPE, t) => call.content_type = Some(t),
                Item::Text(Signal::PATH, t) => call.path = Some(t),
                Item::Content(c) => call.content = Some(c),
                _ => {}
            }
        }
        Ok(call)
    }
}

// Missing content has one fixed counter per direction. Share these values across
// calls, and retain the existing owned vector for counters returned by screening.
type Counts = Cow<'static, [Count]>;

const fn missing_content(direction: Direction) -> Count {
    Count {
        metric: Metric::Unscreened(Unscreened::ModuleError),
        guardrail: None,
        direction,
    }
}

static MISSING_SEND: [Count; 1] = [missing_content(Direction::Send)];
static MISSING_OUTPUT: [Count; 1] = [missing_content(Direction::Output)];

/// The pure answer for one call (never emits `VERB_REWRITE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Let the traffic through unchanged (with optional metric counts).
    Abstain(Counts),
    /// Refuse the call with operator text (audited; exposed only under `expose_message`).
    Reject(Cow<'static, str>, Counts),
    /// Fail closed: core applies the binding's `on_error` (propagating failure telemetry counts).
    Fail(&'static str, Counts),
}

/// Pure decision function: screens `call` at `point` in detect + block / shadow-audit mode.
pub(crate) fn decide(
    g: &Guardrails,
    point: Point,
    call: &Call<'_>,
    sha256: Option<Sha256Fn<'_>>,
    scratch: &mut Scratch,
) -> Answer {
    let (direction, role) = match (point, call.stage) {
        (Point::ROUTE, Some(stage::SEND)) => (Direction::Send, Role::Gate),
        (Point::ROUTE, Some(stage::OUTPUT)) => (Direction::Output, Role::Gate),
        (Point::NOTIFY, Some(stage::SEND)) => (Direction::Send, Role::Tap),
        (Point::NOTIFY, Some(stage::OUTPUT)) => (Direction::Output, Role::Tap),
        // Any other point/stage (e.g. routing candidate calls or non-send/output taps) is out of scope.
        _ => return Answer::Abstain(Cow::Borrowed(&[])),
    };
    let Some(content) = call.content else {
        let counts: Counts = Cow::Borrowed(match (call.resend, direction) {
            (true, _) => &[],
            (false, Direction::Send) => &MISSING_SEND,
            (false, Direction::Output) => &MISSING_OUTPUT,
        });
        return match role {
            Role::Gate => Answer::Fail(NO_CONTENT, counts),
            Role::Tap => Answer::Abstain(counts),
        };
    };
    let wire_format = call.wire_format.or(call.content_type).unwrap_or_default();
    let content_type = call.content_type.unwrap_or_default();
    let deadline = call.deadline_ms.and_then(Input::deadline_in_ms);
    let input = Input {
        bytes: content,
        direction,
        role,
        // 1.6.0 skips live redaction (`VERB_REWRITE`): every call runs read-only.
        grant: Grant::Ro,
        wire_format,
        content_type,
        path: call.path.unwrap_or_default(),
        prior_tail: call.prior_tail,
        // Hook ABI revision 2 carries PRIOR_TAIL bytes without a tail-at-start signal, so any non-empty tail
        // must conservatively resync rather than assume it begins at byte 0 of the unit.
        tail_at_start: false,
        release_len: call.release_len,
        is_final: call.is_final,
        deadline,
    };
    let verdict = g.screen_with_host(&input, scratch, sha256, DocumentReplay::Unavailable);
    // Honor S_RESEND failover deduplication: do not double-count findings already counted on an earlier attempt.
    let counts: Counts = if call.resend {
        Cow::Borrowed(&[])
    } else {
        Cow::Owned(verdict.counts)
    };
    if role == Role::Tap {
        return Answer::Abstain(counts);
    }
    match verdict.decision {
        Decision::Abstain => Answer::Abstain(counts),
        Decision::Reject(reason) => Answer::Reject(Cow::Owned(cold::rejected(&reason)), counts),
        // Safety belt: 1.6.0 never emits VERB_REWRITE; fail closed by blocking if redaction was requested.
        Decision::Fail(FailReason::Grant) | Decision::Rewrite(_) => {
            Answer::Reject(Cow::Borrowed(cold::REDACT_DISABLED), counts)
        }
        Decision::Fail(FailReason::Module(_)) => {
            Answer::Fail("guardrails: a module failed", counts)
        }
        Decision::Fail(FailReason::BudgetExhausted(_)) => {
            Answer::Fail("guardrails: a module budget was exhausted", counts)
        }
        Decision::Fail(FailReason::NeedsWhole(_)) => {
            Answer::Fail("guardrails: rule requires whole delivery", counts)
        }
        Decision::Fail(FailReason::Deadline) => {
            Answer::Fail("guardrails: the deadline passed", counts)
        }
        Decision::Fail(FailReason::Malformed) => {
            Answer::Fail("guardrails: the content is not the format stated", counts)
        }
    }
}

fn dir_label(dir: Direction) -> &'static str {
    match dir {
        Direction::Send => "send",
        Direction::Output => "output",
    }
}

fn unscreened_label(u: Unscreened) -> &'static str {
    match u {
        Unscreened::Binary => "binary",
        Unscreened::UnknownFormat => "unknown_format",
        Unscreened::Deadline => "deadline",
        Unscreened::ModuleError => "module_error",
        Unscreened::BudgetExhausted => "budget_exhausted",
        Unscreened::NeedsWhole => "needs_whole",
        Unscreened::ShortTail => "short_tail",
        Unscreened::SplitUnmasked => "split_unmasked",
        Unscreened::Signed => "signed",
        Unscreened::Degraded => "degraded",
    }
}

/// Emit aggregated `METRIC` counter observations into the hook answer after `VERDICT`.
fn emit_counts(out: &mut Opinion<'_, '_>, counts: &[Count]) {
    if counts.is_empty() {
        return;
    }
    let mut totals: BTreeMap<(u32, &str, &'static str), u64> = BTreeMap::new();
    for c in counts {
        let dir = dir_label(c.direction);
        let (id, first): (u32, &str) = match c.metric {
            Metric::Detected => (M_DETECTED, c.guardrail.as_deref().unwrap_or("")),
            Metric::Blocked | Metric::Masked | Metric::Stripped => {
                (M_BLOCKED, c.guardrail.as_deref().unwrap_or(""))
            }
            Metric::Logged => (M_LOGGED, c.guardrail.as_deref().unwrap_or("")),
            Metric::Alerted => (M_ALERTED, c.guardrail.as_deref().unwrap_or("")),
            Metric::WouldBlock | Metric::WouldMask | Metric::WouldStrip => {
                (M_WOULD_BLOCK, c.guardrail.as_deref().unwrap_or(""))
            }
            Metric::WouldAlert => (M_WOULD_ALERT, c.guardrail.as_deref().unwrap_or("")),
            Metric::Unscreened(reason) => (M_UNSCREENED, unscreened_label(reason)),
        };
        *totals.entry((id, first, dir)).or_insert(0) += 1;
    }
    for ((id, first, dir), n) in totals {
        // Best-effort after VERDICT: if the answer buffer fills, the verdict itself is already recorded.
        if out.count(id, n, &[first, dir]).is_err() {
            break;
        }
    }
}

std::thread_local! {
    /// The worker's screening buffers, reused across its calls.
    static SCRATCH: RefCell<Scratch> = RefCell::new(Scratch::default());
}

/// The hook instance: one opened [`Guardrails`] compiled for 1.6.0 block / shadow-audit mode.
pub struct GuardrailsHook {
    g: Guardrails,
}

impl Plugin for GuardrailsHook {
    const SCHEMA: &'static str = busbar_hook_guardrails::SCHEMA;

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let settings = if settings.is_empty() {
            b"{}".as_slice()
        } else {
            settings
        };
        match Guardrails::open(settings) {
            Ok(g) => Ok(GuardrailsHook { g }),
            Err(e) => Err(Fail::refused_because(refused::R_CONFIG, e)),
        }
    }

    fn describe(d: &mut Describe<'_>) {
        // Sync hot-path (`M_ON`) at POINT_ROUTE (`STAGE_SEND` / `STAGE_OUTPUT` gates) and POINT_NOTIFY
        // (async shadow-audit taps). No strategy word (`guardrails` is a plugin alias, not a routing strategy).
        d.points(&[Point::ROUTE, Point::NOTIFY]);
        d.metric(
            M_DETECTED,
            metric_kind::COUNTER,
            "guardrail_detected_total",
            "Guardrail detections by guardrail id and direction.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_BLOCKED,
            metric_kind::COUNTER,
            "guardrail_blocked_total",
            "Guardrail blocks enforced at a gate by guardrail id and direction.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_LOGGED,
            metric_kind::COUNTER,
            "guardrail_logged_total",
            "Guardrail findings logged by guardrail id and direction.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_ALERTED,
            metric_kind::COUNTER,
            "guardrail_alerted_total",
            "Guardrail findings alerted by guardrail id and direction.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_WOULD_BLOCK,
            metric_kind::COUNTER,
            "guardrail_would_block_total",
            "Guardrail findings that would block if enforced (shadow-audit / monitor mode).",
            &["guardrail", "direction"],
        );
        d.metric(
            M_WOULD_ALERT,
            metric_kind::COUNTER,
            "guardrail_would_alert_total",
            "Guardrail findings that would alert if enforced (monitor mode).",
            &["guardrail", "direction"],
        );
        d.metric(
            M_UNSCREENED,
            metric_kind::COUNTER,
            "guardrail_unscreened_total",
            "Unscreened content events by reason and direction.",
            &["reason", "direction"],
        );
    }
}

impl Hook for GuardrailsHook {
    const WANTS_CONTENT: bool = true;

    fn on(
        &self,
        cx: Ctx<'_>,
        point: Point,
        view: View<'_>,
        out: &mut Opinion<'_, '_>,
    ) -> Result<(), Fail> {
        let call = Call::read(view)?;
        let host = cx.services();
        let sha256: Sha256Fn<'_> = &|data: &[u8]| -> Option<[u8; 32]> {
            let mut digest = Digest::empty();
            host.digest_into(Hash::Sha256, data, &mut digest).ok()?;
            digest.as_slice().try_into().ok()
        };
        let answer = SCRATCH.with(|s| match s.try_borrow_mut() {
            Ok(mut scratch) => decide(&self.g, point, &call, Some(sha256), &mut scratch),
            // Only on a re-entrant call: screen with fresh buffers rather than fail.
            Err(_) => decide(&self.g, point, &call, Some(sha256), &mut Scratch::default()),
        });
        match answer {
            Answer::Abstain(counts) => {
                out.abstain()?;
                emit_counts(out, &counts);
            }
            Answer::Reject(message, counts) => {
                out.reject(None, &message)?;
                emit_counts(out, &counts);
            }
            Answer::Fail(why, counts) => {
                emit_counts(out, &counts);
                return Err(Fail::failed_because(failed::F_INTERNAL, why));
            }
        }
        Ok(())
    }
}

// `former_names`: the alias word an operator writes as `module: guardrails` (`plugins.yaml` alias).
busbar_plugin_sdk::typed_plugin!(
    Hook,
    GuardrailsHook,
    former_names: "guardrails",
    name: "busbar-hook-guardrails"
);

#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;
