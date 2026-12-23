// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook's door: the `Hook` kind over the logic crate (`M_ON` sync hot path, Hook ABI revision 2).
//!
//! - **`tap` (`Point::NOTIFY`, default):** off-path audit observer on `STAGE_SEND` / `STAGE_OUTPUT` wire
//!   bytes. Always emits `ABSTAIN` and records `METRIC` counters; never alters or blocks traffic.
//! - **`gate` (`Point::ROUTE`):** inline policy enforcement on `STAGE_SEND` / `STAGE_OUTPUT` wire bytes.
//!   Executes rule actions (`audit` -> `ABSTAIN`, `mask`/`strip` -> `VERB_REWRITE` under `GRANT_RW`,
//!   `block` -> `VERB_REJECT`), failing closed on error.
//! - Engine-supplied plane-agnostic metadata (`P_FIELD`: `plane`, `provider`, `origin`, `destination`;
//!   `S_MESSAGE_KIND`: text vs binary) lets guardrails work uniformly across every Busbar plane.
//! - Tool-description pinning (`injection.tool-description`) delegates SHA-256 directly to the Engine's host
//!   FIPS crypto service (`HostExt::digest_into(Hash::Sha256, ...)`).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;

use busbar_hook_guardrails::engine::DocumentReplay;
use busbar_hook_guardrails::modules::Sha256Fn;
use busbar_hook_guardrails::{
    Count, Decision, Direction, EngineMeta, FailReason, Grant, Guardrails, Input, MessageKind,
    Metric, Role, Scratch, Unscreened,
};
use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::hook::{
    grant, message_kind, stage, Hook, HookDescribe, Item, Malformed, Opinion, Point, Signal, View,
};
use busbar_plugin_sdk::typed::{failed, metric_kind, refused, Ctx, Describe, Fail, Plugin};

use crate::cold;

/// Metric declaration IDs (positions in `D_METRIC`).
const M_DETECTED: u32 = 0;
const M_AUDITED: u32 = 1;
const M_MASKED: u32 = 2;
const M_STRIPPED: u32 = 3;
const M_BLOCKED: u32 = 4;
const M_WOULD_MASK: u32 = 5;
const M_WOULD_STRIP: u32 = 6;
const M_WOULD_BLOCK: u32 = 7;
const M_UNSCREENED: u32 = 8;

const NO_CONTENT: &str = "guardrails: the call was lent no content (bind it with prompt: ro or rw)";

/// What one Hook revision-2 call was lent in its view.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Call<'a> {
    /// `S_STAGE`, when stated (`STAGE_SEND`, `STAGE_OUTPUT`, etc.).
    pub(crate) stage: Option<u64>,
    /// `S_GRANT` (`GRANT_RO` or `GRANT_RW`; defaults to `Ro` when absent).
    pub(crate) grant: Option<u64>,
    /// `S_MESSAGE_KIND` (`MESSAGE_TEXT` or `MESSAGE_BINARY`).
    pub(crate) message_kind: Option<u64>,
    /// `S_WIRE_FORMAT` (provider protocol / ingress label).
    pub(crate) wire_format: Option<&'a str>,
    /// `S_CONTENT_TYPE`.
    pub(crate) content_type: Option<&'a str>,
    /// `S_PATH` (request path, query stripped), falling back to `S_HEAD_PATH`.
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
    /// Engine-supplied plane-agnostic metadata hints (`P_FIELD`).
    pub(crate) meta: EngineMeta<'a>,
}

impl<'a> Call<'a> {
    /// Read the view's items and optional `PRIOR_TAIL`.
    pub(crate) fn read(view: View<'a>) -> Result<Call<'a>, Malformed> {
        let mut call = Call {
            prior_tail: view.prior_tail()?.unwrap_or(&[]),
            ..Call::default()
        };
        let mut head_path: Option<&'a str> = None;
        for item in view.items() {
            match item? {
                Item::Fact(Signal::STAGE, v) => call.stage = Some(v),
                Item::Fact(Signal::GRANT, v) => call.grant = Some(v),
                Item::Fact(Signal::MESSAGE_KIND, v) => call.message_kind = Some(v),
                Item::Fact(Signal::DEADLINE_MS, v) => call.deadline_ms = Some(v),
                Item::Fact(Signal::RELEASE_LEN, v) => {
                    call.release_len = usize::try_from(v).ok();
                }
                Item::Fact(Signal::FINAL, v) => call.is_final = v != 0,
                Item::Fact(Signal::RESEND, v) => call.resend = v != 0,
                Item::Text(Signal::WIRE_FORMAT, t) => call.wire_format = Some(t),
                Item::Text(Signal::CONTENT_TYPE, t) => call.content_type = Some(t),
                Item::Text(Signal::PATH, t) => call.path = Some(t),
                Item::Text(Signal::HEAD_PATH, t) => head_path = Some(t),
                Item::Text(Signal::STAGE_MEMBER, t) if call.meta.provider.is_empty() => {
                    call.meta.provider = t;
                }
                Item::Field(k, v) => {
                    if let Ok(text) = core::str::from_utf8(v) {
                        match k {
                            "plane" => call.meta.plane = text,
                            "provider" => call.meta.provider = text,
                            "origin" => call.meta.origin = text,
                            "destination" => call.meta.destination = text,
                            _ => {}
                        }
                    }
                }
                Item::Content(c) => call.content = Some(c),
                _ => {}
            }
        }
        if call.path.is_none() {
            call.path = head_path;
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

/// The pure answer for one call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Let the traffic through unchanged (with optional metric counts).
    Abstain(Counts),
    /// Replace wire bytes (`mask` / `strip`, requires `GRANT_RW`).
    Rewrite(Vec<u8>, Counts),
    /// Refuse the call with operator text (audited; exposed only under `expose_message`).
    Reject(Cow<'static, str>, Counts),
    /// Fail closed: core applies the binding's `on_error` (propagating failure telemetry counts).
    Fail(&'static str, Counts),
}

/// Pure decision function: screens `call` at `point` as a `gate` (inline) or `tap` (audit-only).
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
    let wire_format = call.wire_format.unwrap_or_default();
    let content_type = call.content_type.unwrap_or_default();
    let grant_level = match call.grant {
        Some(grant::RW) if role == Role::Gate => Grant::Rw,
        _ => Grant::Ro,
    };
    let msg_kind = match call.message_kind {
        Some(message_kind::TEXT) => Some(MessageKind::Text),
        Some(message_kind::BINARY) => Some(MessageKind::Binary),
        _ => None,
    };
    let deadline = call.deadline_ms.and_then(Input::deadline_in_ms);
    let input = Input {
        bytes: content,
        direction,
        role,
        grant: grant_level,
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
        message_kind: msg_kind,
        meta: call.meta,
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
        Decision::Rewrite(bytes) => Answer::Rewrite(bytes, counts),
        Decision::Reject(reason) => Answer::Reject(Cow::Owned(cold::rejected(&reason)), counts),
        Decision::Fail(FailReason::Grant) => {
            Answer::Fail("guardrails: mask/strip requires prompt: rw", counts)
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
            Metric::Audited => (M_AUDITED, c.guardrail.as_deref().unwrap_or("")),
            Metric::Masked => (M_MASKED, c.guardrail.as_deref().unwrap_or("")),
            Metric::Stripped => (M_STRIPPED, c.guardrail.as_deref().unwrap_or("")),
            Metric::Blocked => (M_BLOCKED, c.guardrail.as_deref().unwrap_or("")),
            Metric::WouldMask => (M_WOULD_MASK, c.guardrail.as_deref().unwrap_or("")),
            Metric::WouldStrip => (M_WOULD_STRIP, c.guardrail.as_deref().unwrap_or("")),
            Metric::WouldBlock => (M_WOULD_BLOCK, c.guardrail.as_deref().unwrap_or("")),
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

/// The hook instance: one opened [`Guardrails`] supporting `audit`, `mask`, `strip`, and `block`.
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
        // (async audit taps). No strategy word (`guardrails` is a plugin alias, not a routing strategy).
        d.points(&[Point::ROUTE, Point::NOTIFY]);
        d.metric(
            M_DETECTED,
            metric_kind::COUNTER,
            "guardrail_detected_total",
            "Guardrail detections by guardrail id and direction.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_AUDITED,
            metric_kind::COUNTER,
            "guardrail_audited_total",
            "Guardrail findings audited without modifying traffic by guardrail id and direction.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_MASKED,
            metric_kind::COUNTER,
            "guardrail_masked_total",
            "Guardrail findings masked inline at a gate by guardrail id and direction.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_STRIPPED,
            metric_kind::COUNTER,
            "guardrail_stripped_total",
            "Guardrail findings stripped inline at a gate by guardrail id and direction.",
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
            M_WOULD_MASK,
            metric_kind::COUNTER,
            "guardrail_would_mask_total",
            "Guardrail findings observed on a tap that would mask on a gate.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_WOULD_STRIP,
            metric_kind::COUNTER,
            "guardrail_would_strip_total",
            "Guardrail findings observed on a tap that would strip on a gate.",
            &["guardrail", "direction"],
        );
        d.metric(
            M_WOULD_BLOCK,
            metric_kind::COUNTER,
            "guardrail_would_block_total",
            "Guardrail findings observed on a tap that would block on a gate.",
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
            Answer::Rewrite(bytes, counts) => {
                out.rewrite(&bytes)?;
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
