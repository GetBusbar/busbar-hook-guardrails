// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a call returns: a decision and its counters.

use std::sync::Arc;

use crate::types::Direction;

/// The call's decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Send the bytes unchanged.
    Abstain,
    /// Send these bytes instead (x′).
    Rewrite(Vec<u8>),
    /// Halt: a policy refusal (audited as a veto).
    Reject(RejectReason),
    /// The guardrail could not do its job; a gate fails closed (audited as *failed*, never as a veto).
    Fail(FailReason),
}

/// Why a call was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectReason {
    /// A guardrail enforcing `block` matched.
    Blocked(Arc<str>),
    /// A finding in a signed span under `signed_finding: block`.
    Signed(Arc<str>),
    /// A split value that couldn't be masked whole under `split_finding: block`.
    Split(Arc<str>),
    /// A text format with no adapter.
    UnknownFormat,
    /// An opaque part under `opaque: reject`.
    Opaque,
    /// A logprobs request while a windowed output gate enforces (GUARDRAILS §2).
    Logprobs,
}

/// Why a call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailReason {
    /// A module panicked or errored.
    Module(Arc<str>),
    /// A module exhausted its decode, assembly, or validation work budget before screening the full input.
    BudgetExhausted(Arc<str>),
    /// A guardrail requiring whole-unit delivery received a windowed call.
    NeedsWhole(Arc<str>),
    /// The deadline passed.
    Deadline,
    /// A mask or strip was needed but the grant is `ro`.
    Grant,
    /// An adapted format was malformed.
    Malformed,
}

/// The counters (GUARDRAILS §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Metric {
    /// `guardrail_detected_total`.
    Detected,
    /// `guardrail_masked_total`.
    Masked,
    /// `guardrail_stripped_total`.
    Stripped,
    /// `guardrail_blocked_total`.
    Blocked,
    /// `guardrail_logged_total`.
    Logged,
    /// `guardrail_alerted_total`.
    Alerted,
    /// `guardrail_would_mask_total`.
    WouldMask,
    /// `guardrail_would_strip_total`.
    WouldStrip,
    /// `guardrail_would_block_total`.
    WouldBlock,
    /// `guardrail_would_alert_total`: a monitor-mode variant whose action is `alert`.
    WouldAlert,
    /// `guardrail_unscreened_total{reason}`.
    Unscreened(Unscreened),
}

/// `guardrail_unscreened_total` reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unscreened {
    /// An opaque part.
    Binary,
    /// No adapter.
    UnknownFormat,
    /// Deadline hit (tap).
    Deadline,
    /// A module failed (tap or gate).
    ModuleError,
    /// A module exhausted its decode, assembly, or validation budget before screening the full input.
    BudgetExhausted,
    /// Needs `whole`.
    NeedsWhole,
    /// Tail too short to see a value whole.
    ShortTail,
    /// A split value couldn't be masked whole.
    SplitUnmasked,
    /// A finding in a signed span was left unedited.
    Signed,
    /// The window started mid-document; scanned as raw text.
    Degraded,
}

/// One counter increment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Count {
    /// Which counter.
    pub metric: Metric,
    /// The guardrail, when the counter has one.
    pub guardrail: Option<Arc<str>>,
    /// The direction label.
    pub direction: Direction,
}

/// A call's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The decision.
    pub decision: Decision,
    /// Counter increments.
    pub counts: Vec<Count>,
}
