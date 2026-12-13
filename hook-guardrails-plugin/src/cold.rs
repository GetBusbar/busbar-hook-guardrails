// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: text the door builds only when a gate rejects or fails a call. Every fn is out
//! of line and holds no loop.

use std::borrow::Cow;

use busbar_hook_guardrails::{FailReason, RejectReason};

/// The operator's reason for a refusal (never carries a `BUSBAR-` error code).
#[cold]
#[inline(never)]
pub(crate) fn rejected(reason: &RejectReason) -> String {
    match reason {
        RejectReason::Blocked(id) => format!("guardrails: blocked by {id}"),
        RejectReason::Signed(id) => format!("guardrails: {id} found in a signed span"),
        RejectReason::Split(id) => format!("guardrails: {id} split across windows"),
        RejectReason::UnknownFormat => "guardrails: the content format is not screened".to_owned(),
        RejectReason::Opaque => {
            "guardrails: the content has a part no detector can read".to_owned()
        }
        RejectReason::Logprobs => "guardrails: logprobs are refused".to_owned(),
    }
}

/// Why a gate could not screen a call, naming the guardrail at fault when there is one.
#[cold]
#[inline(never)]
pub(crate) fn failed(reason: &FailReason) -> Cow<'static, str> {
    match reason {
        FailReason::Module(id) => Cow::Owned(format!("guardrails: {id} failed")),
        FailReason::BudgetExhausted(id) => Cow::Owned(format!(
            "guardrails: {id} ran out of budget before the end of the content"
        )),
        FailReason::NeedsWhole(id) => Cow::Owned(format!(
            "guardrails: {id} needs the whole content in one delivery"
        )),
        FailReason::Deadline => Cow::Borrowed("guardrails: the deadline passed"),
        FailReason::Grant => Cow::Borrowed("guardrails: mask/strip requires prompt: rw"),
        FailReason::Malformed => Cow::Borrowed("guardrails: the content is not the format stated"),
    }
}
