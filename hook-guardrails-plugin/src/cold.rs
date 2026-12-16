// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: refusal text the door builds only when a gate rejects a call. Every fn is
//! out of line and holds no loop.

use busbar_hook_guardrails::RejectReason;

const REDACT_DISABLED: &str = "guardrails: blocked by policy (redaction is disabled in 1.6.0)";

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

/// The refusal for a call that asked for redaction: 1.6.0 never rewrites, so it blocks instead.
#[cold]
#[inline(never)]
pub(crate) fn redaction_disabled() -> String {
    REDACT_DISABLED.to_owned()
}
