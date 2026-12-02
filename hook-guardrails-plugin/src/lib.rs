// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `guardrails` hook as a droppable busbar plugin.
//!
//! PENDING the 1.6.0 hook ABI (DESIGN E2: `STAGE_SEND`, `S_WIRE_FORMAT`, `S_RELEASE_LEN`, `S_GRANT`,
//! `PRIOR_TAIL`, `POINT_NOTIFY` for taps). When it lands, this crate maps each send or output call onto
//! [`busbar_hook_guardrails::Guardrails::screen`] and its [`busbar_hook_guardrails::Verdict`] onto
//! `abstain` / `rewrite(x′)` / `reject`, and emits the verdict's counters as METRIC records. Nothing else lives
//! here: all behaviour is in the logic crate.

pub use busbar_hook_guardrails as logic;
