// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `guardrails` hook as a droppable busbar plugin: the `cdylib` a signed tarball carries (`kind: hook`,
//! alias `guardrails`).
//!
//! In 1.6.0 this plugin operates in **detect + block / shadow-audit** mode over Hook ABI revision 2
//! (`M_ON` sync hot path, zero live stream redaction / `VERB_REWRITE`):
//!
//! - **`STAGE_SEND` gate (`POINT_ROUTE`, `S_STAGE = STAGE_SEND`)**: screens upstream-bound wire bytes and
//!   returns `ABSTAIN` or `REJECT` (pack/definition `mask`/`strip` defaults enforce as `block`).
//! - **`STAGE_OUTPUT` gate (`POINT_ROUTE`, `S_STAGE = STAGE_OUTPUT`)**: screens response wire bytes (with
//!   optional `PRIOR_TAIL` and `S_RELEASE_LEN`) and returns `ABSTAIN` or `REJECT`.
//! - **`POINT_NOTIFY` async tap (`STAGE_SEND` / `STAGE_OUTPUT`)**: shadow-audits traffic, always abstains,
//!   and emits `METRIC` observations for every detected/would-block/logged/alerted/unscreened counter.
//!
//! With the `dropped-in` feature the crate exports [`PLUGIN`] as this image's ONE symbol, `busbar_plugin`,
//! via `busbar_plugin_sdk::export!`. No `unsafe` exists in this crate.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_hook_guardrails as logic;

mod cold;
// busbar:request-path
/// Hook C-ABI door mapping `STAGE_SEND`, `STAGE_OUTPUT`, and `POINT_NOTIFY` calls onto `Guardrails`.
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod door;

pub use door::{GuardrailsHook, PLUGIN};

/// The exported symbol, behind `dropped-in` (the cdylib image only).
#[cfg(feature = "dropped-in")]
mod exported {
    busbar_plugin_sdk::export!(crate::PLUGIN);
}
