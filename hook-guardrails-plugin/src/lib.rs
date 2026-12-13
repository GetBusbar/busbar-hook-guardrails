// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `guardrails` hook as a droppable busbar plugin: the `cdylib` a signed tarball carries (`kind: hook`,
//! alias `guardrails`).
//!
//! This plugin operates over Hook ABI revision 2 (`M_ON` sync hot path) with the four-action policy model
//! (`audit`, `block`, `mask`, `strip`), supporting inline redaction (`VERB_REWRITE`) under `Grant::Rw`:
//!
//! - **`STAGE_SEND` gate (`POINT_ROUTE`, `S_STAGE = STAGE_SEND`)**: screens upstream-bound wire bytes and
//!   executes rule actions (`audit` -> `ABSTAIN`, `mask`/`strip` -> `VERB_REWRITE` under `Grant::Rw`,
//!   `block` -> `VERB_REJECT`), failing closed on error.
//! - **`STAGE_OUTPUT` gate (`POINT_ROUTE`, `S_STAGE = STAGE_OUTPUT`)**: screens response wire bytes (with
//!   optional `PRIOR_TAIL` and `S_RELEASE_LEN`) and executes rule actions (`audit` -> `ABSTAIN`,
//!   `mask`/`strip` -> `VERB_REWRITE` under `Grant::Rw`, `block` -> `VERB_REJECT`).
//! - **`POINT_NOTIFY` async tap (`STAGE_SEND` / `STAGE_OUTPUT`)**: audit-only observer that always abstains
//!   and emits `METRIC` observations (`detected`, `audited`, `would_mask`, `would_strip`, `would_block`,
//!   and `unscreened` counters) without modifying or blocking traffic.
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
