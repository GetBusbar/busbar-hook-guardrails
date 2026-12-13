// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **Busbar guardrails**: deterministic PII, secrets, prompt-injection, agent-safety and content checks over the
//! wire bytes a 1.6.0 `send` or `output` hook sees. No ML.
//!
//! One engine, one definition file per guardrail (`definitions/<id>/def.yaml`), validators and modules where a
//! regex isn't enough. The plugin crate maps the hook ABI onto [`Guardrails::screen`].
//!
//! ```text
//! wire bytes ─► adapter ─► streams (kind, new/history, signed, open; segments mapped to wire bytes)
//!            ─► normalised view (only for non-ASCII text)
//!            ─► keyword automaton + pattern set ─► find ─► stopwords/entropy ─► validators ─► allowlists ─► context
//!            ─► group overlaps ─► resolve action (operator > pack > default; per kind) ─► window rules
//!            ─► abstain | rewrite(x′) | reject | fail
//! ```
//!
//! Designs: `GUARDRAILS.md` (catalogue, packaging) and `DESIGN.md` (the 1.6.0 hook modifications).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapters;
pub mod compile;
pub mod def;
pub mod engine;
pub mod framing;
pub mod gitleaks;
pub mod json;
pub mod modules;
pub mod registry;
pub mod rewrite;
pub mod scan;
pub(crate) mod schema;
pub mod settings;
pub mod testkit;
pub mod types;
pub mod validators;
pub mod verdict;
pub mod view;

pub use engine::{Guardrails, Input, Scratch};
pub use types::{Action, Direction, Grant, Mode, Role, SpanKind};
pub use verdict::{Count, Decision, FailReason, Metric, RejectReason, Unscreened, Verdict};

/// The package name a signed tarball of this plugin states.
pub const NAME: &str = "busbar-hook-guardrails";

/// The alias a hook reference names this plugin by (`module: guardrails`).
pub const ALIAS: &str = "guardrails";

/// The JSON Schema core validates plugin settings against before `open`.
pub const SCHEMA: &str = include_str!("../settings.schema.json");
