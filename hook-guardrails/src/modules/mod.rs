// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Detector modules: deterministic detection that a regex can't express (URL parsing for SSRF, shell and SQL
//! tokenising, JSON Schema, hidden-Unicode runs, markdown image exfiltration, size and parameter limits…).
//!
//! One file per module, each exporting `pub const NAME: &str` and `pub fn open(cx: &OpenCx) -> Result<Box<dyn
//! ModuleInstance>, String>`. `build.rs` finds the files by scanning this directory. A definition
//! variant names its module with `module: <NAME>`; the module reports findings by variant id.
//!
//! Rules every module follows:
//! * no I/O, no clocks, no randomness, no global state; deterministic for the same input and settings;
//! * bounded work: linear in the input, or an explicit cap. The engine checks the call deadline between
//!   modules, not inside one, so a module's own work must stay bounded;
//! * offsets are byte offsets into the text it was given;
//! * no panics on any input (the engine isolates a panic anyway, GUARDRAILS §1.1).

use crate::adapters::Parsed;
use crate::settings::Scope;
use crate::types::{Direction, SpanKind};

/// A module finding.
#[derive(Clone, Debug, PartialEq)]
pub struct ModFinding {
    /// The variant id (within the guardrail).
    pub variant: String,
    /// Start in the text (`0..0` for a whole-call finding from `check_call`).
    pub start: usize,
    /// End in the text.
    pub end: usize,
    /// Confidence 0..=1.
    pub confidence: f32,
    /// Offsets are in `ScanCx::decoded` (the text before normalisation) instead of the scan text.
    pub decoded: bool,
}

/// What `open` gets.
pub struct OpenCx<'a> {
    /// The guardrail id.
    pub guardrail: &'a str,
    /// This guardrail's `params` from settings (`null` when none).
    pub params: &'a serde_json::Value,
    /// Resolved scope settings.
    pub scope: &'a Scope,
}

/// What `scan` gets besides the text.
pub struct ScanCx<'a> {
    /// The span kind.
    pub kind: SpanKind,
    /// Send or output.
    pub direction: Direction,
    /// The request path.
    pub path: &'a str,
    /// A history span (not new).
    pub history: bool,
    /// The decoded text before normalisation (equal to the scan text when it was plain ASCII). Use it to see
    /// what normalisation removes (invisible characters, compatibility forms); report such findings with
    /// `decoded: true`.
    pub decoded: &'a [u8],
}

/// What `check_call` gets.
pub struct CallCx<'a> {
    /// The whole content.
    pub bytes: &'a [u8],
    /// Send or output.
    pub direction: Direction,
    /// The request path.
    pub path: &'a str,
    /// The content type.
    pub content_type: &'a str,
    /// The adapter's output.
    pub parsed: &'a Parsed,
    /// The last window of the unit (`S_FINAL`).
    pub is_final: bool,
}

/// An opened module.
pub trait ModuleInstance: Send + Sync {
    /// Scan one stream's text.
    fn scan(&self, _text: &[u8], _cx: &ScanCx<'_>, _out: &mut Vec<ModFinding>) {}
    /// Whole-call checks (size, parameter limits). Findings use `0..0`.
    fn check_call(&self, _cx: &CallCx<'_>, _out: &mut Vec<ModFinding>) {}
}

/// A module that reports nothing: what a module with required settings opens as when the operator has not
/// set them yet (`params` is `null`), so a pack or a compile check can name the guardrail without failing.
pub struct Inert;

impl ModuleInstance for Inert {}

/// `s` in the form the engine's scan text holds it (per-character NFKC, default-ignorable characters dropped,
/// decimal digits folded to ASCII), so an operator term or canary compares equal to the text it should match.
pub fn scan_form(s: &str) -> String {
    let mut st = crate::view::Stream::new(SpanKind::User, true, false);
    st.push(0, s.len(), crate::view::Enc::Raw, s.as_bytes(), None);
    st.normalise();
    String::from_utf8_lossy(st.scan_text().0).into_owned()
}

/// A module's opener.
pub type Opener = fn(&OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String>;

mod generated {
    #![allow(missing_docs, unused_imports)]
    use super::{CallCx, Inert, ModFinding, ModuleInstance, OpenCx, Opener, ScanCx};
    include!(concat!(env!("OUT_DIR"), "/modules_gen.rs"));
}

/// Find a module opener by name.
pub fn opener(name: &str) -> Option<Opener> {
    generated::OPENERS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, f)| *f)
}
