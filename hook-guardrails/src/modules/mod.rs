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
    /// The span text may not start where the span starts: the window continues a unit whose start is no longer in
    /// the parse buffer (the stream was resynced inside `PRIOR_TAIL`, or that tail is raw context), so the start
    /// of the text is somewhere in the middle of the response.
    pub continued: bool,
}

/// What `check_call` gets.
pub struct CallCx<'a> {
    /// The content. For a continued stream that resyncs (SSE, a JSON-array stream, an AWS event stream) it is
    /// `PRIOR_TAIL` from its resync point followed by the window, so an event or element that straddles the
    /// window start is whole; `bytes[..prefix_len]` is that released context.
    pub bytes: &'a [u8],
    /// Length of the released context at the start of `bytes` (0 when there is none).
    pub prefix_len: usize,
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
    /// How the engine framed the body (the module reads it the same way).
    pub framing: crate::framing::Framing,
}

impl<'a> CallCx<'a> {
    /// The window alone: `bytes` without the released context.
    pub fn window(&self) -> &'a [u8] {
        self.bytes.get(self.prefix_len..).unwrap_or_default()
    }
}

/// Host-supplied FIPS SHA-256 digester (`busbar_plugin_sdk::host::HostExt::digest_into`).
pub type Sha256Fn<'a> = &'a dyn Fn(&[u8]) -> Option<[u8; 32]>;

/// Outcome of a module scan or whole-call check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ModuleOutcome {
    /// The module screened the full input within its configured budgets.
    #[default]
    Complete,
    /// The module hit a decode, assembly, or validation budget before screening the entire input.
    BudgetExhausted,
}

/// An opened module.
pub trait ModuleInstance: Send + Sync {
    /// Whether this module is an inert no-op placeholder (opened without required params).
    fn is_inert(&self) -> bool {
        false
    }
    /// Whether this module requires whole-unit delivery (`prior_tail.is_empty() && is_final`) in `dir`.
    fn requires_whole(&self, _dir: Direction) -> bool {
        false
    }
    /// Whether this module requires structured protocol parsing rather than degraded raw text at a gate.
    fn requires_structured(&self, _dir: Direction) -> bool {
        false
    }
    /// Whether `scan` should run an additional pass over the inner-unescaped view of a structured tool call's
    /// arguments. Text-matching modules override this to `true`; modules that already decode JSON escapes or
    /// inspect `ScanCx::decoded` leave it `false` so unescaped quotes do not break JSON tokenisers.
    fn scans_unescaped_tool_call(&self) -> bool {
        false
    }
    /// Scan one stream's text.
    fn scan(&self, _text: &[u8], _cx: &ScanCx<'_>, _out: &mut Vec<ModFinding>) {}
    /// Scan one stream's text with an optional host SHA-256 digester and whether the span came from a
    /// structured tool definition (verified in `check_call_with_sha256` by `(tool_name, canonical_tool_json)`).
    fn scan_with_host(
        &self,
        text: &[u8],
        cx: &ScanCx<'_>,
        _sha256: Option<Sha256Fn<'_>>,
        _from_structured_tool: bool,
        out: &mut Vec<ModFinding>,
    ) {
        self.scan(text, cx, out);
    }
    /// Scan one stream's text, returning whether screening completed within budgets.
    fn scan_with_host_checked(
        &self,
        text: &[u8],
        cx: &ScanCx<'_>,
        sha256: Option<Sha256Fn<'_>>,
        from_structured_tool: bool,
        out: &mut Vec<ModFinding>,
    ) -> ModuleOutcome {
        self.scan_with_host(text, cx, sha256, from_structured_tool, out);
        ModuleOutcome::Complete
    }
    /// Whole-call checks (size, parameter limits). Findings use `0..0`.
    fn check_call(&self, _cx: &CallCx<'_>, _out: &mut Vec<ModFinding>) {}
    /// Whole-call checks with an optional host SHA-256 digester.
    fn check_call_with_sha256(
        &self,
        cx: &CallCx<'_>,
        _sha256: Option<Sha256Fn<'_>>,
        out: &mut Vec<ModFinding>,
    ) {
        self.check_call(cx, out);
    }
    /// Whole-call checks with an optional host SHA-256 digester, returning whether screening completed
    /// within budgets.
    fn check_call_with_sha256_checked(
        &self,
        cx: &CallCx<'_>,
        sha256: Option<Sha256Fn<'_>>,
        out: &mut Vec<ModFinding>,
    ) -> ModuleOutcome {
        self.check_call_with_sha256(cx, sha256, out);
        ModuleOutcome::Complete
    }
}

/// A module that reports nothing: what a module with required settings opens as when the operator has not
/// set them yet (`params` is `null`), so a pack or a compile check can name the guardrail without failing.
pub struct Inert;

impl ModuleInstance for Inert {
    fn is_inert(&self) -> bool {
        true
    }
}

/// `s` in the form the engine's scan text holds it (per-character NFKC, default-ignorable characters dropped,
/// decimal digits folded to ASCII), so an operator term or canary compares equal to the text it should match.
pub fn scan_form(s: &str) -> String {
    let mut st = crate::view::Stream::new(SpanKind::User, true, false);
    st.push(0, s.len(), crate::view::Enc::Raw, s.as_bytes(), None);
    st.normalise();
    String::from_utf8_lossy(st.scan_text().0).into_owned()
}

/// The `allow_hosts` param of the URL modules (`agent_ssrf`, `exfil_markdown`, `url_exfil_shape`): `params` is
/// `null` or an object whose only key is `allow_hosts`, an array of strings. Each entry, trimmed, is checked and
/// canonicalised by `canon`, which returns `None` for one it refuses (`what` says what an entry must be).
pub(crate) fn parse_allow_hosts<T>(
    g: &str,
    params: &serde_json::Value,
    what: &str,
    mut canon: impl FnMut(&str) -> Option<T>,
) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    match params {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                if k != "allow_hosts" {
                    return Err(format!("{g}: unknown param `{k}` (only allow_hosts)"));
                }
                let list = v.as_array().ok_or_else(|| {
                    format!("{g}: params.allow_hosts must be an array of strings")
                })?;
                for (i, e) in list.iter().enumerate() {
                    let s = e
                        .as_str()
                        .ok_or_else(|| format!("{g}: params.allow_hosts[{i}] must be a string"))?
                        .trim();
                    out.push(canon(s).ok_or_else(|| {
                        format!("{g}: params.allow_hosts[{i}] ({s:?}) must be {what}")
                    })?);
                }
            }
        }
        _ => {
            return Err(format!(
                "{g}: params must be an object with optional allow_hosts"
            ))
        }
    }
    Ok(out)
}

/// Why serde_json refused a document (shared by the modules that read a body as JSON themselves).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsonFail {
    /// Not JSON, or JSON that no parser reads: nothing to check.
    NotJson,
    /// Cut off at the end of the text.
    Cut,
    /// JSON the module could not read, so what is in it could not be checked.
    Unread,
}

/// serde_json errors on JSON that the grammar allows (RFC 8259 leaves number range and lone surrogates to the
/// implementation) or that common lenient parsers accept (`NaN`, `Infinity`, `-Infinity`, raw control
/// characters, invalid UTF-8, a trailing comma): a server may still read the document.
const LENIENT: [&str; 8] = [
    "number out of range",
    "lone leading surrogate",
    "unexpected end of hex escape",
    "invalid unicode code point",
    "control character",
    "expected value",
    "invalid number",
    "trailing comma",
];

/// Whether `e` is serde_json's nesting limit: the document may be valid JSON too deep to read.
fn recursion_limit(e: &serde_json::Error) -> bool {
    e.to_string().starts_with("recursion limit exceeded")
}

/// Classify serde_json's error on `doc`. `whole`: `doc` must be one value with only whitespace around it (false
/// when more values may follow). A recursion-limit error counts only when the value's brackets balance: serde_json
/// stops at the limit before reading the rest, and text that merely starts with many `[` or `{` is not JSON.
/// `strict`: a refused document that starts like JSON is JSON (false for a `text/*` body).
fn json_fail(e: &serde_json::Error, doc: &[u8], whole: bool, strict: bool) -> JsonFail {
    let lead = doc.trim_ascii_start();
    if recursion_limit(e) {
        return match value_end(lead) {
            Some(end) if !whole || lead[end..].trim_ascii().is_empty() => JsonFail::Unread,
            _ => JsonFail::NotJson,
        };
    }
    if e.is_eof() {
        return JsonFail::Cut;
    }
    let msg = e.to_string();
    if strict
        && matches!(lead.first(), Some(b'{' | b'['))
        && LENIENT.iter().any(|p| msg.starts_with(p))
    {
        JsonFail::Unread
    } else {
        JsonFail::NotJson
    }
}

/// Where the array or object at the start of `b` closes (the offset after it), its brackets balanced (strings
/// skipped).
fn value_end(b: &[u8]) -> Option<usize> {
    if !matches!(b.first(), Some(b'[' | b'{')) {
        return None;
    }
    let mut stack: Vec<u8> = Vec::new();
    let mut in_str = false;
    let mut esc = false;
    for (i, &c) in b.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            b']' | b'}' => {
                if stack.pop() != Some(c) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// A module's opener.
pub type Opener = fn(&OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String>;

mod generated {
    #![allow(missing_docs)]
    // The names the module files reach as `super::…` (`super` is this module); `value_end` only from tests.
    #[cfg(test)]
    use super::value_end;
    use super::{
        json_fail, CallCx, Inert, JsonFail, ModFinding, ModuleInstance, ModuleOutcome, OpenCx,
        ScanCx, Sha256Fn,
    };
    include!(concat!(env!("OUT_DIR"), "/modules_gen.rs"));
}

/// Find a module opener by name.
pub fn opener(name: &str) -> Option<Opener> {
    generated::OPENERS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, f)| *f)
}
