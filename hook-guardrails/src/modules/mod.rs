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

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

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
    /// Metadata attached to reply text (e.g. citation titles/snippets), not the primary reply itself.
    pub meta: bool,
    /// The decoded text before normalisation (equal to the scan text when it was plain ASCII). Use it to see
    /// what normalisation removes (invisible characters, compatibility forms); report such findings with
    /// `decoded: true`.
    pub decoded: &'a [u8],
    /// The span text may not start where the span starts: the window continues a unit whose start is no longer in
    /// the parse buffer (the stream was resynced inside `PRIOR_TAIL`, or that tail is raw context), so the start
    /// of the text is somewhere in the middle of the response.
    pub continued: bool,
    /// The stream is still open (more tokens may follow in later windows).
    pub open: bool,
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

    /// Whether this module requires whole-unit delivery for `(dir, path)`.
    fn requires_whole_for(&self, dir: Direction, _path: &str) -> bool {
        self.requires_whole(dir)
    }
    /// Whether this module requires structured protocol parsing rather than degraded raw text at a gate.
    fn requires_structured(&self, _dir: Direction) -> bool {
        false
    }
    /// Whether this module requires structured protocol parsing for `(dir, path)`.
    fn requires_structured_for(&self, dir: Direction, _path: &str) -> bool {
        self.requires_structured(dir)
    }
    /// Refuse params that could never apply to the span kinds this module runs on (`kinds`, a mask of
    /// `SpanKind::bit`), so a setting that does nothing fails at open.
    fn check_kinds(&self, _kinds: u16) -> Result<(), String> {
        Ok(())
    }
    /// Whether `scan` should run an additional pass over the inner-unescaped view of a structured tool call's
    /// arguments. Text-matching modules override this to `true`; modules that already decode JSON escapes or
    /// inspect `ScanCx::decoded` leave it `false` so unescaped quotes do not break JSON tokenisers.
    fn scans_unescaped_tool_call(&self) -> bool {
        false
    }
    /// Whether this module validates complete logical assistant replies assembled across message parts
    /// rather than individual stream fragments.
    fn scans_reply(&self) -> bool {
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

/// `s` in the form the engine's scan text holds it (NFKC, default-ignorable characters dropped,
/// decimal digits folded to ASCII), so an operator term or canary compares equal to the text it should match.
pub fn scan_form(s: &str) -> String {
    let mut st = crate::view::Stream::new(SpanKind::User, true, false);
    st.push(0, s.len(), crate::view::Enc::Raw, s.as_bytes(), None);
    st.normalise();
    String::from_utf8_lossy(st.scan_text().0).into_owned()
}

/// Maps ranges of a text folded for matching (lowercased, spaces collapsed) back to the text it came from. Only the
/// pieces whose length changed are stored; everything between them keeps its length.
#[derive(Default)]
struct FoldMap {
    pieces: Vec<FoldedPiece>,
}

struct FoldedPiece {
    fold_start: u32,
    fold_len: u32,
    src_start: u32,
    src_len: u32,
}

impl FoldMap {
    /// Record that `src_len` bytes at `src_start` became `fold_len` bytes at `fold_start`. Pieces come in order.
    fn push(&mut self, fold_start: usize, fold_len: usize, src_start: usize, src_len: usize) {
        if fold_len != src_len {
            self.pieces.push(FoldedPiece {
                fold_start: fold_start as u32,
                fold_len: fold_len as u32,
                src_start: src_start as u32,
                src_len: src_len as u32,
            });
        }
    }

    /// The source range of the folded byte at `pos`: the byte itself, or the whole piece whose length changed.
    fn byte(&self, pos: usize) -> (usize, usize) {
        let after = self
            .pieces
            .partition_point(|p| p.fold_start as usize <= pos);
        let Some(p) = after.checked_sub(1).map(|i| &self.pieces[i]) else {
            return (pos, pos + 1);
        };
        let fold_end = (p.fold_start + p.fold_len) as usize;
        let src_end = (p.src_start + p.src_len) as usize;
        if pos < fold_end {
            (p.src_start as usize, src_end)
        } else {
            let at = src_end + (pos - fold_end);
            (at, at + 1)
        }
    }

    /// The source range of the folded range `start..end`, which must not be empty.
    fn source(&self, start: usize, end: usize) -> (usize, usize) {
        (self.byte(start).0, self.byte(end - 1).1)
    }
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

/// Find the byte end offset of the next JSON value at the start of `rest` without allocating.
/// Returns `Ok(None)` when `rest` contains only whitespace.
fn next_json_slice(rest: &[u8]) -> Result<Option<usize>, serde_json::Error> {
    let mut stream =
        serde_json::Deserializer::from_slice(rest).into_iter::<serde::de::IgnoredAny>();
    match stream.next() {
        Some(Ok(_)) => Ok(Some(stream.byte_offset())),
        Some(Err(e)) => Err(e),
        None => Ok(None),
    }
}

/// Zero-allocation `serde` seed/visitor that validates and skips any JSON subtree.
#[derive(Clone, Copy)]
struct SkipJson;

impl<'de> serde::de::DeserializeSeed<'de> for SkipJson {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for SkipJson {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(SkipJson)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key_seed(SkipKey)?.is_some() {
            map.next_value_seed(SkipJson)?;
        }
        Ok(())
    }
}

/// Zero-allocation `serde` seed that skips a JSON object key without allocating a `String`.
struct SkipKey;

impl<'de> serde::de::DeserializeSeed<'de> for SkipKey {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> serde::de::Visitor<'de> for SkipKey {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object key")
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
}

/// `serde` seed that borrows unescaped JSON keys/strings without heap allocation.
struct CowStrSeed;

impl<'de> serde::de::DeserializeSeed<'de> for CowStrSeed {
    type Value = Cow<'de, str>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> serde::de::Visitor<'de> for CowStrSeed {
    type Value = Cow<'de, str>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON string")
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
        Ok(Cow::Borrowed(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Cow::Owned(v.to_owned()))
    }
}

/// Lenient string extractor: returns `Some(String)` for JSON strings and `None` for any other JSON type
/// (draining containers without allocating).
struct OptStringSeed;

impl<'de> serde::de::DeserializeSeed<'de> for OptStringSeed {
    type Value = Option<String>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for OptStringSeed {
    type Value = Option<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an optional JSON string")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Some(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Some(v))
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        SkipJson.visit_seq(seq)?;
        Ok(None)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        SkipJson.visit_map(map)?;
        Ok(None)
    }
}

/// The most JSON values one document may hold when a module reads it into memory.
const MAX_JSON_NODES: usize = 200_000;

/// The member that lists an object's repeated keys when `BoundedValueSeed::mark_repeats` is set.
const REPEATED_KEYS: &str = "\u{0}repeated keys";

/// Node-budgeted `serde_json::Value` deserializer so oversized container trees abort early with
/// `BudgetExhausted` instead of building gigabyte-scale DOMs.
struct BoundedValueSeed<'a> {
    remaining: &'a mut usize,
    /// A `Value` keeps only the last copy of a repeated key, while a receiver may read the first. List the repeated
    /// keys of each object under `REPEATED_KEYS`.
    mark_repeats: bool,
}

/// Parse one JSON document of at most `remaining` values. The error says whether the budget ran out.
fn parse_bounded(
    bytes: &[u8],
    remaining: &mut usize,
    mark_repeats: bool,
) -> Result<serde_json::Value, (serde_json::Error, bool)> {
    use serde::de::DeserializeSeed;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let seed = BoundedValueSeed {
        remaining: &mut *remaining,
        mark_repeats,
    };
    match seed.deserialize(&mut de) {
        Ok(v) => match de.end() {
            Ok(()) => Ok(v),
            Err(e) => Err((e, false)),
        },
        Err(e) => Err((e, *remaining == 0)),
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedValueSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        if *self.remaining == 0 {
            return Err(serde::de::Error::custom("json node budget exceeded"));
        }
        *self.remaining -= 1;
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for BoundedValueSeed<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .ok_or_else(|| serde::de::Error::custom("non-finite float"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut vec = Vec::new();
        while let Some(v) = seq.next_element_seed(BoundedValueSeed {
            remaining: self.remaining,
            mark_repeats: self.mark_repeats,
        })? {
            vec.push(v);
        }
        Ok(serde_json::Value::Array(vec))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut obj = serde_json::Map::new();
        let mut repeated = Vec::new();
        while let Some(k) = map.next_key::<String>()? {
            let v = map.next_value_seed(BoundedValueSeed {
                remaining: self.remaining,
                mark_repeats: self.mark_repeats,
            })?;
            if self.mark_repeats && obj.contains_key(&k) {
                repeated.push(serde_json::Value::String(k.clone()));
            }
            obj.insert(k, v);
        }
        if !repeated.is_empty() {
            obj.insert(REPEATED_KEYS.to_owned(), serde_json::Value::Array(repeated));
        }
        Ok(serde_json::Value::Object(obj))
    }
}

/// Wire stream index parsed with the adapter `index_num` rule (`null` treated as absent; non-integral,
/// negative, out-of-range, or non-numeric values are invalid).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum StreamIndex {
    #[default]
    Absent,
    Valid(u32),
    Invalid,
}

impl StreamIndex {
    fn from_value(v: Option<&serde_json::Value>) -> Self {
        match v {
            None | Some(serde_json::Value::Null) => Self::Absent,
            Some(serde_json::Value::Number(n)) => {
                if let Some(u) = n.as_u64().and_then(|u| u32::try_from(u).ok()) {
                    Self::Valid(u)
                } else if let Some(f) = n.as_f64() {
                    if f.is_finite() && f.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&f)
                    {
                        Self::Valid(f as u32)
                    } else {
                        Self::Invalid
                    }
                } else {
                    Self::Invalid
                }
            }
            Some(_) => Self::Invalid,
        }
    }
}

/// Streaming `serde` seed for [`StreamIndex`].
struct StreamIndexSeed;

impl<'de> serde::de::DeserializeSeed<'de> for StreamIndexSeed {
    type Value = StreamIndex;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StreamIndexSeed {
    type Value = StreamIndex;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a stream index")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StreamIndex::Absent)
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(StreamIndex::Absent)
    }
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(u32::try_from(v).map_or(StreamIndex::Invalid, StreamIndex::Valid))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(u32::try_from(v).map_or(StreamIndex::Invalid, StreamIndex::Valid))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        if v.is_finite() && v.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&v) {
            Ok(StreamIndex::Valid(v as u32))
        } else {
            Ok(StreamIndex::Invalid)
        }
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(StreamIndex::Invalid)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(StreamIndex::Invalid)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        SkipJson.visit_seq(seq)?;
        Ok(StreamIndex::Invalid)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        SkipJson.visit_map(map)?;
        Ok(StreamIndex::Invalid)
    }
}

/// Skip definitions, results, metadata, echoed Cohere history, diagnostics and
/// server-initiated MCP params when looking for current output calls. On send,
/// both policies still check tools/call params directly.
fn is_tool_data(key: &str) -> bool {
    matches!(
        key,
        "tools"
            | "result"
            | "structuredContent"
            | "inputSchema"
            | "outputSchema"
            | "requestedSchema"
            | "examples"
            | "_meta"
            | "metadata"
            | "chat_history"
            | "data"
            | "toolResult"
            | "functionResponse"
            | "function_response"
            | "toolResponse"
            | "tool_response"
            | "error"
            | "params"
    )
}

/// Key for a streamed OpenAI `delta.tool_calls[]` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ToolCallKey {
    Indexed(u32),
    Synthetic(u32),
}

/// The call a stream index currently stands for.
struct IndexedCall {
    key: ToolCallKey,
    id: Option<String>,
    /// Every name sent at this index run together. `None` once it is longer than any tool name.
    names: Option<String>,
    /// More than one call came at this index.
    split: bool,
}

/// Longer than any tool name.
const MAX_SPLIT_NAME: usize = 256;

/// Assigns keys to streamed `delta.tool_calls[]` entries, isolating calls that omit `index` and calls that share one.
struct ToolCallKeys {
    by_id: HashMap<(u32, String), ToolCallKey>,
    by_index: BTreeMap<(u32, u32), IndexedCall>,
    next_synth: u32,
    max_entries: usize,
}

impl ToolCallKeys {
    fn new(max_entries: usize) -> Self {
        Self {
            by_id: HashMap::new(),
            by_index: BTreeMap::new(),
            next_synth: 0,
            max_entries,
        }
    }

    /// The key of the call a delta belongs to. `name`: the tool name (or part of one) the delta carries, or empty.
    fn resolve(
        &mut self,
        choice: u32,
        index: StreamIndex,
        id: Option<&str>,
        name: &str,
    ) -> Result<ToolCallKey, ()> {
        let id = id.filter(|s| !s.is_empty());
        match index {
            StreamIndex::Invalid => Err(()),
            StreamIndex::Valid(ti) => self.resolve_indexed(choice, ti, id, name),
            StreamIndex::Absent => {
                if let Some(id_str) = id {
                    if let Some(&k) = self.by_id.get(&(choice, id_str.to_owned())) {
                        return Ok(k);
                    }
                    if self.by_id.len() >= self.max_entries {
                        return Err(());
                    }
                    let k = self.synthetic();
                    self.by_id.insert((choice, id_str.to_owned()), k);
                    return Ok(k);
                }
                if !name.is_empty() {
                    if self.next_synth as usize >= self.max_entries {
                        return Err(());
                    }
                    return Ok(self.synthetic());
                }
                Err(())
            }
        }
    }

    fn synthetic(&mut self) -> ToolCallKey {
        let k = ToolCallKey::Synthetic(self.next_synth);
        self.next_synth = self.next_synth.saturating_add(1);
        k
    }

    /// A delta that names a tool under another id than the call its index stands for starts another call. One without
    /// a name does not: some servers send a fresh id with every delta of the same call.
    fn resolve_indexed(
        &mut self,
        choice: u32,
        ti: u32,
        id: Option<&str>,
        name: &str,
    ) -> Result<ToolCallKey, ()> {
        let at = (choice, ti);
        let current = match self.by_index.get(&at) {
            Some(call) => call.id.clone(),
            None => {
                if self.by_index.len() >= self.max_entries {
                    return Err(());
                }
                self.by_index.insert(
                    at,
                    IndexedCall {
                        key: ToolCallKey::Indexed(ti),
                        id: None,
                        names: Some(String::new()),
                        split: false,
                    },
                );
                None
            }
        };
        let another = match (&current, id) {
            (Some(cur), Some(new)) => cur != new && !name.is_empty(),
            (None, Some(_)) => {
                !name.is_empty()
                    && self
                        .by_index
                        .get(&at)
                        .and_then(|c| c.names.as_deref())
                        .is_some_and(|n| !n.is_empty() && n != name)
            }
            _ => false,
        };
        // The key of another call: the one its id had before, or a new one.
        let mut other = None;
        if let (true, Some(new)) = (another, id) {
            other = match self.by_id.get(&(choice, new.to_owned())) {
                Some(&k) => Some(k),
                None if self.next_synth as usize >= self.max_entries => return Err(()),
                None => Some(self.synthetic()),
            };
        }
        let Some(call) = self.by_index.get_mut(&at) else {
            return Err(());
        };
        if let Some(k) = other {
            call.key = k;
            call.split = true;
        }
        if let Some(new) = id.filter(|_| another || current.is_none()) {
            call.id = Some(new.to_owned());
            if self.by_id.len() < self.max_entries {
                self.by_id
                    .entry((choice, new.to_owned()))
                    .or_insert(call.key);
            }
        }
        call.names = call
            .names
            .take()
            .filter(|n| n.len() + name.len() <= MAX_SPLIT_NAME)
            .map(|n| n + name);
        Ok(call.key)
    }

    /// The names of the calls that shared `index`, run together: a client that joins deltas by index alone reads them
    /// as one tool name.
    fn split_name(&self, choice: u32, index: StreamIndex) -> Option<&str> {
        let StreamIndex::Valid(ti) = index else {
            return None;
        };
        self.by_index
            .get(&(choice, ti))
            .filter(|c| c.split)
            .and_then(|c| c.names.as_deref())
    }

    /// Every such name.
    fn split_names(&self) -> impl Iterator<Item = &str> {
        self.by_index
            .values()
            .filter(|c| c.split)
            .filter_map(|c| c.names.as_deref())
    }
}

/// A module's opener.
pub type Opener = fn(&OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String>;

mod generated {
    #![allow(missing_docs)]
    // The names the module files reach as `super::…` (`super` is this module); `value_end` only from tests.
    #[cfg(test)]
    use super::value_end;
    use super::{
        json_fail, next_json_slice, parse_bounded, BoundedValueSeed, CallCx, CowStrSeed, FoldMap,
        Inert, JsonFail, ModFinding, ModuleInstance, ModuleOutcome, OpenCx, OptStringSeed, ScanCx,
        Sha256Fn, SkipJson, StreamIndex, StreamIndexSeed, ToolCallKey, ToolCallKeys,
        MAX_JSON_NODES, REPEATED_KEYS,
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
