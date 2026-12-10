// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.tool-acl`: allow or deny the tools an agent may call (GUARDRAILS §4.3).
//!
//! Tool names are not part of the text spans, so this module reads the body itself in `check_call`:
//! * output: OpenAI chat `tool_calls[].function.name` and `tool_calls[].custom.name` (and streamed
//!   `delta.tool_calls`), legacy `function_call.name`, Anthropic `tool_use`, `server_tool_use` and
//!   `mcp_tool_use` blocks (and `content_block_start`), OpenAI Responses `function_call`, `custom_tool_call` and `mcp_call` items, Gemini
//!   `functionCall.name`, Bedrock Converse `toolUse.name`; in JSON bodies, SSE events (lines ended by LF,
//!   CRLF or CR; several `data:` lines joined), streamed JSON arrays and AWS event-stream payloads (including
//!   the base64 `bytes` chunks of an InvokeModel stream);
//! * send: MCP `tools/call` (`params.name`).
//!
//! Params: `{"allow": [glob…]}` or `{"deny": [glob…]}` (exactly one). Globs support `*` and `?`, case-sensitive.
//! No params means no policy: nothing is reported. JSON this module can't read is reported (fail closed): a
//! document nested deeper than the parser's limit, one the parser refuses although other parsers accept it
//! (numbers out of range, lone surrogate escapes, `NaN`), and an output JSON document cut by the window (a
//! non-final window, or one continuing a document), whose tool names can't all be seen. A repeated key is read
//! as any receiver may read it: every MCP `name` is checked, and an output call that repeats one is reported.

use std::borrow::Cow;
use std::collections::BTreeMap;

use base64::Engine;
use serde::de::DeserializeSeed;
use serde_json::Value;

use super::{
    json_fail, CallCx, CowStrSeed, JsonFail, ModFinding, ModuleInstance, ModuleOutcome, OpenCx,
    OptStringSeed, Sha256Fn, SkipJson, StreamIndex, StreamIndexSeed, ToolCallKey, ToolCallKeys,
};
use crate::adapters::sse_events;
use crate::framing::{first_frame, Framing};
use crate::types::Direction;

/// The module name a definition variant refers to.
pub const NAME: &str = "agent_tool_acl";

/// The variant id reported.
const VARIANT: &str = "denied-tool";

/// Limits on operator input and streaming call assembly.
const MAX_GLOBS: usize = 4096;
const MAX_GLOB_LEN: usize = 256;
const MAX_CALLS: usize = 4096;
const MAX_JOINED_NAME_LEN: usize = 65_536;

/// Neither argument values nor response data are invocation envelopes.
fn skip_key(key: &str) -> bool {
    matches!(key, "input" | "arguments" | "args" | "parameters")
        || crate::modules::is_tool_data(key)
}

enum Policy {
    /// No params: nothing to enforce.
    None,
    /// Only these tools may be called.
    Allow(Vec<Vec<u8>>),
    /// These tools may not be called.
    Deny(Vec<Vec<u8>>),
}

struct ToolAcl {
    policy: Policy,
}

/// Open the module from `params.<guardrail id>`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    Ok(Box::new(ToolAcl {
        policy: parse_policy(cx.params).map_err(|e| format!("{}: {e}", cx.guardrail))?,
    }))
}

fn parse_policy(params: &Value) -> Result<Policy, String> {
    let obj = match params {
        Value::Null => return Ok(Policy::None),
        Value::Object(o) => o,
        _ => return Err("params must be an object with `allow` or `deny`".to_owned()),
    };
    for k in obj.keys() {
        if k != "allow" && k != "deny" {
            return Err(format!("unknown param `{k}` (expected `allow` or `deny`)"));
        }
    }
    match (obj.get("allow"), obj.get("deny")) {
        (Some(_), Some(_)) => Err("set either `allow` or `deny`, not both".to_owned()),
        (None, None) => Err("params need `allow` or `deny`".to_owned()),
        (Some(a), None) => Ok(Policy::Allow(globs("allow", a)?)),
        (None, Some(d)) => Ok(Policy::Deny(globs("deny", d)?)),
    }
}

fn globs(key: &str, v: &Value) -> Result<Vec<Vec<u8>>, String> {
    let arr = v
        .as_array()
        .ok_or_else(|| format!("`{key}` must be a list of tool-name globs"))?;
    if arr.len() > MAX_GLOBS {
        return Err(format!("`{key}` has more than {MAX_GLOBS} entries"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for e in arr {
        let s = e
            .as_str()
            .ok_or_else(|| format!("`{key}` entries must be strings"))?;
        if s.is_empty() {
            return Err(format!("`{key}` has an empty glob"));
        }
        if s.len() > MAX_GLOB_LEN {
            return Err(format!(
                "`{key}` has a glob longer than {MAX_GLOB_LEN} bytes"
            ));
        }
        out.push(s.as_bytes().to_vec());
    }
    Ok(out)
}

/// `*` matches any run of bytes, `?` any one byte. Iterative with single-star backtracking.
fn glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pat.len() && pat[p] == b'*' {
            star = Some((p, t));
            p += 1;
        } else if p < pat.len() && (pat[p] == b'?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

impl Policy {
    fn permits(&self, name: &str) -> bool {
        let hit = |l: &[Vec<u8>]| l.iter().any(|g| glob_match(g, name.as_bytes()));
        match self {
            Policy::None => true,
            Policy::Allow(l) => hit(l),
            Policy::Deny(l) => !hit(l),
        }
    }
}

/// A tool name assembled from streamed fragments.
#[derive(Default)]
struct Joined {
    name: String,
    /// A fragment came after the released context. A name without one was checked with its own window.
    live: bool,
}

/// Append `fragment` to the name at `key`. False when a cap leaves it out.
fn append<K: Ord>(joined: &mut BTreeMap<K, Joined>, key: K, fragment: &str, replay: bool) -> bool {
    if !joined.contains_key(&key) && joined.len() >= MAX_CALLS {
        return false;
    }
    let entry = joined.entry(key).or_default();
    if entry.name.len().saturating_add(fragment.len()) > MAX_JOINED_NAME_LEN {
        return false;
    }
    entry.name.push_str(fragment);
    entry.live |= !replay && !fragment.is_empty();
    true
}

struct AclState<'a> {
    policy: &'a Policy,
    dir: Direction,
    /// Reading the released context (`CallCx::prefix_len`): name fragments are kept for the ones that follow in
    /// the window, and nothing is reported, as the context was checked with its own window.
    replay: bool,
    blocked: bool,
    unread: bool,
    exhausted: bool,
    keys: ToolCallKeys,
    joined: BTreeMap<(u32, ToolCallKey), Joined>,
    func_call_joined: BTreeMap<u32, Joined>,
}

impl<'a> AclState<'a> {
    fn new(policy: &'a Policy, dir: Direction) -> Self {
        Self {
            policy,
            dir,
            replay: false,
            blocked: false,
            unread: false,
            exhausted: false,
            keys: ToolCallKeys::new(MAX_CALLS),
            joined: BTreeMap::new(),
            func_call_joined: BTreeMap::new(),
        }
    }

    fn check_name(&mut self, name: &str) {
        if !self.replay && !self.policy.permits(name) {
            self.blocked = true;
        }
    }

    /// Check the calls that share `index` as the one call a client that joins deltas by index alone makes of them. A
    /// deny list must hold for that tool too; an allow list is met by the calls apart, as the server sent them.
    fn check_split_name(&mut self, choice: u32, index: StreamIndex) {
        let denied = matches!(self.policy, Policy::Deny(_))
            && self
                .keys
                .split_name(choice, index)
                .is_some_and(|name| !self.policy.permits(name));
        self.blocked |= denied && !self.replay;
    }

    fn mark_unread(&mut self) {
        self.unread |= !self.replay;
    }

    fn mark_exhausted(&mut self) {
        self.exhausted |= !self.replay;
    }

    fn push_joined(&mut self, choice: u32, key: ToolCallKey, fragment: &str) {
        if !append(&mut self.joined, (choice, key), fragment, self.replay) {
            self.mark_exhausted();
        }
    }

    fn push_func_call(&mut self, choice: u32, fragment: &str) {
        if !append(&mut self.func_call_joined, choice, fragment, self.replay) {
            self.mark_exhausted();
        }
    }

    fn has_finding(&self) -> bool {
        self.blocked
            || self.unread
            || self
                .joined
                .values()
                .chain(self.func_call_joined.values())
                .any(|j| j.live && !self.policy.permits(&j.name))
    }
}

/// Stream-scan the body by its framing without materialising `Value` DOMs.
fn scan_body(cx: &CallCx<'_>, state: &mut AclState<'_>) {
    let b = cx.bytes;
    match cx.framing {
        Framing::Sse => sse(b, cx.prefix_len, state),
        Framing::JsonArray => array(b, cx.prefix_len, state),
        Framing::EventStream => event_stream(b, cx.prefix_len, state),
        Framing::Document => document(cx, state),
    }
}

/// Parse one complete payload (an SSE event's data, an event-stream payload) in streaming mode.
fn payload(p: &[u8], strict: bool, state: &mut AclState<'_>) {
    let p = p.trim_ascii();
    if p.is_empty() || p == b"[DONE]" {
        return;
    }
    let mut de = serde_json::Deserializer::from_slice(p);
    let res = match state.dir {
        Direction::Send => McpSeed { state }.deserialize(&mut de).map(|()| None),
        Direction::Output => LlmSeed {
            state,
            capture_bytes: true,
            in_tool_call_item: false,
        }
        .deserialize(&mut de)
        .map(|(_, bytes)| bytes),
    };
    match res.and_then(|bytes| de.end().map(|()| bytes)) {
        Ok(Some(b64)) => {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) {
                payload_no_bytes(&decoded, true, state);
            }
        }
        Ok(None) => {}
        Err(e) => {
            if json_fail(&e, p, true, strict) == JsonFail::Unread {
                state.mark_unread();
            }
        }
    }
}

fn payload_no_bytes(p: &[u8], strict: bool, state: &mut AclState<'_>) {
    let p = p.trim_ascii();
    if p.is_empty() || p == b"[DONE]" {
        return;
    }
    let mut de = serde_json::Deserializer::from_slice(p);
    let res = match state.dir {
        Direction::Send => McpSeed { state }.deserialize(&mut de),
        Direction::Output => LlmSeed {
            state,
            capture_bytes: false,
            in_tool_call_item: false,
        }
        .deserialize(&mut de)
        .map(|_| ()),
    };
    if let Err(e) = res.and_then(|()| de.end()) {
        if json_fail(&e, p, true, strict) == JsonFail::Unread {
            state.mark_unread();
        }
    }
}

/// Server-sent events, split as `adapters::sse_events` splits them (LF, CRLF or bare CR line ends). Those before
/// `from` are replayed.
fn sse(b: &[u8], from: usize, state: &mut AclState<'_>) {
    for ev in sse_events(b, 0) {
        state.replay = ev.data_end <= from;
        payload(&event_data(&b[ev.data_start..ev.data_end]), true, state);
        if state.exhausted {
            return;
        }
    }
}

/// The data of one SSE event.
fn event_data(raw: &[u8]) -> Cow<'_, [u8]> {
    if memchr::memchr2(b'\n', b'\r', raw).is_none() {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    let mut first = true;
    loop {
        let end = memchr::memchr2(b'\n', b'\r', &raw[i..]).map_or(raw.len(), |o| i + o);
        let line = &raw[i..end];
        let data = if first {
            Some(line)
        } else {
            line.strip_prefix(b"data:")
                .map(|r| r.strip_prefix(b" ").unwrap_or(r))
        };
        if let Some(d) = data {
            if !first {
                out.push(b'\n');
            }
            out.extend_from_slice(d);
        }
        first = false;
        if end >= raw.len() {
            break;
        }
        i = end + 1;
        if raw[end] == b'\r' && raw.get(i) == Some(&b'\n') {
            i += 1;
        }
    }
    Cow::Owned(out)
}

/// A JSON array streamed element by element (`streamGenerateContent` without `alt=sse`). The elements before
/// `from` are replayed.
fn array(b: &[u8], from: usize, state: &mut AclState<'_>) {
    let mut i = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    if b.get(i) == Some(&b'[') {
        i += 1;
    }
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b',') {
            i += 1;
        }
        if i >= b.len() || b[i] == b']' || state.exhausted {
            return;
        }
        let rest = &b[i..];
        let consumed = match super::next_json_slice(rest) {
            Ok(Some(off)) => {
                if off == 0 {
                    return;
                }
                off
            }
            Ok(None) => return,
            Err(e) => {
                if json_fail(&e, rest, false, true) == JsonFail::Unread {
                    state.unread = true;
                }
                return;
            }
        };
        state.replay = i + consumed <= from;
        let mut de = serde_json::Deserializer::from_slice(&rest[..consumed]);
        let res = match state.dir {
            Direction::Send => McpSeed { state }.deserialize(&mut de),
            Direction::Output => LlmSeed {
                state,
                capture_bytes: false,
                in_tool_call_item: false,
            }
            .deserialize(&mut de)
            .map(|_| ()),
        };
        match res {
            Ok(()) => {
                i += consumed;
            }
            // An element of the released context was reported with its own window.
            Err(_) if state.replay => {
                i += consumed;
            }
            Err(e) => {
                if json_fail(&e, &rest[..consumed], false, true) == JsonFail::Unread {
                    state.unread = true;
                }
                return;
            }
        }
    }
}

/// AWS event-stream frames (Bedrock ConverseStream and InvokeModel streams). Those before `from` are replayed.
fn event_stream(b: &[u8], from: usize, state: &mut AclState<'_>) {
    let mut i = 0usize;
    while let Some(s) = first_frame(b, i) {
        let total = u32::from_be_bytes([b[s], b[s + 1], b[s + 2], b[s + 3]]) as usize;
        let headers = u32::from_be_bytes([b[s + 4], b[s + 5], b[s + 6], b[s + 7]]) as usize;
        state.replay = s + total <= from;
        payload(&b[s + 12 + headers..s + total - 4], true, state);
        if state.exhausted {
            return;
        }
        i = s + total;
    }
}

/// A single document, or JSON values one after another (JSON Lines), possibly among lines that are not JSON.
fn document(cx: &CallCx<'_>, state: &mut AclState<'_>) {
    let ct = cx.content_type.trim().to_ascii_lowercase();
    let strict = !ct.starts_with("text/");
    let json_type = ct.contains("json") || strict;
    if cx.parsed.degraded {
        if json_type {
            state.unread = true;
        }
        return;
    }
    let b = cx.window();
    let mut rest = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
    loop {
        if rest.trim_ascii().is_empty() || state.exhausted {
            return;
        }
        let off = match super::next_json_slice(rest) {
            Ok(Some(off)) if off > 0 => off,
            Ok(_) => return,
            Err(e) => {
                match json_fail(&e, rest, false, strict) {
                    JsonFail::Unread => state.unread = true,
                    JsonFail::Cut => {
                        if cx.direction == Direction::Output && !cx.is_final && json_type {
                            state.unread = true;
                        }
                    }
                    JsonFail::NotJson => lines(rest, strict, state),
                }
                return;
            }
        };
        let mut de = serde_json::Deserializer::from_slice(&rest[..off]);
        let res = match state.dir {
            Direction::Send => McpSeed { state }.deserialize(&mut de),
            Direction::Output => LlmSeed {
                state,
                capture_bytes: false,
                in_tool_call_item: false,
            }
            .deserialize(&mut de)
            .map(|_| ()),
        };
        match res {
            Ok(()) => {
                rest = &rest[off..];
            }
            Err(e) => {
                match json_fail(&e, &rest[..off], false, strict) {
                    JsonFail::Unread => state.unread = true,
                    JsonFail::Cut => {
                        if cx.direction == Direction::Output && !cx.is_final && json_type {
                            state.unread = true;
                        }
                    }
                    JsonFail::NotJson => lines(rest, strict, state),
                }
                return;
            }
        }
    }
}

/// JSON values one per line, among lines that are not JSON (a `data:` prefix is dropped).
fn lines(b: &[u8], strict: bool, state: &mut AclState<'_>) {
    for line in b.split(|c| *c == b'\n') {
        let mut l = line.trim_ascii();
        if let Some(rest) = l.strip_prefix(b"data:") {
            l = rest.trim_ascii();
        }
        if l.is_empty() || l == b"[DONE]" {
            continue;
        }
        payload_no_bytes(l, strict, state);
        if state.exhausted {
            return;
        }
    }
}

/// Streaming visitor for MCP `tools/call` (`Direction::Send`).
struct McpSeed<'a, 'b> {
    state: &'a mut AclState<'b>,
}

impl<'de> DeserializeSeed<'de> for McpSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for McpSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an MCP JSON value")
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
        while seq
            .next_element_seed(McpSeed { state: self.state })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        // Receivers differ on which copy of a repeated key they keep: the call counts when any `method` is
        // `tools/call`, and every `name` of every `params` is checked.
        let mut is_tools_call = false;
        let mut names: Vec<String> = Vec::new();
        while let Some(k) = map.next_key_seed(CowStrSeed)? {
            if k == "method" {
                is_tools_call |= map
                    .next_value_seed(OptStringSeed)?
                    .is_some_and(|m| m == "tools/call");
            } else if k == "params" {
                names.append(&mut map.next_value_seed(NamesSeed)?.all);
            } else {
                map.next_value_seed(SkipJson)?;
            }
        }
        if is_tools_call {
            for name in &names {
                self.state.check_name(name);
            }
        }
        Ok(())
    }
}

/// The `name` strings of a JSON object, every copy of a repeated key included.
#[derive(Default)]
struct Names {
    all: Vec<String>,
    /// The object has more than one `name` key.
    repeated: bool,
}

/// Reads [`Names`] (none when the value is not an object).
struct NamesSeed;

impl<'de> DeserializeSeed<'de> for NamesSeed {
    type Value = Names;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for NamesSeed {
    type Value = Names;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object with a tool name")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(Names::default())
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Names::default())
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(Names::default())
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Names::default())
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(Names::default())
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Names::default())
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Names::default())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        SkipJson.visit_seq(seq)?;
        Ok(Names::default())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut names = Names::default();
        let mut seen = false;
        while let Some(k) = map.next_key_seed(CowStrSeed)? {
            if k == "name" {
                names.repeated |= seen;
                seen = true;
                names.all.extend(map.next_value_seed(OptStringSeed)?);
            } else {
                map.next_value_seed(SkipJson)?;
            }
        }
        Ok(names)
    }
}

/// The `type` of an output item or content block that is a tool call.
fn is_call_type(ty: &str) -> bool {
    matches!(
        ty,
        "tool_use"
            | "server_tool_use"
            | "mcp_tool_use"
            | "function_call"
            | "custom_tool_call"
            | "mcp_call"
            | "mcp_approval_request"
    )
}

/// Built-in Responses tool call item types that carry no `name` field.
fn is_builtin_call_type(ty: &str) -> bool {
    matches!(
        ty,
        "local_shell_call" | "shell_call" | "apply_patch_call" | "computer_call"
    )
}

/// Streaming visitor for LLM output tool calls (`Direction::Output`).
struct LlmSeed<'a, 'b> {
    state: &'a mut AclState<'b>,
    capture_bytes: bool,
    in_tool_call_item: bool,
}

impl<'de> DeserializeSeed<'de> for LlmSeed<'_, '_> {
    type Value = (Option<String>, Option<String>);

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for LlmSeed<'_, '_> {
    type Value = (Option<String>, Option<String>);

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an LLM JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok((None, None))
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok((None, None))
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok((None, None))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok((None, None))
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok((None, None))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok((None, None))
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok((None, None))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq
            .next_element_seed(LlmSeed {
                state: self.state,
                capture_bytes: false,
                in_tool_call_item: false,
            })?
            .is_some()
        {}
        Ok((None, None))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut call_type = false;
        let mut builtin_type: Option<String> = None;
        let mut name: Option<String> = None;
        let mut bytes: Option<String> = None;
        // Receivers differ on which copy of a repeated key they keep, so an object that repeats a key that names
        // the tool counts as unread.
        let (mut has_name, mut has_function, mut has_custom) = (false, false, false);
        while let Some(k) = map.next_key_seed(CowStrSeed)? {
            if skip_key(&k) {
                map.next_value_seed(SkipJson)?;
            } else if k == "type" {
                if let Some(t) = map.next_value_seed(OptStringSeed)? {
                    if is_call_type(&t) {
                        call_type = true;
                    } else if is_builtin_call_type(&t) {
                        builtin_type = Some(t);
                    }
                }
            } else if k == "name" {
                if has_name {
                    self.state.mark_unread();
                }
                has_name = true;
                name = map.next_value_seed(OptStringSeed)?;
            } else if matches!(k.as_ref(), "toolCallName" | "toolName") {
                if let Some(tn) = map.next_value_seed(OptStringSeed)? {
                    self.state.check_name(&tn);
                }
            } else if self.capture_bytes && k == "bytes" {
                bytes = map.next_value_seed(OptStringSeed)?;
            } else if k == "choices" {
                map.next_value_seed(ChoicesSeed { state: self.state })?;
            } else if matches!(k.as_ref(), "tool_calls" | "functionCalls") {
                map.next_value_seed(ToolCallsArraySeed { state: self.state })?;
            } else if matches!(k.as_ref(), "function_call" | "functionCall" | "toolUse")
                || (self.in_tool_call_item && matches!(k.as_ref(), "function" | "custom"))
            {
                if k == "function" {
                    if has_function {
                        self.state.mark_unread();
                    }
                    has_function = true;
                } else if k == "custom" {
                    if has_custom {
                        self.state.mark_unread();
                    }
                    has_custom = true;
                }
                let (child_name, _) = map.next_value_seed(LlmSeed {
                    state: self.state,
                    capture_bytes: false,
                    in_tool_call_item: false,
                })?;
                if let Some(cn) = child_name {
                    self.state.check_name(&cn);
                }
            } else {
                map.next_value_seed(LlmSeed {
                    state: self.state,
                    capture_bytes: false,
                    in_tool_call_item: false,
                })?;
            }
        }
        if call_type || (self.in_tool_call_item && !has_function && !has_custom) {
            if let Some(ref n) = name {
                self.state.check_name(n);
            }
        } else if name.is_none() {
            if let Some(ref bt) = builtin_type {
                self.state.check_name(bt);
            }
        }
        Ok((name, bytes))
    }
}

struct ToolCallsArraySeed<'a, 'b> {
    state: &'a mut AclState<'b>,
}

impl<'de> DeserializeSeed<'de> for ToolCallsArraySeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for ToolCallsArraySeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a tool_calls value")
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
        while seq
            .next_element_seed(LlmSeed {
                state: self.state,
                capture_bytes: false,
                in_tool_call_item: true,
            })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        LlmSeed {
            state: self.state,
            capture_bytes: false,
            in_tool_call_item: true,
        }
        .visit_map(map)?;
        Ok(())
    }
}

struct ChoicesSeed<'a, 'b> {
    state: &'a mut AclState<'b>,
}

impl<'de> DeserializeSeed<'de> for ChoicesSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for ChoicesSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("choices array")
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
        let mut pos = 0u32;
        while seq
            .next_element_seed(ChoiceSeed {
                state: self.state,
                pos,
            })?
            .is_some()
        {
            pos = pos.saturating_add(1);
        }
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        LlmSeed {
            state: self.state,
            capture_bytes: false,
            in_tool_call_item: false,
        }
        .visit_map(map)?;
        Ok(())
    }
}

#[derive(Default)]
struct DeltaToolCall {
    index: StreamIndex,
    id: Option<String>,
    func_name: Option<String>,
    custom_name: Option<String>,
    /// A key that says which call this is, or what it calls, came more than once.
    repeated: bool,
}

struct ChoiceSeed<'a, 'b> {
    state: &'a mut AclState<'b>,
    pos: u32,
}

impl<'de> DeserializeSeed<'de> for ChoiceSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for ChoiceSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a choice object")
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
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        LlmSeed {
            state: self.state,
            capture_bytes: false,
            in_tool_call_item: false,
        }
        .visit_seq(seq)?;
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut choice_idx = StreamIndex::Absent;
        let mut delta_calls: Vec<DeltaToolCall> = Vec::new();
        let mut delta_func_name: Option<String> = None;
        while let Some(k) = map.next_key_seed(CowStrSeed)? {
            if skip_key(&k) {
                map.next_value_seed(SkipJson)?;
            } else if k == "index" {
                if choice_idx != StreamIndex::Absent {
                    self.state.mark_unread();
                }
                choice_idx = map.next_value_seed(StreamIndexSeed)?;
            } else if k == "delta" {
                map.next_value_seed(DeltaSeed {
                    state: self.state,
                    calls: &mut delta_calls,
                    func_name: &mut delta_func_name,
                })?;
            } else if matches!(k.as_ref(), "function_call" | "functionCall" | "toolUse") {
                let (child_name, _) = map.next_value_seed(LlmSeed {
                    state: self.state,
                    capture_bytes: false,
                    in_tool_call_item: false,
                })?;
                if let Some(cn) = child_name {
                    self.state.check_name(&cn);
                }
            } else if k == "tool_calls" {
                map.next_value_seed(ToolCallsArraySeed { state: self.state })?;
            } else {
                map.next_value_seed(LlmSeed {
                    state: self.state,
                    capture_bytes: false,
                    in_tool_call_item: false,
                })?;
            }
        }
        let ci = match choice_idx {
            StreamIndex::Valid(n) => n,
            StreamIndex::Absent => self.pos,
            StreamIndex::Invalid => {
                self.state.mark_unread();
                self.pos
            }
        };
        for dc in delta_calls {
            if dc.repeated {
                self.state.mark_unread();
            }
            let name = dc
                .func_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(dc.custom_name.as_deref())
                .unwrap_or_default();
            if dc.index == StreamIndex::Absent {
                if let Some(ref n) = dc.func_name {
                    if !n.is_empty() {
                        self.state.check_name(n);
                    }
                }
                if let Some(ref n) = dc.custom_name {
                    if !n.is_empty() {
                        self.state.check_name(n);
                    }
                }
            }
            match self
                .state
                .keys
                .resolve(ci, dc.index, dc.id.as_deref(), name)
            {
                Ok(key) => {
                    if let Some(ref n) = dc.func_name {
                        self.state.push_joined(ci, key, n);
                    }
                    if let Some(ref n) = dc.custom_name {
                        self.state.push_joined(ci, key, n);
                    }
                    if !name.is_empty() {
                        self.state.check_split_name(ci, dc.index);
                    }
                }
                Err(()) => {
                    if dc.index == StreamIndex::Invalid {
                        self.state.mark_unread();
                    } else if dc.id.as_deref().is_some_and(|s| !s.is_empty()) || !name.is_empty() {
                        self.state.mark_exhausted();
                    }
                }
            }
        }
        if let Some(ref n) = delta_func_name {
            self.state.push_func_call(ci, n);
        }
        Ok(())
    }
}

struct DeltaSeed<'a, 'b> {
    state: &'a mut AclState<'b>,
    calls: &'a mut Vec<DeltaToolCall>,
    func_name: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for DeltaSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for DeltaSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a delta object")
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
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        LlmSeed {
            state: self.state,
            capture_bytes: false,
            in_tool_call_item: false,
        }
        .visit_seq(seq)?;
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(k) = map.next_key_seed(CowStrSeed)? {
            if skip_key(&k) {
                map.next_value_seed(SkipJson)?;
            } else if k == "tool_calls" {
                map.next_value_seed(DeltaToolCallsSeed {
                    state: self.state,
                    calls: self.calls,
                })?;
            } else if k == "function_call" {
                let (fn_name, _) = map.next_value_seed(LlmSeed {
                    state: self.state,
                    capture_bytes: false,
                    in_tool_call_item: false,
                })?;
                if let Some(n) = fn_name {
                    if self.func_name.replace(n).is_some() {
                        self.state.mark_unread();
                    }
                }
            } else if matches!(k.as_ref(), "functionCall" | "toolUse") {
                let (child_name, _) = map.next_value_seed(LlmSeed {
                    state: self.state,
                    capture_bytes: false,
                    in_tool_call_item: false,
                })?;
                if let Some(cn) = child_name {
                    self.state.check_name(&cn);
                }
            } else {
                map.next_value_seed(LlmSeed {
                    state: self.state,
                    capture_bytes: false,
                    in_tool_call_item: false,
                })?;
            }
        }
        Ok(())
    }
}

struct DeltaToolCallsSeed<'a, 'b> {
    state: &'a mut AclState<'b>,
    calls: &'a mut Vec<DeltaToolCall>,
}

impl<'de> DeserializeSeed<'de> for DeltaToolCallsSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for DeltaToolCallsSeed<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("delta.tool_calls array")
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
        while let Some(dc) = seq.next_element_seed(DeltaToolCallSeed)? {
            if self.calls.len() < MAX_CALLS {
                self.calls.push(dc);
            } else {
                self.state.mark_exhausted();
            }
        }
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        LlmSeed {
            state: self.state,
            capture_bytes: false,
            in_tool_call_item: true,
        }
        .visit_map(map)?;
        Ok(())
    }
}

struct DeltaToolCallSeed;

impl<'de> DeserializeSeed<'de> for DeltaToolCallSeed {
    type Value = DeltaToolCall;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for DeltaToolCallSeed {
    type Value = DeltaToolCall;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a delta.tool_calls entry")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(DeltaToolCall::default())
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(DeltaToolCall::default())
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(DeltaToolCall::default())
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(DeltaToolCall::default())
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(DeltaToolCall::default())
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(DeltaToolCall::default())
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(DeltaToolCall::default())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        SkipJson.visit_seq(seq)?;
        Ok(DeltaToolCall::default())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut dc = DeltaToolCall::default();
        let (mut function, mut custom) = (false, false);
        while let Some(k) = map.next_key_seed(CowStrSeed)? {
            if k == "index" {
                dc.repeated |= dc.index != StreamIndex::Absent;
                dc.index = map.next_value_seed(StreamIndexSeed)?;
            } else if k == "id" {
                dc.id = map.next_value_seed(OptStringSeed)?;
            } else if k == "function" {
                let mut names = map.next_value_seed(NamesSeed)?;
                dc.repeated |= function || names.repeated;
                function = true;
                dc.func_name = names.all.pop();
            } else if k == "custom" {
                let mut names = map.next_value_seed(NamesSeed)?;
                dc.repeated |= custom || names.repeated;
                custom = true;
                dc.custom_name = names.all.pop();
            } else {
                map.next_value_seed(SkipJson)?;
            }
        }
        Ok(dc)
    }
}

impl ModuleInstance for ToolAcl {
    fn is_inert(&self) -> bool {
        matches!(self.policy, Policy::None)
    }

    fn requires_structured(&self, _dir: Direction) -> bool {
        !matches!(self.policy, Policy::None)
    }

    fn check_call(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) {
        let _ = self.check_call_checked(cx, out);
    }

    fn check_call_with_sha256_checked(
        &self,
        cx: &CallCx<'_>,
        _sha256: Option<Sha256Fn<'_>>,
        out: &mut Vec<ModFinding>,
    ) -> ModuleOutcome {
        self.check_call_checked(cx, out)
    }
}

impl ToolAcl {
    fn check_call_checked(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) -> ModuleOutcome {
        if matches!(self.policy, Policy::None) {
            return ModuleOutcome::Complete;
        }
        let mut state = AclState::new(&self.policy, cx.direction);
        scan_body(cx, &mut state);
        if state.has_finding() {
            out.push(ModFinding {
                variant: VARIANT.to_owned(),
                start: 0,
                end: 0,
                confidence: 1.0,
                decoded: false,
            });
        }
        if state.exhausted {
            ModuleOutcome::BudgetExhausted
        } else {
            ModuleOutcome::Complete
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::Parsed;
    use crate::settings::{Scope, ScopeSettings};
    use serde_json::json;

    fn blocked(params: Value, dir: Direction, ct: &str, body: &str) -> bool {
        check(params, dir, ct, body.as_bytes(), true, false)
    }

    /// `is_final`: the last window of the unit. `degraded`: the window continues a document.
    fn check(
        params: Value,
        dir: Direction,
        ct: &str,
        body: &[u8],
        is_final: bool,
        degraded: bool,
    ) -> bool {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let m = open(&OpenCx {
            guardrail: "agent.tool-acl",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let parsed = Parsed {
            degraded,
            ..Parsed::default()
        };
        let mut out = Vec::new();
        m.check_call(
            &CallCx {
                bytes: body,
                prefix_len: 0,
                direction: dir,
                path: "/",
                content_type: ct,
                parsed: &parsed,
                is_final,
                framing: Framing::detect(ct, "/", body, b""),
            },
            &mut out,
        );
        if let Some(f) = out.first() {
            assert_eq!((f.variant.as_str(), f.start, f.end), (VARIANT, 0, 0));
        }
        !out.is_empty()
    }

    const JSON: &str = "application/json";
    const SSE: &str = "text/event-stream";

    fn deny(g: &[&str]) -> Value {
        json!({ "deny": g })
    }
    fn allow(g: &[&str]) -> Value {
        json!({ "allow": g })
    }

    #[test]
    fn globs() {
        assert!(glob_match(b"get_*", b"get_weather"));
        assert!(glob_match(b"*", b""));
        assert!(glob_match(b"a?c", b"abc"));
        assert!(!glob_match(b"a?c", b"ac"));
        assert!(glob_match(b"*_file", b"read_file"));
        assert!(!glob_match(b"*_file", b"read_files"));
        assert!(glob_match(b"a*b*c", b"axxbyyc"));
        assert!(!glob_match(b"get", b"get_weather"));
        assert!(!glob_match(b"Get", b"get"));
    }

    #[test]
    fn bad_params() {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        for p in [
            json!({}),
            json!({"allow": [], "deny": []}),
            json!({"allow": "x"}),
            json!({"allow": [1]}),
            json!({"allow": [""]}),
            json!({"block": ["x"]}),
            json!("x"),
        ] {
            let r = open(&OpenCx {
                guardrail: "agent.tool-acl",
                params: &p,
                scope: &scope,
            });
            match r {
                Err(e) => assert!(e.starts_with("agent.tool-acl: "), "{p}: {e}"),
                Ok(_) => panic!("{p} opened"),
            }
        }
        let null = Value::Null;
        assert!(open(&OpenCx {
            guardrail: "agent.tool-acl",
            params: &null,
            scope: &scope
        })
        .is_ok());
        // No params: nothing reported.
        assert!(!blocked(
            Value::Null,
            Direction::Output,
            JSON,
            r#"{"content":[{"type":"tool_use","name":"rm"}]}"#
        ));
    }

    #[test]
    fn openai_chat() {
        let body = r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"delete_user","arguments":"{\"id\":1}"}}]}}]}"#;
        assert!(blocked(deny(&["delete_*"]), Direction::Output, JSON, body));
        assert!(!blocked(deny(&["read_*"]), Direction::Output, JSON, body));
        assert!(blocked(allow(&["get_*"]), Direction::Output, JSON, body));
        assert!(!blocked(
            allow(&["get_*", "delete_user"]),
            Direction::Output,
            JSON,
            body
        ));
    }

    #[test]
    fn openai_chat_custom_tool_call() {
        let body = r#"{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"c1","type":"custom","custom":{"name":"shell","input":"rm -rf /"}}]}}]}"#;
        assert!(blocked(deny(&["shell"]), Direction::Output, JSON, body));
        assert!(blocked(allow(&["get_*"]), Direction::Output, JSON, body));
        assert!(!blocked(allow(&["shell"]), Direction::Output, JSON, body));
        let sse = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"type\":\"custom\",\"custom\":{\"name\":\"shell\",\"input\":\"\"}}]}}]}\n\ndata: [DONE]\n\n";
        assert!(blocked(deny(&["shell"]), Direction::Output, SSE, sse));
    }

    #[test]
    fn byte_order_mark_is_dropped() {
        let body = "\u{feff}{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_user\",\"arguments\":{}}}";
        assert!(blocked(deny(&["delete_*"]), Direction::Send, JSON, body));
        assert!(!blocked(deny(&["read_*"]), Direction::Send, JSON, body));
    }

    #[test]
    fn openai_chat_sse() {
        let body = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"\"}}]}}]}\n\ndata: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{}\"}}]}}]}\n\ndata: [DONE]\n\n";
        assert!(blocked(deny(&["shell"]), Direction::Output, SSE, body));
        assert!(!blocked(allow(&["shell"]), Direction::Output, SSE, body));
        assert!(blocked(allow(&["web_*"]), Direction::Output, SSE, body));
    }

    #[test]
    fn anthropic() {
        let body = r#"{"id":"m","type":"message","role":"assistant","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"t","name":"bash","input":{"cmd":"ls"}}],"stop_reason":"tool_use"}"#;
        assert!(blocked(deny(&["bash"]), Direction::Output, JSON, body));
        assert!(!blocked(allow(&["bash"]), Direction::Output, JSON, body));
        let sse = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"bash\",\"input\":{}}}\n\n";
        assert!(blocked(deny(&["b*"]), Direction::Output, SSE, sse));
        assert!(!blocked(deny(&["x*"]), Direction::Output, SSE, sse));
    }

    #[test]
    fn responses_api() {
        let body = r#"{"object":"response","output":[{"type":"message","content":[]},{"type":"function_call","call_id":"c","name":"transfer_funds","arguments":"{}"}]}"#;
        assert!(blocked(
            deny(&["transfer_*"]),
            Direction::Output,
            JSON,
            body
        ));
        assert!(!blocked(
            allow(&["transfer_funds"]),
            Direction::Output,
            JSON,
            body
        ));
        let ev = "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"name\":\"transfer_funds\"}}\n\n";
        assert!(blocked(deny(&["transfer_*"]), Direction::Output, SSE, ev));
    }

    #[test]
    fn gemini() {
        let body = r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"run_code","args":{"code":"1"}}}]}}]}"#;
        assert!(blocked(deny(&["run_code"]), Direction::Output, JSON, body));
        assert!(!blocked(
            allow(&["run_code"]),
            Direction::Output,
            JSON,
            body
        ));
    }

    #[test]
    fn mcp_tools_call() {
        let body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs_write","arguments":{"path":"/x"}}}"#;
        assert!(blocked(deny(&["fs_*"]), Direction::Send, JSON, body));
        assert!(!blocked(deny(&["db_*"]), Direction::Send, JSON, body));
        assert!(blocked(allow(&["db_*"]), Direction::Send, JSON, body));
        let batch = format!("[{body}]");
        assert!(blocked(deny(&["fs_*"]), Direction::Send, JSON, &batch));
        // tools/list is not filtered.
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        assert!(!blocked(allow(&["x"]), Direction::Send, JSON, list));
    }

    #[test]
    fn names_in_arguments_and_definitions_are_not_calls() {
        // A tool argument that looks like a call.
        let body = r#"{"content":[{"type":"tool_use","name":"echo","input":{"type":"tool_use","name":"bash"}}]}"#;
        assert!(!blocked(deny(&["bash"]), Direction::Output, JSON, body));
        // A request's tool definitions and history are not checked at send (only MCP tools/call).
        let req = r#"{"model":"m","tools":[{"type":"function","function":{"name":"bash"}}],"messages":[]}"#;
        assert!(!blocked(deny(&["bash"]), Direction::Send, JSON, req));
        // Plain text mentioning the tool.
        let text = r#"{"choices":[{"message":{"content":"I will call bash"}}]}"#;
        assert!(!blocked(deny(&["bash"]), Direction::Output, JSON, text));
    }

    #[test]
    fn other_provider_call_shapes() {
        let bodies = [
            // Bedrock Converse.
            r#"{"output":{"message":{"role":"assistant","content":[{"toolUse":{"toolUseId":"t","name":"delete_all","input":{}}}]}}}"#,
            // Bedrock ConverseStream event payload.
            r#"{"contentBlockStart":{"start":{"toolUse":{"toolUseId":"t","name":"delete_all"}},"contentBlockIndex":1}}"#,
            // Anthropic MCP connector.
            r#"{"content":[{"type":"mcp_tool_use","id":"m","name":"delete_all","server_name":"s","input":{}}]}"#,
            // OpenAI Responses custom tool and remote MCP call.
            r#"{"output":[{"type":"custom_tool_call","call_id":"c","name":"delete_all","input":"x"}]}"#,
            r#"{"output":[{"type":"mcp_call","id":"m","server_label":"s","name":"delete_all","arguments":"{}"}]}"#,
        ];
        for body in bodies {
            assert!(
                blocked(deny(&["delete_*"]), Direction::Output, JSON, body),
                "{body}"
            );
            assert!(
                blocked(allow(&["read_*"]), Direction::Output, JSON, body),
                "{body}"
            );
            assert!(
                !blocked(allow(&["delete_all"]), Direction::Output, JSON, body),
                "{body}"
            );
        }
    }

    #[test]
    fn too_deep_json_fails_closed() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"denied_tool","arguments":{{"a":{deep}}}}}}}"#
        );
        assert!(blocked(deny(&["denied_*"]), Direction::Send, JSON, &body));
        let sse = format!("data: {{\"x\":{deep}}}\n\n");
        assert!(blocked(deny(&["x"]), Direction::Output, SSE, &sse));
        // Shallow JSON with a permitted tool is still let through.
        assert!(!blocked(
            deny(&["denied_*"]),
            Direction::Send,
            JSON,
            r#"{"method":"tools/call","params":{"name":"ok_tool","arguments":{"a":[[[]]]}}}"#
        ));
    }

    #[test]
    fn open_brackets_in_non_json_are_not_too_deep() {
        let body = format!("some text\n{}\n", "[".repeat(130));
        assert!(!blocked(deny(&["*"]), Direction::Send, JSON, &body));
        let sse = format!("data: {}\n\n", "[".repeat(130));
        assert!(!blocked(deny(&["*"]), Direction::Output, SSE, &sse));
    }

    #[test]
    fn garbage_is_ignored() {
        assert!(!blocked(deny(&["*"]), Direction::Output, JSON, "not json"));
        assert!(!blocked(deny(&["*"]), Direction::Output, SSE, ""));
    }

    #[test]
    fn json_the_parser_refuses_fails_closed() {
        // Valid by the grammar (or accepted by lenient parsers) but refused by serde_json: the tool name can't be
        // read, so the call is blocked rather than passed.
        for args in [
            r#"{"n":1e400}"#,
            r#"{"s":"\ud800"}"#,
            r#"{"s":"\udc00"}"#,
            r#"{"x":NaN}"#,
            r#"{"x":-Infinity}"#,
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"delete_repo","arguments":{args}}}}}"#
            );
            assert!(
                blocked(deny(&["delete_*"]), Direction::Send, JSON, &body),
                "{body}"
            );
        }
        let sse = "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"rm\",\"input\":{\"n\":1e400}}}\n\n";
        assert!(blocked(deny(&["rm"]), Direction::Output, SSE, sse));
        // Text that no parser reads as JSON still passes.
        assert!(!blocked(deny(&["*"]), Direction::Send, JSON, "{{{{"));
        assert!(!blocked(
            deny(&["*"]),
            Direction::Output,
            "text/plain",
            "[see below]"
        ));
    }

    #[test]
    fn sse_line_ends_and_multi_line_data() {
        // Bare CR line ends (WHATWG SSE).
        let cr = "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"rm\",\"input\":{}}}\r\rdata: {\"type\":\"ping\"}\r\r";
        assert!(blocked(deny(&["rm"]), Direction::Output, SSE, cr));
        // One event's JSON split over several `data:` lines, joined with LF by a client.
        let multi = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\r\ndata: \"content_block\":{\"type\":\"tool_use\",\"name\":\"rm\",\"input\":{}}}\n\n";
        assert!(blocked(deny(&["rm"]), Direction::Output, SSE, multi));
        assert!(!blocked(allow(&["rm"]), Direction::Output, SSE, multi));
    }

    #[test]
    fn json_document_cut_by_the_window_fails_closed() {
        let body =
            br#"{"content":[{"type":"text","text":"a long answer"},{"type":"tool_use","name":"sh"#;
        // The first window of a document longer than one window.
        assert!(check(
            deny(&["rm"]),
            Direction::Output,
            JSON,
            body,
            false,
            false
        ));
        // A window that continues a document.
        let tail = br#"ell_exec","input":{}}]}"#;
        assert!(check(
            deny(&["rm"]),
            Direction::Output,
            JSON,
            tail,
            false,
            true
        ));
        assert!(check(
            deny(&["rm"]),
            Direction::Output,
            JSON,
            tail,
            true,
            true
        ));
        // The header does not decide: no content type, or a generic one, still fails closed.
        let tail2 = br#"ell_exec","input":{}}]}"#;
        for ct in ["", "application/octet-stream"] {
            assert!(check(
                deny(&["rm"]),
                Direction::Output,
                ct,
                body,
                false,
                false
            ));
            assert!(check(
                deny(&["rm"]),
                Direction::Output,
                ct,
                tail2,
                true,
                true
            ));
        }
        // A whole document in one window, and plain text, are read as before.
        let whole = br#"{"content":[{"type":"tool_use","name":"ls","input":{}}]}"#;
        assert!(!check(
            deny(&["rm"]),
            Direction::Output,
            JSON,
            whole,
            false,
            false
        ));
        assert!(!check(
            deny(&["rm"]),
            Direction::Output,
            "text/plain",
            b"more text",
            false,
            true
        ));
        // An SSE event cut at the end of a non-final window is carried whole into the next by the holdback.
        let sse =
            b"data: {\"type\":\"ping\"}\n\ndata: {\"type\":\"content_block_start\",\"content_bl";
        assert!(!check(
            deny(&["rm"]),
            Direction::Output,
            SSE,
            sse,
            false,
            false
        ));
    }

    /// An AWS event-stream frame with no headers.
    fn frame(payload: &[u8]) -> Vec<u8> {
        let total = (16 + payload.len()) as u32;
        let mut f = Vec::new();
        f.extend_from_slice(&total.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        let prelude = crate::framing::crc32(&f);
        f.extend_from_slice(&prelude.to_be_bytes());
        f.extend_from_slice(payload);
        let msg = crate::framing::crc32(&f);
        f.extend_from_slice(&msg.to_be_bytes());
        f
    }

    #[test]
    fn bedrock_event_stream_payloads_are_read() {
        const ES: &str = "application/vnd.amazon.eventstream";
        let mut body = frame(br#"{"role":"assistant"}"#);
        body.extend(frame(
            br#"{"contentBlockIndex":1,"start":{"toolUse":{"name":"exec_shell","toolUseId":"t1"}}}"#,
        ));
        assert!(check(
            deny(&["exec_*"]),
            Direction::Output,
            ES,
            &body,
            true,
            false
        ));
        assert!(!check(
            deny(&["read_*"]),
            Direction::Output,
            ES,
            &body,
            true,
            false
        ));
        assert!(check(
            allow(&["read_*"]),
            Direction::Output,
            ES,
            &body,
            true,
            false
        ));
        // InvokeModel stream: the Anthropic event is base64 in `bytes`.
        let ev = br#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"exec_shell","input":{}}}"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(ev);
        let chunk = frame(format!(r#"{{"bytes":"{b64}"}}"#).as_bytes());
        assert!(check(
            deny(&["exec_*"]),
            Direction::Output,
            ES,
            &chunk,
            true,
            false
        ));
        // A frame cut off at the end of the window is skipped.
        let cut = &body[..body.len() - 5];
        assert!(!check(
            deny(&["exec_*"]),
            Direction::Output,
            ES,
            cut,
            false,
            false
        ));
    }

    #[test]
    fn streamed_split_tool_name_and_cohere_v1_are_checked() {
        let split = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"type\":\"function\",\"function\":{\"name\":\"del\",\"arguments\":\"\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"ete_db\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert!(blocked(deny(&["delete_db"]), Direction::Output, SSE, split));
        assert!(blocked(allow(&["read_*"]), Direction::Output, SSE, split));
        assert!(!blocked(
            allow(&["delete_db"]),
            Direction::Output,
            SSE,
            split
        ));
        // Cohere v1 `tool_calls[].name`.
        let cohere = r#"{"tool_calls":[{"name":"delete_db","parameters":{"id":1}}]}"#;
        assert!(blocked(
            deny(&["delete_*"]),
            Direction::Output,
            JSON,
            cohere
        ));
        assert!(!blocked(
            allow(&["delete_db"]),
            Direction::Output,
            JSON,
            cohere
        ));
    }

    #[test]
    fn missing_and_invalid_tool_call_indexes_are_isolated_and_fail_closed() {
        // Gemini OpenAI-compat endpoint omitting `index`: separate events must NOT concatenate names.
        let unindexed = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"read_file\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"delete_db\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert!(blocked(
            deny(&["delete_db"]),
            Direction::Output,
            SSE,
            unindexed
        ));
        assert!(blocked(
            allow(&["read_*"]),
            Direction::Output,
            SSE,
            unindexed
        ));
        assert!(!blocked(
            allow(&["read_*", "delete_db"]),
            Direction::Output,
            SSE,
            unindexed
        ));

        // Fresh `id` without `index` stays isolated; same `id` with two names checks each fragment too.
        let reused_id = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"c1\",\"function\":{\"name\":\"read_file\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"c1\",\"function\":{\"name\":\"delete_db\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert!(blocked(
            deny(&["delete_db"]),
            Direction::Output,
            SSE,
            reused_id
        ));
        assert!(blocked(
            allow(&["read_*"]),
            Direction::Output,
            SSE,
            reused_id
        ));

        // Integral float index (`0.0`, `1e0`) joins per adapter `index_num` rule.
        let float_idx = concat!(
            "data: {\"choices\":[{\"index\":0.0,\"delta\":{\"tool_calls\":[{\"index\":1e0,\"function\":{\"name\":\"del\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"function\":{\"name\":\"ete_db\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert!(blocked(
            deny(&["delete_db"]),
            Direction::Output,
            SSE,
            float_idx
        ));
        assert!(!blocked(
            allow(&["delete_db"]),
            Direction::Output,
            SSE,
            float_idx
        ));

        // Invalid index (`-1`, `1.5`, `"0"`) fails closed as unread.
        for bad in [
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":-1,\"function\":{\"name\":\"read_file\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1.5,\"function\":{\"name\":\"read_file\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":\"0\",\"function\":{\"name\":\"read_file\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"index\":\"bad\",\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"read_file\"}}]}}]}\n\n",
        ] {
            assert!(
                blocked(allow(&["*"]), Direction::Output, SSE, bad),
                "expected unread block for {bad}"
            );
        }
    }

    #[test]
    fn large_ignored_array_streams_without_value_tree() {
        let mut body =
            String::from(r#"{"method":"tools/call","params":{"name":"ok_tool","arguments":["#);
        for i in 0..10_000 {
            if i > 0 {
                body.push(',');
            }
            body.push_str(r#"{"":0}"#);
        }
        body.push_str(r#"]}}"#);
        assert!(!blocked(deny(&["rm"]), Direction::Send, JSON, &body));
    }

    #[test]
    fn unindexed_repeated_name_under_same_id_fails_safe_on_concatenation() {
        // Unindexed fragments sharing an ID (`ls`, `ls`) are evaluated both individually (`ls`) and
        // concatenated (`lsls`), so a concatenating client cannot bypass an allow-list or deny-list
        // with a doubled name.
        let repeated = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"call_1\",\"function\":{\"name\":\"ls\",\"arguments\":\"{\\\"p\\\":\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"call_1\",\"function\":{\"name\":\"ls\",\"arguments\":\"\\\"a\\\"}\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert!(blocked(allow(&["ls"]), Direction::Output, SSE, repeated));
        assert!(blocked(deny(&["lsls"]), Direction::Output, SSE, repeated));
        assert!(blocked(deny(&["ls"]), Direction::Output, SSE, repeated));
        assert!(!blocked(
            allow(&["ls", "lsls"]),
            Direction::Output,
            SSE,
            repeated
        ));

        // Indexed calls still concatenate repeated fragments (e.g. `aa` + `aa` -> `aaaa`).
        let indexed = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"aa\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"aa\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert!(blocked(deny(&["aaaa"]), Direction::Output, SSE, indexed));
        assert!(!blocked(allow(&["aaaa"]), Direction::Output, SSE, indexed));
    }

    /// Check the SSE window `body` after the released context `tail`.
    fn blocked_after(params: Value, tail: &str, body: &str) -> bool {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let m = open(&OpenCx {
            guardrail: "agent.tool-acl",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let parsed = Parsed::default();
        let bytes = format!("{tail}{body}");
        let mut out = Vec::new();
        m.check_call(
            &CallCx {
                bytes: bytes.as_bytes(),
                prefix_len: tail.len(),
                direction: Direction::Output,
                path: "/",
                content_type: SSE,
                parsed: &parsed,
                is_final: false,
                framing: Framing::Sse,
            },
            &mut out,
        );
        !out.is_empty()
    }

    const TEXT_EVENT: &str =
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\n";

    fn call_event(name: &str) -> String {
        format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"name\":\"{name}\"}}}}]}}}}]}}\n\n")
    }

    fn legacy_event(name: &str) -> String {
        format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"function_call\":{{\"name\":\"{name}\"}}}}}}]}}\n\n")
    }

    #[test]
    fn g3_name_split_across_the_released_context_is_joined() {
        for event in [call_event, legacy_event] {
            let tail = format!("{TEXT_EVENT}{}", event("del"));
            let body = event("ete_db");
            assert!(blocked_after(deny(&["delete_db"]), &tail, &body));
            assert!(blocked_after(allow(&["read_*"]), &tail, &body));
            assert!(!blocked_after(allow(&["delete_db"]), &tail, &body));
        }
    }

    #[test]
    fn g3_calls_whole_in_the_released_context_are_not_reported_again() {
        for tail in [
            call_event("delete_db"),
            legacy_event("delete_db"),
            // A whole call that is not joined, and an event the parser refuses.
            "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"delete_db\"}}\n\n"
                .to_owned(),
            "data: {\"n\":1e400}\n\n".to_owned(),
        ] {
            assert!(
                !blocked_after(deny(&["delete_db"]), &tail, TEXT_EVENT),
                "{tail}"
            );
            // A later delta of the same call without a name does not report it either.
            let args = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"\",\"arguments\":\"{}\"}}]}}]}\n\n";
            assert!(!blocked_after(deny(&["delete_db"]), &tail, args), "{tail}");
            assert!(blocked_after(
                deny(&["rm"]),
                &tail,
                "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"rm\"}}\n\n"
            ));
        }
    }

    #[test]
    fn g3_repeated_mcp_keys_are_all_checked() {
        for body in [
            r#"{"method":"tools/call","params":{"name":"delete_repo","name":"ok_tool"}}"#,
            r#"{"method":"tools/call","params":{"name":"delete_repo","name":7}}"#,
            r#"{"method":"tools/call","params":{"name":"delete_repo"},"params":{}}"#,
            r#"{"method":"tools/call","method":"ping","params":{"name":"delete_repo"}}"#,
        ] {
            assert!(
                blocked(deny(&["delete_*"]), Direction::Send, JSON, body),
                "{body}"
            );
        }
        let one = r#"{"method":"tools/call","params":{"name":"ok_tool"}}"#;
        assert!(!blocked(deny(&["delete_*"]), Direction::Send, JSON, one));
    }

    #[test]
    fn g3_repeated_output_call_keys_fail_closed() {
        for body in [
            r#"{"content":[{"type":"tool_use","name":"rm","name":"ls"}]}"#,
            r#"{"content":[{"type":"tool_use","name":"rm","type":"text"}]}"#,
            r#"{"tool_calls":[{"function":{"name":"rm","name":"ls"}}]}"#,
            r#"{"tool_calls":[{"function":{"name":"ls"},"function":{}}]}"#,
            r#"{"tool_calls":[{"custom":{"name":"ls"},"custom":{}}]}"#,
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"rm","name":"ls"}}]}}]}"#,
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"rm"},"function":{"name":"ls"}}]}}]}"#,
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"custom":{"name":"rm"},"custom":{}}]}}]}"#,
            r#"{"choices":[{"delta":{"function_call":{"name":"rm"},"function_call":{"name":"ls"}}}]}"#,
        ] {
            assert!(
                blocked(deny(&["rm"]), Direction::Output, JSON, body),
                "{body}"
            );
        }
        let one =
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"ls"}}]}}]}"#;
        assert!(!blocked(deny(&["rm"]), Direction::Output, JSON, one));
    }

    #[test]
    fn g3_tool_calls_given_as_one_object_are_checked() {
        for ev in [
            // Cohere v2 streaming.
            "data: {\"type\":\"tool-call-start\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"id\":\"c\",\"type\":\"function\",\"function\":{\"name\":\"delete_db\",\"arguments\":\"\"}}}}}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":{\"id\":\"c\",\"type\":\"function\",\"function\":{\"name\":\"delete_db\",\"arguments\":\"\"}}}}]}\n\n",
        ] {
            assert!(
                blocked(deny(&["delete_*"]), Direction::Output, SSE, ev),
                "{ev}"
            );
            assert!(
                blocked(allow(&["read_*"]), Direction::Output, SSE, ev),
                "{ev}"
            );
            assert!(
                !blocked(allow(&["delete_db"]), Direction::Output, SSE, ev),
                "{ev}"
            );
        }
        let args = "data: {\"type\":\"tool-call-delta\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"function\":{\"arguments\":\"{\\\"a\\\":1}\"}}}}}\n\n";
        assert!(!blocked(allow(&["read_*"]), Direction::Output, SSE, args));
    }
}
