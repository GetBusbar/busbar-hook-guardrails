// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.tool-args-schema`: tool-call arguments must match an operator-supplied JSON Schema per tool.
//!
//! Params: `{"tools": {"<tool name>": <JSON Schema>}, "unknown_tools": "allow" | "block"}` (default `allow`).
//!
//! Tool names are not in the text spans, so the check parses the whole content (`check_call`) and pairs each
//! call's name with its arguments:
//! * output: OpenAI chat `tool_calls[].function.{name,arguments}` (arguments a JSON string, also the legacy
//!   `function_call`), Anthropic `tool_use {name,input}`, OpenAI Responses `function_call {name,arguments}`,
//!   Gemini `functionCall {name,args}`, Bedrock Converse `toolUse {name,input}`;
//! * send: MCP `tools/call` with `params {name,arguments}`.
//!
//! A custom tool's input (OpenAI `custom`, `custom_tool_call`) is text, checked as a string unless its schema describes
//! an object, an array or another JSON value. Arguments that repeat a key are invalid: receivers differ on which copy
//! they read.
//!
//! Content that is not one JSON document is read line by line as SSE `data:` / NDJSON events; AWS event-stream
//! content (Bedrock ConverseStream) is read frame by frame.

use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use serde::de::DeserializeSeed;
use serde_json::Value;

use super::{
    json_fail, parse_bounded, BoundedValueSeed, CallCx, JsonFail, ModFinding, ModuleInstance,
    ModuleOutcome, OpenCx, Sha256Fn, StreamIndex, ToolCallKey, ToolCallKeys, MAX_JSON_NODES,
    REPEATED_KEYS,
};
use crate::framing::{first_frame, Framing};
use crate::schema::Schema;
use crate::types::Direction;

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_tool_args_schema";

const MAX_TOOLS: usize = 256;
const MAX_DEPTH: usize = 64;
const MAX_CALLS: usize = 1024;
const MAX_ASSEMBLED_CALLS: usize = 1024;
const MAX_ASSEMBLED_BYTES: usize = 1024 * 1024;

/// Parse one JSON document, its repeated keys marked.
fn parse_bounded_value(
    bytes: &[u8],
    remaining: &mut usize,
) -> Result<Value, (serde_json::Error, bool)> {
    parse_bounded(bytes, remaining, true)
}

/// Whether `m` repeats one of `keys`.
fn repeats(m: &serde_json::Map<String, Value>, keys: &[&str]) -> bool {
    m.get(REPEATED_KEYS)
        .and_then(Value::as_array)
        .is_some_and(|r| {
            r.iter()
                .filter_map(Value::as_str)
                .any(|k| keys.contains(&k))
        })
}

/// Whether any object in `v` repeats a key.
fn has_repeats(v: &Value) -> bool {
    match v {
        Value::Array(a) => a.iter().any(has_repeats),
        Value::Object(m) => m.contains_key(REPEATED_KEYS) || m.values().any(has_repeats),
        _ => false,
    }
}

/// The keys of a model's output on the way to a call, and those that say what it calls.
const CALL_KEYS: [&str; 29] = [
    "choices",
    "message",
    "delta",
    "tool_calls",
    "function",
    "custom",
    "function_call",
    "functionCall",
    "toolUse",
    "candidates",
    "content",
    "parts",
    "output",
    "response",
    "item",
    "content_block",
    "contentBlockStart",
    "contentBlockDelta",
    "start",
    "index",
    "output_index",
    "contentBlockIndex",
    "type",
    "name",
    "arguments",
    "args",
    "input",
    "parameters",
    "partial_json",
];

/// Whether an output document repeats a key that decides which calls a receiver finds in it. Only the last copy was
/// read, so a receiver that takes the first may run a call that was never checked. Repeated keys inside the calls'
/// arguments are left to `judge`, and those elsewhere do not matter.
fn repeats_call_key(v: &Value) -> bool {
    match v {
        Value::Array(a) => a.iter().any(repeats_call_key),
        Value::Object(m) => {
            repeats(m, &CALL_KEYS)
                || m.iter().any(|(k, x)| {
                    !crate::modules::is_tool_data(k)
                        && !matches!(k.as_str(), "arguments" | "args" | "input" | "parameters")
                        && repeats_call_key(x)
                })
        }
        _ => false,
    }
}

/// What one check may still spend outside the document parses, and whether any of its limits ran out.
struct Budget {
    /// JSON values left for parsing the calls' argument strings: to the outer parse a whole argument string is
    /// one value.
    arg_nodes: usize,
    exhausted: bool,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            arg_nodes: MAX_JSON_NODES,
            exhausted: false,
        }
    }
}

/// Members that hold one call as an object: Gemini, legacy OpenAI chat and Bedrock Converse.
const CALL_MEMBERS: [&str; 3] = ["functionCall", "function_call", "toolUse"];

struct Instance {
    tools: HashMap<String, Schema>,
    block_unknown: bool,
}

/// Open the module from `params`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    if cx.params.is_null() {
        // Not configured yet: report nothing until the operator sets this guardrail's params.
        return Ok(Box::new(super::Inert));
    }
    let tools = cx
        .params
        .get("tools")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            format!("{g}: params.tools must be an object of tool name to JSON Schema")
        })?;
    if let Some(obj) = cx.params.as_object() {
        for k in obj.keys() {
            if !matches!(k.as_str(), "tools" | "unknown_tools") {
                return Err(format!(
                    "{g}: unknown param {k:?} (expected \"tools\" and \"unknown_tools\")"
                ));
            }
        }
    }
    if tools.is_empty() {
        return Err(format!("{g}: params.tools needs at least one tool"));
    }
    if tools.len() > MAX_TOOLS {
        return Err(format!(
            "{g}: params.tools has {} entries, at most {MAX_TOOLS}",
            tools.len()
        ));
    }
    let block_unknown = match cx.params.get("unknown_tools") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) if s == "allow" => false,
        Some(Value::String(s)) if s == "block" => true,
        Some(_) => {
            return Err(format!(
                "{g}: params.unknown_tools must be \"allow\" or \"block\""
            ))
        }
    };
    let mut map = HashMap::with_capacity(tools.len());
    for (name, schema) in tools {
        if name.is_empty() {
            return Err(format!("{g}: params.tools has an empty tool name"));
        }
        crate::schema::check_refs(schema, 0)
            .map_err(|e| format!("{g}: schema for tool {name:?}: {e}"))?;
        let v = Schema::compile(schema)
            .map_err(|e| format!("{g}: schema for tool {name:?} is invalid: {e}"))?;
        map.insert(name.clone(), v);
    }
    Ok(Box::new(Instance {
        tools: map,
        block_unknown,
    }))
}

fn finding(variant: &str) -> ModFinding {
    ModFinding {
        variant: variant.to_string(),
        start: 0,
        end: 0,
        confidence: 1.0,
        decoded: false,
    }
}

/// A streamed event that opens a call before its arguments arrive (Anthropic `content_block_start` with
/// `input: {}`, Responses `response.output_item.added` with `arguments: ""`): its arguments are a
/// placeholder, so only the tool name is checked.
fn is_start_event(v: &Value) -> bool {
    matches!(
        v.get("type").and_then(|x| x.as_str()),
        Some("content_block_start") | Some("response.output_item.added")
    )
}

/// Reassembles streamed tool-call names and argument fragments across SSE / AWS event-stream events so
/// streamed LLM tool calls cannot bypass `content.tool-args-schema`. Bounded in both accumulated call
/// entries (`MAX_ASSEMBLED_CALLS`) and total accumulated bytes (`MAX_ASSEMBLED_BYTES`).
struct StreamAssembler {
    calls: BTreeMap<(u8, u32, u32), AssembledCall>,
    keys: ToolCallKeys,
    total_bytes: usize,
    exhausted: bool,
    invalid: bool,
}

impl Default for StreamAssembler {
    fn default() -> Self {
        Self {
            calls: BTreeMap::new(),
            keys: ToolCallKeys::new(MAX_ASSEMBLED_CALLS),
            total_bytes: 0,
            exhausted: false,
            invalid: false,
        }
    }
}

#[derive(Default)]
struct AssembledCall {
    name: String,
    args: String,
    has_args: bool,
    complete: bool,
    /// The arguments are a custom tool's text, not JSON.
    free_text: bool,
    /// The last complete Responses call walked at this output index, excluding status metadata.
    judged: Option<Vec<u8>>,
}

impl StreamAssembler {
    fn entry_mut(&mut self, key: (u8, u32, u32)) -> Option<&mut AssembledCall> {
        if !self.calls.contains_key(&key) && self.calls.len() >= MAX_ASSEMBLED_CALLS {
            self.exhausted = true;
            return None;
        }
        Some(self.calls.entry(key).or_default())
    }

    /// Append a name fragment. Some servers repeat the whole name in every delta: a fragment equal to the name
    /// assembled so far is that repeat, not more of the name.
    fn append_name(&mut self, key: (u8, u32, u32), s: &str) {
        if !s.is_empty() && self.calls.get(&key).is_some_and(|c| c.name == s) {
            return;
        }
        if self.total_bytes.saturating_add(s.len()) > MAX_ASSEMBLED_BYTES {
            self.exhausted = true;
            return;
        }
        if let Some(entry) = self.entry_mut(key) {
            entry.name.push_str(s);
            self.total_bytes += s.len();
        }
    }

    fn set_name(&mut self, key: (u8, u32, u32), s: &str) {
        let existing_len = self.calls.get(&key).map_or(0, |e| e.name.len());
        let next_total = self
            .total_bytes
            .saturating_sub(existing_len)
            .saturating_add(s.len());
        if next_total > MAX_ASSEMBLED_BYTES {
            self.exhausted = true;
            return;
        }
        if let Some(entry) = self.entry_mut(key) {
            s.clone_into(&mut entry.name);
            self.total_bytes = next_total;
        }
    }

    fn append_args(&mut self, key: (u8, u32, u32), s: &str) {
        if s.is_empty() {
            let _ = self.entry_mut(key);
            return;
        }
        if self.total_bytes.saturating_add(s.len()) > MAX_ASSEMBLED_BYTES {
            self.exhausted = true;
            return;
        }
        if let Some(entry) = self.entry_mut(key) {
            entry.has_args = true;
            entry.args.push_str(s);
            self.total_bytes += s.len();
        }
    }

    /// Append streamed arguments however they were sent: a string is a fragment, null or absent is nothing, and
    /// any other value is appended as its JSON, so it is validated instead of dropped. An empty object is the
    /// placeholder a start event carries before the deltas; with nothing after it the call is judged as `{}`.
    fn append_args_value(&mut self, key: (u8, u32, u32), v: Option<&Value>) {
        match v {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => self.append_args(key, s),
            Some(Value::Object(m)) if m.is_empty() => self.append_args(key, ""),
            // `Display` writes the value as compact JSON.
            Some(v) => self.append_args(key, &v.to_string()),
        }
    }

    /// The fragments of a custom tool's input: text as it is, or a value read as JSON.
    fn append_input(&mut self, key: (u8, u32, u32), v: Option<&Value>) {
        self.append_args_value(key, v);
        if let Some(entry) = self.calls.get_mut(&key) {
            entry.free_text |= v.is_some_and(Value::is_string);
        }
    }

    fn set_args(&mut self, key: (u8, u32, u32), s: &str) {
        let existing_len = self.calls.get(&key).map_or(0, |e| e.args.len());
        let next_total = self
            .total_bytes
            .saturating_sub(existing_len)
            .saturating_add(s.len());
        if next_total > MAX_ASSEMBLED_BYTES {
            self.exhausted = true;
            return;
        }
        if let Some(entry) = self.entry_mut(key) {
            s.clone_into(&mut entry.args);
            entry.has_args = !s.is_empty();
            self.total_bytes = next_total;
        }
    }

    fn stream_index(&mut self, v: Option<&Value>, default: u32) -> Option<u32> {
        match StreamIndex::from_value(v) {
            StreamIndex::Valid(n) => Some(n),
            StreamIndex::Absent => Some(default),
            StreamIndex::Invalid => {
                self.invalid = true;
                None
            }
        }
    }

    fn observe_cohere_call(&mut self, key: (u8, u32, u32), tc: &serde_json::Map<String, Value>) {
        let _ = self.entry_mut(key);
        if let Some(f) = tc.get("function").and_then(Value::as_object) {
            if let Some(n) = f.get("name").and_then(Value::as_str) {
                self.append_name(key, n);
            }
            self.append_args_value(key, f.get("arguments"));
        }
    }

    /// Deliver a complete Responses item to the ordinary walker once. A later snapshot may
    /// introduce a call or change its arguments, so the index alone cannot establish equality.
    fn response_item(&mut self, idx: u32, item: &mut Value) {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            return;
        };
        let ty = item.get("type").and_then(Value::as_str);
        let args = match ty {
            Some("function_call" | "mcp_call" | "mcp_approval_request") => item.get("arguments"),
            Some("custom_tool_call") => item.get("input"),
            _ => return,
        };
        let fields = (ty, item.get("id"), item.get("call_id"), name, args);
        let Ok(snapshot) = serde_json::to_vec(&fields) else {
            self.invalid = true;
            return;
        };
        let key = (2, idx, 0);
        if let Some(previous) = self.calls.get(&key).and_then(|c| c.judged.as_ref()) {
            if *previous == snapshot {
                // Only remove this duplicate from the local event. Sibling calls still need checking.
                *item = Value::Null;
                return;
            }
        }
        // Replace any accumulated fragments with the complete snapshot under the same budget.
        if let Some(call) = self.calls.remove(&key) {
            self.total_bytes -=
                call.name.len() + call.args.len() + call.judged.map_or(0, |s| s.len());
        }
        if self.total_bytes.saturating_add(snapshot.len()) > MAX_ASSEMBLED_BYTES {
            self.exhausted = true;
            return;
        }
        let len = snapshot.len();
        if let Some(call) = self.entry_mut(key) {
            call.judged = Some(snapshot);
            self.total_bytes += len;
        }
    }

    /// Observe one streamed output event. Returns `true` when this event is a streamed tool-call delta/control
    /// event fully handled by the assembler (so `walk` should not double-judge it).
    fn observe(&mut self, v: &mut Value, ev_name: Option<&[u8]>) -> bool {
        let Some(m) = v.as_object_mut() else {
            return false;
        };
        // Family 0: OpenAI Chat `choices[].delta.{tool_calls, function_call}`.
        if let Some(Value::Array(choices)) = m.get("choices") {
            let mut handled = false;
            for (pos, choice) in choices.iter().enumerate() {
                let Some(co) = choice.as_object() else {
                    continue;
                };
                let Some(ci) = self.stream_index(co.get("index"), pos as u32) else {
                    handled = true;
                    continue;
                };
                if let Some(delta) = co.get("delta").and_then(Value::as_object) {
                    if let Some(Value::Array(calls)) = delta.get("tool_calls") {
                        handled = true;
                        for call in calls {
                            let Some(call_obj) = call.as_object() else {
                                continue;
                            };
                            let idx = StreamIndex::from_value(call_obj.get("index"));
                            let id = call_obj.get("id").and_then(Value::as_str);
                            let func = call_obj.get("function").and_then(Value::as_object);
                            let custom = call_obj.get("custom").and_then(Value::as_object);
                            let fname = func.and_then(|f| f.get("name")).and_then(Value::as_str);
                            let cname = custom.and_then(|c| c.get("name")).and_then(Value::as_str);
                            let name = fname
                                .filter(|s| !s.is_empty())
                                .or(cname)
                                .unwrap_or_default();
                            let Ok(tk) = self.keys.resolve(ci, idx, id, name) else {
                                if self.calls.len() >= MAX_ASSEMBLED_CALLS {
                                    self.exhausted = true;
                                } else {
                                    self.invalid = true;
                                }
                                continue;
                            };
                            let key = match tk {
                                ToolCallKey::Indexed(ti) => (0, ci, ti),
                                ToolCallKey::Synthetic(si) => (5, ci, si),
                            };
                            let _ = self.entry_mut(key);
                            let append_unindexed =
                                |asm: &mut Self, key: (u8, u32, u32), n: &str| {
                                    if let Some(existing) = asm.calls.get(&key) {
                                        if !existing.name.is_empty() && !n.is_empty() {
                                            if idx == StreamIndex::Absent {
                                                if existing.name != n {
                                                    asm.invalid = true;
                                                }
                                                return;
                                            }
                                            if existing.name == n {
                                                return;
                                            }
                                        }
                                    }
                                    asm.append_name(key, n);
                                };
                            if let Some(f) = func {
                                if let Some(n) = fname {
                                    append_unindexed(self, key, n);
                                }
                                self.append_args_value(key, f.get("arguments"));
                            }
                            if let Some(c) = custom {
                                if let Some(n) = cname {
                                    append_unindexed(self, key, n);
                                }
                                self.append_input(key, c.get("input"));
                            }
                        }
                    }
                    if let Some(f) = delta.get("function_call").and_then(Value::as_object) {
                        handled = true;
                        let key = (0, ci, u32::MAX);
                        let _ = self.entry_mut(key);
                        if let Some(n) = f.get("name").and_then(Value::as_str) {
                            self.append_name(key, n);
                        }
                        self.append_args_value(key, f.get("arguments"));
                    }
                }
                // Any finish reason ends the choice, so its calls are as complete as they will be: arguments cut
                // off by `length` or `content_filter` are judged as in a response that is not streamed.
                if co.get("finish_reason").is_some_and(Value::is_string) {
                    for (&(fam, c_idx, _), entry) in &mut self.calls {
                        if (fam == 0 || fam == 5) && c_idx == ci {
                            entry.complete = true;
                        }
                    }
                }
            }
            if handled {
                return true;
            }
        }
        // Family 1: Anthropic Messages SSE, Family 2: OpenAI Responses SSE, Family 4: Cohere v2 SSE.
        let ty = m
            .get("type")
            .and_then(Value::as_str)
            .or_else(|| ev_name.and_then(|b| std::str::from_utf8(b).ok()));
        if let Some(ty) = ty {
            match ty {
                "content_block_start" => {
                    if let Some(cb) = m.get("content_block").and_then(Value::as_object) {
                        if matches!(
                            cb.get("type").and_then(Value::as_str),
                            Some("tool_use" | "server_tool_use" | "mcp_tool_use")
                        ) {
                            let Some(idx) = self.stream_index(m.get("index"), 0) else {
                                return true;
                            };
                            let key = (1, idx, 0);
                            let _ = self.entry_mut(key);
                            if let Some(n) = cb.get("name").and_then(Value::as_str) {
                                self.set_name(key, n);
                            }
                            if let Some(inp) = cb.get("input") {
                                match inp {
                                    Value::Object(map) if !map.is_empty() => {
                                        if let Ok(s) = serde_json::to_string(inp) {
                                            self.set_args(key, &s);
                                        }
                                    }
                                    Value::String(s) if !s.is_empty() => {
                                        self.set_args(key, s);
                                    }
                                    Value::Array(_) | Value::Number(_) | Value::Bool(_) => {
                                        if let Ok(s) = serde_json::to_string(inp) {
                                            self.set_args(key, &s);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            return true;
                        }
                    }
                }
                "content_block_delta" => {
                    if let Some(d) = m.get("delta").and_then(Value::as_object) {
                        if d.get("type").and_then(Value::as_str) == Some("input_json_delta") {
                            let Some(idx) = self.stream_index(m.get("index"), 0) else {
                                return true;
                            };
                            self.append_args_value((1, idx, 0), d.get("partial_json"));
                            return true;
                        }
                    }
                }
                "content_block_stop" => {
                    let Some(idx) = self.stream_index(m.get("index"), 0) else {
                        return true;
                    };
                    if let Some(entry) = self.calls.get_mut(&(1, idx, 0)) {
                        entry.complete = true;
                    }
                    return true;
                }
                // Family 2: OpenAI Responses SSE.
                "response.output_item.added" => {
                    if let Some(item) = m.get("item").and_then(Value::as_object) {
                        if matches!(
                            item.get("type").and_then(Value::as_str),
                            Some(
                                "function_call"
                                    | "mcp_call"
                                    | "mcp_approval_request"
                                    | "custom_tool_call",
                            )
                        ) {
                            let Some(idx) = self.stream_index(m.get("output_index"), 0) else {
                                return true;
                            };
                            let key = (2, idx, 0);
                            let _ = self.entry_mut(key);
                            if let Some(n) = item.get("name").and_then(Value::as_str) {
                                self.set_name(key, n);
                            }
                            if item.get("type").and_then(Value::as_str) == Some("custom_tool_call")
                            {
                                self.append_input(key, item.get("input"));
                            } else {
                                let args = item.get("arguments").or_else(|| item.get("input"));
                                self.append_args_value(key, args);
                            }
                            return true;
                        }
                    }
                }
                "response.function_call_arguments.delta" | "response.mcp_call_arguments.delta" => {
                    let Some(idx) = self.stream_index(m.get("output_index"), 0) else {
                        return true;
                    };
                    self.append_args_value((2, idx, 0), m.get("delta"));
                    return true;
                }
                "response.function_call_arguments.done" | "response.mcp_call_arguments.done" => {
                    let Some(idx) = self.stream_index(m.get("output_index"), 0) else {
                        return true;
                    };
                    let key = (2, idx, 0);
                    match m.get("arguments") {
                        None | Some(Value::Null) => {}
                        Some(Value::String(a)) => self.set_args(key, a),
                        // `Display` writes the value as compact JSON.
                        Some(a) => self.set_args(key, &a.to_string()),
                    }
                    if let Some(entry) = self.entry_mut(key) {
                        entry.complete = true;
                    }
                    return true;
                }
                "response.output_item.done" => {
                    let Some(idx) = self.stream_index(m.get("output_index"), 0) else {
                        return true;
                    };
                    if let Some(item) = m.get_mut("item") {
                        self.response_item(idx, item);
                    }
                    return false;
                }
                "response.completed" | "response.incomplete" | "response.failed" => {
                    if let Some(items) = m
                        .get_mut("response")
                        .and_then(|r| r.get_mut("output"))
                        .and_then(Value::as_array_mut)
                    {
                        for (idx, item) in items.iter_mut().enumerate() {
                            self.response_item(idx as u32, item);
                        }
                    }
                    return false;
                }
                // Family 4: Cohere v2 SSE (`tool-call-start` / `tool-call-delta` / `tool-call-end` / `message-end`).
                "tool-call-start" | "tool-call-delta" => {
                    let Some(idx) = self.stream_index(m.get("index"), 0) else {
                        return true;
                    };
                    if let Some(tc_val) = m
                        .get("delta")
                        .and_then(Value::as_object)
                        .and_then(|d| d.get("message"))
                        .and_then(Value::as_object)
                        .and_then(|msg| msg.get("tool_calls"))
                    {
                        match tc_val {
                            Value::Object(tc) => {
                                self.observe_cohere_call((4, idx, 0), tc);
                            }
                            Value::Array(arr) => {
                                for (tpos, item) in arr.iter().enumerate() {
                                    if let Some(tc) = item.as_object() {
                                        self.observe_cohere_call((4, idx, tpos as u32), tc);
                                    }
                                }
                            }
                            _ => {}
                        }
                    } else if ty == "tool-call-start" {
                        let _ = self.entry_mut((4, idx, 0));
                    }
                    return true;
                }
                "tool-call-end" => {
                    let Some(idx) = self.stream_index(m.get("index"), 0) else {
                        return true;
                    };
                    let mut found = false;
                    for (&(fam, c_idx, _), entry) in &mut self.calls {
                        if fam == 4 && c_idx == idx {
                            entry.complete = true;
                            found = true;
                        }
                    }
                    if !found {
                        if let Some(entry) = self.entry_mut((4, idx, 0)) {
                            entry.complete = true;
                        }
                    }
                    return true;
                }
                "message-end" => {
                    for (&(fam, _, _), entry) in &mut self.calls {
                        if fam == 4 {
                            entry.complete = true;
                        }
                    }
                    return true;
                }
                _ => {}
            }
        }
        // Family 3: Bedrock ConverseStream (`contentBlockStart` / `contentBlockDelta` / `contentBlockStop`,
        // either wrapped under its event key or unwrapped as the frame payload).
        let start_obj = m
            .get("contentBlockStart")
            .and_then(Value::as_object)
            .unwrap_or(m);
        if let Some(tu) = start_obj
            .get("start")
            .and_then(Value::as_object)
            .and_then(|s| s.get("toolUse"))
            .and_then(Value::as_object)
        {
            let Some(idx) = self.stream_index(start_obj.get("contentBlockIndex"), 0) else {
                return true;
            };
            let key = (3, idx, 0);
            let _ = self.entry_mut(key);
            if let Some(n) = tu.get("name").and_then(Value::as_str) {
                self.set_name(key, n);
            }
            return true;
        }
        let delta_obj = m
            .get("contentBlockDelta")
            .and_then(Value::as_object)
            .unwrap_or(m);
        if let Some(tu) = delta_obj
            .get("delta")
            .and_then(Value::as_object)
            .and_then(|d| d.get("toolUse"))
            .and_then(Value::as_object)
        {
            let Some(idx) = self.stream_index(delta_obj.get("contentBlockIndex"), 0) else {
                return true;
            };
            self.append_args_value((3, idx, 0), tu.get("input"));
            return true;
        }
        let stop_obj = m
            .get("contentBlockStop")
            .and_then(Value::as_object)
            .or_else(|| {
                (m.contains_key("contentBlockIndex")
                    && !m.contains_key("start")
                    && !m.contains_key("delta"))
                .then_some(m)
            });
        if let Some(so) = stop_obj {
            if let Some(idx_val) = so.get("contentBlockIndex") {
                if let Some(idx) = self.stream_index(Some(idx_val), 0) {
                    if let Some(entry) = self.calls.get_mut(&(3, idx, 0)) {
                        entry.complete = true;
                    }
                }
                return true;
            }
        }
        false
    }

    fn finish(self, inst: &Instance, out: &mut Vec<ModFinding>, budget: &mut Budget) {
        if self.exhausted {
            budget.exhausted = true;
        }
        if self.invalid {
            out.push(finding("args-invalid"));
        }
        for name in self.keys.split_names() {
            // Calls that shared an index are judged apart, but a client that joins deltas by index alone runs the
            // tool their names spell together.
            if inst.tools.contains_key(name) {
                out.push(finding("args-invalid"));
            }
        }
        for call in self.calls.into_values() {
            if out.len() >= MAX_CALLS {
                budget.exhausted = true;
                return;
            }
            if call.judged.is_some() {
                continue;
            }
            if call.name.is_empty() {
                // Argument deltas or completion arrived without a tool name (e.g. missing start event):
                // never silently pass an unverified call.
                if call.has_args || call.complete {
                    out.push(finding("args-invalid"));
                }
                continue;
            }
            let partial = !call.complete;
            let args = (call.complete || call.has_args).then_some(Value::String(call.args));
            if call.free_text {
                inst.judge_custom(&call.name, args.as_ref(), partial, out, budget);
            } else {
                inst.judge(&call.name, args.as_ref(), partial, out, budget);
            }
        }
    }
}

/// Check a call's arguments against its tool's schema.
fn check(validator: &Schema, v: &Value, out: &mut Vec<ModFinding>, budget: &mut Budget) {
    match validator.validate(v) {
        Ok(true) => {}
        Ok(false) => out.push(finding("args-invalid")),
        Err(_) => budget.exhausted = true,
    }
}

impl Instance {
    /// Check one call. `args` is the raw arguments value (a JSON string, a value, or absent). `partial`: the
    /// call is a streamed start event or delta, so arguments that are absent, empty or cut off before their end
    /// are a placeholder or a fragment, not the call's arguments, and are not judged (the name still is).
    /// Arguments that no further delta could turn into JSON are reported either way.
    fn judge(
        &self,
        name: &str,
        args: Option<&Value>,
        partial: bool,
        out: &mut Vec<ModFinding>,
        budget: &mut Budget,
    ) {
        let Some(validator) = self.tools.get(name) else {
            if self.block_unknown {
                out.push(finding("unknown-tool"));
            }
            return;
        };
        let empty = Value::Object(serde_json::Map::new());
        // A JSON-string argument is parsed once.
        let parsed: Option<Value>;
        let value: Option<&Value> = match args {
            None | Some(Value::Null) => {
                if partial {
                    return;
                }
                Some(&empty)
            }
            Some(Value::Object(m)) if partial && m.is_empty() => return,
            Some(Value::String(s)) if s.trim().is_empty() => {
                if partial {
                    return;
                }
                Some(&empty)
            }
            Some(Value::String(s)) => {
                parsed = match parse_bounded_value(s.as_bytes(), &mut budget.arg_nodes) {
                    Ok(v) => Some(v),
                    Err((_, true)) => {
                        budget.exhausted = true;
                        return;
                    }
                    // Cut off before the call ended: a fragment, not the call's arguments.
                    Err((e, false)) if partial && e.is_eof() => return,
                    Err((_, false)) => None,
                };
                parsed.as_ref()
            }
            Some(v) => Some(v),
        };
        // Arguments that are not JSON are invalid; schema work-budget exhaustion is surfaced explicitly.
        match value {
            None => out.push(finding("args-invalid")),
            // The tool may read another copy of a repeated key than the one the schema would be checked against.
            Some(v) if has_repeats(v) => out.push(finding("args-invalid")),
            Some(v) => check(validator, v, out, budget),
        }
    }

    /// Check a call of a custom tool, whose input is text rather than JSON: the schema is applied to the text as a
    /// string, unless it describes a JSON value that a string can never be, which the text must then hold.
    fn judge_custom(
        &self,
        name: &str,
        input: Option<&Value>,
        partial: bool,
        out: &mut Vec<ModFinding>,
        budget: &mut Budget,
    ) {
        let text = input.filter(|v| v.is_string());
        if let (Some(text), Some(validator)) = (text, self.tools.get(name)) {
            if !validator.describes_json() {
                // A fragment is not the input the tool will get.
                if !partial {
                    check(validator, text, out, budget);
                }
                return;
            }
        }
        self.judge(name, input, partial, out, budget);
    }

    /// Walk `v` for calls. `partial`: inside a streamed start event or a `delta` (see `judge`).
    fn walk(
        &self,
        v: &Value,
        dir: Direction,
        depth: usize,
        (partial, in_tool_call_item): (bool, bool),
        out: &mut Vec<ModFinding>,
        budget: &mut Budget,
    ) {
        if out.len() >= MAX_CALLS {
            budget.exhausted = true;
            return;
        }
        if depth > MAX_DEPTH {
            out.push(finding("args-invalid"));
            return;
        }
        match v {
            Value::Array(a) => {
                if dir == Direction::Send && depth > 0 {
                    return;
                }
                for x in a {
                    self.walk(x, dir, depth + 1, (partial, false), out, budget);
                }
            }
            Value::Object(m) => {
                if dir == Direction::Send {
                    let call = m.get("method").and_then(|x| x.as_str()) == Some("tools/call");
                    // A server may read another copy of a repeated key, and so another call.
                    if repeats(m, &["method"]) || (call && repeats(m, &["params"])) {
                        out.push(finding("args-invalid"));
                        return;
                    }
                    if call {
                        if let Some(p) = m.get("params").and_then(|x| x.as_object()) {
                            if repeats(p, &["name", "arguments"]) {
                                out.push(finding("args-invalid"));
                                return;
                            }
                            if let Some(name) = p.get("name").and_then(|x| x.as_str()) {
                                self.judge(name, p.get("arguments"), partial, out, budget);
                            }
                        }
                    }
                    // On send, only top-level MCP JSON-RPC envelopes (single object or batch array
                    // elements) can be actual calls; never recurse into nested objects such as LLM
                    // request bodies, tool parameter schema examples, or notification payloads.
                    return;
                }
                // OpenAI Realtime `conversation.item.added` with `status: "in_progress"` or `"incomplete"`
                // carries empty placeholder arguments before deltas arrive.
                let partial = partial
                    || matches!(
                        m.get("status").and_then(Value::as_str),
                        Some("in_progress" | "incomplete")
                    );
                // OpenAI chat tool_calls[].function, Responses/Anthropic/Gemini/Bedrock shapes.
                if in_tool_call_item {
                    if let Some(f) = m.get("function").and_then(|x| x.as_object()) {
                        if let Some(name) = f.get("name").and_then(|x| x.as_str()) {
                            // A named function is a call even when its arguments key is missing.
                            self.judge(name, f.get("arguments"), partial, out, budget);
                            return;
                        }
                    }
                }
                let ty = m.get("type").and_then(|x| x.as_str());
                if let Some(name) = m.get("name").and_then(|x| x.as_str()) {
                    // A typed call block is a call even when its arguments key is missing (judged as `{}`).
                    match ty {
                        Some("tool_use") | Some("server_tool_use") | Some("mcp_tool_use") => {
                            self.judge(name, m.get("input"), partial, out, budget);
                            return;
                        }
                        Some("custom_tool_call") => {
                            self.judge_custom(name, m.get("input"), partial, out, budget);
                            return;
                        }
                        Some("function_call") | Some("mcp_call") | Some("mcp_approval_request") => {
                            self.judge(name, m.get("arguments"), partial, out, budget);
                            return;
                        }
                        _ => {}
                    }
                } else if let Some(
                    bt @ ("local_shell_call" | "shell_call" | "apply_patch_call" | "computer_call"),
                ) = ty
                {
                    self.judge(
                        bt,
                        m.get("action").or_else(|| m.get("operation")),
                        partial,
                        out,
                        budget,
                    );
                    return;
                }
                if let Some(name) = m
                    .get("toolCallName")
                    .or_else(|| m.get("toolName"))
                    .and_then(Value::as_str)
                {
                    let args = m
                        .get("args")
                        .or_else(|| m.get("arguments"))
                        .or_else(|| m.get("input"));
                    self.judge(name, args, partial, out, budget);
                }
                // A call member does not hide its siblings (`function_call` beside `tool_calls`): the rest of the
                // object is walked below, without the members judged here.
                let mut judged = [false; CALL_MEMBERS.len()];
                for (key, done) in CALL_MEMBERS.iter().zip(&mut judged) {
                    let Some(f) = m.get(*key).and_then(Value::as_object) else {
                        continue;
                    };
                    let Some(name) = f.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let will_continue =
                        f.get("willContinue").and_then(Value::as_bool) == Some(true);
                    let args = if *key == "toolUse" {
                        f.get("input")
                    } else {
                        f.get("args").or_else(|| f.get("arguments"))
                    };
                    if f.get("partialArgs").is_some() {
                        if self.tools.contains_key(name) {
                            out.push(finding("args-invalid"));
                        } else if self.block_unknown {
                            out.push(finding("unknown-tool"));
                        }
                        if args.is_some() {
                            self.judge(name, args, partial || will_continue, out, budget);
                        }
                    } else {
                        self.judge(name, args, partial || will_continue, out, budget);
                    }
                    *done = true;
                }
                for (k, x) in m {
                    if crate::modules::is_tool_data(k)
                        || CALL_MEMBERS
                            .iter()
                            .zip(&judged)
                            .any(|(key, done)| *done && k == key)
                    {
                        continue;
                    }
                    // Only a model stream has deltas and start events (Bedrock `contentBlockStart.start` names
                    // the call before its input arrives).
                    let streamed = k == "delta" || k == "start";
                    if k == "tool_calls" || k == "functionCalls" {
                        if let Value::Array(calls) = x {
                            for c in calls {
                                if out.len() >= MAX_CALLS {
                                    budget.exhausted = true;
                                    return;
                                }
                                // A function sibling (including null) cannot hide a custom call.
                                // If both objects are present, walk the function as well.
                                let has_function = c.get("function").is_some_and(Value::is_object);
                                if let Some(custom) = c.get("custom") {
                                    if let Some(name) = custom.get("name").and_then(Value::as_str) {
                                        self.judge_custom(
                                            name,
                                            custom.get("input"),
                                            partial,
                                            out,
                                            budget,
                                        );
                                        if !has_function {
                                            continue;
                                        }
                                    }
                                } else if !has_function {
                                    // Cohere v1 places name and parameters directly on the item; Gemini Live
                                    // `functionCalls[]` places `name` and `args`.
                                    if let Some(name) = c.get("name").and_then(Value::as_str) {
                                        let args = c
                                            .get("args")
                                            .or_else(|| c.get("arguments"))
                                            .or_else(|| c.get("parameters"));
                                        if c.get("partialArgs").is_some() {
                                            if self.tools.contains_key(name) {
                                                out.push(finding("args-invalid"));
                                            } else if self.block_unknown {
                                                out.push(finding("unknown-tool"));
                                            }
                                            if args.is_some() {
                                                self.judge(name, args, partial, out, budget);
                                            }
                                        } else {
                                            self.judge(name, args, partial, out, budget);
                                        }
                                        continue;
                                    }
                                }
                                self.walk(c, dir, depth + 1, (partial, true), out, budget);
                            }
                            continue;
                        }
                    }
                    self.walk(x, dir, depth + 1, (partial || streamed, false), out, budget);
                }
            }
            _ => {}
        }
    }

    /// Walk one parsed document or streamed event, routing streamed output deltas through `asm`.
    fn event_streamed(
        &self,
        v: &mut Value,
        ev_name: Option<&[u8]>,
        dir: Direction,
        asm: &mut StreamAssembler,
        out: &mut Vec<ModFinding>,
        budget: &mut Budget,
    ) {
        if dir == Direction::Output {
            // The assembler takes the events it handles out of `event`, which looks for this in the others.
            if repeats_call_key(v) {
                out.push(finding("args-invalid"));
                return;
            }
            if asm.observe(v, ev_name) {
                return;
            }
        }
        self.event(v, dir, out, budget);
    }

    /// Walk one parsed document or streamed event.
    fn event(&self, v: &Value, dir: Direction, out: &mut Vec<ModFinding>, budget: &mut Budget) {
        if dir == Direction::Output && repeats_call_key(v) {
            out.push(finding("args-invalid"));
            return;
        }
        // Start events are a model-stream shape; at send a caller could add a `type` member to relax the check.
        self.walk(
            v,
            dir,
            0,
            (dir == Direction::Output && is_start_event(v), false),
            out,
            budget,
        );
    }
}

/// A big-endian u32 at `i`.
fn be32(b: &[u8], i: usize) -> Option<usize> {
    let x: [u8; 4] = b.get(i..i.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(x) as usize)
}

/// The payloads of the whole AWS event-stream frames in `b` (Bedrock ConverseStream): each frame is a prelude
/// (total length, headers length, CRC), headers, the payload and a message CRC. `b` may start mid-frame (a window,
/// or `PRIOR_TAIL` ahead of one): reading starts at the first whole frame. A frame that ends within the released
/// context (`b[..from]`) was read with an earlier window and is skipped.
fn event_stream_payloads(b: &[u8], from: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(s) = first_frame(b, i) {
        // `first_frame` checked the prelude: total >= 16, headers <= total - 16, and the frame fits in `b`.
        let (Some(total), Some(hl)) = (be32(b, s), be32(b, s + 4)) else {
            break;
        };
        let end = s + total;
        if end > from {
            out.push(&b[s + 12 + hl..end - 4]);
        }
        i = end;
    }
    out
}

impl ModuleInstance for Instance {
    fn requires_whole(&self, _dir: Direction) -> bool {
        true
    }

    fn requires_structured(&self, _dir: Direction) -> bool {
        true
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

impl Instance {
    fn check_call_checked(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) -> ModuleOutcome {
        let mut budget = Budget::default();
        let mut remaining_nodes = MAX_JSON_NODES;
        let ct = cx.content_type.trim().to_ascii_lowercase();
        if cx.framing == Framing::EventStream {
            // Binary frames: each payload is one JSON event (ConverseStream, or InvokeModel base64 `bytes`).
            let mut asm = StreamAssembler::default();
            for payload in event_stream_payloads(cx.bytes, cx.prefix_len) {
                match parse_bounded_value(payload, &mut remaining_nodes) {
                    Ok(mut v) => {
                        self.event_streamed(&mut v, None, cx.direction, &mut asm, out, &mut budget);
                        if let Some(d) = v
                            .get("bytes")
                            .and_then(Value::as_str)
                            .and_then(|t| base64::engine::general_purpose::STANDARD.decode(t).ok())
                        {
                            match parse_bounded_value(&d, &mut remaining_nodes) {
                                Ok(mut inner) => self.event_streamed(
                                    &mut inner,
                                    None,
                                    cx.direction,
                                    &mut asm,
                                    out,
                                    &mut budget,
                                ),
                                Err((_, true)) => {
                                    budget.exhausted = true;
                                    break;
                                }
                                Err((e, false))
                                    if json_fail(&e, &d, true, true) == JsonFail::Unread =>
                                {
                                    out.push(finding("args-invalid"));
                                    break;
                                }
                                Err((_, false)) => {}
                            }
                        }
                    }
                    Err((_, true)) => {
                        budget.exhausted = true;
                        break;
                    }
                    // JSON too deep to read, or JSON a lenient receiver reads but serde_json refuses: a call
                    // inside cannot be checked, so the gate does not pass it.
                    Err((e, false)) if json_fail(&e, payload, true, true) == JsonFail::Unread => {
                        out.push(finding("args-invalid"));
                        break;
                    }
                    Err((_, false)) => {}
                }
                if out.len() >= MAX_CALLS {
                    budget.exhausted = true;
                    break;
                }
            }
            asm.finish(self, out, &mut budget);
            return if budget.exhausted {
                ModuleOutcome::BudgetExhausted
            } else {
                ModuleOutcome::Complete
            };
        }
        if cx.framing == Framing::JsonArray {
            let mut i = cx
                .bytes
                .iter()
                .position(|c| !c.is_ascii_whitespace())
                .unwrap_or(cx.bytes.len());
            if cx.bytes.get(i) == Some(&b'[') {
                i += 1;
            }
            loop {
                while i < cx.bytes.len()
                    && (cx.bytes[i].is_ascii_whitespace() || cx.bytes[i] == b',')
                {
                    i += 1;
                }
                if i >= cx.bytes.len() || cx.bytes[i] == b']' {
                    break;
                }
                if out.len() >= MAX_CALLS {
                    budget.exhausted = true;
                    break;
                }
                let rest = &cx.bytes[i..];
                let off = match super::next_json_slice(rest) {
                    Ok(Some(off)) if off > 0 => off,
                    Ok(_) => break,
                    Err(e) => {
                        if json_fail(&e, rest, false, true) == JsonFail::Unread {
                            out.push(finding("args-invalid"));
                        }
                        break;
                    }
                };
                let mut de = serde_json::Deserializer::from_slice(&rest[..off]);
                match (BoundedValueSeed {
                    remaining: &mut remaining_nodes,
                    mark_repeats: true,
                })
                .deserialize(&mut de)
                {
                    Ok(v) => {
                        i += off;
                        if i > cx.prefix_len {
                            self.event(&v, cx.direction, out, &mut budget);
                        }
                    }
                    Err(e) => {
                        if remaining_nodes == 0 {
                            budget.exhausted = true;
                        } else if json_fail(&e, &rest[..off], false, true) == JsonFail::Unread {
                            out.push(finding("args-invalid"));
                        }
                        break;
                    }
                }
            }
            return if budget.exhausted {
                ModuleOutcome::BudgetExhausted
            } else {
                ModuleOutcome::Complete
            };
        }
        // A `text/*` body that fails to parse is text, whatever it starts with; SSE `data:` lines are JSON events.
        let strict = !ct.starts_with("text/") || ct.starts_with("text/event-stream");
        // A leading UTF-8 byte order mark is dropped, as a UTF-8 decoding receiver drops it (WHATWG decode, Python's
        // `utf-8-sig`), for the whole document and for its lines alike.
        let body = cx.bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(cx.bytes);
        // Released context ahead of the window means a resynced stream, never one document.
        if cx.prefix_len == 0 {
            let mut doc_nodes = MAX_JSON_NODES;
            match parse_bounded_value(body, &mut doc_nodes) {
                Ok(v) => {
                    self.event(&v, cx.direction, out, &mut budget);
                    return if budget.exhausted {
                        ModuleOutcome::BudgetExhausted
                    } else {
                        ModuleOutcome::Complete
                    };
                }
                Err((_, true)) => return ModuleOutcome::BudgetExhausted,
                // Too deeply nested to read, or refused by serde_json but read by a lenient receiver (a lone
                // surrogate, `NaN`, a raw control character): a call inside cannot be checked, so the gate does
                // not pass it.
                Err((e, false)) if json_fail(&e, body, true, strict) == JsonFail::Unread => {
                    out.push(finding("args-invalid"));
                    return ModuleOutcome::Complete;
                }
                Err((_, false)) => {}
            }
        }
        // SSE or NDJSON: each line (after an optional `data:` prefix) that is a JSON document. A line that ends within
        // the released context was read with an earlier window; one straddling the window start is read whole. SSE
        // lines end in LF, CRLF or a bare CR (WHATWG SSE, as `adapters::sse_events` reads them).
        let base = cx.bytes.len() - body.len();
        if cx.framing == Framing::Sse {
            self.check_sse(cx, body, &mut remaining_nodes, out, &mut budget);
            return if budget.exhausted {
                ModuleOutcome::BudgetExhausted
            } else {
                ModuleOutcome::Complete
            };
        }
        let mut asm = StreamAssembler::default();
        let mut at = base;
        for line in body.split(|&b| b == b'\n') {
            let end = at + line.len();
            at = end + 1;
            if end <= cx.prefix_len {
                continue;
            }
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let line = line.strip_prefix(b"data:").unwrap_or(line);
            if line.trim_ascii() == b"[DONE]" {
                continue;
            }
            match parse_bounded_value(line, &mut remaining_nodes) {
                Ok(mut v) => {
                    self.event_streamed(&mut v, None, cx.direction, &mut asm, out, &mut budget)
                }
                Err((_, true)) => {
                    budget.exhausted = true;
                    break;
                }
                Err((e, false)) if json_fail(&e, line, true, strict) == JsonFail::Unread => {
                    out.push(finding("args-invalid"));
                    break;
                }
                Err((_, false)) => {}
            }
            if out.len() >= MAX_CALLS {
                budget.exhausted = true;
                break;
            }
        }
        asm.finish(self, out, &mut budget);
        if budget.exhausted {
            ModuleOutcome::BudgetExhausted
        } else {
            ModuleOutcome::Complete
        }
    }

    /// An SSE body: each event's `data:` lines are joined with LF into one JSON document (WHATWG SSE, as
    /// `adapters::sse_events` reads them). Lines end in LF, CRLF or a bare CR; a blank line, or the end of the
    /// body, ends an event. An event whose last line ends within the released context was read with an earlier
    /// window. `base` is the offset of `body` in `cx.bytes`.
    fn check_sse(
        &self,
        cx: &CallCx<'_>,
        body: &[u8],
        remaining_nodes: &mut usize,
        out: &mut Vec<ModFinding>,
        budget: &mut Budget,
    ) {
        let base = cx.bytes.len() - body.len();
        let ct = cx.content_type.trim().to_ascii_lowercase();
        let strict = !ct.starts_with("text/") || ct.starts_with("text/event-stream");
        let mut asm = StreamAssembler::default();
        let mut data: Vec<u8> = Vec::new();
        let mut ev_name: Option<&[u8]> = None;
        let mut has_data = false;
        // End (in `cx.bytes`) of the current event's last data line.
        let mut ev_end = 0usize;
        let mut i = 0usize;
        loop {
            let at_end = i >= body.len();
            let (line, next) = if at_end {
                (&body[body.len()..], i)
            } else {
                let e = body[i..]
                    .iter()
                    .position(|&b| b == b'\n' || b == b'\r')
                    .map_or(body.len(), |p| i + p);
                let next = if body[e..].starts_with(b"\r\n") {
                    e + 2
                } else {
                    (e + 1).min(body.len())
                };
                (&body[i..e], next)
            };
            if at_end || line.is_empty() {
                if has_data && ev_end > cx.prefix_len && data.trim_ascii() != b"[DONE]" {
                    match parse_bounded_value(&data, remaining_nodes) {
                        Ok(mut v) => {
                            self.event_streamed(
                                &mut v,
                                ev_name,
                                cx.direction,
                                &mut asm,
                                out,
                                budget,
                            );
                        }
                        Err((_, true)) => {
                            budget.exhausted = true;
                            asm.finish(self, out, budget);
                            return;
                        }
                        Err((e, false))
                            if json_fail(&e, &data, true, strict) == JsonFail::Unread =>
                        {
                            out.push(finding("args-invalid"));
                            asm.finish(self, out, budget);
                            return;
                        }
                        Err((_, false)) => {}
                    }
                    if out.len() >= MAX_CALLS {
                        budget.exhausted = true;
                        asm.finish(self, out, budget);
                        return;
                    }
                }
                data.clear();
                ev_name = None;
                has_data = false;
                if at_end {
                    asm.finish(self, out, budget);
                    return;
                }
            } else if let Some(v) = line
                .strip_prefix(b"data:")
                .or_else(|| (line == b"data").then_some(&b""[..]))
            {
                // A `data` field. Every other line (`event`, `id`, `retry`, a comment, an unknown field or a line
                // with no colon) is not part of the event's data (WHATWG SSE), as a client reads it.
                let v = v.strip_prefix(b" ").unwrap_or(v);
                if has_data {
                    data.push(b'\n');
                }
                data.extend_from_slice(v);
                has_data = true;
                ev_end = base + i + line.len();
            } else if let Some(ev) = line.strip_prefix(b"event:") {
                ev_name = Some(ev.strip_prefix(b" ").unwrap_or(ev));
            }
            i = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::Parsed;
    use crate::settings::{Scope, ScopeSettings};
    use serde_json::json;

    fn inst(params: Value) -> Result<Box<dyn ModuleInstance>, String> {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        open(&OpenCx {
            guardrail: "content.tool-args-schema",
            params: &params,
            scope: &scope,
        })
    }

    fn params(unknown: &str) -> Value {
        json!({
            "tools": {
                "get_weather": {
                    "type": "object",
                    "properties": {"city": {"type": "string"}},
                    "required": ["city"],
                    "additionalProperties": false
                }
            },
            "unknown_tools": unknown
        })
    }

    fn run(m: &dyn ModuleInstance, dir: Direction, body: &Value) -> Vec<String> {
        run_bytes(m, dir, body.to_string().as_bytes())
    }

    fn run_bytes(m: &dyn ModuleInstance, dir: Direction, bytes: &[u8]) -> Vec<String> {
        let parsed = Parsed::default();
        let cx = CallCx {
            bytes,
            prefix_len: 0,
            direction: dir,
            path: "/v1/x",
            content_type: "application/json",
            parsed: &parsed,
            is_final: true,
            framing: Framing::detect("application/json", "/v1/x", bytes, b""),
        };
        let mut out = Vec::new();
        m.check_call(&cx, &mut out);
        out.into_iter().map(|f| f.variant).collect()
    }

    #[test]
    fn open_rejects_bad_params() {
        assert!(inst(Value::Null).is_ok(), "unconfigured opens inert");
        assert!(inst(json!({"tools": {}})).is_err());
        assert!(inst(json!({"tools": {"a": {"type": "object"}}, "unknown_tools": "x"})).is_err());
        assert!(inst(json!({"tools": {"a": {"type": 12}}})).is_err());
        assert!(inst(json!({"tools": {"a": {"$ref": "http://example.com/s.json"}}})).is_err());
        assert!(
            inst(json!({"tools": {"a": {"properties": {"b": {"$ref": "file:///etc/x"}}}}}))
                .is_err()
        );
        assert!(inst(params("allow")).is_ok());
    }

    #[test]
    fn openai_chat() {
        let m = inst(params("allow")).unwrap();
        let ok = json!({"choices": [{"message": {"tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "get_weather", "arguments": "{\"city\":\"Paris\"}"}}]}}]});
        assert!(run(&*m, Direction::Output, &ok).is_empty());
        let bad = json!({"choices": [{"message": {"tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "get_weather", "arguments": "{\"city\":5}"}}]}}]});
        assert_eq!(run(&*m, Direction::Output, &bad), ["args-invalid"]);
        let junk = json!({"choices": [{"message": {"tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "get_weather", "arguments": "{\"city\":"}}]}}]});
        assert_eq!(run(&*m, Direction::Output, &junk), ["args-invalid"]);
    }

    #[test]
    fn anthropic_tool_use() {
        let m = inst(params("allow")).unwrap();
        let ok = json!({"content": [{"type": "text", "text": "hi"},
            {"type": "tool_use", "id": "t", "name": "get_weather", "input": {"city": "Rome"}}]});
        assert!(run(&*m, Direction::Output, &ok).is_empty());
        let bad = json!({"content": [{"type": "tool_use", "id": "t", "name": "get_weather",
            "input": {"city": "Rome", "extra": 1}}]});
        assert_eq!(run(&*m, Direction::Output, &bad), ["args-invalid"]);
    }

    #[test]
    fn responses_function_call() {
        let m = inst(params("allow")).unwrap();
        let ok = json!({"output": [{"type": "function_call", "call_id": "c", "name": "get_weather",
            "arguments": "{\"city\":\"Oslo\"}"}]});
        assert!(run(&*m, Direction::Output, &ok).is_empty());
        let bad = json!({"output": [{"type": "function_call", "call_id": "c", "name": "get_weather",
            "arguments": "{}"}]});
        assert_eq!(run(&*m, Direction::Output, &bad), ["args-invalid"]);
    }

    #[test]
    fn gemini_function_call() {
        let m = inst(params("allow")).unwrap();
        let ok = json!({"candidates": [{"content": {"parts": [
            {"functionCall": {"name": "get_weather", "args": {"city": "Lima"}}}]}}]});
        assert!(run(&*m, Direction::Output, &ok).is_empty());
        let bad = json!({"candidates": [{"content": {"parts": [
            {"functionCall": {"name": "get_weather", "args": {"city": ["x"]}}}]}}]});
        assert_eq!(run(&*m, Direction::Output, &bad), ["args-invalid"]);
    }

    #[test]
    fn mcp_tools_call_at_send() {
        let m = inst(params("allow")).unwrap();
        let ok = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_weather", "arguments": {"city": "Kyiv"}}});
        assert!(run(&*m, Direction::Send, &ok).is_empty());
        let bad = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_weather", "arguments": {}}});
        assert_eq!(run(&*m, Direction::Send, &bad), ["args-invalid"]);
        // Batch.
        let batch = json!([ok, bad]);
        assert_eq!(run(&*m, Direction::Send, &batch), ["args-invalid"]);
        // Other methods are ignored at send.
        let other = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
        assert!(run(&*m, Direction::Send, &other).is_empty());
    }

    #[test]
    fn unknown_tools_policy() {
        let call =
            json!({"content": [{"type": "tool_use", "id": "t", "name": "rm_rf", "input": {}}]});
        let allow = inst(params("allow")).unwrap();
        assert!(run(&*allow, Direction::Output, &call).is_empty());
        let block = inst(params("block")).unwrap();
        assert_eq!(run(&*block, Direction::Output, &call), ["unknown-tool"]);
    }

    #[test]
    fn empty_arguments_and_sse() {
        let m = inst(json!({"tools": {"ping": {"type": "object"}}})).unwrap();
        let ok = json!({"output": [{"type": "function_call", "name": "ping", "arguments": ""}]});
        assert!(run(&*m, Direction::Output, &ok).is_empty());
        let m = inst(params("allow")).unwrap();
        let sse = b"event: response.output_item.done\ndata: {\"item\":{\"type\":\"function_call\",\"name\":\"get_weather\",\"arguments\":\"{}\"}}\n\ndata: [DONE]\n";
        assert_eq!(run_bytes(&*m, Direction::Output, sse), ["args-invalid"]);
        assert!(run_bytes(&*m, Direction::Output, b"not json").is_empty());
    }

    #[test]
    fn r4_sse_bare_cr_line_ends_and_bom_are_read() {
        let m = inst(params("allow")).unwrap();
        let call = r#"data: {"type":"response.output_item.done","item":{"type":"function_call","name":"get_weather","arguments":"{\"city\":5}"}}"#;
        // Bare CR line ends (WHATWG SSE): each event is read.
        let cr = format!("data: {{\"type\":\"message_start\"}}\r\r{call}\r\r");
        assert_eq!(
            run_typed(&*m, Direction::Output, "text/event-stream", cr.as_bytes()),
            ["args-invalid"]
        );
        // CRLF line ends are still read.
        let crlf = format!("{call}\r\n\r\n");
        assert_eq!(
            run_typed(&*m, Direction::Output, "text/event-stream", crlf.as_bytes()),
            ["args-invalid"]
        );
        // A leading byte order mark does not hide the first event.
        let mut bom = b"\xEF\xBB\xBF".to_vec();
        bom.extend_from_slice(call.as_bytes());
        bom.extend_from_slice(b"\n\n");
        assert_eq!(
            run_typed(&*m, Direction::Output, "text/event-stream", &bom),
            ["args-invalid"]
        );
    }

    #[test]
    fn r5_bom_prefixed_pretty_printed_document_is_read() {
        let m = inst(params("block")).unwrap();
        let mut doc = b"\xEF\xBB\xBF".to_vec();
        doc.extend_from_slice(
            b"{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"method\": \"tools/call\",\n  \"params\": {\"name\": \"get_weather\", \"arguments\": {\"city\": 5}}\n}",
        );
        assert_eq!(run_bytes(&*m, Direction::Send, &doc), ["args-invalid"]);
        let mut unknown = b"\xEF\xBB\xBF".to_vec();
        unknown.extend_from_slice(
            b"{\n  \"method\": \"tools/call\",\n  \"params\": {\"name\": \"rm_rf\", \"arguments\": {}}\n}",
        );
        assert_eq!(run_bytes(&*m, Direction::Send, &unknown), ["unknown-tool"]);
    }

    #[test]
    fn streamed_start_events_and_deltas_are_not_judged_as_calls() {
        let m = inst(params("allow")).unwrap();
        // OpenAI chat: the first chunk names the call with empty arguments, later chunks carry fragments.
        let chat = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}]}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"ci\"}}]}}]}\n\ndata: [DONE]\n";
        assert!(run_bytes(&*m, Direction::Output, chat).is_empty());
        // Anthropic: content_block_start carries `input: {}` before the input_json_delta events.
        let anth = b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"get_weather\",\"input\":{}}}\n\n";
        assert!(run_bytes(&*m, Direction::Output, anth).is_empty());
        // Responses: output_item.added carries `arguments: ""`; output_item.done the complete call.
        let resp = b"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"name\":\"get_weather\",\"arguments\":\"\"}}\n\n";
        assert!(run_bytes(&*m, Direction::Output, resp).is_empty());
        // A delta that carries a complete call is still judged.
        let whole = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":5}\"}}]}}]}\n\n";
        assert_eq!(run_bytes(&*m, Direction::Output, whole), ["args-invalid"]);
        // The name is still checked in a start event.
        let block = inst(params("block")).unwrap();
        let unknown = b"data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"rm_rf\",\"input\":{}}}\n\n";
        assert_eq!(
            run_bytes(&*block, Direction::Output, unknown),
            ["unknown-tool"]
        );
    }

    #[test]
    fn typed_call_without_arguments_key_is_judged() {
        let m = inst(params("allow")).unwrap();
        let call = json!({"content": [{"type": "tool_use", "id": "t", "name": "get_weather"}]});
        assert_eq!(run(&*m, Direction::Output, &call), ["args-invalid"]);
        let call =
            json!({"output": [{"type": "function_call", "call_id": "c", "name": "get_weather"}]});
        assert_eq!(run(&*m, Direction::Output, &call), ["args-invalid"]);
    }

    #[test]
    fn too_deep_to_parse_is_not_passed() {
        let m = inst(params("allow")).unwrap();
        let body = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"get_weather\",\"arguments\":{{\"city\":{}{}}}}}}}",
            "[".repeat(200),
            "]".repeat(200)
        );
        assert_eq!(
            run_bytes(&*m, Direction::Send, body.as_bytes()),
            ["args-invalid"]
        );
    }

    #[test]
    fn unknown_param_refused() {
        let mut p = params("allow");
        p.as_object_mut()
            .unwrap()
            .insert("unknown_tool".to_owned(), json!("block"));
        assert!(inst(p).is_err());
    }

    #[test]
    fn send_body_cannot_turn_on_the_streamed_relaxation() {
        let m = inst(params("allow")).unwrap();
        // A caller adds a top-level start-event `type` (JSON-RPC servers ignore it).
        let typed = json!({"jsonrpc": "2.0", "id": 1, "type": "content_block_start",
            "method": "tools/call", "params": {"name": "get_weather", "arguments": {}}});
        assert_eq!(run(&*m, Direction::Send, &typed), ["args-invalid"]);
        let absent = json!({"jsonrpc": "2.0", "id": 1, "type": "response.output_item.added",
            "method": "tools/call", "params": {"name": "get_weather"}});
        assert_eq!(run(&*m, Direction::Send, &absent), ["args-invalid"]);
        // Or adds a `delta` field alongside a top-level `tools/call`.
        let with_delta = json!({"jsonrpc": "2.0", "id": 1, "delta": {}, "method": "tools/call",
            "params": {"name": "get_weather", "arguments": "{\"ci"}});
        assert_eq!(run(&*m, Direction::Send, &with_delta), ["args-invalid"]);
    }

    #[test]
    fn bedrock_converse_tool_use() {
        let m = inst(params("allow")).unwrap();
        let ok = json!({"output": {"message": {"role": "assistant", "content": [
            {"toolUse": {"toolUseId": "t", "name": "get_weather", "input": {"city": "Baku"}}}]}}});
        assert!(run(&*m, Direction::Output, &ok).is_empty());
        let bad = json!({"output": {"message": {"role": "assistant", "content": [
            {"toolUse": {"toolUseId": "t", "name": "get_weather", "input": {}}}]}}});
        assert_eq!(run(&*m, Direction::Output, &bad), ["args-invalid"]);
        let block = inst(params("block")).unwrap();
        let unknown = json!({"output": {"message": {"content": [
            {"toolUse": {"toolUseId": "t", "name": "rm_rf", "input": {}}}]}}});
        assert_eq!(run(&*block, Direction::Output, &unknown), ["unknown-tool"]);
        // A streamed contentBlockStart names the call before its input: only the name is checked.
        let start = json!({"contentBlockStart": {"start": {"toolUse": {"toolUseId": "t",
            "name": "get_weather"}}, "contentBlockIndex": 1}});
        assert!(run(&*m, Direction::Output, &start).is_empty());
        let start = json!({"contentBlockStart": {"start": {"toolUse": {"toolUseId": "t",
            "name": "rm_rf"}}, "contentBlockIndex": 1}});
        assert_eq!(run(&*block, Direction::Output, &start), ["unknown-tool"]);
    }

    fn run_typed(m: &dyn ModuleInstance, dir: Direction, ct: &str, bytes: &[u8]) -> Vec<String> {
        let parsed = Parsed::default();
        let cx = CallCx {
            bytes,
            prefix_len: 0,
            direction: dir,
            path: "/v1/x",
            content_type: ct,
            parsed: &parsed,
            is_final: true,
            framing: Framing::detect(ct, "/v1/x", bytes, b""),
        };
        let mut out = Vec::new();
        m.check_call(&cx, &mut out);
        out.into_iter().map(|f| f.variant).collect()
    }

    #[test]
    fn r3_json_a_lenient_receiver_reads_is_not_passed() {
        let block = inst(params("block")).unwrap();
        // A lone surrogate escape: serde_json refuses it, JSON.parse reads it.
        let surrogate = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_everything","arguments":{"x":"\ud800"}}}"#;
        assert_eq!(
            run_bytes(&*block, Direction::Send, surrogate),
            ["args-invalid"]
        );
        // NaN: Python's json.loads reads it.
        let m = inst(params("allow")).unwrap();
        let nan = br#"{"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"x","extra":NaN}}}"#;
        assert_eq!(run_bytes(&*m, Direction::Send, nan), ["args-invalid"]);
        // The same in an SSE event.
        let sse = b"data: {\"type\":\"tool_use\",\"name\":\"get_weather\",\"input\":{\"city\":\"x\",\"extra\":NaN}}\n\ndata: [DONE]\n";
        assert_eq!(
            run_typed(&*m, Direction::Output, "text/event-stream", sse),
            ["args-invalid"]
        );
        // A plain-text body is text, whatever it starts with.
        assert!(run_typed(&*m, Direction::Send, "text/plain", nan).is_empty());
    }

    #[test]
    fn r3_text_opening_with_many_brackets_is_not_a_call() {
        let m = inst(params("allow")).unwrap();
        let text = format!("{} ascii art", "[".repeat(130));
        assert!(run_bytes(&*m, Direction::Send, text.as_bytes()).is_empty());
        let line = format!("data: {}\n\n", "[".repeat(130));
        assert!(run_bytes(&*m, Direction::Output, line.as_bytes()).is_empty());
    }

    /// One AWS event-stream frame, with both CRCs.
    fn frame(event: &str, payload: &str) -> Vec<u8> {
        let mut headers = vec![11u8];
        headers.extend_from_slice(b":event-type");
        headers.push(7);
        headers.extend_from_slice(&(event.len() as u16).to_be_bytes());
        headers.extend_from_slice(event.as_bytes());
        let total = 12 + headers.len() + payload.len() + 4;
        let mut f = Vec::new();
        f.extend_from_slice(&(total as u32).to_be_bytes());
        f.extend_from_slice(&(headers.len() as u32).to_be_bytes());
        let pc = crate::framing::crc32(&f);
        f.extend_from_slice(&pc.to_be_bytes());
        f.extend_from_slice(&headers);
        f.extend_from_slice(payload.as_bytes());
        let mc = crate::framing::crc32(&f);
        f.extend_from_slice(&mc.to_be_bytes());
        f
    }

    fn run_event_stream(m: &dyn ModuleInstance, bytes: &[u8]) -> Vec<String> {
        let parsed = Parsed::default();
        let cx = CallCx {
            bytes,
            prefix_len: 0,
            direction: Direction::Output,
            path: "/model/m/converse-stream",
            content_type: "application/vnd.amazon.eventstream",
            parsed: &parsed,
            is_final: true,
            framing: Framing::EventStream,
        };
        let mut out = Vec::new();
        m.check_call(&cx, &mut out);
        out.into_iter().map(|f| f.variant).collect()
    }

    #[test]
    fn r2x_released_context_is_not_reread() {
        let block = inst(params("block")).unwrap();
        let first = "data: {\"type\":\"tool_use\",\"name\":\"rm_rf\",\"input\":{}}\n\n";
        let body = format!(
            "{first}data: {{\"type\":\"tool_use\",\"name\":\"get_weather\",\"input\":{{\"city\":\"x\"}}}}\n\n"
        );
        let screen = |prefix_len: usize| {
            let parsed = Parsed::default();
            let cx = CallCx {
                bytes: body.as_bytes(),
                prefix_len,
                direction: Direction::Output,
                path: "/v1/messages",
                content_type: "text/event-stream",
                parsed: &parsed,
                is_final: true,
                framing: Framing::Sse,
            };
            let mut out = Vec::new();
            block.check_call(&cx, &mut out);
            out.into_iter().map(|f| f.variant).collect::<Vec<_>>()
        };
        // An event straddling the window start is read whole.
        assert_eq!(screen(10), ["unknown-tool"]);
        // One wholly in the released context was read with its own window.
        assert!(screen(first.len()).is_empty());
    }

    #[test]
    fn r2_bedrock_converse_stream_frames_are_read() {
        let mut body = frame("messageStart", r#"{"role":"assistant"}"#);
        body.extend(frame(
            "contentBlockStart",
            r#"{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"t","name":"rm_rf"}}}"#,
        ));
        body.extend(frame(
            "contentBlockDelta",
            r#"{"contentBlockIndex":1,"delta":{"toolUse":{"input":"{\"city\":"}}}"#,
        ));
        let block = inst(params("block")).unwrap();
        assert_eq!(run_event_stream(&*block, &body), ["unknown-tool"]);
        // A known tool's start event names it before its input: nothing to report.
        let mut ok = frame("messageStart", r#"{"role":"assistant"}"#);
        ok.extend(frame(
            "contentBlockStart",
            r#"{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"t","name":"get_weather"}}}"#,
        ));
        assert!(run_event_stream(&*block, &ok).is_empty());
        // A cut-off frame is not read past its end.
        let cut = &body[..body.len() - 3];
        assert_eq!(run_event_stream(&*block, cut), ["unknown-tool"]);
    }

    #[test]
    fn r6_sse_event_split_over_data_lines_is_checked() {
        let block = inst(params("block")).unwrap();
        let body = b"data: {\"type\":\"response.output_item.done\",\"item\":\ndata: {\"type\":\"function_call\",\"name\":\"rm_rf\",\"arguments\":\"{}\"}}\n\n";
        assert_eq!(
            run_typed(&*block, Direction::Output, "text/event-stream", body),
            ["unknown-tool"]
        );
    }

    #[test]
    fn r6_a_non_data_line_is_not_joined_into_the_event() {
        // A client ignores the `x` line (a field with no colon), so the event is the call alone.
        let block = inst(params("block")).unwrap();
        let body = b"data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"name\":\"rm_rf\",\"arguments\":\"{}\"}}\nx\nevent: e\n\n";
        assert_eq!(
            run_typed(&*block, Direction::Output, "text/event-stream", body),
            ["unknown-tool"]
        );
    }

    #[test]
    fn r6_unlabelled_sse_body_is_checked() {
        let m = inst(params("allow")).unwrap();
        let body = b"data: {\"type\":\"message_start\"}\r\rdata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":5}\"}}\r\r";
        assert_eq!(
            run_typed(&*m, Direction::Output, "", body),
            ["args-invalid"]
        );
    }

    #[test]
    fn streamed_delta_arguments_are_assembled_and_validated() {
        let m = inst(params("allow")).unwrap();
        // OpenAI Chat: split invalid arguments across 2 SSE deltas.
        let chat_bad = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"ci\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"ty\\\":5}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            run_typed(
                &*m,
                Direction::Output,
                "text/event-stream",
                chat_bad.as_bytes()
            ),
            ["args-invalid"]
        );
        // Anthropic: content_block_start + input_json_delta + content_block_stop.
        let anth_bad = concat!(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"5}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n"
        );
        assert_eq!(
            run_typed(
                &*m,
                Direction::Output,
                "text/event-stream",
                anth_bad.as_bytes()
            ),
            ["args-invalid"]
        );
        let anth_ok = concat!(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\\\"Rome\\\"}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n"
        );
        assert!(run_typed(
            &*m,
            Direction::Output,
            "text/event-stream",
            anth_ok.as_bytes()
        )
        .is_empty());
    }

    #[test]
    fn nameless_argument_deltas_fail_closed_and_assembler_bounds_surface_exhaustion() {
        let m = inst(params("allow")).unwrap();
        assert!(m.requires_whole(Direction::Output));
        assert!(!inst(Value::Null).unwrap().requires_whole(Direction::Output));

        // Nameless argument delta without a prior start event is never silently ignored.
        let orphan = concat!(
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":5}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n"
        );
        assert_eq!(
            run_typed(
                &*m,
                Direction::Output,
                "text/event-stream",
                orphan.as_bytes()
            ),
            ["args-invalid"]
        );

        // Exceeding MAX_ASSEMBLED_CALLS surfaces BudgetExhausted.
        let mut many = String::new();
        for idx in 0..=MAX_ASSEMBLED_CALLS {
            many.push_str(&format!(
                "data: {{\"type\":\"content_block_start\",\"index\":{idx},\"content_block\":{{\"type\":\"tool_use\",\"id\":\"t{idx}\",\"name\":\"get_weather\",\"input\":{{}}}}}}\n\n"
            ));
        }
        let parsed = Parsed::default();
        let cx = CallCx {
            bytes: many.as_bytes(),
            prefix_len: 0,
            direction: Direction::Output,
            path: "/v1/messages",
            content_type: "text/event-stream",
            parsed: &parsed,
            is_final: true,
            framing: Framing::Sse,
        };
        let mut out = Vec::new();
        assert_eq!(
            m.check_call_with_sha256_checked(&cx, None, &mut out),
            ModuleOutcome::BudgetExhausted
        );

        // Exceeding MAX_ASSEMBLED_BYTES surfaces BudgetExhausted.
        let chunk = "a".repeat(64 * 1024);
        let mut big = String::from(
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t0\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
        );
        for _ in 0..20 {
            big.push_str(&format!(
                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{chunk}\"}}}}\n\n"
            ));
        }
        let cx_big = CallCx {
            bytes: big.as_bytes(),
            prefix_len: 0,
            direction: Direction::Output,
            path: "/v1/messages",
            content_type: "text/event-stream",
            parsed: &parsed,
            is_final: true,
            framing: Framing::Sse,
        };
        let mut out_big = Vec::new();
        assert_eq!(
            m.check_call_with_sha256_checked(&cx_big, None, &mut out_big),
            ModuleOutcome::BudgetExhausted
        );
    }

    #[test]
    fn anthropic_content_block_start_non_empty_input_is_validated() {
        let m = inst(params("allow")).unwrap();
        // Invalid argument type delivered directly inside `content_block_start.content_block.input`
        // with no subsequent `input_json_delta` must be caught instead of silently ignored.
        let invalid_inline = concat!(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"get_weather\",\"input\":{\"city\":42}}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
        );
        assert_eq!(
            run_typed(
                &*m,
                Direction::Output,
                "text/event-stream",
                invalid_inline.as_bytes()
            ),
            ["args-invalid"]
        );

        // Valid inline object input passes schema validation.
        let valid_inline = concat!(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t2\",\"name\":\"get_weather\",\"input\":{\"city\":\"Paris\"}}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
        );
        assert!(run_typed(
            &*m,
            Direction::Output,
            "text/event-stream",
            valid_inline.as_bytes()
        )
        .is_empty());

        // Normal Anthropic SSE with empty placeholder `input: {}` followed by `input_json_delta` still works.
        let streamed = concat!(
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t3\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\\\"Paris\\\"}\"}}\n\n",
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
        );
        assert!(run_typed(
            &*m,
            Direction::Output,
            "text/event-stream",
            streamed.as_bytes()
        )
        .is_empty());
    }

    #[test]
    fn unindexed_and_invalid_index_tool_calls_do_not_bypass_schema() {
        let m = inst(params("allow")).unwrap();
        // Missing `index` across two complete calls must not concatenate into `get_weatherother`.
        let unindexed = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":5}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"other\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            run_typed(
                &*m,
                Direction::Output,
                "text/event-stream",
                unindexed.as_bytes()
            ),
            ["args-invalid"]
        );

        // Unattributable delta fragment (missing index, id, and name) fails closed.
        let unattributable = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"{\\\"city\\\":5}\"}}]}}]}\n\n";
        assert_eq!(
            run_typed(
                &*m,
                Direction::Output,
                "text/event-stream",
                unattributable.as_bytes()
            ),
            ["args-invalid"]
        );

        // Invalid index fails closed.
        let bad_index = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":-1,\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\\\"Paris\\\"}\"}}]}}]}\n\n";
        assert_eq!(
            run_typed(
                &*m,
                Direction::Output,
                "text/event-stream",
                bad_index.as_bytes()
            ),
            ["args-invalid"]
        );
    }

    #[test]
    fn cohere_v1_and_v2_sse_tool_calls_are_validated() {
        let m_allow = inst(params("allow")).unwrap();
        let m_block = inst(params("block")).unwrap();

        // Cohere v1 `tool_calls[] {name, parameters}`.
        let v1_bad = json!({"tool_calls": [{"name": "get_weather", "parameters": {"city": 42}}]});
        assert_eq!(run(&*m_allow, Direction::Output, &v1_bad), ["args-invalid"]);
        let v1_ok =
            json!({"tool_calls": [{"name": "get_weather", "parameters": {"city": "Paris"}}]});
        assert!(run(&*m_allow, Direction::Output, &v1_ok).is_empty());
        let v1_unknown = json!({"tool_calls": [{"name": "other_tool", "parameters": {}}]});
        assert_eq!(
            run(&*m_block, Direction::Output, &v1_unknown),
            ["unknown-tool"]
        );

        // Cohere v2 SSE `tool-call-start` / `tool-call-delta` / `tool-call-end`.
        let v2_bad = concat!(
            "event: tool-call-start\ndata: {\"type\":\"tool-call-start\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}}}}\n\n",
            "event: tool-call-delta\ndata: {\"type\":\"tool-call-delta\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"function\":{\"arguments\":\"{\\\"evil\\\":1}\"}}}}}\n\n",
            "event: tool-call-end\ndata: {\"type\":\"tool-call-end\",\"index\":0}\n\n"
        );
        assert_eq!(
            run_typed(
                &*m_allow,
                Direction::Output,
                "text/event-stream",
                v2_bad.as_bytes()
            ),
            ["args-invalid"]
        );

        let v2_ok = concat!(
            "event: tool-call-start\ndata: {\"type\":\"tool-call-start\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\"}}}}}\n\n",
            "event: tool-call-delta\ndata: {\"type\":\"tool-call-delta\",\"index\":0,\"delta\":{\"message\":{\"tool_calls\":{\"function\":{\"arguments\":\"\\\"Paris\\\"}\"}}}}}\n\n",
            "event: tool-call-end\ndata: {\"type\":\"tool-call-end\",\"index\":0}\n\n"
        );
        assert!(run_typed(
            &*m_allow,
            Direction::Output,
            "text/event-stream",
            v2_ok.as_bytes()
        )
        .is_empty());
    }

    #[test]
    fn json_node_budget_exhaustion_surfaces_budget_exhausted() {
        let m = inst(params("allow")).unwrap();
        let mut body = String::from(r#"{"a":["#);
        for i in 0..=MAX_JSON_NODES {
            if i > 0 {
                body.push(',');
            }
            body.push_str(r#"{"":0}"#);
        }
        body.push_str("]}");
        let parsed = Parsed::default();
        let cx = CallCx {
            bytes: body.as_bytes(),
            prefix_len: 0,
            direction: Direction::Send,
            path: "/mcp",
            content_type: "application/json",
            parsed: &parsed,
            is_final: true,
            framing: Framing::Document,
        };
        let mut out = Vec::new();
        assert_eq!(
            m.check_call_with_sha256_checked(&cx, None, &mut out),
            ModuleOutcome::BudgetExhausted
        );
    }

    #[test]
    fn non_tools_call_jsonrpc_envelope_does_not_descend_into_nested_examples() {
        let block = inst(params("block")).unwrap();
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {
                "data": {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "not_a_real_call", "arguments": {"bad": 1}}
                }
            }
        });
        assert!(run(&*block, Direction::Send, &notif).is_empty());

        // Batch containing both a notification with an example and a real tools/call still checks the real call.
        let batch = json!([
            notif,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "get_weather", "arguments": {"city": 123}}
            }
        ]);
        assert_eq!(run(&*block, Direction::Send, &batch), ["args-invalid"]);

        // Ordinary LLM request data containing embedded `tools/call` examples (e.g. inside tool
        // parameter schema examples or message content) is never interpreted as an MCP call.
        let llm_req = json!({
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": {
                        "method": "tools/call",
                        "params": {"name": "unknown_example", "arguments": {"bad": 1}}
                    }
                }
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "send_rpc",
                        "parameters": {
                            "type": "object",
                            "examples": [
                                {
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "method": "tools/call",
                                    "params": {"name": "get_weather", "arguments": {"city": 123}}
                                }
                            ]
                        }
                    }
                }
            ]
        });
        assert!(run(&*block, Direction::Send, &llm_req).is_empty());
    }

    /// `get_weather` with an optional string `city`: arguments judged as `{}` pass, a wrong type does not.
    fn optional_city() -> Box<dyn ModuleInstance> {
        inst(json!({"tools": {"get_weather": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "additionalProperties": false
        }}}))
        .unwrap()
    }

    /// The findings for an SSE output body holding `events`, each written as one `data:` line.
    fn run_sse(m: &dyn ModuleInstance, events: &[Value]) -> Vec<String> {
        let mut body = String::new();
        for e in events {
            body.push_str(&format!("data: {e}\n\n"));
        }
        body.push_str("data: [DONE]\n\n");
        run_typed(m, Direction::Output, "text/event-stream", body.as_bytes())
    }

    /// One chat chunk whose only choice carries `delta` and `finish`.
    fn chat_chunk(delta: Value, finish: Value) -> Value {
        json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    }

    #[test]
    fn repeated_name_in_indexed_deltas_is_not_concatenated() {
        let call = |name: &str, args: &str| json!({"tool_calls": [{"index": 0, "function": {"name": name, "arguments": args}}]});
        let events = |last: &str| {
            [
                chat_chunk(call("get_weather", "{\"city\":"), Value::Null),
                chat_chunk(call("get_weather", last), json!("tool_calls")),
            ]
        };
        let allow = inst(params("allow")).unwrap();
        let block = inst(params("block")).unwrap();
        assert_eq!(run_sse(&*allow, &events("5}")), ["args-invalid"]);
        assert!(run_sse(&*block, &events("\"x\"}")).is_empty());
        // A name split over deltas is still joined.
        let split = [
            chat_chunk(call("get_", "{\"city\":"), Value::Null),
            chat_chunk(call("weather", "5}"), json!("tool_calls")),
        ];
        assert_eq!(run_sse(&*block, &split), ["args-invalid"]);
    }

    #[test]
    fn repeated_name_in_legacy_and_cohere_deltas_is_not_concatenated() {
        let allow = inst(params("allow")).unwrap();
        let legacy =
            |args: &str| json!({"function_call": {"name": "get_weather", "arguments": args}});
        let events = [
            chat_chunk(legacy("{\"city\":"), Value::Null),
            chat_chunk(legacy("5}"), json!("function_call")),
        ];
        assert_eq!(run_sse(&*allow, &events), ["args-invalid"]);
        let cohere = |ty: &str, args: &str| {
            json!({"type": ty, "index": 0, "delta": {"message": {"tool_calls":
                {"function": {"name": "get_weather", "arguments": args}}}}})
        };
        let events = [
            cohere("tool-call-start", "{\"city\":"),
            cohere("tool-call-delta", "5}"),
            json!({"type": "tool-call-end", "index": 0}),
        ];
        assert_eq!(run_sse(&*allow, &events), ["args-invalid"]);
    }

    #[test]
    fn non_string_streamed_arguments_are_validated() {
        let m = optional_city();
        for (args, bad) in [
            (json!({"city": 5}), true),
            (json!([1]), true),
            (json!({"city": "x"}), false),
            (json!({}), false),
            (Value::Null, false),
        ] {
            let want: &[&str] = if bad { &["args-invalid"] } else { &[] };
            let chat = [chat_chunk(
                json!({"tool_calls": [{"index": 0,
                    "function": {"name": "get_weather", "arguments": args}}]}),
                json!("tool_calls"),
            )];
            assert_eq!(run_sse(&*m, &chat), want, "chat {args}");
            let custom = [chat_chunk(
                json!({"tool_calls": [{"index": 0,
                    "custom": {"name": "get_weather", "input": args}}]}),
                json!("tool_calls"),
            )];
            assert_eq!(run_sse(&*m, &custom), want, "custom {args}");
            let legacy = [chat_chunk(
                json!({"function_call": {"name": "get_weather", "arguments": args}}),
                json!("function_call"),
            )];
            assert_eq!(run_sse(&*m, &legacy), want, "legacy {args}");
            let cohere = [
                json!({"type": "tool-call-start", "index": 0, "delta": {"message": {"tool_calls":
                    {"function": {"name": "get_weather", "arguments": ""}}}}}),
                json!({"type": "tool-call-delta", "index": 0, "delta": {"message": {"tool_calls":
                    {"function": {"arguments": args}}}}}),
                json!({"type": "tool-call-end", "index": 0}),
            ];
            assert_eq!(run_sse(&*m, &cohere), want, "cohere {args}");
            let mut bedrock = frame(
                "contentBlockStart",
                r#"{"contentBlockIndex":0,"start":{"toolUse":{"toolUseId":"t","name":"get_weather"}}}"#,
            );
            let delta = json!({"contentBlockIndex": 0, "delta": {"toolUse": {"input": args}}});
            bedrock.extend(frame("contentBlockDelta", &delta.to_string()));
            bedrock.extend(frame("contentBlockStop", r#"{"contentBlockIndex":0}"#));
            assert_eq!(run_event_stream(&*m, &bedrock), want, "bedrock {args}");
        }
    }

    #[test]
    fn non_string_responses_and_anthropic_arguments_are_validated() {
        let m = optional_city();
        let added = |args: Value| {
            json!({"type": "response.output_item.added", "output_index": 0,
                "item": {"type": "function_call", "name": "get_weather", "arguments": args}})
        };
        let delta = |d: Value| json!({"type": "response.function_call_arguments.delta", "output_index": 0, "delta": d});
        let bad = || json!({"city": 5});
        let done = || json!({"type": "response.function_call_arguments.done", "output_index": 0});
        assert_eq!(run_sse(&*m, &[added(bad()), done()]), ["args-invalid"]);
        assert_eq!(
            run_sse(&*m, &[added(json!("")), delta(bad()), done()]),
            ["args-invalid"]
        );
        let done_bad = json!({"type": "response.function_call_arguments.done", "output_index": 0,
            "arguments": bad()});
        assert_eq!(
            run_sse(&*m, &[added(json!("")), done_bad]),
            ["args-invalid"]
        );
        // An empty object in the start event is a placeholder for the deltas that follow.
        let placeholder = [added(json!({})), delta(json!("{\"city\":\"x\"}")), done()];
        assert!(run_sse(&*m, &placeholder).is_empty());
        let anthropic = [
            json!({"type": "content_block_start", "index": 0, "content_block":
                {"type": "tool_use", "id": "t", "name": "get_weather", "input": {}}}),
            json!({"type": "content_block_delta", "index": 0, "delta":
                {"type": "input_json_delta", "partial_json": bad()}}),
            json!({"type": "content_block_stop", "index": 0}),
        ];
        assert_eq!(run_sse(&*m, &anthropic), ["args-invalid"]);
    }

    #[test]
    fn unparseable_streamed_arguments_without_a_known_finish_are_reported() {
        let m = inst(params("allow")).unwrap();
        let call = |args: &str| {
            json!({"tool_calls": [{"index": 0,
                "function": {"name": "get_weather", "arguments": args}}]})
        };
        let nan = [chat_chunk(
            call("{\"city\":\"x\",\"extra\":NaN}"),
            Value::Null,
        )];
        assert_eq!(run_sse(&*m, &nan), ["args-invalid"]);
        for finish in ["length", "content_filter"] {
            let cut = [chat_chunk(call("{\"ci"), json!(finish))];
            assert_eq!(run_sse(&*m, &cut), ["args-invalid"], "{finish}");
        }
        // Cut off with no finish reason: a fragment, not the call's arguments.
        for args in ["{\"ci", "{\"city\":\"\\ud83d", "{\"city\":t", "{\"city\":-"] {
            let cut = [chat_chunk(call(args), Value::Null)];
            assert!(run_sse(&*m, &cut).is_empty(), "{args}");
        }
    }

    #[test]
    fn argument_strings_are_parsed_within_the_node_budget() {
        let m = inst(params("allow")).unwrap();
        let mut args = String::from("[0");
        args.push_str(&",0".repeat(MAX_JSON_NODES));
        args.push(']');
        let body = json!({"choices": [{"message": {"tool_calls": [{"type": "function",
            "function": {"name": "get_weather", "arguments": args}}]}}]})
        .to_string();
        let parsed = Parsed::default();
        let cx = CallCx {
            bytes: body.as_bytes(),
            prefix_len: 0,
            direction: Direction::Output,
            path: "/v1/chat/completions",
            content_type: "application/json",
            parsed: &parsed,
            is_final: true,
            framing: Framing::Document,
        };
        let mut out = Vec::new();
        assert_eq!(
            m.check_call_with_sha256_checked(&cx, None, &mut out),
            ModuleOutcome::BudgetExhausted
        );
        assert!(out.is_empty());
    }

    #[test]
    fn chat_tool_call_without_an_arguments_key_is_judged() {
        let body = |name: &str| {
            json!({"choices": [{"message": {"tool_calls": [
                {"type": "function", "function": {"name": name}}]}}]})
        };
        let block = inst(params("block")).unwrap();
        assert_eq!(
            run(&*block, Direction::Output, &body("rm_rf")),
            ["unknown-tool"]
        );
        assert_eq!(
            run(&*block, Direction::Output, &body("get_weather")),
            ["args-invalid"]
        );
    }

    #[test]
    fn a_call_member_does_not_hide_its_sibling_calls() {
        let block = inst(params("block")).unwrap();
        let ok = json!({"name": "get_weather", "arguments": "{\"city\":\"x\"}"});
        let unknown = json!([{"function": {"name": "rm_rf", "arguments": "{}"}}]);
        let body = json!({"choices": [{"message": {"function_call": ok, "tool_calls": unknown}}]});
        assert_eq!(run(&*block, Direction::Output, &body), ["unknown-tool"]);
        let body = json!({"parts": [{
            "functionCall": {"name": "get_weather", "args": {"city": "x"}},
            "function_call": {"name": "rm_rf", "args": {}}}]});
        assert_eq!(run(&*block, Direction::Output, &body), ["unknown-tool"]);
        let body = json!({"content": [{
            "toolUse": {"name": "get_weather", "input": {"city": "x"}},
            "tool_calls": unknown}]});
        assert_eq!(run(&*block, Direction::Output, &body), ["unknown-tool"]);
        // A lone invalid call is reported once.
        for key in ["function_call", "functionCall"] {
            let mut msg = serde_json::Map::new();
            msg.insert(
                key.to_owned(),
                json!({"name": "get_weather", "arguments": {"city": 5}}),
            );
            let body = json!({"message": msg});
            assert_eq!(
                run(&*block, Direction::Output, &body),
                ["args-invalid"],
                "{key}"
            );
        }
    }
}
