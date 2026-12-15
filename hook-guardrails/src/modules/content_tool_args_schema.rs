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
//! Content that is not one JSON document is read line by line as SSE `data:` / NDJSON events; AWS event-stream
//! content (Bedrock ConverseStream) is read frame by frame.

use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use serde_json::Value;

use super::{
    json_fail, CallCx, JsonFail, ModFinding, ModuleInstance, ModuleOutcome, OpenCx, Sha256Fn,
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

struct Instance {
    tools: HashMap<String, Schema>,
    block_unknown: bool,
}

/// Reject any `$ref` that is not a local fragment (`#...`).
fn check_refs(v: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("schema nested too deeply".to_string());
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "$ref" || k == "$dynamicRef" || k == "$recursiveRef" {
                    if let Value::String(s) = x {
                        if !s.starts_with('#') {
                            return Err(format!("remote reference {s:?} is not allowed"));
                        }
                    }
                }
                check_refs(x, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(|x| check_refs(x, depth + 1)),
        _ => Ok(()),
    }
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
        check_refs(schema, 0).map_err(|e| format!("{g}: schema for tool {name:?}: {e}"))?;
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
#[derive(Default)]
struct StreamAssembler {
    calls: BTreeMap<(u8, u32, u32), AssembledCall>,
    total_bytes: usize,
    exhausted: bool,
}

#[derive(Default)]
struct AssembledCall {
    name: String,
    args: String,
    has_args: bool,
    complete: bool,
    already_judged: bool,
}

impl StreamAssembler {
    fn entry_mut(&mut self, key: (u8, u32, u32)) -> Option<&mut AssembledCall> {
        if !self.calls.contains_key(&key) && self.calls.len() >= MAX_ASSEMBLED_CALLS {
            self.exhausted = true;
            return None;
        }
        Some(self.calls.entry(key).or_default())
    }

    fn append_name(&mut self, key: (u8, u32, u32), s: &str) {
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

    /// Observe one streamed output event. Returns `true` when this event is a streamed tool-call delta/control
    /// event fully handled by the assembler (so `walk` should not double-judge it).
    fn observe(&mut self, v: &Value) -> bool {
        let Some(m) = v.as_object() else {
            return false;
        };
        // Family 0: OpenAI Chat `choices[].delta.{tool_calls, function_call}`.
        if let Some(Value::Array(choices)) = m.get("choices") {
            let mut handled = false;
            for (pos, choice) in choices.iter().enumerate() {
                let Some(co) = choice.as_object() else {
                    continue;
                };
                let ci = co
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(pos as u32);
                if let Some(delta) = co.get("delta").and_then(Value::as_object) {
                    if let Some(Value::Array(calls)) = delta.get("tool_calls") {
                        handled = true;
                        for (tpos, call) in calls.iter().enumerate() {
                            let Some(call_obj) = call.as_object() else {
                                continue;
                            };
                            let ti = call_obj
                                .get("index")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok())
                                .unwrap_or(tpos as u32);
                            let key = (0, ci, ti);
                            let _ = self.entry_mut(key);
                            if let Some(f) = call_obj.get("function").and_then(Value::as_object) {
                                if let Some(n) = f.get("name").and_then(Value::as_str) {
                                    self.append_name(key, n);
                                }
                                if let Some(a) = f.get("arguments").and_then(Value::as_str) {
                                    self.append_args(key, a);
                                }
                            }
                            if let Some(c) = call_obj.get("custom").and_then(Value::as_object) {
                                if let Some(n) = c.get("name").and_then(Value::as_str) {
                                    self.append_name(key, n);
                                }
                                if let Some(a) = c.get("input").and_then(Value::as_str) {
                                    self.append_args(key, a);
                                }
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
                        if let Some(a) = f.get("arguments").and_then(Value::as_str) {
                            self.append_args(key, a);
                        }
                    }
                }
                if matches!(
                    co.get("finish_reason").and_then(Value::as_str),
                    Some("tool_calls" | "function_call" | "stop")
                ) {
                    for (&(fam, c_idx, _), entry) in &mut self.calls {
                        if fam == 0 && c_idx == ci {
                            entry.complete = true;
                        }
                    }
                }
            }
            if handled {
                return true;
            }
        }
        // Family 1: Anthropic Messages SSE (`content_block_start` / `content_block_delta` / `content_block_stop`).
        if let Some(ty) = m.get("type").and_then(Value::as_str) {
            match ty {
                "content_block_start" => {
                    if let Some(cb) = m.get("content_block").and_then(Value::as_object) {
                        if matches!(
                            cb.get("type").and_then(Value::as_str),
                            Some("tool_use" | "server_tool_use" | "mcp_tool_use")
                        ) {
                            let idx = m
                                .get("index")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok())
                                .unwrap_or(0);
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
                            let idx = m
                                .get("index")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok())
                                .unwrap_or(0);
                            if let Some(p) = d.get("partial_json").and_then(Value::as_str) {
                                self.append_args((1, idx, 0), p);
                            }
                            return true;
                        }
                    }
                }
                "content_block_stop" => {
                    let idx = m
                        .get("index")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0);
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
                            Some("function_call" | "mcp_call" | "custom_tool_call")
                        ) {
                            let idx = m
                                .get("output_index")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok())
                                .unwrap_or(0);
                            let key = (2, idx, 0);
                            let _ = self.entry_mut(key);
                            if let Some(n) = item.get("name").and_then(Value::as_str) {
                                self.set_name(key, n);
                            }
                            if let Some(a) = item
                                .get("arguments")
                                .or_else(|| item.get("input"))
                                .and_then(Value::as_str)
                            {
                                self.append_args(key, a);
                            }
                            return true;
                        }
                    }
                }
                "response.function_call_arguments.delta" | "response.mcp_call_arguments.delta" => {
                    let idx = m
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0);
                    if let Some(d) = m.get("delta").and_then(Value::as_str) {
                        self.append_args((2, idx, 0), d);
                    }
                    return true;
                }
                "response.function_call_arguments.done" | "response.mcp_call_arguments.done" => {
                    let idx = m
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0);
                    let key = (2, idx, 0);
                    if let Some(a) = m.get("arguments").and_then(Value::as_str) {
                        self.set_args(key, a);
                    }
                    if let Some(entry) = self.entry_mut(key) {
                        entry.complete = true;
                    }
                    return true;
                }
                "response.output_item.done" => {
                    let idx = m
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0);
                    if let Some(entry) = self.calls.get_mut(&(2, idx, 0)) {
                        entry.already_judged = true;
                    }
                    // Let `walk` judge the complete `output_item.done` item once.
                    return false;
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
            let idx = start_obj
                .get("contentBlockIndex")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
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
            let idx = delta_obj
                .get("contentBlockIndex")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            if let Some(inp) = tu.get("input").and_then(Value::as_str) {
                self.append_args((3, idx, 0), inp);
            }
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
            if let Some(idx) = so
                .get("contentBlockIndex")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
            {
                if let Some(entry) = self.calls.get_mut(&(3, idx, 0)) {
                    entry.complete = true;
                }
                return true;
            }
        }
        false
    }

    fn finish(self, inst: &Instance, out: &mut Vec<ModFinding>, exhausted: &mut bool) {
        if self.exhausted {
            *exhausted = true;
        }
        for call in self.calls.into_values() {
            if out.len() >= MAX_CALLS {
                *exhausted = true;
                return;
            }
            if call.already_judged {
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
            if call.complete {
                let arg_val = Value::String(call.args);
                inst.judge(&call.name, Some(&arg_val), false, out, exhausted);
            } else {
                let arg_val = if call.has_args {
                    Some(Value::String(call.args))
                } else {
                    None
                };
                inst.judge(&call.name, arg_val.as_ref(), true, out, exhausted);
            }
        }
    }
}

impl Instance {
    /// Check one call. `args` is the raw arguments value (a JSON string, a value, or absent). `partial`: the
    /// call is a streamed start event or delta, so arguments that are absent, empty or not yet complete JSON
    /// are a placeholder or a fragment, not the call's arguments, and are not judged (the name still is).
    fn judge(
        &self,
        name: &str,
        args: Option<&Value>,
        partial: bool,
        out: &mut Vec<ModFinding>,
        exhausted: &mut bool,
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
                parsed = serde_json::from_str::<Value>(s).ok();
                if partial && parsed.is_none() {
                    return;
                }
                parsed.as_ref()
            }
            Some(v) => Some(v),
        };
        // Arguments that are not JSON are invalid; schema work-budget exhaustion is surfaced explicitly.
        match value {
            None => out.push(finding("args-invalid")),
            Some(v) => match validator.validate(v) {
                Ok(true) => {}
                Ok(false) => out.push(finding("args-invalid")),
                Err(_) => *exhausted = true,
            },
        }
    }

    /// Walk `v` for calls. `partial`: inside a streamed start event or a `delta` (see `judge`).
    fn walk(
        &self,
        v: &Value,
        dir: Direction,
        depth: usize,
        partial: bool,
        out: &mut Vec<ModFinding>,
        exhausted: &mut bool,
    ) {
        if out.len() >= MAX_CALLS {
            *exhausted = true;
            return;
        }
        if depth > MAX_DEPTH {
            out.push(finding("args-invalid"));
            return;
        }
        match v {
            Value::Array(a) => {
                for x in a {
                    self.walk(x, dir, depth + 1, partial, out, exhausted);
                }
            }
            Value::Object(m) => {
                if dir == Direction::Send {
                    if m.get("method").and_then(|x| x.as_str()) == Some("tools/call") {
                        if let Some(p) = m.get("params").and_then(|x| x.as_object()) {
                            if let Some(name) = p.get("name").and_then(|x| x.as_str()) {
                                self.judge(name, p.get("arguments"), partial, out, exhausted);
                                return;
                            }
                        }
                    }
                } else {
                    // OpenAI chat tool_calls[].function / custom, Responses/Anthropic/Gemini/Bedrock shapes.
                    if let Some(f) = m.get("function").and_then(|x| x.as_object()) {
                        if let Some(name) = f.get("name").and_then(|x| x.as_str()) {
                            if f.contains_key("arguments") {
                                self.judge(name, f.get("arguments"), partial, out, exhausted);
                                return;
                            }
                        }
                    }
                    if let Some(c) = m.get("custom").and_then(|x| x.as_object()) {
                        if let Some(name) = c.get("name").and_then(|x| x.as_str()) {
                            self.judge(name, c.get("input"), partial, out, exhausted);
                            return;
                        }
                    }
                    let ty = m.get("type").and_then(|x| x.as_str());
                    if let Some(name) = m.get("name").and_then(|x| x.as_str()) {
                        // A typed call block is a call even when its arguments key is missing (judged as `{}`).
                        match ty {
                            Some("tool_use")
                            | Some("server_tool_use")
                            | Some("mcp_tool_use")
                            | Some("custom_tool_call") => {
                                self.judge(name, m.get("input"), partial, out, exhausted);
                                return;
                            }
                            Some("function_call") | Some("mcp_call") => {
                                self.judge(name, m.get("arguments"), partial, out, exhausted);
                                return;
                            }
                            _ => {}
                        }
                    }
                    for key in ["functionCall", "function_call"] {
                        if let Some(f) = m.get(key).and_then(|x| x.as_object()) {
                            if let Some(name) = f.get("name").and_then(|x| x.as_str()) {
                                self.judge(
                                    name,
                                    f.get("args").or_else(|| f.get("arguments")),
                                    partial,
                                    out,
                                    exhausted,
                                );
                                return;
                            }
                        }
                    }
                    // Bedrock Converse `toolUse {toolUseId, name, input}`.
                    if let Some(f) = m.get("toolUse").and_then(|x| x.as_object()) {
                        if let Some(name) = f.get("name").and_then(|x| x.as_str()) {
                            self.judge(name, f.get("input"), partial, out, exhausted);
                            return;
                        }
                    }
                }
                for (k, x) in m {
                    // Only a model stream has deltas and start events (Bedrock `contentBlockStart.start` names
                    // the call before its input arrives): at send the body is the caller's, so nothing in it
                    // relaxes the check.
                    let streamed = dir == Direction::Output && (k == "delta" || k == "start");
                    self.walk(x, dir, depth + 1, partial || streamed, out, exhausted);
                }
            }
            _ => {}
        }
    }

    /// Walk one parsed document or streamed event, routing streamed output deltas through `asm`.
    fn event_streamed(
        &self,
        v: &Value,
        dir: Direction,
        asm: &mut StreamAssembler,
        out: &mut Vec<ModFinding>,
        exhausted: &mut bool,
    ) {
        if dir == Direction::Output && asm.observe(v) {
            return;
        }
        self.event(v, dir, out, exhausted);
    }

    /// Walk one parsed document or streamed event.
    fn event(
        &self,
        v: &Value,
        dir: Direction,
        out: &mut Vec<ModFinding>,
        exhausted: &mut bool,
    ) {
        // Start events are a model-stream shape; at send a caller could add a `type` member to relax the check.
        self.walk(
            v,
            dir,
            0,
            dir == Direction::Output && is_start_event(v),
            out,
            exhausted,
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
        let mut exhausted = false;
        let ct = cx.content_type.trim().to_ascii_lowercase();
        if cx.framing == Framing::EventStream {
            // Binary frames: each payload is one JSON event (ConverseStream, or InvokeModel base64 `bytes`).
            let mut asm = StreamAssembler::default();
            for payload in event_stream_payloads(cx.bytes, cx.prefix_len) {
                match serde_json::from_slice::<Value>(payload) {
                    Ok(v) => {
                        self.event_streamed(&v, cx.direction, &mut asm, out, &mut exhausted);
                        if let Some(d) = v
                            .get("bytes")
                            .and_then(Value::as_str)
                            .and_then(|t| base64::engine::general_purpose::STANDARD.decode(t).ok())
                        {
                            match serde_json::from_slice::<Value>(&d) {
                                Ok(inner) => self.event_streamed(
                                    &inner,
                                    cx.direction,
                                    &mut asm,
                                    out,
                                    &mut exhausted,
                                ),
                                Err(e) if json_fail(&e, &d, true, true) == JsonFail::Unread => {
                                    out.push(finding("args-invalid"));
                                    return ModuleOutcome::Complete;
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    // JSON too deep to read, or JSON a lenient receiver reads but serde_json refuses: a call
                    // inside cannot be checked, so the gate does not pass it.
                    Err(e) if json_fail(&e, payload, true, true) == JsonFail::Unread => {
                        out.push(finding("args-invalid"));
                        return ModuleOutcome::Complete;
                    }
                    Err(_) => {}
                }
                if out.len() >= MAX_CALLS {
                    exhausted = true;
                    break;
                }
            }
            asm.finish(self, out, &mut exhausted);
            return if exhausted {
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
                while i < cx.bytes.len() && (cx.bytes[i].is_ascii_whitespace() || cx.bytes[i] == b',')
                {
                    i += 1;
                }
                if i >= cx.bytes.len() || cx.bytes[i] == b']' {
                    break;
                }
                if out.len() >= MAX_CALLS {
                    exhausted = true;
                    break;
                }
                let rest = &cx.bytes[i..];
                let mut it = serde_json::Deserializer::from_slice(rest).into_iter::<Value>();
                match it.next() {
                    Some(Ok(v)) => {
                        i += it.byte_offset();
                        if i > cx.prefix_len {
                            self.event(&v, cx.direction, out, &mut exhausted);
                        }
                    }
                    Some(Err(e)) => {
                        if json_fail(&e, rest, false, true) == JsonFail::Unread {
                            out.push(finding("args-invalid"));
                        }
                        break;
                    }
                    None => break,
                }
            }
            return if exhausted {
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
            match serde_json::from_slice::<Value>(body) {
                Ok(v) => {
                    self.event(&v, cx.direction, out, &mut exhausted);
                    return if exhausted {
                        ModuleOutcome::BudgetExhausted
                    } else {
                        ModuleOutcome::Complete
                    };
                }
                // Too deeply nested to read, or refused by serde_json but read by a lenient receiver (a lone
                // surrogate, `NaN`, a raw control character): a call inside cannot be checked, so the gate does
                // not pass it.
                Err(e) if json_fail(&e, body, true, strict) == JsonFail::Unread => {
                    out.push(finding("args-invalid"));
                    return ModuleOutcome::Complete;
                }
                Err(_) => {}
            }
        }
        // SSE or NDJSON: each line (after an optional `data:` prefix) that is a JSON document. A line that ends within
        // the released context was read with an earlier window; one straddling the window start is read whole. SSE
        // lines end in LF, CRLF or a bare CR (WHATWG SSE, as `adapters::sse_events` reads them).
        let base = cx.bytes.len() - body.len();
        if cx.framing == Framing::Sse {
            self.check_sse(cx, body, base, strict, out, &mut exhausted);
            return if exhausted {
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
            match serde_json::from_slice::<Value>(line) {
                Ok(v) => self.event_streamed(&v, cx.direction, &mut asm, out, &mut exhausted),
                Err(e) if json_fail(&e, line, true, strict) == JsonFail::Unread => {
                    out.push(finding("args-invalid"));
                    break;
                }
                Err(_) => {}
            }
            if out.len() >= MAX_CALLS {
                exhausted = true;
                break;
            }
        }
        asm.finish(self, out, &mut exhausted);
        if exhausted {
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
        base: usize,
        strict: bool,
        out: &mut Vec<ModFinding>,
        exhausted: &mut bool,
    ) {
        let mut asm = StreamAssembler::default();
        let mut data: Vec<u8> = Vec::new();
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
                    match serde_json::from_slice::<Value>(&data) {
                        Ok(v) => {
                            self.event_streamed(&v, cx.direction, &mut asm, out, exhausted);
                        }
                        Err(e) if json_fail(&e, &data, true, strict) == JsonFail::Unread => {
                            out.push(finding("args-invalid"));
                            return;
                        }
                        Err(_) => {}
                    }
                    if out.len() >= MAX_CALLS {
                        *exhausted = true;
                        return;
                    }
                }
                data.clear();
                has_data = false;
                if at_end {
                    asm.finish(self, out, exhausted);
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
        // Or wraps the request in a `delta` member.
        let wrapped = json!({"delta": {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_weather", "arguments": "{\"ci"}}});
        assert_eq!(run(&*m, Direction::Send, &wrapped), ["args-invalid"]);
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
}
