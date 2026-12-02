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
//!   Gemini `functionCall {name,args}`;
//! * send: MCP `tools/call` with `params {name,arguments}`.
//!
//! Content that is not one JSON document is read line by line as SSE `data:` / NDJSON events.

use std::collections::HashMap;

use jsonschema::Validator;
use serde_json::Value;

use super::{CallCx, ModFinding, ModuleInstance, OpenCx};
use crate::types::Direction;

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_tool_args_schema";

const MAX_TOOLS: usize = 256;
const MAX_DEPTH: usize = 64;
const MAX_CALLS: usize = 1024;

struct Instance {
    tools: HashMap<String, Validator>,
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
        let v = jsonschema::validator_for(schema)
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

impl Instance {
    /// Check one call. `args` is the raw arguments value (a JSON string, a value, or absent).
    fn judge(&self, name: &str, args: Option<&Value>, out: &mut Vec<ModFinding>) {
        let Some(validator) = self.tools.get(name) else {
            if self.block_unknown {
                out.push(finding("unknown-tool"));
            }
            return;
        };
        let empty = Value::Object(serde_json::Map::new());
        let ok = match args {
            None | Some(Value::Null) => validator.is_valid(&empty),
            Some(Value::String(s)) => {
                if s.trim().is_empty() {
                    validator.is_valid(&empty)
                } else {
                    match serde_json::from_str::<Value>(s) {
                        Ok(v) => validator.is_valid(&v),
                        Err(_) => false,
                    }
                }
            }
            Some(v) => validator.is_valid(v),
        };
        if !ok {
            out.push(finding("args-invalid"));
        }
    }

    fn walk(&self, v: &Value, dir: Direction, depth: usize, out: &mut Vec<ModFinding>) {
        if depth > MAX_DEPTH || out.len() >= MAX_CALLS {
            return;
        }
        match v {
            Value::Array(a) => {
                for x in a {
                    self.walk(x, dir, depth + 1, out);
                }
            }
            Value::Object(m) => {
                if dir == Direction::Send {
                    if m.get("method").and_then(|x| x.as_str()) == Some("tools/call") {
                        if let Some(p) = m.get("params").and_then(|x| x.as_object()) {
                            if let Some(name) = p.get("name").and_then(|x| x.as_str()) {
                                self.judge(name, p.get("arguments"), out);
                                return;
                            }
                        }
                    }
                } else {
                    // OpenAI chat tool_calls[].function, Responses/Anthropic/Gemini shapes.
                    if let Some(f) = m.get("function").and_then(|x| x.as_object()) {
                        if let Some(name) = f.get("name").and_then(|x| x.as_str()) {
                            if f.contains_key("arguments") {
                                self.judge(name, f.get("arguments"), out);
                                return;
                            }
                        }
                    }
                    let ty = m.get("type").and_then(|x| x.as_str());
                    if let Some(name) = m.get("name").and_then(|x| x.as_str()) {
                        match ty {
                            Some("tool_use") | Some("server_tool_use")
                                if m.contains_key("input") =>
                            {
                                self.judge(name, m.get("input"), out);
                                return;
                            }
                            Some("function_call") if m.contains_key("arguments") => {
                                self.judge(name, m.get("arguments"), out);
                                return;
                            }
                            _ => {}
                        }
                    }
                    for key in ["functionCall", "function_call"] {
                        if let Some(f) = m.get(key).and_then(|x| x.as_object()) {
                            if let Some(name) = f.get("name").and_then(|x| x.as_str()) {
                                self.judge(name, f.get("args").or_else(|| f.get("arguments")), out);
                                return;
                            }
                        }
                    }
                }
                for x in m.values() {
                    self.walk(x, dir, depth + 1, out);
                }
            }
            _ => {}
        }
    }
}

impl ModuleInstance for Instance {
    fn check_call(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) {
        if let Ok(v) = serde_json::from_slice::<Value>(cx.bytes) {
            self.walk(&v, cx.direction, 0, out);
            return;
        }
        // SSE or NDJSON: each line (after an optional `data:` prefix) that is a JSON document.
        for line in cx.bytes.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let line = line.strip_prefix(b"data:").unwrap_or(line);
            if let Ok(v) = serde_json::from_slice::<Value>(line) {
                self.walk(&v, cx.direction, 0, out);
            }
            if out.len() >= MAX_CALLS {
                break;
            }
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
            direction: dir,
            path: "/v1/x",
            content_type: "application/json",
            parsed: &parsed,
            is_final: true,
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
}
