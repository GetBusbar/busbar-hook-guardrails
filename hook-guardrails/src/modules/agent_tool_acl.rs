// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `agent.tool-acl`: allow or deny the tools an agent may call (GUARDRAILS §4.3).
//!
//! Tool names are not part of the text spans, so this module reads the body itself in `check_call`:
//! * output: OpenAI chat `tool_calls[].function.name` (and streamed `delta.tool_calls`), legacy
//!   `function_call.name`, Anthropic `tool_use`, `server_tool_use` and `mcp_tool_use` blocks (and
//!   `content_block_start`), OpenAI Responses `function_call`, `custom_tool_call` and `mcp_call` items, Gemini
//!   `functionCall.name`, Bedrock Converse `toolUse.name` (JSON bodies);
//! * send: MCP `tools/call` (`params.name`).
//!
//! Params: `{"allow": [glob…]}` or `{"deny": [glob…]}` (exactly one). Globs support `*` and `?`, case-sensitive.
//! No params means no policy: nothing is reported. A JSON document nested deeper than the parser's limit can't
//! be read, so it is reported (fail closed).

use serde_json::Value;

use super::{CallCx, ModFinding, ModuleInstance, OpenCx};
use crate::types::Direction;

/// The module name a definition variant refers to.
pub const NAME: &str = "agent_tool_acl";

/// The variant id reported.
const VARIANT: &str = "denied-tool";

/// Limits on operator input.
const MAX_GLOBS: usize = 4096;
const MAX_GLOB_LEN: usize = 256;

/// Keys whose subtree holds arguments or definitions, never calls.
const SKIP_KEYS: [&str; 5] = ["input", "arguments", "args", "parameters", "tools"];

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

/// serde_json refused a document only because it nests deeper than its recursion limit: valid JSON this module
/// could not read. serde_json stops at the limit before reading the rest, so the document must also be one
/// balanced array or object: text that merely starts with many `[` or `{` is not JSON.
fn too_deep(e: &serde_json::Error, doc: &[u8]) -> bool {
    e.to_string().starts_with("recursion limit exceeded") && balanced(doc)
}

/// Is `doc` one JSON array or object whose brackets balance (strings skipped), with only whitespace around it?
fn balanced(doc: &[u8]) -> bool {
    let b = doc.trim_ascii();
    if !matches!(b.first(), Some(b'[' | b'{')) {
        return false;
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
                    return false;
                }
                if stack.is_empty() {
                    return i + 1 == b.len();
                }
            }
            _ => {}
        }
    }
    false
}

/// Parse a body into JSON values: the whole body, or (event stream / NDJSON) one value per line. The flag is
/// set when a document was JSON nested too deeply to read, so its tool names could not be checked.
fn values(bytes: &[u8], content_type: &str) -> (Vec<Value>, bool) {
    let sse = content_type
        .to_ascii_lowercase()
        .contains("text/event-stream");
    let mut deep = false;
    if !sse {
        match serde_json::from_slice::<Value>(bytes) {
            Ok(v) => return (vec![v], false),
            Err(e) => deep = too_deep(&e, bytes),
        }
    }
    let mut out = Vec::new();
    for line in bytes.split(|b| *b == b'\n') {
        let mut l = line.trim_ascii();
        if let Some(rest) = l.strip_prefix(b"data:") {
            l = rest.trim_ascii();
        }
        if l.is_empty() || l == b"[DONE]" {
            continue;
        }
        match serde_json::from_slice::<Value>(l) {
            Ok(v) => out.push(v),
            Err(e) => deep |= too_deep(&e, l),
        }
    }
    (out, deep)
}

fn name_of(v: &Value) -> Option<&str> {
    v.get("name").and_then(Value::as_str)
}

/// Collect the tool names an LLM response calls.
fn collect_llm<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::Array(a) => {
            for e in a {
                collect_llm(e, out);
            }
        }
        Value::Object(m) => {
            if matches!(
                m.get("type").and_then(Value::as_str),
                Some(
                    "tool_use"
                        | "server_tool_use"
                        | "mcp_tool_use"
                        | "function_call"
                        | "custom_tool_call"
                        | "mcp_call"
                )
            ) {
                if let Some(n) = name_of(v) {
                    out.push(n);
                }
            }
            if let Some(n) = m.get("function").and_then(name_of) {
                out.push(n);
            }
            for key in ["function_call", "functionCall", "toolUse"] {
                if let Some(n) = m.get(key).and_then(name_of) {
                    out.push(n);
                }
            }
            for (k, child) in m {
                if !SKIP_KEYS.contains(&k.as_str()) {
                    collect_llm(child, out);
                }
            }
        }
        _ => {}
    }
}

/// Collect the tool names of MCP `tools/call` requests (a single request or a JSON-RPC batch).
fn collect_mcp<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::Array(a) => {
            for e in a {
                collect_mcp(e, out);
            }
        }
        Value::Object(_) => {
            if v.get("method").and_then(Value::as_str) == Some("tools/call") {
                if let Some(n) = v.get("params").and_then(name_of) {
                    out.push(n);
                }
            }
        }
        _ => {}
    }
}

impl ModuleInstance for ToolAcl {
    fn check_call(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) {
        if matches!(self.policy, Policy::None) {
            return;
        }
        let (vals, deep) = values(cx.bytes, cx.content_type);
        let mut names: Vec<&str> = Vec::new();
        for v in &vals {
            match cx.direction {
                Direction::Output => collect_llm(v, &mut names),
                Direction::Send => collect_mcp(v, &mut names),
            }
        }
        // A document nested too deeply to read could not be screened: fail closed.
        if deep || names.iter().any(|n| !self.policy.permits(n)) {
            out.push(ModFinding {
                variant: VARIANT.to_owned(),
                start: 0,
                end: 0,
                confidence: 1.0,
                decoded: false,
            });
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
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let m = open(&OpenCx {
            guardrail: "agent.tool-acl",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let parsed = Parsed::default();
        let mut out = Vec::new();
        m.check_call(
            &CallCx {
                bytes: body.as_bytes(),
                direction: dir,
                path: "/",
                content_type: ct,
                parsed: &parsed,
                is_final: true,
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
}
