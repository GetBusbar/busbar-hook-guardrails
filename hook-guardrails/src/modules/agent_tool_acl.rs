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
//! non-final window, or one continuing a document), whose tool names can't all be seen.

use std::borrow::Cow;
use std::collections::BTreeMap;

use base64::Engine;
use serde_json::Value;

use super::{json_fail, CallCx, JsonFail, ModFinding, ModuleInstance, OpenCx};
use crate::adapters::sse_events;
use crate::framing::{first_frame, Framing};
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

/// Parse the body into JSON values by its framing. The flag is set when the body holds JSON this module could not
/// read (see the module doc), so its tool names could not be checked. In a resynced stream, an event, element or
/// frame that ends within the released context (`cx.prefix_len`) was read whole with an earlier window and is
/// skipped; one straddling the window start is read whole here.
fn values(cx: &CallCx<'_>) -> (Vec<Value>, bool) {
    let mut out = Vec::new();
    let b = cx.bytes;
    // The body is read as the engine framed it (`CallCx::framing`), as the adapters read it.
    let unread = match cx.framing {
        Framing::Sse => sse(b, cx.prefix_len, &mut out),
        Framing::JsonArray => array(b, cx.prefix_len, &mut out),
        Framing::EventStream => event_stream(b, cx.prefix_len, &mut out),
        Framing::Document => document(cx, &mut out),
    };
    (out, unread)
}

/// One complete payload (an SSE event's data, an event-stream payload). True when it is JSON this module could
/// not read.
fn payload(p: &[u8], out: &mut Vec<Value>) -> bool {
    let p = p.trim_ascii();
    if p.is_empty() || p == b"[DONE]" {
        return false;
    }
    match serde_json::from_slice::<Value>(p) {
        Ok(v) => {
            out.push(v);
            false
        }
        Err(e) => json_fail(&e, p, true, true) == JsonFail::Unread,
    }
}

/// Server-sent events, split as `adapters::sse_events` splits them (LF, CRLF or bare CR line ends). The last event
/// may be cut off at the end of a non-final window; the holdback carries it into the next.
fn sse(b: &[u8], from: usize, out: &mut Vec<Value>) -> bool {
    let mut unread = false;
    for ev in sse_events(b, 0) {
        if ev.data_end <= from {
            continue;
        }
        unread |= payload(&event_data(&b[ev.data_start..ev.data_end]), out);
    }
    unread
}

/// The data of one SSE event. `raw` runs from its first `data:` payload to the end of its last `data:` line, so
/// with several `data:` lines it holds their line ends and prefixes (and any other field line between them). A
/// client joins the payloads with LF (WHATWG SSE); so does this.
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

/// A JSON array streamed element by element (`streamGenerateContent` without `alt=sse`): each complete element.
/// The last one may be cut off at the end of a non-final window; the holdback carries it into the next.
fn array(b: &[u8], from: usize, out: &mut Vec<Value>) -> bool {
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
        if i >= b.len() || b[i] == b']' {
            return false;
        }
        let rest = &b[i..];
        let mut it = serde_json::Deserializer::from_slice(rest).into_iter::<Value>();
        match it.next() {
            Some(Ok(v)) => {
                i += it.byte_offset();
                if i > from {
                    out.push(v);
                }
            }
            Some(Err(e)) => return json_fail(&e, rest, false, true) == JsonFail::Unread,
            None => return false,
        }
    }
}

/// AWS event-stream frames (Bedrock ConverseStream and InvokeModel streams): each whole frame's JSON payload, and
/// the model event an InvokeModel chunk carries base64-encoded in `bytes`. A frame cut off by the window is
/// skipped; the holdback carries it into the next.
fn event_stream(b: &[u8], from: usize, out: &mut Vec<Value>) -> bool {
    let mut unread = false;
    let mut i = 0usize;
    while let Some(s) = first_frame(b, i) {
        // `first_frame` checked the prelude: total >= 16, headers <= total - 16, and the frame fits in `b`.
        let total = u32::from_be_bytes([b[s], b[s + 1], b[s + 2], b[s + 3]]) as usize;
        let headers = u32::from_be_bytes([b[s + 4], b[s + 5], b[s + 6], b[s + 7]]) as usize;
        if s + total <= from {
            i = s + total;
            continue;
        }
        let n = out.len();
        unread |= payload(&b[s + 12 + headers..s + total - 4], out);
        let chunk = out
            .get(n)
            .and_then(|v| v.get("bytes"))
            .and_then(Value::as_str)
            .and_then(|t| base64::engine::general_purpose::STANDARD.decode(t).ok());
        if let Some(d) = chunk {
            unread |= payload(&d, out);
        }
        i = s + total;
    }
    unread
}

/// A single document, or JSON values one after another (JSON Lines), possibly among lines that are not JSON.
fn document(cx: &CallCx<'_>, out: &mut Vec<Value>) -> bool {
    let ct = cx.content_type.trim().to_ascii_lowercase();
    // A `text/*` body that fails to parse is text, whatever it starts with.
    let strict = !ct.starts_with("text/");
    // No content type, or a generic one, may still carry a JSON document: a cut one fails closed whatever the
    // header says. Only a `text/*` type without "json" in it is taken as text.
    let json_type = ct.contains("json") || strict;
    if cx.parsed.degraded {
        // The window continues a JSON document from an earlier window: its structure, and the tool names in it,
        // can't be followed.
        return json_type;
    }
    // The window alone: a document has no resynced context. A leading UTF-8 byte order mark is dropped, as a
    // server that decodes the body as text drops it (RFC 8259 section 8.1).
    let b = cx.window();
    let b = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
    let mut it = serde_json::Deserializer::from_slice(b).into_iter::<Value>();
    loop {
        match it.next() {
            None => return false,
            Some(Ok(v)) => out.push(v),
            Some(Err(e)) => {
                let rest = &b[it.byte_offset()..];
                return match json_fail(&e, rest, false, strict) {
                    JsonFail::Unread => true,
                    // An output document longer than this window: the rest of it, and any tool call there, comes
                    // in later windows that can't be followed structurally.
                    JsonFail::Cut => cx.direction == Direction::Output && !cx.is_final && json_type,
                    // Not JSON from here on: read any JSON lines that follow.
                    JsonFail::NotJson => lines(rest, strict, out),
                };
            }
        }
    }
}

/// JSON values one per line, among lines that are not JSON (a `data:` prefix is dropped).
fn lines(b: &[u8], strict: bool, out: &mut Vec<Value>) -> bool {
    let mut unread = false;
    for line in b.split(|c| *c == b'\n') {
        let mut l = line.trim_ascii();
        if let Some(rest) = l.strip_prefix(b"data:") {
            l = rest.trim_ascii();
        }
        if l.is_empty() || l == b"[DONE]" {
            continue;
        }
        match serde_json::from_slice::<Value>(l) {
            Ok(v) => out.push(v),
            Err(e) => unread |= json_fail(&e, l, true, strict) == JsonFail::Unread,
        }
    }
    unread
}

fn name_of(v: &Value) -> Option<&str> {
    v.get("name").and_then(Value::as_str)
}

/// Collect tool names from an LLM response, joining streamed OpenAI `delta.tool_calls` / `delta.function_call`
/// name chunks across events into `joined` so split names (`"del"` + `"ete_db"`) cannot bypass ACL policies.
fn collect_llm<'a>(
    v: &'a Value,
    out: &mut Vec<&'a str>,
    joined: &mut BTreeMap<(u32, u32), String>,
) {
    match v {
        Value::Array(a) => {
            for e in a {
                collect_llm(e, out, joined);
            }
        }
        Value::Object(m) => {
            // Streamed OpenAI Chat choices[].delta.{tool_calls, function_call}: join name fragments by
            // `(choice_index, tool_call_index)` across events.
            if let Some(Value::Array(choices)) = m.get("choices") {
                for (pos, choice) in choices.iter().enumerate() {
                    let Some(cobj) = choice.as_object() else {
                        continue;
                    };
                    let ci = cobj
                        .get("index")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(pos as u32);
                    if let Some(delta) = cobj.get("delta").and_then(Value::as_object) {
                        if let Some(Value::Array(calls)) = delta.get("tool_calls") {
                            for (tpos, call) in calls.iter().enumerate() {
                                let Some(call_obj) = call.as_object() else {
                                    continue;
                                };
                                let ti = call_obj
                                    .get("index")
                                    .and_then(Value::as_u64)
                                    .and_then(|n| u32::try_from(n).ok())
                                    .unwrap_or(tpos as u32);
                                if let Some(n) = call_obj.get("function").and_then(name_of) {
                                    joined.entry((ci, ti)).or_default().push_str(n);
                                }
                                if let Some(n) = call_obj.get("custom").and_then(name_of) {
                                    joined.entry((ci, ti)).or_default().push_str(n);
                                }
                            }
                        }
                        if let Some(n) = delta.get("function_call").and_then(name_of) {
                            joined.entry((ci, u32::MAX)).or_default().push_str(n);
                        }
                    }
                }
            }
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
            // `custom`: an OpenAI chat custom tool call (`{"type": "custom", "custom": {"name", "input"}}`).
            for key in ["function_call", "functionCall", "toolUse", "custom"] {
                if let Some(n) = m.get(key).and_then(name_of) {
                    out.push(n);
                }
            }
            // Cohere v1 `tool_calls: [{"name": "...", "parameters": {...}}]` (no nested `function`/`custom`).
            if let Some(Value::Array(calls)) = m.get("tool_calls") {
                for c in calls {
                    if let Some(co) = c.as_object() {
                        if !co.contains_key("function") && !co.contains_key("custom") {
                            if let Some(n) = name_of(c) {
                                out.push(n);
                            }
                        }
                    }
                }
            }
            for (k, child) in m {
                if k == "delta"
                    && child.as_object().is_some_and(|d| {
                        d.contains_key("tool_calls") || d.contains_key("function_call")
                    })
                {
                    continue;
                }
                if !SKIP_KEYS.contains(&k.as_str()) {
                    collect_llm(child, out, joined);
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
        Value::Object(_) if v.get("method").and_then(Value::as_str) == Some("tools/call") => {
            if let Some(n) = v.get("params").and_then(name_of) {
                out.push(n);
            }
        }
        _ => {}
    }
}

impl ModuleInstance for ToolAcl {
    fn requires_structured(&self, _dir: Direction) -> bool {
        !matches!(self.policy, Policy::None)
    }

    fn check_call(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) {
        if matches!(self.policy, Policy::None) {
            return;
        }
        let (vals, unread) = values(cx);
        let mut names: Vec<&str> = Vec::new();
        let mut joined: BTreeMap<(u32, u32), String> = BTreeMap::new();
        for v in &vals {
            match cx.direction {
                Direction::Output => collect_llm(v, &mut names, &mut joined),
                Direction::Send => collect_mcp(v, &mut names),
            }
        }
        // JSON this module could not read could not be screened: fail closed.
        if unread
            || names.iter().any(|n| !self.policy.permits(n))
            || joined
                .values()
                .any(|n| !n.is_empty() && !self.policy.permits(n))
        {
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
}
