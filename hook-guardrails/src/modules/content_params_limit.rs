// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.params-limit`: caps request parameters and refuses denied ones (send only, whole-call).
//!
//! Params: `{"max": {"max_tokens": 4096, "temperature": 1.0}, "deny": ["logit_bias", "tools"]}`.
//!
//! A parameter name is looked up under that name at the top level of the body. Inside the known nested
//! containers `generationConfig` / `generation_config` (Gemini) and `inferenceConfig` / `inference_config`
//! (Bedrock) it is looked up under its own name and its camelCase form, plus these aliases (in either case):
//! `max_tokens`, `max_completion_tokens` and `max_output_tokens` also match `maxOutputTokens` and `maxTokens`;
//! `n` also matches `candidateCount`. A `max` value may be a number or a string holding one (protobuf JSON, as
//! Gemini reads it, accepts both).
//!
//! A `deny` entry is a finding when the parameter is present with a non-null value. A body that is not JSON is
//! not checked, except that a JSON Lines body is checked line by line (a line may hold the request under
//! `body`). A body this module can't screen (JSON nested deeper than the parser's limit, JSON the parser refuses
//! that other parsers accept, or a JSON Lines body with more than `MAX_LINES` requests) is reported under every
//! configured variant (fail closed).

use serde_json::Value;

use super::{CallCx, ModFinding, ModuleInstance, OpenCx};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_params_limit";

const MAX_ENTRIES: usize = 256;
/// Longest parameter name accepted in `max` and `deny`.
const MAX_NAME_LEN: usize = 128;
/// Most non-blank lines of a JSON Lines body that are checked.
const MAX_LINES: usize = 100_000;
const CONTAINERS: [&str; 4] = [
    "generationConfig",
    "generation_config",
    "inferenceConfig",
    "inference_config",
];

/// A configured parameter and the keys it goes by inside a nested container.
struct Param {
    name: String,
    nested: Vec<String>,
}

impl Param {
    fn new(name: &str) -> Param {
        Param {
            name: name.to_owned(),
            nested: nested_keys(name),
        }
    }
}

struct ParamsLimit {
    max: Vec<(Param, f64)>,
    deny: Vec<Param>,
}

/// `max_output_tokens` to `maxOutputTokens`.
fn camel(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut up = false;
    for c in name.chars() {
        if c == '_' {
            up = true;
        } else if up {
            out.extend(c.to_uppercase());
            up = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// The keys to look for inside a nested container.
fn nested_keys(name: &str) -> Vec<String> {
    let mut keys = vec![name.to_owned(), camel(name)];
    match name {
        "max_tokens" | "max_completion_tokens" | "max_output_tokens" => {
            for k in [
                "maxOutputTokens",
                "maxTokens",
                "max_output_tokens",
                "max_tokens",
            ] {
                keys.push(k.to_owned());
            }
        }
        "n" => {
            keys.push("candidateCount".to_owned());
            keys.push("candidate_count".to_owned());
        }
        _ => {}
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Does any non-null value of a parameter in one request object satisfy `f`?
fn any_value(obj: &serde_json::Map<String, Value>, p: &Param, f: impl Fn(&Value) -> bool) -> bool {
    if obj.get(&p.name).is_some_and(|v| !v.is_null() && f(v)) {
        return true;
    }
    CONTAINERS.iter().any(|c| match obj.get(*c) {
        Some(Value::Object(inner)) => p
            .nested
            .iter()
            .any(|k| inner.get(k).is_some_and(|v| !v.is_null() && f(v))),
        _ => false,
    })
}

/// A `max` parameter's value as a number: a JSON number, or a string holding one (protobuf JSON accepts a string
/// for a numeric field).
fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// serde_json errors on JSON that the grammar allows (RFC 8259 leaves number range and lone surrogates to the
/// implementation) or that common lenient parsers accept (`NaN`, `Infinity`, `-Infinity`, raw control
/// characters, invalid UTF-8, a trailing comma): a provider may still read the request.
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

/// serde_json refused a document that is JSON this module could not read: valid JSON nested deeper than its
/// recursion limit, or a document that starts like JSON and fails only on what other parsers accept. serde_json
/// stops at the recursion limit before reading the rest, so the document must also be one balanced array or
/// object: text that merely starts with many `[` or `{` is not JSON.
fn unreadable(e: &serde_json::Error, doc: &[u8]) -> bool {
    let msg = e.to_string();
    if msg.starts_with("recursion limit exceeded") {
        return balanced(doc);
    }
    !e.is_eof()
        && matches!(doc.trim_ascii_start().first(), Some(b'{' | b'['))
        && LENIENT.iter().any(|p| msg.starts_with(p))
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

fn name_list(g: &str, v: &Value) -> Result<Vec<Param>, String> {
    let arr = v
        .as_array()
        .ok_or_else(|| format!("{g}: params.deny must be an array of strings"))?;
    if arr.len() > MAX_ENTRIES {
        return Err(format!(
            "{g}: params.deny has {} entries, at most {MAX_ENTRIES}",
            arr.len()
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, e) in arr.iter().enumerate() {
        let s = e
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= MAX_NAME_LEN)
            .ok_or_else(|| {
                format!("{g}: params.deny[{i}] must be a non-empty string (at most {MAX_NAME_LEN} bytes)")
            })?;
        out.push(Param::new(s));
    }
    Ok(out)
}

/// Open the module from `params`: `{"max": {name: number}, "deny": [name]}` (both optional).
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    let mut max = Vec::new();
    let mut deny = Vec::new();
    match cx.params {
        Value::Null => {}
        Value::Object(map) => {
            for k in map.keys() {
                if k != "max" && k != "deny" {
                    return Err(format!(
                        "{g}: unknown params key `{k}` (expected `max` and `deny`)"
                    ));
                }
            }
            if let Some(m) = map.get("max") {
                let m = m
                    .as_object()
                    .ok_or_else(|| format!("{g}: params.max must be an object of numbers"))?;
                if m.len() > MAX_ENTRIES {
                    return Err(format!(
                        "{g}: params.max has {} entries, at most {MAX_ENTRIES}",
                        m.len()
                    ));
                }
                for (k, v) in m {
                    if k.is_empty() || k.len() > MAX_NAME_LEN {
                        return Err(format!("{g}: params.max has an invalid name `{k}`"));
                    }
                    let n = v
                        .as_f64()
                        .filter(|n| n.is_finite())
                        .ok_or_else(|| format!("{g}: params.max.{k} must be a number"))?;
                    max.push((Param::new(k), n));
                }
            }
            if let Some(d) = map.get("deny") {
                deny = name_list(g, d)?;
            }
        }
        _ => return Err(format!("{g}: params must be an object")),
    }
    Ok(Box::new(ParamsLimit { max, deny }))
}

impl ParamsLimit {
    /// Check one request object; returns (over_max, denied).
    fn check_obj(&self, obj: &serde_json::Map<String, Value>) -> (bool, bool) {
        let over = self
            .max
            .iter()
            .any(|(p, limit)| any_value(obj, p, |v| number(v).is_some_and(|n| n > *limit)));
        let denied = self.deny.iter().any(|p| any_value(obj, p, |_| true));
        (over, denied)
    }

    fn check_value(&self, v: &Value) -> (bool, bool) {
        let Some(obj) = v.as_object() else {
            return (false, false);
        };
        let (mut over, mut denied) = self.check_obj(obj);
        if let Some(Value::Object(body)) = obj.get("body") {
            let (o, d) = self.check_obj(body);
            over |= o;
            denied |= d;
        }
        (over, denied)
    }
}

impl ModuleInstance for ParamsLimit {
    fn check_call(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) {
        if self.max.is_empty() && self.deny.is_empty() {
            return;
        }
        let (over, denied) = match serde_json::from_slice::<Value>(cx.bytes) {
            Ok(v) => self.check_value(&v),
            Err(e) => {
                // Content that could not be screened: JSON this module could not read (nested too deeply, or
                // refused by serde_json although other parsers accept it), or JSON Lines past the line cap.
                let mut unscreened = unreadable(&e, cx.bytes);
                let (mut over, mut denied) = (false, false);
                // Only lines that are JSON count toward the cap: a long non-JSON body is not JSON Lines.
                let mut lines = 0usize;
                for line in cx.bytes.split(|&b| b == b'\n') {
                    if line.iter().all(|b| b.is_ascii_whitespace()) {
                        continue;
                    }
                    match serde_json::from_slice::<Value>(line) {
                        Ok(v) => {
                            if lines == MAX_LINES {
                                unscreened = true;
                                break;
                            }
                            lines += 1;
                            let (o, d) = self.check_value(&v);
                            over |= o;
                            denied |= d;
                        }
                        Err(e) => unscreened |= unreadable(&e, line),
                    }
                }
                if unscreened {
                    // Fail closed: report every configured variant.
                    (!self.max.is_empty(), !self.deny.is_empty())
                } else {
                    (over, denied)
                }
            }
        };
        for (hit, id) in [(over, "over-max"), (denied, "denied-param")] {
            if hit {
                out.push(ModFinding {
                    variant: id.to_owned(),
                    start: 0,
                    end: 0,
                    confidence: 1.0,
                    decoded: false,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::Parsed;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::Direction;
    use serde_json::json;

    fn run(params: Value, body: &str) -> Vec<String> {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let cx = OpenCx {
            guardrail: "content.params-limit",
            params: &params,
            scope: &scope,
        };
        let m = open(&cx).expect("opens");
        let parsed = Parsed::default();
        let ccx = CallCx {
            bytes: body.as_bytes(),
            direction: Direction::Send,
            path: "/v1/chat/completions",
            content_type: "application/json",
            parsed: &parsed,
            is_final: true,
        };
        let mut out = Vec::new();
        m.check_call(&ccx, &mut out);
        out.into_iter().map(|f| f.variant).collect()
    }

    fn open_err(params: Value) -> String {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let cx = OpenCx {
            guardrail: "content.params-limit",
            params: &params,
            scope: &scope,
        };
        match open(&cx) {
            Ok(_) => String::new(),
            Err(e) => e,
        }
    }

    #[test]
    fn top_level_over_max() {
        let p = json!({"max": {"max_tokens": 100}});
        assert_eq!(run(p.clone(), r#"{"max_tokens": 101}"#), ["over-max"]);
        assert!(run(p.clone(), r#"{"max_tokens": 100}"#).is_empty());
        assert!(run(p, r#"{"model": "x"}"#).is_empty());
    }

    #[test]
    fn float_limits() {
        let p = json!({"max": {"temperature": 1.0, "top_p": 0.9}});
        assert_eq!(run(p.clone(), r#"{"temperature": 1.5}"#), ["over-max"]);
        assert_eq!(run(p.clone(), r#"{"top_p": 0.95}"#), ["over-max"]);
        assert!(run(p, r#"{"temperature": 0.7, "top_p": 0.9}"#).is_empty());
    }

    #[test]
    fn gemini_nested() {
        let p = json!({"max": {"max_output_tokens": 1000, "n": 1}});
        assert_eq!(
            run(
                p.clone(),
                r#"{"generationConfig": {"maxOutputTokens": 5000}}"#
            ),
            ["over-max"]
        );
        assert_eq!(
            run(p.clone(), r#"{"generationConfig": {"candidateCount": 4}}"#),
            ["over-max"]
        );
        assert!(run(
            p,
            r#"{"generationConfig": {"maxOutputTokens": 10, "candidateCount": 1}}"#
        )
        .is_empty());
    }

    #[test]
    fn bedrock_nested() {
        let p = json!({"max": {"max_tokens": 512}});
        assert_eq!(
            run(p.clone(), r#"{"inferenceConfig": {"maxTokens": 4096}}"#),
            ["over-max"]
        );
        assert!(run(p, r#"{"inferenceConfig": {"maxTokens": 100}}"#).is_empty());
    }

    #[test]
    fn deny_present_and_null() {
        let p = json!({"deny": ["logit_bias", "tools"]});
        assert_eq!(
            run(p.clone(), r#"{"logit_bias": {"50256": -100}}"#),
            ["denied-param"]
        );
        assert_eq!(run(p.clone(), r#"{"tools": []}"#), ["denied-param"]);
        assert!(run(p.clone(), r#"{"tools": null}"#).is_empty());
        assert!(run(p, r#"{"messages": []}"#).is_empty());
    }

    #[test]
    fn deny_camel_case_nested() {
        let p = json!({"deny": ["top_k"]});
        assert_eq!(
            run(p, r#"{"generationConfig": {"topK": 40}}"#),
            ["denied-param"]
        );
    }

    #[test]
    fn both_variants_once() {
        let p = json!({"max": {"max_tokens": 10}, "deny": ["logit_bias"]});
        let got = run(p, r#"{"max_tokens": 50, "logit_bias": {"1": 1}}"#);
        assert_eq!(got, ["over-max", "denied-param"]);
    }

    #[test]
    fn non_numeric_value_is_not_over_max() {
        let p = json!({"max": {"max_tokens": 10}});
        assert!(run(p.clone(), r#"{"max_tokens": "big"}"#).is_empty());
        assert!(run(p.clone(), r#"{"max_tokens": "5"}"#).is_empty());
        assert!(run(p, r#"{"max_tokens": null}"#).is_empty());
    }

    #[test]
    fn numeric_string_is_compared() {
        // protobuf JSON (Gemini) reads a string as a number for a numeric field.
        let p = json!({"max": {"maxOutputTokens": 4096}});
        assert_eq!(
            run(
                p.clone(),
                r#"{"generationConfig": {"maxOutputTokens": "999999"}}"#
            ),
            ["over-max"]
        );
        let p = json!({"max": {"max_tokens": 10}});
        assert_eq!(run(p, r#"{"max_tokens": " 999 "}"#), ["over-max"]);
    }

    #[test]
    fn snake_case_aliases_in_containers() {
        let p = json!({"max": {"max_tokens": 4096, "n": 1}});
        assert_eq!(
            run(
                p.clone(),
                r#"{"generation_config": {"max_output_tokens": 65536}}"#
            ),
            ["over-max"]
        );
        assert_eq!(
            run(
                p.clone(),
                r#"{"generation_config": {"candidate_count": 4}}"#
            ),
            ["over-max"]
        );
        assert!(run(p, r#"{"generation_config": {"max_output_tokens": 100}}"#).is_empty());
    }

    #[test]
    fn json_the_parser_refuses_fails_closed() {
        let p = json!({"max": {"max_tokens": 4096}, "deny": ["logit_bias"]});
        for body in [
            r#"{"model":"m","max_tokens":200000,"messages":[{"role":"user","content":"hi \ud800"}]}"#,
            r#"{"model":"m","max_tokens":1e999,"logit_bias":{"50256":-100}}"#,
            r#"{"max_tokens":1000000,"temperature":NaN}"#,
            r#"{"max_tokens":1000000,"temperature":-Infinity}"#,
        ] {
            assert_eq!(run(p.clone(), body), ["over-max", "denied-param"], "{body}");
        }
        // The same in one line of a JSON Lines body.
        let jsonl =
            "{\"body\":{\"max_tokens\":1}}\n{\"body\":{\"max_tokens\":9,\"temperature\":NaN}}\n";
        assert_eq!(run(p.clone(), jsonl), ["over-max", "denied-param"]);
        // Text that no parser reads as JSON is still not checked.
        assert!(run(p.clone(), "{{{{").is_empty());
        assert!(run(p, "see below\nnot json").is_empty());
    }

    #[test]
    fn non_json_and_non_object_are_ignored() {
        let p = json!({"max": {"max_tokens": 10}, "deny": ["tools"]});
        assert!(run(p.clone(), "not json").is_empty());
        assert!(run(p, "[1, 2, 3]").is_empty());
    }

    #[test]
    fn jsonl_lines_are_checked() {
        let p = json!({"max": {"max_tokens": 10}});
        let body = "{\"custom_id\":\"a\",\"body\":{\"max_tokens\":5}}\n\n{\"custom_id\":\"b\",\"body\":{\"max_tokens\":50}}\n";
        assert_eq!(run(p.clone(), body), ["over-max"]);
        let ok = "{\"body\":{\"max_tokens\":5}}\n{\"max_tokens\":6}\n";
        assert!(run(p, ok).is_empty());
    }

    #[test]
    fn no_params_is_a_no_op() {
        assert!(run(Value::Null, r#"{"max_tokens": 99999, "tools": []}"#).is_empty());
        assert!(run(json!({}), r#"{"max_tokens": 99999}"#).is_empty());
    }

    #[test]
    fn bad_params_are_refused() {
        assert!(open_err(json!({"max": {"max_tokens": "big"}})).contains("must be a number"));
        assert!(open_err(json!({"max": [1]})).contains("params.max"));
        assert!(open_err(json!({"deny": "tools"})).contains("params.deny"));
        assert!(open_err(json!({"deny": [""]})).contains("params.deny[0]"));
        assert!(open_err(json!({"limits": {}})).contains("unknown params key"));
        assert!(open_err(json!(5)).contains("params must be an object"));
    }

    #[test]
    fn snake_case_containers() {
        let p = json!({"max": {"max_output_tokens": 1024}, "deny": ["top_k"]});
        assert_eq!(
            run(
                p.clone(),
                r#"{"generation_config": {"max_output_tokens": 1000000}}"#
            ),
            ["over-max"]
        );
        assert_eq!(
            run(p.clone(), r#"{"generation_config": {"top_k": 40}}"#),
            ["denied-param"]
        );
        assert_eq!(
            run(p.clone(), r#"{"inference_config": {"maxTokens": 4096}}"#),
            ["over-max"]
        );
        assert!(run(p, r#"{"generation_config": {"max_output_tokens": 10}}"#).is_empty());
    }

    #[test]
    fn too_deep_body_fails_closed() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        let body = format!(r#"{{"max_tokens": 9999999, "messages": {deep}}}"#);
        let p = json!({"max": {"max_tokens": 4096}, "deny": ["logit_bias"]});
        assert_eq!(run(p, &body), ["over-max", "denied-param"]);
        let p = json!({"max": {"max_tokens": 4096}});
        assert_eq!(run(p.clone(), &body), ["over-max"]);
        // The same in one line of a JSON Lines body.
        let jsonl = format!("{{\"body\":{{\"max_tokens\":1}}}}\n{body}\n");
        assert_eq!(run(p.clone(), &jsonl), ["over-max"]);
        // Shallow nesting is read normally.
        assert!(run(p, r#"{"max_tokens": 1, "messages": [[[[]]]]}"#).is_empty());
    }

    #[test]
    fn jsonl_past_the_line_cap_fails_closed() {
        let p = json!({"deny": ["logit_bias"]});
        // Blank lines do not use up the cap.
        let mut body = "{\"model\":\"m\"}\n".to_owned();
        body.push_str(&"\n".repeat(MAX_LINES + 10));
        body.push_str("{\"logit_bias\":{\"1\":1}}\n");
        assert_eq!(run(p.clone(), &body), ["denied-param"]);
        // More requests than the cap: the rest can't be screened.
        let mut body = "{\"model\":\"m\"}\n".repeat(MAX_LINES);
        assert!(run(p.clone(), &body).is_empty());
        body.push_str("{\"model\":\"m\"}\n");
        assert_eq!(run(p, &body), ["denied-param"]);
    }

    #[test]
    fn long_non_json_body_is_not_failed_closed() {
        let p = json!({"max": {"max_tokens": 4096}, "deny": ["logit_bias"]});
        let body = "a,b,c\n".repeat(MAX_LINES + 50_000);
        assert!(run(p.clone(), &body).is_empty());
        // Non-JSON lines mixed into a JSON Lines body do not use up the cap.
        let mut body = "{\"model\":\"m\"}\n".repeat(MAX_LINES);
        body.push_str("trailer line\n");
        assert!(run(p, &body).is_empty());
    }

    #[test]
    fn many_open_brackets_in_non_json_are_not_too_deep() {
        let p = json!({"max": {"max_tokens": 4096}, "deny": ["logit_bias"]});
        let body = format!("some text\n{}\n", "[".repeat(130));
        assert!(run(p.clone(), &body).is_empty());
        assert!(run(p.clone(), &"{".repeat(300)).is_empty());
        // Balanced but too deep is still unscreenable valid JSON.
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert_eq!(run(p, &deep), ["over-max", "denied-param"]);
        assert!(balanced(br#"{"a":"]}{[","b":[[{}]]}"#));
        assert!(!balanced(b"[[]"));
        assert!(!balanced(b"[]]"));
        assert!(!balanced(b"[} "));
        assert!(!balanced(b"[] x"));
    }

    #[test]
    fn camel_conversion() {
        assert_eq!(camel("max_output_tokens"), "maxOutputTokens");
        assert_eq!(camel("top_p"), "topP");
        assert_eq!(camel("n"), "n");
    }
}
