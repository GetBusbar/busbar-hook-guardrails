// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.params-limit`: caps request parameters and refuses denied ones (send only, whole-call).
//!
//! Params: `{"max": {"max_tokens": 4096, "temperature": 1.0}, "deny": ["logit_bias", "tools"]}`.
//!
//! A parameter name is looked up at the top level of the body and inside the known nested containers
//! `generationConfig` (Gemini) and `inferenceConfig` (Bedrock), both under its own name and its camelCase
//! form, plus these aliases: `max_tokens`, `max_completion_tokens` and `max_output_tokens` also match
//! `maxOutputTokens` and `maxTokens`; `n` also matches `candidateCount`.
//!
//! A `deny` entry is a finding when the parameter is present with a non-null value. A body that is not JSON is
//! not checked, except that a JSON Lines body is checked line by line (a line may hold the request under
//! `body`).

use serde_json::Value;

use super::{CallCx, ModFinding, ModuleInstance, OpenCx};

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_params_limit";

const MAX_ENTRIES: usize = 256;
const MAX_LINES: usize = 100_000;
const CONTAINERS: [&str; 2] = ["generationConfig", "inferenceConfig"];

struct ParamsLimit {
    max: Vec<(String, f64)>,
    deny: Vec<String>,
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
            keys.push("maxOutputTokens".to_owned());
            keys.push("maxTokens".to_owned());
        }
        "n" => keys.push("candidateCount".to_owned()),
        _ => {}
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Every non-null value of a parameter in one request object.
fn values<'a>(obj: &'a serde_json::Map<String, Value>, name: &str) -> Vec<&'a Value> {
    let mut out = Vec::new();
    if let Some(v) = obj.get(name) {
        if !v.is_null() {
            out.push(v);
        }
    }
    for c in CONTAINERS {
        if let Some(Value::Object(inner)) = obj.get(c) {
            for k in nested_keys(name) {
                if let Some(v) = inner.get(&k) {
                    if !v.is_null() {
                        out.push(v);
                    }
                }
            }
        }
    }
    out
}

fn name_list(g: &str, v: &Value) -> Result<Vec<String>, String> {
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
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or_else(|| {
                format!("{g}: params.deny[{i}] must be a non-empty string (at most 128 bytes)")
            })?;
        out.push(s.to_owned());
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
                    if k.is_empty() || k.len() > 128 {
                        return Err(format!("{g}: params.max has an invalid name `{k}`"));
                    }
                    let n = v
                        .as_f64()
                        .filter(|n| n.is_finite())
                        .ok_or_else(|| format!("{g}: params.max.{k} must be a number"))?;
                    max.push((k.clone(), n));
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
        let mut over = false;
        for (name, limit) in &self.max {
            if over {
                break;
            }
            over = values(obj, name)
                .iter()
                .any(|v| v.as_f64().is_some_and(|n| n > *limit));
        }
        let denied = self.deny.iter().any(|name| !values(obj, name).is_empty());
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
            Err(_) => {
                let (mut over, mut denied) = (false, false);
                for line in cx.bytes.split(|&b| b == b'\n').take(MAX_LINES) {
                    if line.iter().all(|b| b.is_ascii_whitespace()) {
                        continue;
                    }
                    if let Ok(v) = serde_json::from_slice::<Value>(line) {
                        let (o, d) = self.check_value(&v);
                        over |= o;
                        denied |= d;
                    }
                }
                (over, denied)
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
        assert!(run(p.clone(), r#"{"max_tokens": "999"}"#).is_empty());
        assert!(run(p, r#"{"max_tokens": null}"#).is_empty());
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
    fn camel_conversion() {
        assert_eq!(camel("max_output_tokens"), "maxOutputTokens");
        assert_eq!(camel("top_p"), "topP");
        assert_eq!(camel("n"), "n");
    }
}
