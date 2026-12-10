// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.json-schema`: the assistant's reply must be JSON that validates against the operator's schema for
//! the request path. Params: `{"schemas": {"<path>": <schema>}, "default": <schema>?}`.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{
    parse_bounded, ModFinding, ModuleInstance, ModuleOutcome, OpenCx, ScanCx, Sha256Fn,
    MAX_JSON_NODES,
};
use crate::schema::Schema;
use crate::types::SpanKind;

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_json_schema";

const VARIANT: &str = "schema-mismatch";

struct Instance {
    schemas: BTreeMap<String, Schema>,
    default: Option<Schema>,
}

/// Open the module: compile every operator schema, refusing remote references.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let mut inst = Instance {
        schemas: BTreeMap::new(),
        default: None,
    };
    match cx.params {
        Value::Null => {}
        Value::Object(map) => {
            for (k, v) in map {
                match k.as_str() {
                    "schemas" => {
                        let Value::Object(schemas) = v else {
                            return Err(format!(
                                "{}: params.schemas must be an object",
                                cx.guardrail
                            ));
                        };
                        for (path, schema) in schemas {
                            let validator = compile(cx.guardrail, path, schema)?;
                            inst.schemas.insert(path.clone(), validator);
                        }
                    }
                    "default" => {
                        inst.default = Some(compile(cx.guardrail, "default", v)?);
                    }
                    other => {
                        return Err(format!("{}: unknown param `{other}`", cx.guardrail));
                    }
                }
            }
        }
        _ => return Err(format!("{}: params must be an object", cx.guardrail)),
    }
    Ok(Box::new(inst))
}

fn compile(guardrail: &str, name: &str, schema: &Value) -> Result<Schema, String> {
    if !schema.is_object() && !schema.is_boolean() {
        return Err(format!(
            "{guardrail}: schema `{name}` must be an object or boolean"
        ));
    }
    if let Err(err) = crate::schema::check_refs(schema, 0) {
        return Err(format!("{guardrail}: schema `{name}`: {err}"));
    }
    Schema::compile(schema)
        .map_err(|e| format!("{guardrail}: schema `{name}` does not compile: {e}"))
}

/// RFC 8259 §2 JSON whitespace: space, horizontal tab, line feed, carriage return.
#[inline]
fn is_json_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// Strip one surrounding ```json (or bare ```) fence, if present, trimming only RFC 8259 §2 JSON whitespace.
fn strip_fence(s: &str) -> &str {
    let t = s.trim_matches(is_json_ws);
    let Some(rest) = t.strip_prefix("```") else {
        return t;
    };
    let Some(nl) = rest.find('\n') else {
        return t;
    };
    let lang = rest[..nl].trim_matches(is_json_ws);
    if !(lang.is_empty() || lang.eq_ignore_ascii_case("json")) {
        return t;
    }
    let body = rest[nl + 1..].trim_end_matches(is_json_ws);
    match body.strip_suffix("```") {
        Some(inner) => inner.trim_matches(is_json_ws),
        None => t,
    }
}

impl ModuleInstance for Instance {
    fn requires_whole(&self, dir: crate::types::Direction) -> bool {
        dir == crate::types::Direction::Output
            && (!self.schemas.is_empty() || self.default.is_some())
    }

    fn requires_whole_for(&self, dir: crate::types::Direction, path: &str) -> bool {
        dir == crate::types::Direction::Output
            && (self.default.is_some() || self.schemas.contains_key(path))
    }

    fn requires_structured(&self, dir: crate::types::Direction) -> bool {
        self.requires_whole(dir)
    }

    fn requires_structured_for(&self, dir: crate::types::Direction, path: &str) -> bool {
        self.requires_whole_for(dir, path)
    }

    fn scans_reply(&self) -> bool {
        true
    }

    fn scan(&self, _text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        let _ = self.scan_checked(cx, out);
    }

    fn scan_with_host_checked(
        &self,
        _text: &[u8],
        cx: &ScanCx<'_>,
        _sha256: Option<Sha256Fn<'_>>,
        _from_structured_tool: bool,
        out: &mut Vec<ModFinding>,
    ) -> ModuleOutcome {
        self.scan_checked(cx, out)
    }
}

impl Instance {
    fn scan_checked(&self, cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) -> ModuleOutcome {
        if cx.kind != SpanKind::Assistant || cx.history || cx.meta {
            return ModuleOutcome::Complete;
        }
        let Some(validator) = self.schemas.get(cx.path).or(self.default.as_ref()) else {
            return ModuleOutcome::Complete;
        };
        // The reply as the client parses it: normalisation (NFKC, invisible characters dropped) can turn
        // invalid JSON into valid JSON (fullwidth quotes become ASCII quotes), so it is not what is validated.
        check(validator, cx.decoded, out)
    }
}

fn check(validator: &Schema, text: &[u8], out: &mut Vec<ModFinding>) -> ModuleOutcome {
    let mut nodes = MAX_JSON_NODES;
    let valid = match std::str::from_utf8(text) {
        Ok(s) => match parse_bounded(strip_fence(s).as_bytes(), &mut nodes, false) {
            Ok(v) => match validator.validate(&v) {
                Ok(ok) => ok,
                Err(_) => return ModuleOutcome::BudgetExhausted,
            },
            Err((_, true)) => return ModuleOutcome::BudgetExhausted,
            Err((_, false)) => false,
        },
        Err(_) => false,
    };
    if !valid {
        out.push(ModFinding {
            variant: VARIANT.to_owned(),
            start: 0,
            end: text.len(),
            confidence: 0.95,
            decoded: true,
        });
    }
    ModuleOutcome::Complete
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fence_stripping() {
        assert_eq!(strip_fence("```json\n{\"a\":1}\n```"), "{\"a\":1}");
        assert_eq!(strip_fence("```\n[1]\n```"), "[1]");
        assert_eq!(strip_fence("```rust\nfn\n```"), "```rust\nfn\n```");
        assert_eq!(strip_fence("  {}  "), "{}");
    }

    #[test]
    fn remote_refs_detected() {
        let v: Value = serde_json::json!({"properties": {"a": {"$ref": "https://x/y.json"}}});
        assert!(crate::schema::check_refs(&v, 0).is_err());
        let v: Value = serde_json::json!({"$defs": {"a": {"type": "string"}}, "$ref": "#/$defs/a"});
        assert!(crate::schema::check_refs(&v, 0).is_ok());
    }

    #[test]
    fn whitespace_only_reply_emits_schema_mismatch() {
        let schema = serde_json::json!({"type": "object"});
        let validator = compile("content.json-schema", "default", &schema).expect("compile");
        let cases: &[&[u8]] = &[b" ", b"  \n\t\r  ", b"```json\n   \n```"];
        for ws in cases {
            let mut out = Vec::new();
            check(&validator, ws, &mut out);
            assert_eq!(out.len(), 1, "expected schema-mismatch for {ws:?}");
            assert_eq!(out[0].variant, VARIANT);
            assert_eq!(
                (out[0].start, out[0].end, out[0].decoded),
                (0, ws.len(), true)
            );
        }
    }

    #[test]
    fn unicode_whitespace_outside_json_ws_emits_schema_mismatch() {
        let schema = serde_json::json!({"type": "object"});
        let validator = compile("content.json-schema", "default", &schema).expect("compile");
        let malformed: &[&str] = &[
            "\u{00A0}{\"a\":1}",
            "{\"a\":1}\u{00A0}",
            "\u{2003}{\"a\":1}",
            "\u{000B}{\"a\":1}",
            "\u{000C}{\"a\":1}",
            "```json\n\u{00A0}{\"a\":1}\n```",
            "\u{00A0}```json\n{\"a\":1}\n```",
        ];
        for bad in malformed {
            let mut out = Vec::new();
            check(&validator, bad.as_bytes(), &mut out);
            assert_eq!(out.len(), 1, "expected schema-mismatch for {bad:?}");
            assert_eq!(out[0].variant, VARIANT);
        }

        let valid: &[&str] = &[
            " \t\r\n{\"a\":1}\r\n\t ",
            " \t```json\r\n {\"a\":1} \r\n```\t ",
            "```\n{\"a\":1}\n```",
        ];
        for good in valid {
            let mut out = Vec::new();
            check(&validator, good.as_bytes(), &mut out);
            assert!(out.is_empty(), "expected valid JSON for {good:?}");
        }
    }

    #[test]
    fn requires_whole_is_true_for_output_when_configured() {
        let scope =
            crate::settings::Scope::resolve(&crate::settings::ScopeSettings::default(), None);
        let configured = open(&OpenCx {
            guardrail: "content.json-schema",
            params: &serde_json::json!({"default": {"type": "object"}}),
            scope: &scope,
        })
        .expect("open");
        assert!(configured.requires_whole(crate::types::Direction::Output));
        assert!(
            configured.requires_whole_for(crate::types::Direction::Output, "/v1/chat/completions")
        );
        assert!(!configured.requires_whole(crate::types::Direction::Send));

        let path_only = open(&OpenCx {
            guardrail: "content.json-schema",
            params: &serde_json::json!({"schemas": {"/v1/chat/completions": {"type": "object"}}}),
            scope: &scope,
        })
        .expect("open");
        assert!(
            path_only.requires_whole_for(crate::types::Direction::Output, "/v1/chat/completions")
        );
        assert!(!path_only.requires_whole_for(crate::types::Direction::Output, "/v1/messages"));

        let unconfigured = open(&OpenCx {
            guardrail: "content.json-schema",
            params: &Value::Null,
            scope: &scope,
        })
        .expect("open");
        assert!(!unconfigured.requires_whole(crate::types::Direction::Output));
    }
}
