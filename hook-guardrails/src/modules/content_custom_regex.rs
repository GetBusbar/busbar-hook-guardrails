// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.custom-regex`: operator-supplied patterns.
//!
//! Params: `{"patterns": [{"id": "…", "regex": "…", "kinds": ["user", …]?, "case_insensitive": bool?}]}`.
//! At most 64 patterns, each at most 1 KiB. A pattern is refused at open when it does not compile, can match
//! the empty string, or has no upper bound on its match length (`.*`, `.+`, `\S+`…) or a bound above
//! 4096 bytes, or names a span kind the guardrail does not run on. Every finding is reported as the variant
//! `pattern`.

use regex_automata::meta::Regex;
use regex_automata::util::syntax;

use super::{ModFinding, ModuleInstance, OpenCx, ScanCx};
use crate::types::SpanKind;

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_custom_regex";

const MAX_PATTERNS: usize = 64;
const MAX_REGEX_BYTES: usize = 1024;
const MAX_ID_BYTES: usize = 64;
const MAX_MATCH_LEN: usize = 4096;
const MAX_FINDINGS: usize = 1024;
const SIZE_LIMIT: usize = 1 << 20;

struct Pat {
    id: String,
    re: Regex,
    kinds: Option<Vec<SpanKind>>,
}

struct Custom {
    pats: Vec<Pat>,
}

/// Open the module from `params`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    if cx.params.is_null() {
        // Not configured yet: report nothing until the operator sets this guardrail's params.
        return Ok(Box::new(super::Inert));
    }
    // A misplaced option (a per-pattern key at the top level) is refused, not silently ignored.
    if let Some(obj) = cx.params.as_object() {
        if let Some(k) = obj.keys().find(|k| k.as_str() != "patterns") {
            return Err(format!("{g}: unknown param `{k}` (expected \"patterns\")"));
        }
    }
    let list = cx
        .params
        .get("patterns")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("{g}: params.patterns must be an array of pattern objects"))?;
    if list.is_empty() {
        return Err(format!("{g}: params.patterns needs at least one pattern"));
    }
    if list.len() > MAX_PATTERNS {
        return Err(format!(
            "{g}: params.patterns has {} entries, at most {MAX_PATTERNS}",
            list.len()
        ));
    }
    let mut ids: Vec<&str> = Vec::with_capacity(list.len());
    let mut pats = Vec::with_capacity(list.len());
    for (i, v) in list.iter().enumerate() {
        let obj = v
            .as_object()
            .ok_or_else(|| format!("{g}: params.patterns[{i}] must be an object"))?;
        for k in obj.keys() {
            if !matches!(k.as_str(), "id" | "regex" | "kinds" | "case_insensitive") {
                return Err(format!("{g}: params.patterns[{i}] has unknown key `{k}`"));
            }
        }
        let id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{g}: params.patterns[{i}].id must be a string"))?;
        if id.is_empty() || id.len() > MAX_ID_BYTES {
            return Err(format!(
                "{g}: params.patterns[{i}].id must be 1..={MAX_ID_BYTES} bytes"
            ));
        }
        if ids.contains(&id) {
            return Err(format!("{g}: params.patterns has duplicate id `{id}`"));
        }
        ids.push(id);
        let regex = obj
            .get("regex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{g}: pattern `{id}`: regex must be a string"))?;
        if regex.is_empty() || regex.len() > MAX_REGEX_BYTES {
            return Err(format!(
                "{g}: pattern `{id}`: regex is {} bytes, must be 1..={MAX_REGEX_BYTES}",
                regex.len()
            ));
        }
        let ci = match obj.get("case_insensitive") {
            None | Some(serde_json::Value::Null) => false,
            Some(v) => v.as_bool().ok_or_else(|| {
                format!("{g}: pattern `{id}`: case_insensitive must be a boolean")
            })?,
        };
        let kinds = match obj.get("kinds") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => {
                let ks: Vec<SpanKind> = serde_json::from_value(v.clone())
                    .map_err(|e| format!("{g}: pattern `{id}`: bad kinds: {e}"))?;
                if ks.is_empty() {
                    return Err(format!("{g}: pattern `{id}`: kinds must not be empty"));
                }
                Some(ks)
            }
        };
        let scfg = syntax::Config::new().case_insensitive(ci);
        let hir = syntax::parse_with(regex, &scfg)
            .map_err(|e| format!("{g}: pattern `{id}` does not compile: {e}"))?;
        let props = hir.properties();
        if props.minimum_len() == Some(0) {
            return Err(format!("{g}: pattern `{id}` can match the empty string"));
        }
        match props.maximum_len() {
            None => {
                return Err(format!(
                    "{g}: pattern `{id}` is unbounded (use bounded repeats such as {{1,64}})"
                ))
            }
            Some(n) if n > MAX_MATCH_LEN => {
                return Err(format!(
                    "{g}: pattern `{id}` can match {n} bytes, at most {MAX_MATCH_LEN}"
                ))
            }
            Some(_) => {}
        }
        let re = Regex::builder()
            .syntax(scfg)
            .configure(
                Regex::config()
                    .nfa_size_limit(Some(SIZE_LIMIT))
                    .hybrid_cache_capacity(SIZE_LIMIT),
            )
            .build(regex)
            .map_err(|e| format!("{g}: pattern `{id}` does not compile: {e}"))?;
        pats.push(Pat {
            id: id.to_owned(),
            re,
            kinds,
        });
    }
    Ok(Box::new(Custom { pats }))
}

fn finding(start: usize, end: usize) -> ModFinding {
    ModFinding {
        variant: "pattern".to_owned(),
        start,
        end,
        confidence: 1.0,
        decoded: false,
    }
}

impl ModuleInstance for Custom {
    /// Tool descriptions and URLs are off for this guardrail unless a rule turns them on, so a pattern limited to one
    /// of them would never run.
    fn check_kinds(&self, kinds: u16) -> Result<(), String> {
        for p in &self.pats {
            for k in p.kinds.iter().flatten() {
                if matches!(k, SpanKind::ToolDescription | SpanKind::Url) && kinds & k.bit() == 0 {
                    return Err(format!(
                        "pattern `{}`: kind `{}` is not scanned unless `action_by_kind` sets an action for it",
                        p.id,
                        if *k == SpanKind::Url { "url" } else { "tool_description" }
                    ));
                }
            }
        }
        Ok(())
    }
    fn scans_unescaped_tool_call(&self) -> bool {
        true
    }
    fn scan(&self, text: &[u8], cx: &ScanCx<'_>, out: &mut Vec<ModFinding>) {
        for p in &self.pats {
            if let Some(ks) = &p.kinds {
                if !ks.contains(&cx.kind) {
                    continue;
                }
            }
            let mut n = 0usize;
            for m in p.re.find_iter(text) {
                if m.start() >= m.end() {
                    continue;
                }
                // Too many matches to list one by one: the rest of the text from this match is one finding, so
                // a mask or block still covers every later match. Each pattern has its own cap.
                let end = if n == MAX_FINDINGS {
                    text.len()
                } else {
                    m.end()
                };
                out.push(finding(m.start(), end));
                n += 1;
                if n > MAX_FINDINGS {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::Direction;

    #[test]
    fn r4_unknown_top_level_param_refused() {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let open_with = |params: serde_json::Value| {
            open(&OpenCx {
                guardrail: "content.custom-regex",
                params: &params,
                scope: &scope,
            })
            .is_ok()
        };
        let pats = serde_json::json!([{"id": "a", "regex": "secret"}]);
        assert!(open_with(serde_json::json!({ "patterns": pats })));
        assert!(!open_with(
            serde_json::json!({ "patterns": pats, "case_insensitive": true })
        ));
        assert!(!open_with(
            serde_json::json!({ "patterns": pats, "kinds": ["assistant"] })
        ));
    }

    #[test]
    fn findings_cap_keeps_covering_later_matches_and_patterns() {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let params = serde_json::json!({"patterns": [
            {"id": "a", "regex": "a"},
            {"id": "s", "regex": "SECRET"}
        ]});
        let m = open(&OpenCx {
            guardrail: "content.custom-regex",
            params: &params,
            scope: &scope,
        })
        .expect("open");
        let text = format!("{}SECRET a", "a ".repeat(MAX_FINDINGS + 100));
        let t = text.as_bytes();
        let cx = ScanCx {
            kind: SpanKind::User,
            direction: Direction::Send,
            path: "/",
            history: false,
            meta: false,
            decoded: t,
            continued: false,
         open: false, };
        let mut out = Vec::new();
        m.scan(t, &cx, &mut out);
        let secret = text.find("SECRET").unwrap();
        assert!(
            out.iter()
                .any(|f| f.start == secret && f.end == secret + "SECRET".len()),
            "a later pattern still runs after the first hits the cap"
        );
        let last_a = text.len() - 1;
        assert!(
            out.iter().any(|f| f.start <= last_a && f.end > last_a),
            "matches beyond the cap are still covered"
        );
        assert!(out.len() <= MAX_FINDINGS + 2);
    }
}
