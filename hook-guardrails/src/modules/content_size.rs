// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `content.size`: request size limits (body bytes, message count, characters per message and in total).
//!
//! Params: `{"max_body_bytes": n?, "max_messages": n?, "max_message_chars": n?, "max_total_chars": n?}`, each
//! a positive integer, at least one set. Findings are whole-call (`0..0`), one per exceeded limit.

use super::{CallCx, ModFinding, ModuleInstance, OpenCx};
use crate::types::SpanKind;
use crate::view::Enc;

/// The module name used by `module:` in the definition.
pub const NAME: &str = "content_size";

const KEYS: [&str; 4] = [
    "max_body_bytes",
    "max_messages",
    "max_message_chars",
    "max_total_chars",
];

struct Size {
    max_body_bytes: Option<u64>,
    max_messages: Option<u64>,
    max_message_chars: Option<u64>,
    max_total_chars: Option<u64>,
}

/// Open the module from `params`.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    let g = cx.guardrail;
    if cx.params.is_null() {
        // Not configured yet: report nothing until the operator sets this guardrail's params.
        return Ok(Box::new(super::Inert));
    }
    let obj = cx
        .params
        .as_object()
        .ok_or_else(|| format!("{g}: params must be an object with at least one size limit"))?;
    for k in obj.keys() {
        if !KEYS.contains(&k.as_str()) {
            return Err(format!(
                "{g}: unknown param `{k}` (expected one of {})",
                KEYS.join(", ")
            ));
        }
    }
    let get = |k: &str| -> Result<Option<u64>, String> {
        match obj.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => match v.as_u64() {
                Some(n) if n > 0 => Ok(Some(n)),
                _ => Err(format!("{g}: params.{k} must be a positive integer")),
            },
        }
    };
    let s = Size {
        max_body_bytes: get("max_body_bytes")?,
        max_messages: get("max_messages")?,
        max_message_chars: get("max_message_chars")?,
        max_total_chars: get("max_total_chars")?,
    };
    if s.max_body_bytes.is_none()
        && s.max_messages.is_none()
        && s.max_message_chars.is_none()
        && s.max_total_chars.is_none()
    {
        return Err(format!("{g}: set at least one of {}", KEYS.join(", ")));
    }
    Ok(Box::new(s))
}

/// UTF-8 character count (counts non-continuation bytes, so invalid input never panics).
fn chars(text: &[u8]) -> u64 {
    text.iter().filter(|&&b| (b & 0xC0) != 0x80).count() as u64
}

impl ModuleInstance for Size {
    fn check_call(&self, cx: &CallCx<'_>, out: &mut Vec<ModFinding>) {
        let mut hit = |variant: &str| {
            out.push(ModFinding {
                variant: variant.to_string(),
                start: 0,
                end: 0,
                confidence: 1.0,
                decoded: false,
            });
        };
        if let Some(max) = self.max_body_bytes {
            if cx.window().len() as u64 > max {
                hit("body-bytes");
            }
        }
        if self.max_messages.is_none()
            && self.max_message_chars.is_none()
            && self.max_total_chars.is_none()
        {
            return;
        }
        // A message's parts and blocks are separate streams that share the adapter's message index: they count
        // as one message, and its length is their sum. A stream with no index stands alone. Metadata (a user id, a
        // citation) and bare numbers are not messages.
        let mut per_msg: Vec<(u32, u64)> = Vec::new();
        let mut messages = 0u64;
        let mut longest = 0u64;
        let mut total = 0u64;
        for s in &cx.parsed.streams {
            if s.tap_only
                || s.meta
                || s.segs.first().is_some_and(|g| g.enc == Enc::JsonNumber)
                || !matches!(
                    s.kind,
                    SpanKind::User | SpanKind::System | SpanKind::Assistant | SpanKind::ToolResult
                )
            {
                continue;
            }
            let n = chars(&s.text);
            total = total.saturating_add(n);
            match s.msg {
                Some(m) => per_msg.push((m, n)),
                None => {
                    messages += 1;
                    longest = longest.max(n);
                }
            }
        }
        per_msg.sort_by_key(|&(m, _)| m);
        for group in per_msg.chunk_by(|a, b| a.0 == b.0) {
            let n = group
                .iter()
                .fold(0u64, |acc, &(_, c)| acc.saturating_add(c));
            messages += 1;
            longest = longest.max(n);
        }
        if self.max_messages.is_some_and(|m| messages > m) {
            hit("messages");
        }
        if self.max_message_chars.is_some_and(|m| longest > m) {
            hit("message-chars");
        }
        if self.max_total_chars.is_some_and(|m| total > m) {
            hit("total-chars");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::Parsed;
    use crate::settings::{Scope, ScopeSettings};
    use crate::types::Direction;
    use crate::view::{Enc, Stream};

    fn parsed(items: &[(SpanKind, &str)]) -> Parsed {
        let mut p = Parsed::default();
        for (k, t) in items {
            let mut s = Stream::new(*k, true, false);
            s.push(0, t.len(), Enc::Raw, t.as_bytes(), None);
            p.streams.push(s);
        }
        p
    }

    fn run(params: serde_json::Value, body_len: usize, p: &Parsed) -> Result<Vec<String>, String> {
        let scope = Scope::resolve(&ScopeSettings::default(), None);
        let inst = open(&OpenCx {
            guardrail: "content.size",
            params: &params,
            scope: &scope,
        })?;
        let body = vec![b'x'; body_len];
        let cx = CallCx {
            bytes: &body,
            prefix_len: 0,
            direction: Direction::Send,
            path: "/v1/chat/completions",
            content_type: "application/json",
            parsed: p,
            is_final: true,
            framing: crate::framing::Framing::Document,
        };
        let mut out = Vec::new();
        inst.check_call(&cx, &mut out);
        assert!(out.iter().all(|f| f.start == 0 && f.end == 0));
        Ok(out.into_iter().map(|f| f.variant).collect())
    }

    #[test]
    fn limits() {
        let p = parsed(&[
            (SpanKind::System, "sys"),
            (SpanKind::User, "héllo wörld"),
            (SpanKind::ToolCall, "ignored ignored ignored"),
        ]);
        assert!(run(serde_json::json!({"max_body_bytes": 100}), 100, &p)
            .unwrap()
            .is_empty());
        assert_eq!(
            run(serde_json::json!({"max_body_bytes": 100}), 101, &p).unwrap(),
            ["body-bytes"]
        );
        assert!(run(serde_json::json!({"max_messages": 2}), 0, &p)
            .unwrap()
            .is_empty());
        assert_eq!(
            run(serde_json::json!({"max_messages": 1}), 0, &p).unwrap(),
            ["messages"]
        );
        // "héllo wörld" is 11 characters (13 bytes).
        assert!(run(serde_json::json!({"max_message_chars": 11}), 0, &p)
            .unwrap()
            .is_empty());
        assert_eq!(
            run(serde_json::json!({"max_message_chars": 10}), 0, &p).unwrap(),
            ["message-chars"]
        );
        assert!(run(serde_json::json!({"max_total_chars": 14}), 0, &p)
            .unwrap()
            .is_empty());
        assert_eq!(
            run(serde_json::json!({"max_total_chars": 13}), 0, &p).unwrap(),
            ["total-chars"]
        );
    }

    #[test]
    fn several_at_once() {
        let p = parsed(&[(SpanKind::User, "abcdef"), (SpanKind::Assistant, "abcdef")]);
        let v = run(
            serde_json::json!({"max_body_bytes": 1, "max_messages": 1, "max_message_chars": 5, "max_total_chars": 11}),
            2,
            &p,
        )
        .unwrap();
        assert_eq!(
            v,
            ["body-bytes", "messages", "message-chars", "total-chars"]
        );
    }

    #[test]
    fn r1_parts_of_one_message_count_as_one_message() {
        // One user message in three parts (`abc`, `def`, `ghi`) and a system prompt with no message index.
        let mut p = parsed(&[
            (SpanKind::User, "abc"),
            (SpanKind::User, "def"),
            (SpanKind::User, "ghi"),
            (SpanKind::System, "sys"),
        ]);
        for s in p.streams.iter_mut().take(3) {
            s.msg = Some(1);
        }
        assert!(run(serde_json::json!({"max_messages": 2}), 0, &p)
            .unwrap()
            .is_empty());
        assert_eq!(
            run(serde_json::json!({"max_messages": 1}), 0, &p).unwrap(),
            ["messages"]
        );
        // The message is 9 characters long, not its longest part's 3.
        assert_eq!(
            run(serde_json::json!({"max_message_chars": 8}), 0, &p).unwrap(),
            ["message-chars"]
        );
        assert!(run(serde_json::json!({"max_message_chars": 9}), 0, &p)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn bad_params_refused() {
        let p = parsed(&[]);
        // Unconfigured (null params) opens inert and reports nothing.
        assert!(run(serde_json::Value::Null, 0, &p)
            .map(|v| v.is_empty())
            .unwrap_or(false));
        assert!(run(serde_json::json!({}), 0, &p).is_err());
        assert!(run(serde_json::json!({"max_messages": 0}), 0, &p).is_err());
        assert!(run(serde_json::json!({"max_messages": "3"}), 0, &p).is_err());
        assert!(run(serde_json::json!({"max_bytes": 3}), 0, &p).is_err());
    }

    #[test]
    fn body_bytes_only_returns_without_counting_messages() {
        let mut p = parsed(&[
            (SpanKind::User, "first part"),
            (SpanKind::User, "second part"),
            (SpanKind::Assistant, "reply"),
        ]);
        p.streams[0].msg = Some(1);
        p.streams[1].msg = Some(1);
        p.streams[2].msg = Some(2);
        assert!(run(serde_json::json!({"max_body_bytes": 10}), 10, &p)
            .unwrap()
            .is_empty());
        assert_eq!(
            run(serde_json::json!({"max_body_bytes": 10}), 11, &p).unwrap(),
            ["body-bytes"]
        );
    }
}
