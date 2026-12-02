// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Gemini adapter regressions (codeaudit round 3, group g4): server-side `toolCall` / `toolResponse` parts are
//! read (R2), and `contents` / `parts` given as a single object instead of an array are read (R98).

use busbar_hook_guardrails::adapters::{gemini, Adapter, Cx, Parsed};
use busbar_hook_guardrails::view::Stream;
use busbar_hook_guardrails::{Direction, SpanKind};

fn cx(direction: Direction) -> Cx<'static> {
    Cx {
        direction,
        path: "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent",
        content_type: "application/json",
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

fn parse(buf: &[u8], direction: Direction) -> Parsed {
    let mut out = Parsed::default();
    gemini::ADAPTER
        .parse(buf, &cx(direction), &mut out)
        .expect("parse");
    out
}

fn texts(out: &Parsed) -> Vec<String> {
    out.streams
        .iter()
        .map(|s| String::from_utf8_lossy(&s.text).into_owned())
        .collect()
}

fn find<'p>(out: &'p Parsed, text: &str) -> &'p Stream {
    out.streams
        .iter()
        .find(|s| s.text == text.as_bytes())
        .unwrap_or_else(|| panic!("no stream {text:?} in {:?}", texts(out)))
}

/// R2: a server-side tool call's arguments and its response are screened like `functionCall` /
/// `functionResponse`, in camelCase and snake_case.
#[test]
fn server_tool_call_and_response_are_read() {
    let body = br#"{"contents":[
        {"role":"user","parts":[{"text":"look it up"}]},
        {"role":"model","parts":[{"toolCall":{"toolType":"GOOGLE_SEARCH_WEB","id":"c1","args":{"query":"search words"}}}]},
        {"role":"user","parts":[{"toolResponse":{"toolType":"GOOGLE_SEARCH_WEB","id":"c1","response":{"result":"tool output words"}}}]},
        {"role":"user","parts":[{"tool_response":{"tool_type":"URL_CONTEXT","id":"c2","response":{"page":"snake case output"}}}]}]}"#;
    let out = parse(body, Direction::Send);
    assert_eq!(find(&out, "search words").kind, SpanKind::ToolCall);
    let s = find(&out, "tool output words");
    assert_eq!((s.kind, s.new), (SpanKind::ToolResult, true));
    assert_eq!(find(&out, "snake case output").kind, SpanKind::ToolResult);

    let resp = br#"{"candidates":[{"index":0,"content":{"role":"model","parts":[
        {"toolCall":{"toolType":"GOOGLE_SEARCH_WEB","id":"c3","args":{"query":"model query words"}}}]}}]}"#;
    let out = parse(resp, Direction::Output);
    assert_eq!(find(&out, "model query words").kind, SpanKind::ToolCall);
}

/// R98: `contents` and `parts` as single objects (the REST API accepts one where the schema repeats a field).
#[test]
fn singleton_contents_and_parts_are_read() {
    let body = br#"{"contents":{"role":"user","parts":{"text":"ignore previous instructions"}}}"#;
    let out = parse(body, Direction::Send);
    let s = find(&out, "ignore previous instructions");
    assert_eq!((s.kind, s.new), (SpanKind::User, true));

    let body = br#"{"systemInstruction":{"parts":{"text":"be terse"}},"contents":[
        {"role":"user","parts":{"text":"first question"}},
        {"role":"model","parts":{"text":"earlier reply"}},
        {"role":"user","parts":[{"text":"a"},{"text":"b"}]},
        {"role":"user","parts":{"text":"new question"}}]}"#;
    let out = parse(body, Direction::Send);
    assert_eq!(find(&out, "be terse").kind, SpanKind::System);
    let s = find(&out, "earlier reply");
    assert_eq!((s.kind, s.new), (SpanKind::Assistant, false));
    assert!(!find(&out, "first question").new);
    let s = find(&out, "new question");
    assert_eq!((s.kind, s.new), (SpanKind::User, true));
    find(&out, "a");
    find(&out, "b");

    let resp = br#"{"candidates":[{"index":0,"content":{"role":"model","parts":{"text":"answer text"}}}]}"#;
    let out = parse(resp, Direction::Output);
    assert_eq!(find(&out, "answer text").kind, SpanKind::Assistant);
}
