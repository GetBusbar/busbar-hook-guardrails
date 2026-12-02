// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Bedrock adapter: Converse bodies, ConverseStream event-stream framing, InvokeModel delegation.

use base64::Engine;
use busbar_hook_guardrails::adapters::{bedrock, Adapter, Cx, Parsed};
use busbar_hook_guardrails::view::Stream;
use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, Role, Scratch, SpanKind,
};

fn cx<'a>(direction: Direction, path: &'a str, content_type: &'a str) -> Cx<'a> {
    Cx {
        direction,
        path,
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

fn parse(buf: &[u8], c: &Cx<'_>) -> Parsed {
    let mut out = Parsed::default();
    bedrock::ADAPTER.parse(buf, c, &mut out).expect("parse");
    out
}

fn find<'p>(out: &'p Parsed, text: &str) -> &'p Stream {
    out.streams
        .iter()
        .find(|s| s.text == text.as_bytes())
        .unwrap_or_else(|| panic!("no stream {text:?} in {:?}", texts(out)))
}

fn texts(out: &Parsed) -> Vec<String> {
    out.streams
        .iter()
        .map(|s| String::from_utf8_lossy(&s.text).into_owned())
        .collect()
}

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

/// One event-stream message (CRCs zeroed: the adapter doesn't check them).
fn frame(event: &str, payload: &str) -> Vec<u8> {
    let mut h = Vec::new();
    for (name, value) in [
        (":event-type", event),
        (":content-type", "application/json"),
        (":message-type", "event"),
    ] {
        h.push(name.len() as u8);
        h.extend_from_slice(name.as_bytes());
        h.push(7);
        h.extend_from_slice(&(value.len() as u16).to_be_bytes());
        h.extend_from_slice(value.as_bytes());
    }
    let total = 12 + h.len() + payload.len() + 4;
    let mut out = Vec::new();
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(h.len() as u32).to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&h);
    out.extend_from_slice(payload.as_bytes());
    out.extend_from_slice(&[0; 4]);
    out
}

const ES: &str = "application/vnd.amazon.eventstream";

#[test]
fn converse_request_kinds_history_and_signed() {
    let doc = b64("doc secret line");
    let body = format!(
        r#"{{"system":[{{"text":"be terse"}}],
        "messages":[
          {{"role":"user","content":[{{"text":"old question"}}]}},
          {{"role":"assistant","content":[
            {{"reasoningContent":{{"reasoningText":{{"text":"thinking hard","signature":"sig"}}}}}},
            {{"reasoningContent":{{"redactedContent":"AAAA"}}}},
            {{"toolUse":{{"toolUseId":"t1","name":"lookup","input":{{"q":"tool arg"}}}}}}
          ]}},
          {{"role":"user","content":[
            {{"toolResult":{{"toolUseId":"t1","content":[{{"text":"result text"}},{{"json":{{"k":"json value"}}}}]}}}},
            {{"text":"new question"}},
            {{"document":{{"name":"d","source":{{"bytes":"{doc}"}},"format":"txt"}}}},
            {{"document":{{"format":"pdf","name":"p","source":{{"bytes":"JVBERi0="}}}}}},
            {{"image":{{"format":"png","source":{{"bytes":"iVBORw=="}}}}}}
          ]}}
        ],
        "toolConfig":{{"tools":[{{"toolSpec":{{"name":"lookup","description":"looks things up","inputSchema":{{"json":{{}}}}}}}}]}}}}"#
    );
    let out = parse(
        body.as_bytes(),
        &cx(Direction::Send, "/model/m/converse", "application/json"),
    );

    let s = find(&out, "be terse");
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::System, false, false));
    let s = find(&out, "old question");
    assert_eq!((s.kind, s.new), (SpanKind::User, false));
    let s = find(&out, "thinking hard");
    assert_eq!(
        (s.kind, s.new, s.signed),
        (SpanKind::Reasoning, false, true)
    );
    let s = find(&out, "tool arg");
    assert_eq!((s.kind, s.new), (SpanKind::ToolCall, false));
    let s = find(&out, "result text");
    assert_eq!((s.kind, s.new), (SpanKind::ToolResult, true));
    let s = find(&out, "json value");
    assert_eq!((s.kind, s.new), (SpanKind::ToolResult, true));
    let s = find(&out, "new question");
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::User, true, false));
    let s = find(&out, "doc secret line");
    assert_eq!((s.kind, s.new), (SpanKind::User, true));
    let s = find(&out, "looks things up");
    assert_eq!(s.kind, SpanKind::ToolDescription);
    // redactedContent, the PDF and the image.
    assert_eq!(out.opaque_parts, 3);
    // Names, ids and signatures are not text spans.
    assert!(!texts(&out)
        .iter()
        .any(|t| t == "sig" || t == "lookup" || t == "t1"));
}

#[test]
fn converse_response_is_all_new() {
    let body = br#"{"output":{"message":{"role":"assistant","content":[
        {"reasoningContent":{"reasoningText":{"text":"why","signature":"s"}}},
        {"text":"the answer"},
        {"toolUse":{"toolUseId":"t","name":"n","input":{"path":"/etc/x"}}}]}},
        "stopReason":"end_turn","usage":{"inputTokens":1,"outputTokens":2,"totalTokens":3}}"#;
    let out = parse(
        body,
        &cx(Direction::Output, "/model/m/converse", "application/json"),
    );
    let s = find(&out, "the answer");
    assert_eq!(
        (s.kind, s.new, s.signed),
        (SpanKind::Assistant, true, false)
    );
    let s = find(&out, "why");
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::Reasoning, true, true));
    let s = find(&out, "/etc/x");
    assert_eq!((s.kind, s.new), (SpanKind::ToolCall, true));
}

#[test]
fn converse_stream_joins_per_block_and_closes() {
    let mut buf = Vec::new();
    buf.extend(frame("messageStart", r#"{"p":"abc","role":"assistant"}"#));
    buf.extend(frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"reasoningContent":{"text":"hmm "}},"p":"ab"}"#,
    ));
    buf.extend(frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"reasoningContent":{"signature":"sig"}},"p":"ab"}"#,
    ));
    buf.extend(frame(
        "contentBlockStop",
        r#"{"contentBlockIndex":0,"p":"x"}"#,
    ));
    buf.extend(frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":1,"delta":{"text":"card 4111 1111"},"p":"ab"}"#,
    ));
    buf.extend(frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":1,"delta":{"text":" 1111 1111"},"p":"ab"}"#,
    ));
    buf.extend(frame(
        "contentBlockStop",
        r#"{"contentBlockIndex":1,"p":"x"}"#,
    ));
    buf.extend(frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":2,"delta":{"toolUse":{"input":"{\"q\":"}},"p":"ab"}"#,
    ));
    let out = parse(&buf, &cx(Direction::Output, "/model/m/converse-stream", ES));
    let s = find(&out, "hmm ");
    assert_eq!(
        (s.kind, s.signed, s.open),
        (SpanKind::Reasoning, true, false)
    );
    let s = find(&out, "card 4111 1111 1111 1111");
    assert_eq!(
        (s.kind, s.signed, s.open),
        (SpanKind::Assistant, false, false)
    );
    assert_eq!(s.segs.len(), 2);
    let s = find(&out, "{\"q\":");
    assert_eq!((s.kind, s.open), (SpanKind::ToolCall, true));
}

#[test]
fn converse_stream_detected_without_content_type_and_cut_off_frame() {
    let mut buf = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"hello "},"p":"ab"}"#,
    );
    let second = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"world and more"},"p":"ab"}"#,
    );
    // Cut the second message inside its text.
    let cut = second.len() - 4 - r#"and more"},"p":"ab"}"#.len();
    buf.extend_from_slice(&second[..cut]);
    let out = parse(&buf, &cx(Direction::Output, "/x", ""));
    let s = find(&out, "hello world ");
    assert!(s.open);
}

#[test]
fn converse_stream_resyncs_mid_message() {
    let first = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"skipped"},"p":"ab"}"#,
    );
    let mut buf = first[7..].to_vec();
    // The cut-off message is released context (PRIOR_TAIL of a continued window): only it may be skipped.
    let released = buf.len();
    buf.extend(frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"seen"},"p":"ab"}"#,
    ));
    buf.extend(frame("contentBlockStop", r#"{"contentBlockIndex":0}"#));
    let c = Cx {
        prefix_len: released,
        continued: true,
        ..cx(Direction::Output, "/x", ES)
    };
    let out = parse(&buf, &c);
    let s = find(&out, "seen");
    assert!(!s.open);
}

#[test]
fn invoke_anthropic_body_uses_anthropic_rules() {
    let body = br#"{"anthropic_version":"bedrock-2023-05-31","max_tokens":10,
        "system":"sys text","messages":[{"role":"user","content":"hi there"}]}"#;
    let out = parse(
        body,
        &cx(
            Direction::Send,
            "/model/anthropic.claude/invoke",
            "application/json",
        ),
    );
    assert_eq!(find(&out, "hi there").kind, SpanKind::User);
    assert_eq!(find(&out, "sys text").kind, SpanKind::System);

    let resp = br#"{"id":"msg_1","type":"message","role":"assistant",
        "content":[{"type":"text","text":"reply"}],"stop_reason":"end_turn"}"#;
    let out = parse(
        resp,
        &cx(
            Direction::Output,
            "/model/anthropic.claude/invoke",
            "application/json",
        ),
    );
    assert_eq!(find(&out, "reply").kind, SpanKind::Assistant);
}

#[test]
fn invoke_stream_chunks_are_decoded_read_only() {
    let ev1 =
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hel"}}"#;
    let ev2 =
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"lo\n"}}"#;
    let ev3 = r#"{"type":"content_block_stop","index":0}"#;
    let mut buf = Vec::new();
    for ev in [ev1, ev2, ev3] {
        buf.extend(frame(
            "chunk",
            &format!(r#"{{"bytes":"{}","p":"abcd"}}"#, b64(ev)),
        ));
    }
    let out = parse(
        &buf,
        &cx(
            Direction::Output,
            "/model/m/invoke-with-response-stream",
            ES,
        ),
    );
    let s = find(&out, "Hello\n");
    assert_eq!(
        (s.kind, s.signed, s.open),
        (SpanKind::Assistant, true, false)
    );
}

#[test]
fn unknown_request_is_malformed() {
    let mut out = Parsed::default();
    let r = bedrock::ADAPTER.parse(
        br#"{"inputText":"titan"}"#,
        &cx(Direction::Send, "/model/m/converse", "application/json"),
        &mut out,
    );
    assert!(r.is_err());
}

#[test]
fn converse_request_card_is_masked_end_to_end() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#).expect("open");
    let body = br#"{"messages":[{"role":"user","content":[{"text":"card 4111 1111 1111 1111"}]}]}"#;
    let v = g.screen(
        &Input {
            bytes: body,
            direction: Direction::Send,
            role: Role::Gate,
            grant: Grant::Rw,
            wire_format: "bedrock_converse",
            content_type: "application/json",
            path: "/model/m/converse",
            prior_tail: b"",
            tail_at_start: false,
            release_len: None,
            is_final: true,
            deadline: None,
        },
        &mut Scratch::default(),
    );
    match v.decision {
        Decision::Rewrite(b) => assert_eq!(
            String::from_utf8(b).expect("utf8"),
            r#"{"messages":[{"role":"user","content":[{"text":"card **** **** **** 1111"}]}]}"#
        ),
        other => panic!("expected rewrite, got {other:?}"),
    }
    assert!(v.counts.iter().any(|c| c.metric == Metric::Masked));
}
