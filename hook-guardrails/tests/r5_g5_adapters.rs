// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round-5 regressions: MCP SSE events with an empty first `data:` line, MCP sampling tool descriptions, A2A
//! protobuf field-name aliases and Responses items of an unknown type.

use busbar_hook_guardrails::adapters::{
    a2a, mcp, openai_responses, Adapter, Cx, ParseError, Parsed,
};
use busbar_hook_guardrails::{Direction, SpanKind};

fn try_parse(
    adapter: &dyn Adapter,
    body: &str,
    direction: Direction,
    content_type: &str,
) -> Result<Parsed, ParseError> {
    let cx = Cx {
        direction,
        path: "/x",
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    adapter.parse(body.as_bytes(), &cx, &mut out).map(|()| out)
}

fn parse(adapter: &dyn Adapter, body: &str, direction: Direction, content_type: &str) -> Parsed {
    try_parse(adapter, body, direction, content_type).expect("parse")
}

fn spans(p: &Parsed) -> Vec<(SpanKind, String)> {
    p.streams
        .iter()
        .map(|s| (s.kind, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}

fn s(kind: SpanKind, text: &str) -> (SpanKind, String) {
    (kind, text.to_string())
}

// R47: an event whose first `data:` line is empty was skipped as non-JSON (the first non-blank byte was the next
// line's `data:` prefix), although a client joins the lines into a JSON message. It now fails as malformed.
#[test]
fn mcp_sse_empty_first_data_line_is_not_skipped() {
    let body = "event: message\ndata:\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"hidden\"}]}}\n\n";
    assert!(try_parse(&mcp::ADAPTER, body, Direction::Output, "text/event-stream").is_err());

    // The legacy transport's `endpoint` event is still skipped, and an empty event carries nothing.
    let body = "event: endpoint\ndata: /messages?session=1\n\nevent: message\ndata:\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n";
    let p = parse(&mcp::ADAPTER, body, Direction::Output, "text/event-stream");
    assert_eq!(spans(&p), vec![s(SpanKind::ToolResult, "ok")]);
}

// R4: tools offered in a sampling request (MCP 2025-11-25) were not read, though the same descriptions in
// `tools/list` are `tool_description`.
#[test]
fn mcp_sampling_tools_are_tool_description() {
    let body = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sampling/createMessage\",\"params\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"hi\"}}],\"tools\":[{\"name\":\"x\",\"description\":\"tool doc\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"q\":{\"type\":\"string\",\"description\":\"field doc\"}}}}],\"toolChoice\":{\"mode\":\"auto\"},\"maxTokens\":5}}\n\n";
    let p = parse(&mcp::ADAPTER, body, Direction::Output, "text/event-stream");
    assert_eq!(
        spans(&p),
        vec![
            s(SpanKind::AgentMessage, "hi"),
            s(SpanKind::ToolDescription, "tool doc"),
            s(SpanKind::ToolDescription, "field doc"),
        ]
    );

    // Relayed through `inputRequests` too.
    let body = r#"{"jsonrpc":"2.0","id":1,"result":{"inputRequests":{"d":{"method":"sampling/createMessage","params":{"messages":[],"tools":[{"name":"x","description":"relayed doc","inputSchema":{}}],"maxTokens":5}}},"resultType":"input_required"}}"#;
    let p = parse(&mcp::ADAPTER, body, Direction::Output, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::ToolDescription, "relayed doc")]);
}

// R11: the v0.3 HTTP+JSON request under its proto field name `request` was not read.
#[test]
fn a2a_request_proto_name_is_read() {
    let body =
        r#"{"request":{"messageId":"m","role":"ROLE_USER","content":[{"text":"my number"}]}}"#;
    let p = parse(&a2a::ADAPTER, body, Direction::Send, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::User, "my number")]);
}

// R12: v0.3 proto field names `msg` and TaskStatus `update` were not read at output.
#[test]
fn a2a_msg_and_status_update_proto_names_are_read() {
    let body = r#"{"msg":{"role":"ROLE_AGENT","content":[{"text":"reply"}]}}"#;
    let p = parse(&a2a::ADAPTER, body, Direction::Output, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::AgentMessage, "reply")]);

    let body = r#"{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED","update":{"role":"ROLE_AGENT","content":[{"text":"done"}]}}}}"#;
    let p = parse(&a2a::ADAPTER, body, Direction::Output, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::AgentMessage, "done")]);
}

// R2/R12: `status_update`, `artifact_update`, `artifact_id`, `last_chunk` and `media_type` were read only in
// their camelCase spellings.
#[test]
fn a2a_snake_case_stream_events_are_read() {
    let body = concat!(
        "data: {\"status_update\":{\"taskId\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\",\"message\":{\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"working\"}]}}}}\n\n",
        "data: {\"artifact_update\":{\"artifact\":{\"artifact_id\":\"a1\",\"parts\":[{\"text\":\"left\"}]},\"append\":false,\"last_chunk\":false}}\n\n",
        "data: {\"artifact_update\":{\"artifact\":{\"artifact_id\":\"a2\",\"parts\":[{\"text\":\"other\"}]},\"append\":false}}\n\n",
        "data: {\"artifact_update\":{\"artifact\":{\"artifact_id\":\"a1\",\"parts\":[{\"text\":\"right\"}]},\"append\":true,\"last_chunk\":true}}\n\n",
    );
    let p = parse(&a2a::ADAPTER, body, Direction::Output, "text/event-stream");
    assert_eq!(
        spans(&p),
        vec![
            s(SpanKind::AgentMessage, "working"),
            s(SpanKind::AgentMessage, "leftright"),
            s(SpanKind::AgentMessage, "other"),
        ]
    );
    // `last_chunk: true` closed the joined artifact; the other one is still open.
    assert!(!p.streams[1].open);
    assert!(p.streams[2].open);

    // `dGV4dA==` is "text": a text/* `media_type` turns decoding on.
    let body = r#"{"message":{"role":"ROLE_AGENT","parts":[{"raw":"dGV4dA==","media_type":"text/plain"}]}}"#;
    let p = parse(&a2a::ADAPTER, body, Direction::Output, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::AgentMessage, "text")]);
    assert_eq!(p.opaque_parts, 0);
}

// R42: an item of a type the adapter doesn't know had its text dropped, neither screened nor counted.
#[test]
fn responses_unknown_item_type_text_is_screened() {
    let body = r#"{"id":"r","output":[{"type":"future_item","content":[{"type":"output_text","text":"hidden"}]}]}"#;
    let p = parse(
        &openai_responses::ADAPTER,
        body,
        Direction::Output,
        "application/json",
    );
    assert_eq!(spans(&p), vec![s(SpanKind::Assistant, "hidden")]);

    let body = r#"{"model":"m","input":[{"type":"future_item","role":"user","content":[{"type":"input_text","text":"typed"}]}]}"#;
    let p = parse(
        &openai_responses::ADAPTER,
        body,
        Direction::Send,
        "application/json",
    );
    assert_eq!(spans(&p), vec![s(SpanKind::User, "typed")]);
}
