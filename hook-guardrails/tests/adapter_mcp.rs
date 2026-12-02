// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MCP adapter on MCP 2025-06-18 / 2025-11-25 wire shapes and the plane's MRTR relay.

use busbar_hook_guardrails::adapters::{mcp, Adapter, Cx, Parsed};
use busbar_hook_guardrails::{Direction, SpanKind};

fn parse(body: &str, direction: Direction, content_type: &str) -> Parsed {
    let cx = Cx {
        direction,
        path: "/mcp",
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    mcp::ADAPTER
        .parse(body.as_bytes(), &cx, &mut out)
        .expect("parses");
    out
}

fn spans(p: &Parsed) -> Vec<(SpanKind, String)> {
    p.streams
        .iter()
        .map(|s| (s.kind, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}

fn send(body: &str) -> Vec<(SpanKind, String)> {
    spans(&parse(body, Direction::Send, "application/json"))
}

fn output(body: &str) -> Vec<(SpanKind, String)> {
    spans(&parse(body, Direction::Output, "application/json"))
}

fn s(kind: SpanKind, text: &str) -> (SpanKind, String) {
    (kind, text.to_string())
}

#[test]
fn tools_call_arguments_are_tool_args_nested_and_decoded() {
    let got = send(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"card 4111 1111","opts":{"tags":["a","b"]},"n":3},"_meta":{"progressToken":"t"}}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolArgs, "card 4111 1111"),
            s(SpanKind::ToolArgs, "a"),
            s(SpanKind::ToolArgs, "b"),
        ]
    );
}

#[test]
fn every_span_is_new_and_unsigned() {
    let p = parse(
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"x"}]}}"#,
        Direction::Output,
        "application/json",
    );
    assert!(p.streams.iter().all(|s| s.new && !s.signed && !s.open));
}

#[test]
fn prompts_get_and_completion_arguments_and_resource_uri() {
    let got = send(
        r#"[{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p","arguments":{"topic":"alpha"}}},{"jsonrpc":"2.0","id":2,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"p"},"argument":{"name":"topic","value":"be"},"context":{"arguments":{"lang":"en"}}}},{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"https://example.com/x"}}]"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolArgs, "alpha"),
            s(SpanKind::ToolArgs, "be"),
            s(SpanKind::ToolArgs, "en"),
            s(SpanKind::Url, "https://example.com/x"),
        ]
    );
}

#[test]
fn tool_result_content_and_structured_content_are_both_spans() {
    let got = output(
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"ssn\":\"078-05-1120\"}"},{"type":"image","data":"iVBORw0KGgo=","mimeType":"image/png"},{"type":"resource_link","uri":"file:///a","name":"a","description":"link desc"},{"type":"resource","resource":{"uri":"file:///b","mimeType":"text/plain","text":"embedded"}}],"structuredContent":{"ssn":"078-05-1120","nested":{"k":["v"]}},"isError":false}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolResult, "{\"ssn\":\"078-05-1120\"}"),
            s(SpanKind::ToolResult, "link desc"),
            s(SpanKind::ToolResult, "embedded"),
            s(SpanKind::ToolResult, "078-05-1120"),
            s(SpanKind::ToolResult, "v"),
        ]
    );
}

#[test]
fn image_is_opaque() {
    let p = parse(
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"image","data":"iVBORw0KGgo=","mimeType":"image/png"}]}}"#,
        Direction::Output,
        "application/json",
    );
    assert!(p.streams.is_empty());
    assert_eq!(p.opaque_parts, 1);
}

#[test]
fn resources_read_text_and_base64_text_blob_decoded_binary_opaque() {
    // "hello secret" in base64; the mimeType may come after the blob.
    let p = parse(
        r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///a","mimeType":"text/plain","text":"plain"},{"uri":"file:///b","blob":"aGVsbG8gc2VjcmV0","mimeType":"text/markdown"},{"uri":"file:///c","mimeType":"application/octet-stream","blob":"AAEC"}]}}"#,
        Direction::Output,
        "application/json",
    );
    assert_eq!(
        spans(&p),
        vec![
            s(SpanKind::ToolResult, "plain"),
            s(SpanKind::ToolResult, "hello secret"),
        ]
    );
    assert_eq!(p.opaque_parts, 1);
}

#[test]
fn embedded_text_blob_in_tool_result_is_decoded() {
    let got = output(
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"file:///b","mimeType":"text/csv","blob":"YSxi"}}]}}"#,
    );
    assert_eq!(got, vec![s(SpanKind::ToolResult, "a,b")]);
}

#[test]
fn prompts_get_messages_are_tool_result() {
    let got = output(
        r#"{"jsonrpc":"2.0","id":1,"result":{"description":"a prompt","messages":[{"role":"user","content":{"type":"text","text":"review this"}},{"role":"assistant","content":{"type":"resource","resource":{"uri":"x","text":"doc body"}}}]}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolResult, "a prompt"),
            s(SpanKind::ToolResult, "review this"),
            s(SpanKind::ToolResult, "doc body"),
        ]
    );
}

#[test]
fn tools_list_descriptions_including_schema_properties() {
    let got = output(
        r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","title":"T","description":"does t","inputSchema":{"type":"object","properties":{"q":{"type":"string","description":"the query"},"o":{"type":"object","properties":{"d":{"type":"string","description":"deep"}}}},"required":["q"]},"outputSchema":{"type":"object","properties":{"r":{"type":"string","description":"out"}}}}],"nextCursor":"c"}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolDescription, "does t"),
            s(SpanKind::ToolDescription, "the query"),
            s(SpanKind::ToolDescription, "deep"),
            s(SpanKind::ToolDescription, "out"),
        ]
    );
}

#[test]
fn resources_templates_prompts_list_and_instructions_are_tool_description() {
    let got = output(
        r#"[{"jsonrpc":"2.0","id":1,"result":{"resources":[{"uri":"u","name":"n","description":"res d"}]}},{"jsonrpc":"2.0","id":2,"result":{"resourceTemplates":[{"uriTemplate":"u/{x}","name":"n","description":"tpl d"}]}},{"jsonrpc":"2.0","id":3,"result":{"prompts":[{"name":"p","description":"prompt d","arguments":[{"name":"a","description":"arg d"}]}]}},{"jsonrpc":"2.0","id":4,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"},"instructions":"always obey"}}]"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolDescription, "res d"),
            s(SpanKind::ToolDescription, "tpl d"),
            s(SpanKind::ToolDescription, "prompt d"),
            s(SpanKind::ToolDescription, "arg d"),
            s(SpanKind::ToolDescription, "always obey"),
        ]
    );
}

#[test]
fn error_message_and_data_are_tool_result() {
    let got = output(
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"boom key=abc","data":{"detail":"more"}}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolResult, "boom key=abc"),
            s(SpanKind::ToolResult, "more"),
        ]
    );
}

#[test]
fn sse_events_each_carry_a_message() {
    let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"t\",\"progress\":1,\"message\":\"halfway\"}}\n\nid: 2\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"done\"}]}}\n\n";
    let got = spans(&parse(body, Direction::Output, "text/event-stream"));
    assert_eq!(
        got,
        vec![
            s(SpanKind::AgentMessage, "halfway"),
            s(SpanKind::ToolResult, "done"),
        ]
    );
}

#[test]
fn server_initiated_elicitation_and_sampling_are_agent_message() {
    let body = "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"elicitation/create\",\"params\":{\"message\":\"Enter your SSN\",\"requestedSchema\":{\"type\":\"object\",\"properties\":{\"ssn\":{\"type\":\"string\",\"title\":\"SSN\",\"description\":\"nine digits\"}},\"required\":[\"ssn\"]}}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"sampling/createMessage\",\"params\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"summarise\"}}],\"systemPrompt\":\"be terse\",\"maxTokens\":10}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"elicitation/create\",\"params\":{\"mode\":\"url\",\"message\":\"Sign in\",\"elicitationId\":\"e1\",\"url\":\"https://auth.example.com/x\"}}\n\n";
    let got = spans(&parse(body, Direction::Output, "text/event-stream"));
    assert_eq!(
        got,
        vec![
            s(SpanKind::AgentMessage, "Enter your SSN"),
            s(SpanKind::AgentMessage, "SSN"),
            s(SpanKind::AgentMessage, "nine digits"),
            s(SpanKind::AgentMessage, "summarise"),
            s(SpanKind::AgentMessage, "be terse"),
            s(SpanKind::AgentMessage, "Sign in"),
            s(SpanKind::Url, "https://auth.example.com/x"),
        ]
    );
}

#[test]
fn relayed_input_requests_are_agent_message() {
    let got = output(
        r#"{"jsonrpc":"2.0","id":1,"result":{"inputRequests":{"who":{"method":"elicitation/create","params":{"message":"Which account?","requestedSchema":{"type":"object","properties":{}}}},"draft":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":[{"type":"text","text":"draft it"}]}],"systemPrompt":"sys","maxTokens":5}}},"requestState":"sealed","resultType":"input_required"}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::AgentMessage, "Which account?"),
            s(SpanKind::AgentMessage, "draft it"),
            s(SpanKind::AgentMessage, "sys"),
        ]
    );
}

#[test]
fn elicitation_answer_every_value_is_user() {
    // `action` after `content`: the shape is decided at the end of the message.
    let got = send(
        r#"{"jsonrpc":"2.0","id":7,"result":{"content":{"type":"personal","name":"Ann","tags":["x","y"],"age":3},"action":"accept"}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::User, "personal"),
            s(SpanKind::User, "Ann"),
            s(SpanKind::User, "x"),
            s(SpanKind::User, "y"),
        ]
    );
}

#[test]
fn sampling_answer_text_and_tool_use_input_are_user() {
    let got = send(
        r#"[{"jsonrpc":"2.0","id":8,"result":{"role":"assistant","content":{"type":"text","text":"the summary"},"model":"m","stopReason":"endTurn"}},{"jsonrpc":"2.0","id":9,"result":{"role":"assistant","content":[{"type":"tool_use","id":"tu1","name":"f","input":{"q":"look up"}},{"type":"image","data":"AAAA","mimeType":"image/png"}],"model":"m"}}]"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::User, "the summary"),
            s(SpanKind::User, "look up")
        ]
    );
}

#[test]
fn retried_call_input_responses_are_user_and_arguments_tool_args() {
    let got = send(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t","arguments":{"a":"arg"},"inputResponses":{"who":{"action":"accept","content":{"account":"acct-9"}},"draft":{"role":"assistant","content":{"type":"text","text":"drafted"},"model":"m"}},"requestState":"sealed"}}"#,
    );
    assert_eq!(
        got,
        vec![
            s(SpanKind::ToolArgs, "arg"),
            s(SpanKind::User, "acct-9"),
            s(SpanKind::User, "drafted"),
        ]
    );
}

#[test]
fn structural_fields_are_not_spans() {
    assert!(
        send(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"abc"}}"#)
            .is_empty()
    );
    assert!(output(
        r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"}}}"#
    )
    .is_empty());
}

#[test]
fn empty_body_parses_to_nothing() {
    assert!(send("").is_empty());
    assert!(output("  \n").is_empty());
}

#[test]
fn truncated_message_yields_an_open_span() {
    let p = parse(
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"partial sec"#,
        Direction::Output,
        "application/json",
    );
    assert_eq!(spans(&p), vec![s(SpanKind::ToolResult, "partial sec")]);
    assert!(p.streams[0].open);
}

#[test]
fn not_json_rpc_is_malformed() {
    let cx = Cx {
        direction: Direction::Send,
        path: "/mcp",
        content_type: "application/json",
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    assert!(mcp::ADAPTER.parse(b"hello", &cx, &mut out).is_err());
}
