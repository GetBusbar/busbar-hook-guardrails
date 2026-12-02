// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A adapter on v0.1 (`type`), v0.2/v0.3 (`kind`) and v1.0 (no discriminator) wire shapes.

use busbar_hook_guardrails::adapters::{for_format, Adapter, Cx, Parsed};
use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Role, Scratch, SpanKind,
};

fn parse(bytes: &[u8], direction: Direction, content_type: &str) -> Parsed {
    let a = for_format("a2a").expect("a2a adapter");
    let cx = Cx {
        direction,
        path: "/a2a",
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    Adapter::parse(a, bytes, &cx, &mut out).expect("parse");
    out
}

fn texts(p: &Parsed) -> Vec<(SpanKind, bool, String)> {
    p.streams
        .iter()
        .map(|s| (s.kind, s.new, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}

#[test]
fn v03_message_send_text_data_and_text_file() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m1","role":"user","parts":[{"kind":"text","text":"hello"},{"kind":"data","data":{"note":"inner","n":3,"list":["x"]}},{"kind":"file","file":{"name":"a.txt","mimeType":"text/plain","bytes":"Y2FyZCA0MTExIDExMTEgMTExMSAxMTEx"}},{"kind":"file","file":{"mimeType":"image/png","bytes":"iVBORw0KGgo="}},{"kind":"file","file":{"uri":"https://example.com/x.pdf"}}]}}}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::User, true, "hello".to_string()),
            (SpanKind::User, true, "inner".to_string()),
            (SpanKind::User, true, "x".to_string()),
            (SpanKind::User, true, "card 4111 1111 1111 1111".to_string()),
        ]
    );
    assert_eq!(p.opaque_parts, 2);
}

#[test]
fn v01_tasks_send_type_discriminator_agent_role() {
    let body = br#"{"jsonrpc":"2.0","id":"r","method":"tasks/send","params":{"id":"t1","message":{"role":"agent","parts":[{"type":"text","text":"from another agent"}]}}}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(
        texts(&p),
        vec![(
            SpanKind::AgentMessage,
            true,
            "from another agent".to_string()
        )]
    );
}

#[test]
fn v10_send_message_no_discriminator() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"},{"raw":"Y2FyZCA0MTExIDExMTEgMTExMSAxMTEx","mediaType":"text/plain","filename":"a.txt"},{"url":"https://x/y.png","mediaType":"image/png"},{"data":{"k":"v"}}]}}}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::User, true, "hi".to_string()),
            (SpanKind::User, true, "card 4111 1111 1111 1111".to_string()),
            (SpanKind::User, true, "v".to_string()),
        ]
    );
    assert_eq!(p.opaque_parts, 1);
}

#[test]
fn task_response_status_history_artifacts() {
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t","contextId":"c","status":{"state":"completed","message":{"kind":"message","role":"agent","parts":[{"kind":"text","text":"done"}]}},"history":[{"role":"user","parts":[{"kind":"text","text":"question"}]},{"role":"agent","parts":[{"kind":"text","text":"earlier"}]}],"artifacts":[{"artifactId":"a1","parts":[{"kind":"text","text":"result text"}]}]}}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "done".to_string()),
            (SpanKind::User, false, "question".to_string()),
            (SpanKind::AgentMessage, false, "earlier".to_string()),
            (SpanKind::AgentMessage, true, "result text".to_string()),
        ]
    );
}

#[test]
fn message_response_and_v10_wrapped_task() {
    let msg = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"message","role":"agent","parts":[{"kind":"text","text":"answer"}]}}"#;
    assert_eq!(
        texts(&parse(msg, Direction::Output, "application/json")),
        vec![(SpanKind::AgentMessage, true, "answer".to_string())]
    );
    let task = br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED","message":{"role":"ROLE_AGENT","parts":[{"text":"ok"}]}},"artifacts":[{"artifactId":"a","parts":[{"text":"art"}]}]}}}"#;
    assert_eq!(
        texts(&parse(task, Direction::Output, "application/json")),
        vec![
            (SpanKind::AgentMessage, true, "ok".to_string()),
            (SpanKind::AgentMessage, true, "art".to_string()),
        ]
    );
}

#[test]
fn v03_stream_joins_appended_artifact_chunks_and_final_closes() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"working\",\"message\":{\"role\":\"agent\",\"parts\":[{\"kind\":\"text\",\"text\":\"thinking\"}]}},\"final\":false}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"card 4111 11\"}]},\"append\":false,\"lastChunk\":false}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"11 1111 1111\"}]},\"append\":true,\"lastChunk\":false}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "thinking".to_string()),
            (
                SpanKind::AgentMessage,
                true,
                "card 4111 1111 1111 1111".to_string()
            ),
        ]
    );
    assert!(p.streams[1].open, "artifact still growing");

    let closed = format!(
        "{body}data: {}\n\n",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"completed\"},\"final\":true}}"
    );
    let p = parse(closed.as_bytes(), Direction::Output, "text/event-stream");
    assert!(!p.streams[1].open, "final closes the artifact");
}

#[test]
fn stream_without_append_starts_a_new_artifact_stream() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"one\"}]},\"lastChunk\":true}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"two\"}]}}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "one".to_string()),
            (SpanKind::AgentMessage, true, "two".to_string()),
        ]
    );
    assert!(!p.streams[0].open);
}

#[test]
fn v01_stream_joins_by_index_inside_artifact() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"id\":\"t\",\"artifact\":{\"index\":0,\"parts\":[{\"type\":\"text\",\"text\":\"ab\"}]}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"id\":\"t\",\"artifact\":{\"index\":0,\"append\":true,\"lastChunk\":true,\"parts\":[{\"type\":\"text\",\"text\":\"cd\"}]}}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![(SpanKind::AgentMessage, true, "abcd".to_string())]
    );
    assert!(!p.streams[0].open);
}

#[test]
fn v10_stream_wrappers() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\",\"message\":{\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"s\"}]}}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"artifactUpdate\":{\"taskId\":\"t\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"text\":\"x\"}]},\"append\":false}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"artifactUpdate\":{\"taskId\":\"t\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"text\":\"y\"}]},\"append\":true,\"lastChunk\":true}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"message\":{\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"m\"}]}}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "s".to_string()),
            (SpanKind::AgentMessage, true, "xy".to_string()),
            (SpanKind::AgentMessage, true, "m".to_string()),
        ]
    );
    assert!(!p.streams[1].open);
}

#[test]
fn request_card_is_masked_end_to_end() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#).expect("open");
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"card 4111 1111 1111 1111"}]}}}"#;
    let input = Input {
        bytes: body,
        direction: Direction::Send,
        role: Role::Gate,
        grant: Grant::Rw,
        wire_format: "a2a",
        content_type: "application/json",
        path: "/a2a",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
    };
    let v = g.screen(&input, &mut Scratch::default());
    match v.decision {
        Decision::Rewrite(b) => assert_eq!(
            String::from_utf8(b).expect("utf8"),
            r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"card **** **** **** 1111"}]}}}"#
        ),
        other => panic!("expected rewrite, got {other:?}"),
    }
}
