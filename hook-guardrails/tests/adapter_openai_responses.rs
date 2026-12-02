// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The OpenAI Responses adapter on real wire shapes: request, response and SSE stream.

use busbar_hook_guardrails::adapters::{openai_responses::ADAPTER, Adapter, Cx, Parsed};
use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Role, Scratch, SpanKind,
};

fn parse(buf: &[u8], direction: Direction, content_type: &str) -> Parsed {
    let cx = Cx {
        direction,
        path: "/v1/responses",
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    ADAPTER.parse(buf, &cx, &mut out).expect("parse");
    out
}

/// `(kind, new, signed, open, text)` per stream.
fn spans(p: &Parsed) -> Vec<(SpanKind, bool, bool, bool, String)> {
    p.streams
        .iter()
        .map(|s| {
            (
                s.kind,
                s.new,
                s.signed,
                s.open,
                String::from_utf8(s.text.clone()).expect("utf8"),
            )
        })
        .collect()
}

fn has(p: &Parsed, kind: SpanKind, new: bool, signed: bool, text: &str) -> bool {
    spans(p)
        .iter()
        .any(|(k, n, s, _, t)| *k == kind && *n == new && *s == signed && t == text)
}

#[test]
fn request_string_input_is_new_user() {
    let p = parse(
        br#"{"model":"m","instructions":"be brief","input":"hello"}"#,
        Direction::Send,
        "application/json",
    );
    assert!(has(&p, SpanKind::System, false, false, "be brief"));
    assert!(has(&p, SpanKind::User, true, false, "hello"));
    assert_eq!(p.streams.len(), 2);
    assert!(!p.wants_logprobs);
}

#[test]
fn request_items_kinds_and_new() {
    let body = br#"{"model":"m","instructions":"sys","input":[
        {"role":"developer","content":"dev rules"},
        {"type":"message","role":"user","content":[{"type":"input_text","text":"first question"}]},
        {"type":"message","role":"assistant","content":[{"type":"output_text","text":"first answer","annotations":[{"type":"url_citation","title":"cited title","url":"https://example.com/a"}]}]},
        {"type":"function_call","call_id":"c1","name":"f","arguments":"{\"q\":\"x\"}"},
        {"type":"function_call_output","call_id":"c1","output":"tool says hi"},
        {"role":"user","content":"second question"}
    ],"tools":[{"type":"function","name":"f","description":"looks things up","parameters":{}}]}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert!(has(&p, SpanKind::System, false, false, "sys"));
    assert!(has(&p, SpanKind::System, false, false, "dev rules"));
    assert!(has(&p, SpanKind::User, false, false, "first question"));
    assert!(has(&p, SpanKind::Assistant, false, false, "first answer"));
    assert!(has(&p, SpanKind::Assistant, false, false, "cited title"));
    assert!(has(
        &p,
        SpanKind::Assistant,
        false,
        false,
        "https://example.com/a"
    ));
    assert!(has(&p, SpanKind::ToolCall, false, false, r#"{"q":"x"}"#));
    assert!(has(&p, SpanKind::ToolResult, true, false, "tool says hi"));
    assert!(has(&p, SpanKind::User, true, false, "second question"));
    assert!(has(
        &p,
        SpanKind::ToolDescription,
        true,
        false,
        "looks things up"
    ));
}

#[test]
fn request_reasoning_signed_only_with_encrypted_content() {
    let body = br#"{"input":[
        {"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"thought one"}],"encrypted_content":"gAAAA"},
        {"type":"reasoning","id":"rs_2","summary":[{"type":"summary_text","text":"thought two"}]},
        {"role":"user","content":"go"}
    ]}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert!(has(&p, SpanKind::Reasoning, false, true, "thought one"));
    assert!(has(&p, SpanKind::Reasoning, false, false, "thought two"));
    assert!(has(&p, SpanKind::User, true, false, "go"));
}

#[test]
fn request_logprobs() {
    let p = parse(
        br#"{"input":"x","include":["reasoning.encrypted_content","message.output_text.logprobs"]}"#,
        Direction::Send,
        "application/json",
    );
    assert!(p.wants_logprobs);
    let p = parse(
        br#"{"input":"x","top_logprobs":5}"#,
        Direction::Send,
        "application/json",
    );
    assert!(p.wants_logprobs);
    let p = parse(
        br#"{"input":"x","top_logprobs":0,"include":["reasoning.encrypted_content"]}"#,
        Direction::Send,
        "application/json",
    );
    assert!(!p.wants_logprobs);
}

#[test]
fn request_files_and_images() {
    // "hello file" in base64.
    let body = br#"{"input":[{"role":"user","content":[
        {"type":"input_file","filename":"a.txt","file_data":"data:text/plain;base64,aGVsbG8gZmlsZQ=="},
        {"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="},
        {"type":"input_file","file_id":"file-1"},
        {"type":"input_image","image_url":"https://example.com/i.png"},
        {"type":"input_text","text":"see attached"}
    ]}]}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert!(has(&p, SpanKind::User, true, false, "hello file"));
    assert!(has(&p, SpanKind::User, true, false, "see attached"));
    assert_eq!(p.opaque_parts, 3);
}

#[test]
fn response_body() {
    let body = br#"{"id":"resp_1","object":"response","output":[
        {"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"I think"}],"encrypted_content":"gAAAA"},
        {"type":"message","id":"msg_1","role":"assistant","content":[
            {"type":"output_text","text":"answer text","annotations":[{"type":"file_citation","file_id":"f","filename":"notes.txt","index":3}]},
            {"type":"refusal","refusal":"no can do"}
        ]},
        {"type":"function_call","call_id":"c1","name":"f","arguments":"{\"a\":1}"}
    ]}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert!(has(&p, SpanKind::Reasoning, true, true, "I think"));
    assert!(has(&p, SpanKind::Assistant, true, false, "answer text"));
    assert!(has(&p, SpanKind::Assistant, true, false, "notes.txt"));
    assert!(has(&p, SpanKind::Assistant, true, false, "no can do"));
    assert!(has(&p, SpanKind::ToolCall, true, false, r#"{"a":1}"#));
    assert_eq!(p.streams.len(), 5);
}

#[test]
fn stream_deltas_join_and_close() {
    let sse = b"event: response.output_text.delta\n\
data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":1,\"content_index\":0,\"delta\":\"card 4111\"}\n\n\
event: response.reasoning_summary_text.delta\n\
data: {\"type\":\"response.reasoning_summary_text.delta\",\"item_id\":\"rs_1\",\"output_index\":0,\"summary_index\":0,\"delta\":\"hmm\"}\n\n\
event: response.output_text.delta\n\
data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":1,\"content_index\":0,\"delta\":\" 1111\"}\n\n\
event: response.output_text.done\n\
data: {\"type\":\"response.output_text.done\",\"item_id\":\"msg_1\",\"output_index\":1,\"content_index\":0,\"text\":\"card 4111 1111\"}\n\n\
event: response.function_call_arguments.delta\n\
data: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"output_index\":2,\"delta\":\"{\\\"q\\\":\"}\n\n";
    let p = parse(sse, Direction::Output, "text/event-stream");
    let s = spans(&p);
    assert_eq!(
        s[0],
        (
            SpanKind::Assistant,
            true,
            false,
            false,
            "card 4111 1111".to_string()
        )
    );
    assert_eq!(
        s[1],
        (SpanKind::Reasoning, true, true, true, "hmm".to_string())
    );
    assert_eq!(
        s[2],
        (
            SpanKind::Assistant,
            true,
            false,
            false,
            "card 4111 1111".to_string()
        )
    );
    assert_eq!(
        s[3],
        (
            SpanKind::ToolCall,
            true,
            false,
            true,
            r#"{"q":"#.to_string()
        )
    );
    assert_eq!(s.len(), 4);
}

#[test]
fn stream_item_done_and_completed_copies_are_screened() {
    let sse = b"data: {\"type\":\"response.refusal.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"nope\"}\n\n\
data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"refusal\",\"refusal\":\"nope\"}]}}\n\n\
data: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"why\"}]}]}}\n\n";
    let p = parse(sse, Direction::Output, "text/event-stream");
    let s = spans(&p);
    assert_eq!(
        s[0],
        (SpanKind::Assistant, true, false, false, "nope".to_string())
    );
    assert_eq!(
        s[1],
        (SpanKind::Assistant, true, false, false, "nope".to_string())
    );
    assert_eq!(
        s[2],
        (SpanKind::Reasoning, true, true, false, "why".to_string())
    );
    assert_eq!(s.len(), 3);
}

#[test]
fn request_card_is_masked_end_to_end() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#).expect("open");
    let body = br#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"card 4111 1111 1111 1111"}]}]}"#;
    let v = g.screen(
        &Input {
            bytes: body,
            direction: Direction::Send,
            role: Role::Gate,
            grant: Grant::Rw,
            wire_format: "openai_responses",
            content_type: "application/json",
            path: "/v1/responses",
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
            r#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"card **** **** **** 1111"}]}]}"#
        ),
        other => panic!("expected rewrite, got {other:?}"),
    }
}
