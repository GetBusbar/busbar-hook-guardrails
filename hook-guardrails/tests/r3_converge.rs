// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round 3 regressions: A2A non-text lastChunk tap completion, OpenAI Chat schema boundaries
//! (explicit empty and multipart replies), and OpenAI Chat logprob token tap scanning.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch,
};

fn output_input<'a>(
    bytes: &'a [u8],
    role: Role,
    wire_format: &'a str,
    content_type: &'a str,
    is_final: bool,
) -> Input<'a> {
    Input {
        bytes,
        direction: Direction::Output,
        role,
        grant: Grant::Rw,
        wire_format,
        content_type,
        path: "/v1/chat/completions",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final,
        deadline: None,
    }
}

#[test]
fn a2a_tap_counts_finding_when_non_text_last_chunk_closes_artifact() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#).expect("open");
    let body = concat!(
        "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"card 4111 1111 1111 1111\"}]},\"append\":false,\"lastChunk\":false}}\n\n",
        "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"file\",\"file\":{\"mimeType\":\"image/png\",\"bytes\":\"iVBORw0KGgo=\"}}]},\"append\":true,\"lastChunk\":true}}\n\n",
    );
    let v = g.screen(
        &output_input(
            body.as_bytes(),
            Role::Tap,
            "a2a",
            "text/event-stream",
            false,
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(
        v.counts.iter().any(|c| c.metric == Metric::Detected),
        "expected tap to count finding once non-text lastChunk closed artifact, got {:?}",
        v.counts
    );
}

#[test]
fn openai_chat_schema_blocks_explicit_empty_reply_and_allows_multipart_json() {
    let settings = br#"{
        "rules": {"content.json-schema": {"mode": "enforce"}},
        "params": {
            "content.json-schema": {
                "default": {"type": "object", "required": ["ok"]}
            }
        }
    }"#;
    let g = Guardrails::open(settings).expect("open");

    // Explicit empty string content must be blocked.
    let empty_str = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":""}}]}"#;
    let v = g.screen(
        &output_input(
            empty_str,
            Role::Gate,
            "openai_chat",
            "application/json",
            true,
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "content.json-schema"),
        "expected empty string reply to be blocked, got {:?}",
        v.decision
    );

    // Explicit empty content array must be blocked.
    let empty_arr = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":[]}}]}"#;
    let v = g.screen(
        &output_input(
            empty_arr,
            Role::Gate,
            "openai_chat",
            "application/json",
            true,
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "content.json-schema"),
        "expected empty array reply to be blocked, got {:?}",
        v.decision
    );

    // Streamed explicit empty reply must be blocked once the choice finishes.
    let empty_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let v = g.screen(
        &output_input(
            empty_sse.as_bytes(),
            Role::Gate,
            "openai_chat",
            "text/event-stream",
            true,
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "content.json-schema"),
        "expected empty SSE reply to be blocked, got {:?}",
        v.decision
    );

    // Multipart Chat response splitting a valid JSON object across text parts must pass.
    let multipart_valid = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"{\"ok\":"},{"type":"text","text":"true}"}]}}]}"#;
    let v = g.screen(
        &output_input(
            multipart_valid,
            Role::Gate,
            "openai_chat",
            "application/json",
            true,
        ),
        &mut Scratch::default(),
    );
    assert_eq!(
        v.decision,
        Decision::Abstain,
        "valid JSON split across text parts of one choice must pass"
    );

    // Each choice is validated separately: one valid choice and one invalid choice must block.
    let two_choices = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"{\"ok\":"},{"type":"text","text":"true}"}]}},{"index":1,"message":{"role":"assistant","content":[{"type":"text","text":"{\"wrong\":"},{"type":"text","text":"1}"}]}}]}"#;
    let v = g.screen(
        &output_input(
            two_choices,
            Role::Gate,
            "openai_chat",
            "application/json",
            true,
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "content.json-schema"),
        "invalid second choice must be blocked, got {:?}",
        v.decision
    );

    // Tool-call response with content: null has no assistant text reply and must abstain.
    let tool_call = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]}}]}"#;
    let v = g.screen(
        &output_input(
            tool_call,
            Role::Gate,
            "openai_chat",
            "application/json",
            true,
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}

#[test]
fn openai_chat_output_tap_counts_logprob_token_findings() {
    let tap_guard =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#).expect("open");
    let body = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"logprobs":{"content":[{"token":"hello","logprob":-0.1,"top_logprobs":[{"token":"hello","logprob":-0.1},{"token":"4111 1111 1111 1111","logprob":-3.2}]}]}}]}"#;

    let v = tap_guard.screen(
        &output_input(body, Role::Tap, "openai_chat", "application/json", true),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(
        v.counts.iter().any(|c| c.metric == Metric::Detected),
        "expected tap to count finding in alternate logprob token, got {:?}",
        v.counts
    );

    // Streaming SSE chunk with alternate logprob token matching a detector.
    let sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"logprobs\":{\"content\":[{\"token\":\"hello\",\"logprob\":-0.1,\"top_logprobs\":[{\"token\":\"hello\",\"logprob\":-0.1},{\"token\":\"4111 1111 1111 1111\",\"logprob\":-2.5}]}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let v = tap_guard.screen(
        &output_input(
            sse.as_bytes(),
            Role::Tap,
            "openai_chat",
            "text/event-stream",
            true,
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(
        v.counts.iter().any(|c| c.metric == Metric::Detected),
        "expected SSE tap to count finding in alternate logprob token, got {:?}",
        v.counts
    );

    // Gates treat logprob tokens as tap-only read-only spans: neither masking nor schema failure.
    let gate_card =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#).expect("open");
    let v = gate_card.screen(
        &output_input(body, Role::Gate, "openai_chat", "application/json", true),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);

    let gate_schema = Guardrails::open(
        br#"{"rules": {"content.json-schema": {"mode": "enforce"}}, "params": {"content.json-schema": {"default": {"type": "object"}}}}"#,
    )
    .expect("open");
    let valid_with_logprobs = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":true}"},"logprobs":{"content":[{"token":"{\"ok\":true}","logprob":-0.1,"top_logprobs":[{"token":"not json","logprob":-2.0}]}]}}]}"#;
    let v = gate_schema.screen(
        &output_input(
            valid_with_logprobs,
            Role::Gate,
            "openai_chat",
            "application/json",
            true,
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}
