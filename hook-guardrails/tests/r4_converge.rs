// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round 4 regressions: A2A deferred tap finding across a non-text close window and OpenAI Chat
//! duplicate `content` rejection under schema validation.

use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Grant, Guardrails, Input, Metric, Role, Scratch,
};

fn output_input<'a>(
    bytes: &'a [u8],
    prior_tail: &'a [u8],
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
        prior_tail,
        tail_at_start: !prior_tail.is_empty(),
        release_len: None,
        is_final,
        deadline: None,
    }
}

#[test]
fn a2a_tap_counts_deferred_finding_once_when_next_window_closes_without_text() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#).expect("open");
    let win1 = concat!(
        "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"card 4111 1111 1111 1111\"}]},\"append\":false,\"lastChunk\":false}}\n\n",
    );
    let win3 = concat!(
        "data: {\"result\":{\"kind\":\"status-update\",\"taskId\":\"t1\",\"status\":{\"state\":\"completed\"},\"final\":true}}\n\n",
    );

    for (label, win2) in [
        (
            "file-only lastChunk",
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"file\",\"file\":{\"mimeType\":\"image/png\",\"bytes\":\"iVBORw0KGgo=\"}}]},\"append\":true,\"lastChunk\":true}}\n\n",
        ),
        (
            "data-only lastChunk",
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"data\",\"data\":{\"done\":\"yes\"}}]},\"append\":true,\"lastChunk\":true}}\n\n",
        ),
        (
            "empty-parts lastChunk",
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[]},\"append\":true,\"lastChunk\":true}}\n\n",
        ),
        (
            "empty non-append replacement",
            "data: {\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[]},\"append\":false,\"lastChunk\":false}}\n\n",
        ),
        (
            "final status update",
            "data: {\"result\":{\"kind\":\"status-update\",\"taskId\":\"t1\",\"status\":{\"state\":\"completed\"},\"final\":true}}\n\n",
        ),
    ] {
        let mut scratch = Scratch::default();
        // Window 1: match reaches the end of an open artifact -> deferred by tap.
        let v1 = g.screen(
            &output_input(
                win1.as_bytes(),
                b"",
                Role::Tap,
                "a2a",
                "text/event-stream",
                false,
            ),
            &mut scratch,
        );
        assert_eq!(v1.decision, Decision::Abstain, "{label}: window 1");
        assert!(
            !v1.counts.iter().any(|c| c.metric == Metric::Detected),
            "{label}: window 1 should defer finding at end of open artifact, got {:?}",
            v1.counts
        );

        // Window 2: closes the artifact without adding text -> deferred finding counted once.
        let v2 = g.screen(
            &output_input(
                win2.as_bytes(),
                win1.as_bytes(),
                Role::Tap,
                "a2a",
                "text/event-stream",
                false,
            ),
            &mut scratch,
        );
        assert_eq!(v2.decision, Decision::Abstain, "{label}: window 2");
        let detected_w2 = v2
            .counts
            .iter()
            .filter(|c| c.metric == Metric::Detected)
            .count();
        assert_eq!(
            detected_w2, 1,
            "{label}: window 2 must count deferred finding once on non-text close, got {:?}",
            v2.counts
        );

        // Window 3: stream was already closed in PRIOR_TAIL -> must not double-count.
        let mut prior_1_2 = Vec::with_capacity(win1.len() + win2.len());
        prior_1_2.extend_from_slice(win1.as_bytes());
        prior_1_2.extend_from_slice(win2.as_bytes());
        let v3 = g.screen(
            &output_input(
                win3.as_bytes(),
                &prior_1_2,
                Role::Tap,
                "a2a",
                "text/event-stream",
                true,
            ),
            &mut scratch,
        );
        assert_eq!(v3.decision, Decision::Abstain, "{label}: window 3");
        assert!(
            !v3.counts.iter().any(|c| c.metric == Metric::Detected),
            "{label}: window 3 must not recount already-closed artifact, got {:?}",
            v3.counts
        );
    }
}

#[test]
fn openai_chat_rejects_duplicate_content_members_instead_of_concatenating() {
    let settings = br#"{
        "rules": {"content.json-schema": {"mode": "enforce"}},
        "params": {
            "content.json-schema": {
                "default": {"type": "object", "required": ["ok"]}
            }
        }
    }"#;
    let g = Guardrails::open(settings).expect("open");

    // Repeated `message.content` members whose concatenation would validate as JSON must be
    // rejected as malformed rather than passing schema validation on concatenated text.
    for (label, body) in [
        (
            "duplicate string content",
            br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":","content":"true}"}}]}"#.as_slice(),
        ),
        (
            "array then string content",
            br#"{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"{\"ok\":"}],"content":"true}"}}]}"#.as_slice(),
        ),
        (
            "string then array content",
            br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":","content":[{"type":"text","text":"true}"}]}}]}"#.as_slice(),
        ),
        (
            "null then string content",
            br#"{"choices":[{"index":0,"message":{"role":"assistant","content":null,"content":"{\"ok\":true}"}}]}"#.as_slice(),
        ),
        (
            "string then null content",
            br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":true}","content":null}}]}"#.as_slice(),
        ),
        (
            "duplicate message objects in choice",
            br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":"},"message":{"role":"assistant","content":"true}"}}]}"#.as_slice(),
        ),
        (
            "duplicate text key within single content part",
            br#"{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"{\"ok\":","text":"true}"}]}}]}"#.as_slice(),
        ),
    ] {
        let v = g.screen(
            &output_input(
                body,
                b"",
                Role::Gate,
                "openai_chat",
                "application/json",
                true,
            ),
            &mut Scratch::default(),
        );
        assert_eq!(
            v.decision,
            Decision::Fail(FailReason::Malformed),
            "{label}: expected Fail(Malformed), got {:?}",
            v.decision
        );
    }

    // Duplicate `delta.content` in one SSE event is also rejected as malformed.
    let dup_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"{\\\"ok\\\":\",\"content\":\"true}\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let v = g.screen(
        &output_input(
            dup_sse.as_bytes(),
            b"",
            Role::Gate,
            "openai_chat",
            "text/event-stream",
            true,
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed));

    // Negative control: a single content array with multiple text parts still assembles and passes.
    let valid_multipart = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"{\"ok\":"},{"type":"text","text":"true}"}]}}]}"#;
    let v = g.screen(
        &output_input(
            valid_multipart,
            b"",
            Role::Gate,
            "openai_chat",
            "application/json",
            true,
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}
