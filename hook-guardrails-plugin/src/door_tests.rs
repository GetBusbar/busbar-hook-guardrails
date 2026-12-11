// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for the 1.6.0 `guardrails` plugin door (`STAGE_SEND`, `STAGE_OUTPUT`, `POINT_NOTIFY`).

use super::*;

const PACK_PAYMENT_ENFORCE: &[u8] = br#"{"pack": "payment-cards", "default_mode": "enforce"}"#;
const PACK_PAYMENT_MONITOR: &[u8] = br#"{"pack": "payment-cards", "default_mode": "monitor"}"#;
const BLOCK_CARD: &[u8] =
    br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action": "block"}}}"#;
const OPENAI_CHAT_CARD: &[u8] =
    br#"{"model":"gpt-4o","messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;
const OPENAI_CHAT_CLEAN: &[u8] =
    br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello world"}]}"#;
const OPENAI_CHAT_OUTPUT_CARD: &[u8] =
    br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"card 4111 1111 1111 1111"}}]}"#;
const OPENAI_RESPONSES_CARD: &[u8] =
    br#"{"model":"gpt-4.1","input":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;

fn open(settings: &[u8]) -> Guardrails {
    Guardrails::open_block_only(settings).expect("open_block_only")
}

fn send_call<'a>(wire_format: &'a str, content: &'a [u8]) -> Call<'a> {
    Call {
        stage: Some(stage::SEND),
        wire_format: Some(wire_format),
        content_type: Some("application/json"),
        path: Some("/v1/chat/completions"),
        deadline_ms: Some(5000),
        release_len: None,
        is_final: true,
        resend: false,
        content: Some(content),
        prior_tail: b"",
    }
}

fn output_call<'a>(wire_format: &'a str, content: &'a [u8]) -> Call<'a> {
    Call {
        stage: Some(stage::OUTPUT),
        wire_format: Some(wire_format),
        content_type: Some("application/json"),
        path: Some("/v1/chat/completions"),
        deadline_ms: Some(5000),
        release_len: Some(content.len()),
        is_final: true,
        resend: false,
        content: Some(content),
        prior_tail: b"",
    }
}

#[test]
fn explicit_mask_or_strip_in_plugin_settings_is_refused() {
    assert!(Guardrails::open_block_only(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action": "mask"}}}"#
    )
    .is_err());
    assert!(Guardrails::open_block_only(
        br#"{"rules": {"injection.hidden-text": {"mode": "enforce", "action": "strip"}}}"#
    )
    .is_err());
    // All 7 packs open cleanly in 1.6.0 block-only mode.
    for pack in [
        "agent-safety",
        "coding-agents",
        "eu-national-ids",
        "health-identifiers",
        "india-identifiers",
        "owasp-llm-top-10",
        "payment-cards",
    ] {
        let cfg = format!(r#"{{"pack":"{pack}","default_mode":"enforce"}}"#);
        assert!(
            Guardrails::open_block_only(cfg.as_bytes()).is_ok(),
            "pack {pack} failed to open"
        );
    }
}

#[test]
fn stage_send_gate_blocks_on_live_plane_protocol_words() {
    let g = open(PACK_PAYMENT_ENFORCE);
    // Live plane word `"openai"` (Chat Completions) enforces payment-cards pack as block (no rewrite!).
    let ans = decide(
        &g,
        Point::ROUTE,
        &send_call("openai", OPENAI_CHAT_CARD),
        None,
        &mut Scratch::default(),
    );
    match ans {
        Answer::Reject(msg, counts) => {
            assert!(msg.contains("pii.payment-card"), "unexpected msg: {msg}");
            assert!(!msg.contains("BUSBAR-"), "msg must not carry error code");
            assert!(counts.iter().any(|c| c.metric == Metric::Blocked));
        }
        other => panic!("expected Reject, got {other:?}"),
    }
    // Live plane word `"responses"` (OpenAI Responses).
    let ans = decide(
        &g,
        Point::ROUTE,
        &send_call("responses", OPENAI_RESPONSES_CARD),
        None,
        &mut Scratch::default(),
    );
    assert!(matches!(ans, Answer::Reject(m, _) if m.contains("pii.payment-card")));

    // Clean traffic abstains.
    let clean = decide(
        &g,
        Point::ROUTE,
        &send_call("openai", OPENAI_CHAT_CLEAN),
        None,
        &mut Scratch::default(),
    );
    assert!(matches!(clean, Answer::Abstain(c) if c.is_empty()));
}

#[test]
fn stage_output_gate_blocks_and_never_rewrites() {
    let g = open(BLOCK_CARD);
    let ans = decide(
        &g,
        Point::ROUTE,
        &output_call("openai", OPENAI_CHAT_OUTPUT_CARD),
        None,
        &mut Scratch::default(),
    );
    assert!(matches!(ans, Answer::Reject(m, _) if m.contains("pii.payment-card")));
}

#[test]
fn point_notify_tap_shadow_audits_and_always_abstains() {
    let g = open(PACK_PAYMENT_MONITOR);
    let ans = decide(
        &g,
        Point::NOTIFY,
        &send_call("openai", OPENAI_CHAT_CARD),
        None,
        &mut Scratch::default(),
    );
    match ans {
        Answer::Abstain(counts) => {
            assert!(counts.iter().any(|c| c.metric == Metric::Detected));
        }
        other => panic!("tap must abstain, got {other:?}"),
    }
}

#[test]
fn resend_suppresses_duplicate_metric_counts() {
    let g = open(PACK_PAYMENT_MONITOR);
    let mut call = send_call("openai", OPENAI_CHAT_CARD);
    call.resend = true;
    let ans = decide(&g, Point::NOTIFY, &call, None, &mut Scratch::default());
    assert!(matches!(ans, Answer::Abstain(counts) if counts.is_empty()));
}

#[test]
fn unrelated_route_stage_abstains_cleanly() {
    let g = open(PACK_PAYMENT_ENFORCE);
    let call = Call::default();
    let ans = decide(&g, Point::ROUTE, &call, None, &mut Scratch::default());
    assert!(matches!(ans, Answer::Abstain(counts) if counts.is_empty()));
}
