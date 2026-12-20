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
fn output_gate_counts_held_json_media_before_the_tail_degrades() {
    let g = open(BLOCK_CARD);
    let head = br#"{"choices":["#;
    let body = br#"{"choices":[{"message":{"audio":{"data":"AAAA"}}}]}"#;
    let mut scratch = Scratch::default();
    let mut call = output_call("openai", body);
    call.is_final = false;
    // With no release, the next call still sees the entire document.
    call.release_len = Some(0);
    let answer = decide(&g, Point::ROUTE, &call, None, &mut scratch);
    assert!(matches!(answer, Answer::Abstain(c) if c.is_empty()));

    // Releasing even the header leaves the door unable to reparse the held audio.
    call.release_len = Some(head.len());
    let mut next = output_call("openai", &body[head.len()..]);
    next.prior_tail = &body[..head.len()];
    for (window, expected, degraded) in [(call, 1, false), (next, 0, true)] {
        let answer = decide(&g, Point::ROUTE, &window, None, &mut scratch);
        let Answer::Abstain(counts) = answer else {
            panic!("expected Abstain, got {answer:?}");
        };
        let count = |reason| {
            counts
                .iter()
                .filter(|c| c.metric == Metric::Unscreened(reason))
                .count()
        };
        assert_eq!(count(Unscreened::Binary), expected, "{counts:?}");
        assert_eq!(count(Unscreened::Degraded), usize::from(degraded));
    }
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

#[test]
fn failure_answers_and_signed_or_split_rejects_carry_telemetry_counts() {
    // 1. Deadline failure carries Unscreened::Deadline.
    let g = open(BLOCK_CARD);
    let mut call = send_call("openai", OPENAI_CHAT_CARD);
    call.deadline_ms = Some(0);
    match decide(&g, Point::ROUTE, &call, None, &mut Scratch::default()) {
        Answer::Fail(_, counts) => {
            assert!(
                counts
                    .iter()
                    .any(|c| c.metric == Metric::Unscreened(Unscreened::Deadline)),
                "expected Deadline count, got {counts:?}"
            );
        }
        other => panic!("expected Fail(Deadline), got {other:?}"),
    }

    // 2. Malformed JSON failure carries Unscreened::UnknownFormat.
    let bad_json = send_call("openai", b"{not valid json");
    match decide(&g, Point::ROUTE, &bad_json, None, &mut Scratch::default()) {
        Answer::Fail(_, counts) => {
            assert!(
                counts
                    .iter()
                    .any(|c| c.metric == Metric::Unscreened(Unscreened::UnknownFormat)),
                "expected UnknownFormat count, got {counts:?}"
            );
        }
        other => panic!("expected Fail(Malformed), got {other:?}"),
    }

    // 3. Missing content at a gate or tap carries Unscreened::ModuleError.
    let mut no_content = send_call("openai", OPENAI_CHAT_CLEAN);
    no_content.content = None;
    match decide(&g, Point::ROUTE, &no_content, None, &mut Scratch::default()) {
        Answer::Fail(_, counts) => {
            assert!(
                counts
                    .iter()
                    .any(|c| c.metric == Metric::Unscreened(Unscreened::ModuleError)),
                "expected ModuleError count, got {counts:?}"
            );
        }
        other => panic!("expected Fail(NO_CONTENT), got {other:?}"),
    }
    match decide(
        &g,
        Point::NOTIFY,
        &no_content,
        None,
        &mut Scratch::default(),
    ) {
        Answer::Abstain(counts) => {
            assert!(
                counts
                    .iter()
                    .any(|c| c.metric == Metric::Unscreened(Unscreened::ModuleError)),
                "expected ModuleError count at tap, got {counts:?}"
            );
        }
        other => panic!("expected Abstain with ModuleError at tap, got {other:?}"),
    }

    // 4. Signed reject under `signed_finding: block` carries Metric::Blocked AND Unscreened::Signed.
    let g_signed = open(
        br#"{"signed_finding": "block", "rules": {"pii.payment-card": {"mode": "enforce", "action": "block"}}}"#,
    );
    let thinking = br#"{"content":[{"type":"thinking","thinking":"card 4111 1111 1111 1111","signature":"abc"},{"type":"text","text":"done"}]}"#;
    let mut signed_call = output_call("anthropic", thinking);
    signed_call.path = Some("/v1/messages");
    match decide(
        &g_signed,
        Point::ROUTE,
        &signed_call,
        None,
        &mut Scratch::default(),
    ) {
        Answer::Reject(_, counts) => {
            assert!(
                counts.iter().any(|c| c.metric == Metric::Blocked),
                "expected Blocked count on signed reject: {counts:?}"
            );
            assert!(
                counts
                    .iter()
                    .any(|c| c.metric == Metric::Unscreened(Unscreened::Signed)),
                "expected Signed count on signed reject: {counts:?}"
            );
        }
        other => panic!("expected Reject(Signed), got {other:?}"),
    }

    // 5. Split reject under `split_finding: block` carries Metric::Blocked AND Unscreened::SplitUnmasked.
    let g_split = open(
        br#"{"split_finding": "block", "rules": {"pii.payment-card": {"mode": "enforce", "action": "block"}}}"#,
    );
    let mut split_call = output_call("text", b" 1111 1111 thanks");
    split_call.content_type = Some("text/plain");
    split_call.prior_tail = b"hello card 4111 1111";
    match decide(
        &g_split,
        Point::ROUTE,
        &split_call,
        None,
        &mut Scratch::default(),
    ) {
        Answer::Reject(_, counts) => {
            assert!(
                counts.iter().any(|c| c.metric == Metric::Blocked),
                "expected Blocked count on split reject: {counts:?}"
            );
            assert!(
                counts
                    .iter()
                    .any(|c| c.metric == Metric::Unscreened(Unscreened::SplitUnmasked)),
                "expected SplitUnmasked count on split reject: {counts:?}"
            );
        }
        other => panic!("expected Reject(Split), got {other:?}"),
    }

    // 6. Windowed call with active `content.tool-args-schema` fails closed with Unscreened::NeedsWhole.
    let g_tools = open(
        br#"{"rules": {"content.tool-args-schema": {"mode": "enforce"}}, "params": {"content.tool-args-schema": {"tools": {"get_weather": {"type": "object", "required": ["city"]}}}}}"#,
    );
    let mut windowed = output_call(
        "openai",
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"city\\\":5}\"}}]}}]}\n\n",
    );
    windowed.content_type = Some("text/event-stream");
    windowed.is_final = false;
    match decide(
        &g_tools,
        Point::ROUTE,
        &windowed,
        None,
        &mut Scratch::default(),
    ) {
        Answer::Fail(_, counts) => {
            assert!(
                counts
                    .iter()
                    .any(|c| c.metric == Metric::Unscreened(Unscreened::NeedsWhole)),
                "expected NeedsWhole count, got {counts:?}"
            );
        }
        other => panic!("expected Fail(NeedsWhole), got {other:?}"),
    }
}

#[test]
fn extreme_deadline_ms_does_not_panic_across_ffi() {
    let g = open(PACK_PAYMENT_ENFORCE);
    let mut call = send_call("openai", OPENAI_CHAT_CLEAN);
    call.deadline_ms = Some(u64::MAX);
    let ans = decide(&g, Point::ROUTE, &call, None, &mut Scratch::default());
    assert!(matches!(ans, Answer::Abstain(c) if c.is_empty()));
}

#[test]
fn missing_content_reports_its_direction_once_for_gates_and_taps() {
    let g = open(BLOCK_CARD);
    for (stage, direction) in [
        (stage::SEND, Direction::Send),
        (stage::OUTPUT, Direction::Output),
    ] {
        let mut call = send_call("openai", b"");
        call.content = None;
        call.stage = Some(stage);
        for resend in [false, true] {
            call.resend = resend;
            let gate = decide(&g, Point::ROUTE, &call, None, &mut Scratch::default());
            let tap = decide(&g, Point::NOTIFY, &call, None, &mut Scratch::default());
            let Answer::Fail(reason, gate_counts) = gate else {
                panic!("missing content must fail at a gate");
            };
            assert_eq!(reason, NO_CONTENT);
            let Answer::Abstain(tap_counts) = tap else {
                panic!("missing content must not block a tap");
            };
            assert_eq!(gate_counts, tap_counts);
            if resend {
                assert!(gate_counts.is_empty());
            } else {
                assert_eq!(gate_counts.len(), 1);
                assert_eq!(gate_counts[0].direction, direction);
                assert_eq!(
                    gate_counts[0].metric,
                    Metric::Unscreened(Unscreened::ModuleError)
                );
                assert_eq!(gate_counts[0].guardrail, None);
            }
        }
    }
}
