// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for the `guardrails` plugin door (`STAGE_SEND`, `STAGE_OUTPUT`, `POINT_NOTIFY`).

use super::*;

const PACK_PAYMENT: &[u8] = br#"{"pack": "payment-cards"}"#;
const BLOCK_CARD: &[u8] = br#"{"rules": {"pii.payment-card": {"action": "block"}}}"#;
const MASK_CARD: &[u8] = br#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#;
const STRIP_HIDDEN: &[u8] = br#"{"rules": {"injection.hidden-text": {"action": "strip"}}}"#;
const AUDIT_CARD: &[u8] = br#"{"rules": {"pii.payment-card": {"action": "audit"}}}"#;
const OPENAI_CHAT_CARD: &[u8] =
    br#"{"model":"gpt-4o","messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;
const OPENAI_CHAT_CLEAN: &[u8] =
    br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello world"}]}"#;
const OPENAI_CHAT_OUTPUT_CARD: &[u8] =
    br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"card 4111 1111 1111 1111"}}]}"#;
const OPENAI_RESPONSES_CARD: &[u8] =
    br#"{"model":"gpt-4.1","input":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;

fn open(settings: &[u8]) -> Guardrails {
    Guardrails::open(settings).expect("open")
}

fn send_call<'a>(wire_format: &'a str, content: &'a [u8]) -> Call<'a> {
    Call {
        stage: Some(stage::SEND),
        grant: Some(grant::RW),
        message_kind: None,
        wire_format: Some(wire_format),
        content_type: Some("application/json"),
        path: Some("/v1/chat/completions"),
        deadline_ms: Some(5000),
        release_len: None,
        is_final: true,
        resend: false,
        content: Some(content),
        prior_tail: b"",
        meta: EngineMeta::default(),
    }
}

fn output_call<'a>(wire_format: &'a str, content: &'a [u8]) -> Call<'a> {
    Call {
        stage: Some(stage::OUTPUT),
        grant: Some(grant::RW),
        message_kind: None,
        wire_format: Some(wire_format),
        content_type: Some("application/json"),
        path: Some("/v1/chat/completions"),
        deadline_ms: Some(5000),
        release_len: Some(content.len()),
        is_final: true,
        resend: false,
        content: Some(content),
        prior_tail: b"",
        meta: EngineMeta::default(),
    }
}

#[test]
fn all_four_actions_and_all_seven_packs_open_cleanly() {
    for cfg in [
        AUDIT_CARD,
        BLOCK_CARD,
        MASK_CARD,
        STRIP_HIDDEN,
        br#"{"rules": {"pii.payment-card": {"action": "off"}}}"#,
    ] {
        assert!(Guardrails::open(cfg).is_ok(), "failed to open {:?}", cfg);
    }
    for pack in [
        "agent-safety",
        "coding-agents",
        "eu-national-ids",
        "health-identifiers",
        "india-identifiers",
        "owasp-llm-top-10",
        "payment-cards",
    ] {
        let cfg = format!(r#"{{"pack":"{pack}"}}"#);
        assert!(
            Guardrails::open(cfg.as_bytes()).is_ok(),
            "pack {pack} failed to open"
        );
    }
    // Legacy monitor/enforce mode keys are rejected.
    assert!(Guardrails::open(br#"{"default_mode": "enforce"}"#).is_err());
    assert!(Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#).is_err());
}

#[test]
fn stage_send_and_output_mask_strip_block_audit_work_end_to_end() {
    // 1. Mask on send + output under GRANT_RW emits Answer::Rewrite and Metric::Masked.
    let g_mask = open(MASK_CARD);
    let send_ans = decide(
        &g_mask,
        Point::ROUTE,
        &send_call("openai", OPENAI_CHAT_CARD),
        None,
        &mut Scratch::default(),
    );
    match send_ans {
        Answer::Rewrite(bytes, counts) => {
            let text = String::from_utf8(bytes).expect("utf8");
            assert!(!text.contains("4111 1111 1111 1111"), "{text}");
            assert!(counts.iter().any(|c| c.metric == Metric::Masked));
        }
        other => panic!("expected Rewrite on send mask, got {other:?}"),
    }
    let out_ans = decide(
        &g_mask,
        Point::ROUTE,
        &output_call("openai", OPENAI_CHAT_OUTPUT_CARD),
        None,
        &mut Scratch::default(),
    );
    match out_ans {
        Answer::Rewrite(bytes, counts) => {
            let text = String::from_utf8(bytes).expect("utf8");
            assert!(!text.contains("4111 1111 1111 1111"), "{text}");
            assert!(counts.iter().any(|c| c.metric == Metric::Masked));
        }
        other => panic!("expected Rewrite on output mask, got {other:?}"),
    }
    // Mask under GRANT_RO fails closed (requires prompt: rw).
    let mut ro_call = send_call("openai", OPENAI_CHAT_CARD);
    ro_call.grant = Some(grant::RO);
    assert!(matches!(
        decide(&g_mask, Point::ROUTE, &ro_call, None, &mut Scratch::default()),
        Answer::Fail(msg, _) if msg.contains("prompt: rw")
    ));

    // 2. Strip removes hidden characters under GRANT_RW.
    let g_strip = open(STRIP_HIDDEN);
    let hidden_text = "ab\u{E0041}\u{E0042}cd";
    let hidden =
        format!(r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"{hidden_text}"}}]}}"#);
    match decide(
        &g_strip,
        Point::ROUTE,
        &send_call("openai", hidden.as_bytes()),
        None,
        &mut Scratch::default(),
    ) {
        Answer::Rewrite(bytes, counts) => {
            let text = String::from_utf8(bytes).expect("utf8");
            assert!(text.contains(r#""content":"abcd""#), "{text}");
            assert!(counts.iter().any(|c| c.metric == Metric::Stripped));
        }
        other => panic!("expected Rewrite on strip, got {other:?}"),
    }

    // 3. Block rejects with operator message (no BUSBAR- code).
    let g_block = open(BLOCK_CARD);
    match decide(
        &g_block,
        Point::ROUTE,
        &send_call("responses", OPENAI_RESPONSES_CARD),
        None,
        &mut Scratch::default(),
    ) {
        Answer::Reject(msg, counts) => {
            assert!(msg.contains("pii.payment-card"), "unexpected msg: {msg}");
            assert!(!msg.contains("BUSBAR-"), "msg must not carry error code");
            assert!(counts.iter().any(|c| c.metric == Metric::Blocked));
        }
        other => panic!("expected Reject, got {other:?}"),
    }

    // 4. Audit abstains and records Detected + Audited.
    let g_audit = open(AUDIT_CARD);
    match decide(
        &g_audit,
        Point::ROUTE,
        &send_call("openai", OPENAI_CHAT_CARD),
        None,
        &mut Scratch::default(),
    ) {
        Answer::Abstain(counts) => {
            assert!(counts.iter().any(|c| c.metric == Metric::Detected));
            assert!(counts.iter().any(|c| c.metric == Metric::Audited));
        }
        other => panic!("expected Abstain on audit, got {other:?}"),
    }

    // 5. Clean traffic abstains.
    let clean = decide(
        &g_block,
        Point::ROUTE,
        &send_call("openai", OPENAI_CHAT_CLEAN),
        None,
        &mut Scratch::default(),
    );
    assert!(matches!(clean, Answer::Abstain(c) if c.is_empty()));
}

#[test]
fn engine_metadata_plane_hints_binary_frames_and_unsupported_formats_work_gracefully() {
    let g = open(MASK_CARD);

    // Binary frame (`S_MESSAGE_KIND = BINARY`): gracefully passes under default `opaque: pass`
    // and counts `Unscreened::Binary` instead of attempting JSON parsing.
    let mut bin = send_call("openai_realtime", &[0x00, 0xFF, 0xFE, 0x01]);
    bin.message_kind = Some(message_kind::BINARY);
    bin.content_type = Some("application/octet-stream");
    match decide(&g, Point::ROUTE, &bin, None, &mut Scratch::default()) {
        Answer::Abstain(counts) => {
            assert!(counts
                .iter()
                .any(|c| c.metric == Metric::Unscreened(Unscreened::Binary)));
        }
        other => panic!("expected Abstain for binary under opaque:pass, got {other:?}"),
    }

    // Decisions plane output (`wire_format: "decisions"` or engine `meta.plane: "decisions"`)
    // masks sensitive fields inside generic JSON cleanly.
    let dec_body = br#"{"results":[{"index":0,"document":{"text":"card 4111 1111 1111 1111"}}]}"#;
    let mut dec_call = output_call("", dec_body);
    dec_call.wire_format = None;
    dec_call.meta.plane = "decisions";
    match decide(&g, Point::ROUTE, &dec_call, None, &mut Scratch::default()) {
        Answer::Rewrite(bytes, counts) => {
            let text = String::from_utf8(bytes).expect("utf8");
            assert!(!text.contains("4111 1111 1111 1111"), "{text}");
            assert!(counts.iter().any(|c| c.metric == Metric::Masked));
        }
        other => panic!("expected Rewrite on decisions plane output, got {other:?}"),
    }

    // Future unknown textual plane under `unsupported_format: pass` gracefully abstains.
    let g_pass = open(
        br#"{"unsupported_format": "pass", "rules": {"pii.payment-card": {"action": "block"}}}"#,
    );
    let mut future = send_call("future-plane-v9", br#"{"x":"hello"}"#);
    future.meta.plane = "future";
    match decide(
        &g_pass,
        Point::ROUTE,
        &future,
        None,
        &mut Scratch::default(),
    ) {
        Answer::Abstain(counts) => {
            assert!(counts
                .iter()
                .any(|c| c.metric == Metric::Unscreened(Unscreened::UnknownFormat)));
        }
        other => panic!("expected Abstain under unsupported_format:pass, got {other:?}"),
    }

    // Tools plane with absent wire_format and application/json content_type must route to MCP
    // (preserving ToolArgs span kind) rather than being hijacked by json_generic.
    let g_tool_args = open(
        br#"{"rules": {"pii.payment-card": {"action_by_kind": {"user": "off", "tool_args": "block"}}}}"#,
    );
    let mcp_call_body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"card 4111 1111 1111 1111"}}}"#;
    let mut tools_call = send_call("", mcp_call_body);
    tools_call.wire_format = None;
    tools_call.content_type = Some("application/json");
    tools_call.meta.plane = "tools";
    match decide(
        &g_tool_args,
        Point::ROUTE,
        &tools_call,
        None,
        &mut Scratch::default(),
    ) {
        Answer::Reject(msg, counts) => {
            assert!(msg.contains("pii.payment-card"), "{msg}");
            assert!(counts.iter().any(|c| c.metric == Metric::Blocked));
        }
        other => panic!("expected MCP tool_args Reject on tools plane, got {other:?}"),
    }

    // Real decisions wire_format (`jev`) masks sensitive fields cleanly.
    let mut jev_call = output_call("jev", dec_body);
    jev_call.meta.plane = "decisions";
    match decide(&g, Point::ROUTE, &jev_call, None, &mut Scratch::default()) {
        Answer::Rewrite(bytes, counts) => {
            let text = String::from_utf8(bytes).expect("utf8");
            assert!(!text.contains("4111 1111 1111 1111"), "{text}");
            assert!(counts.iter().any(|c| c.metric == Metric::Masked));
        }
        other => panic!("expected Rewrite on jev decisions output, got {other:?}"),
    }
}

#[test]
fn output_gate_counts_held_json_media_before_the_tail_degrades() {
    let g = open(BLOCK_CARD);
    let head = br#"{"choices":["#;
    let body = br#"{"choices":[{"message":{"audio":{"data":"AAAA"}}}]}"#;
    let mut scratch = Scratch::default();
    let mut call = output_call("openai", body);
    call.is_final = false;
    call.release_len = Some(0);
    let answer = decide(&g, Point::ROUTE, &call, None, &mut scratch);
    assert!(matches!(answer, Answer::Abstain(c) if c.is_empty()));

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
fn point_notify_tap_audits_and_always_abstains() {
    let g = open(PACK_PAYMENT);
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
            assert!(counts.iter().any(|c| c.metric == Metric::WouldMask));
        }
        other => panic!("tap must abstain, got {other:?}"),
    }
}

#[test]
fn resend_suppresses_duplicate_metric_counts() {
    let g = open(PACK_PAYMENT);
    let mut call = send_call("openai", OPENAI_CHAT_CARD);
    call.resend = true;
    let ans = decide(&g, Point::NOTIFY, &call, None, &mut Scratch::default());
    assert!(matches!(ans, Answer::Abstain(counts) if counts.is_empty()));
}

#[test]
fn resend_still_enforces_at_gate_without_duplicate_counts() {
    let mut call = send_call("openai", OPENAI_CHAT_CARD);
    call.resend = true;
    let g_block = open(BLOCK_CARD);
    let ans_block = decide(&g_block, Point::ROUTE, &call, None, &mut Scratch::default());
    assert!(
        matches!(ans_block, Answer::Reject(_, ref counts) if counts.is_empty()),
        "gate block must still reject on resend with suppressed counts, got {ans_block:?}"
    );
    let g_mask = open(PACK_PAYMENT);
    let ans_mask = decide(&g_mask, Point::ROUTE, &call, None, &mut Scratch::default());
    assert!(
        matches!(ans_mask, Answer::Rewrite(_, ref counts) if counts.is_empty()),
        "gate mask must still rewrite on resend with suppressed counts, got {ans_mask:?}"
    );
}

#[test]
fn unrelated_route_stage_abstains_cleanly() {
    let g = open(PACK_PAYMENT);
    let call = Call::default();
    let ans = decide(&g, Point::ROUTE, &call, None, &mut Scratch::default());
    assert!(matches!(ans, Answer::Abstain(counts) if counts.is_empty()));
}

#[test]
fn failure_answers_and_signed_or_split_rejects_carry_telemetry_counts() {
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

    let g_signed =
        open(br#"{"signed_finding": "block", "rules": {"pii.payment-card": {"action": "block"}}}"#);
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
            assert!(counts.iter().any(|c| c.metric == Metric::Blocked));
            assert!(counts
                .iter()
                .any(|c| c.metric == Metric::Unscreened(Unscreened::Signed)));
        }
        other => panic!("expected Reject(Signed), got {other:?}"),
    }

    let g_split =
        open(br#"{"split_finding": "block", "rules": {"pii.payment-card": {"action": "block"}}}"#);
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
            assert!(counts.iter().any(|c| c.metric == Metric::Blocked));
            assert!(counts
                .iter()
                .any(|c| c.metric == Metric::Unscreened(Unscreened::SplitUnmasked)));
        }
        other => panic!("expected Reject(Split), got {other:?}"),
    }

    let g_tools = open(
        br#"{"rules": {"content.tool-args-schema": {"action": "block"}}, "params": {"content.tool-args-schema": {"tools": {"get_weather": {"type": "object", "required": ["city"]}}}}}"#,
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
            assert!(counts
                .iter()
                .any(|c| c.metric == Metric::Unscreened(Unscreened::NeedsWhole)));
        }
        other => panic!("expected Fail(NeedsWhole), got {other:?}"),
    }
}

#[test]
fn extreme_deadline_ms_does_not_panic_across_ffi() {
    let g = open(PACK_PAYMENT);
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

/// A view the way core encodes one, with facts, texts and records in core's order.
fn view_bytes(path: Option<&str>) -> Vec<u8> {
    use busbar_plugin_sdk::hook::{self as wire, tag};
    use busbar_plugin_sdk::records::{Reply, Writer};

    let mut r = Reply::new();
    r.put_fact(wire::S_STAGE, wire::STAGE_OUTPUT).expect("fact");
    r.put_fact(wire::S_GRANT, wire::GRANT_RW).expect("fact");
    r.put_fact(wire::S_MESSAGE_KIND, wire::MESSAGE_TEXT)
        .expect("fact");
    r.put_fact(wire::S_DEADLINE_MS, 900).expect("fact");
    r.put_fact(wire::S_RELEASE_LEN, 4).expect("fact");
    r.put_fact(wire::S_FINAL, 1).expect("fact");
    r.put_fact(wire::S_RESEND, 1).expect("fact");
    r.put_fact_text(wire::S_WIRE_FORMAT, "openai-chat")
        .expect("text");
    r.put_fact_text(wire::S_CONTENT_TYPE, "text/event-stream")
        .expect("text");
    r.put_fact_text(wire::S_HEAD_PATH, "/v1/realtime")
        .expect("text");
    if let Some(path) = path {
        r.put_fact_text(wire::S_PATH, path).expect("text");
    }
    for (name, value) in [("plane", "models"), ("provider", "openai")] {
        r.put_pair(tag::P_FIELD, name, value.as_bytes())
            .expect("field");
    }
    r.put(tag::CONTENT, b"content").expect("content");
    r.put(tag::PRIOR_TAIL, b"tail").expect("tail");
    r.as_bytes().to_vec()
}

#[test]
fn a_call_reads_every_signal_of_its_view() {
    let bytes = view_bytes(Some("/v1/chat/completions"));
    let call = Call::read(View::new(&bytes)).expect("view");
    assert_eq!(call.stage, Some(stage::OUTPUT));
    assert_eq!(call.grant, Some(grant::RW));
    assert_eq!(call.message_kind, Some(message_kind::TEXT));
    assert_eq!(call.deadline_ms, Some(900));
    assert_eq!(call.release_len, Some(4));
    assert!(call.is_final);
    assert!(call.resend);
    assert_eq!(call.wire_format, Some("openai-chat"));
    assert_eq!(call.content_type, Some("text/event-stream"));
    assert_eq!(call.path, Some("/v1/chat/completions"));
    assert_eq!(call.meta.plane, "models");
    assert_eq!(call.content, Some(b"content".as_slice()));
    assert_eq!(call.prior_tail, b"tail");

    // Without a request path the held exchange's head path serves.
    let bytes = view_bytes(None);
    let call = Call::read(View::new(&bytes)).expect("view");
    assert_eq!(call.path, Some("/v1/realtime"));

    let call = Call::read(View::new(&[])).expect("empty view");
    assert_eq!(call.stage, None);
    assert_eq!(call.path, None);
    assert!(!call.is_final && !call.resend);
    assert!(call.prior_tail.is_empty());
}

#[test]
fn a_gate_with_no_stated_grant_does_not_rewrite() {
    let g = open(MASK_CARD);
    let mut call = send_call("openai", OPENAI_CHAT_CARD);
    call.grant = None;
    assert!(matches!(
        decide(&g, Point::ROUTE, &call, None, &mut Scratch::default()),
        Answer::Fail(msg, _) if msg.contains("prompt: rw")
    ));
}

#[test]
fn a_failure_names_the_guardrail_that_caused_it() {
    let whole = open(
        br#"{"rules": {"content.tool-args-schema": {"action": "block"}}, "params": {"content.tool-args-schema": {"tools": {"get_weather": {"type": "object"}}}}}"#,
    );
    let mut windowed = output_call("openai", b"data: {\"choices\":[]}\n\n");
    windowed.content_type = Some("text/event-stream");
    windowed.is_final = false;
    let budget = open(br#"{"rules": {"pii.email": {"action": "mask"}}}"#);
    let many = "a@b.co ".repeat(1_200);
    let mut long = send_call("text", many.as_bytes());
    long.content_type = Some("text/plain");
    for (g, call, id) in [
        (&whole, &windowed, "content.tool-args-schema"),
        (&budget, &long, "pii.email"),
    ] {
        match decide(g, Point::ROUTE, call, None, &mut Scratch::default()) {
            Answer::Fail(msg, _) => assert!(msg.contains(id), "{msg}"),
            other => panic!("expected a failure naming {id}, got {other:?}"),
        }
    }
}

/// Core reads a counter by its position in the plugin's declarations, so each count must reach its own.
#[test]
fn every_count_adds_to_the_counter_declared_for_it() {
    let id = "pii.email";
    let count = |metric, guardrail: Option<&str>| Count {
        metric,
        guardrail: guardrail.map(Into::into),
        direction: Direction::Send,
    };
    for (metric, position) in [
        (Metric::Detected, 0),
        (Metric::Audited, 1),
        (Metric::Masked, 2),
        (Metric::Stripped, 3),
        (Metric::Blocked, 4),
        (Metric::WouldMask, 5),
        (Metric::WouldStrip, 6),
        (Metric::WouldBlock, 7),
    ] {
        assert_eq!(series(&count(metric, Some(id))), (position, id));
    }
    for (reason, label) in [
        (Unscreened::Binary, "binary"),
        (Unscreened::UnknownFormat, "unknown_format"),
        (Unscreened::Deadline, "deadline"),
        (Unscreened::ModuleError, "module_error"),
        (Unscreened::BudgetExhausted, "budget_exhausted"),
        (Unscreened::NeedsWhole, "needs_whole"),
        (Unscreened::ShortTail, "short_tail"),
        (Unscreened::SplitUnmasked, "split_unmasked"),
        (Unscreened::Signed, "signed"),
        (Unscreened::Degraded, "degraded"),
    ] {
        assert_eq!(series(&count(Metric::Unscreened(reason), None)), (8, label));
    }
}
