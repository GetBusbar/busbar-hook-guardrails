// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end behaviour of `screen` on real wire shapes, streaming windows, framing, and settings regressions.

pub mod common;

use std::time::Instant;

use busbar_hook_guardrails::framing::crc32;
use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Grant, Guardrails, Input, MessageKind, Metric, RejectReason,
    Role, Scratch, Unscreened, Verdict,
};
use common::{has_metric as has, input, ENFORCE_CARD, JSON, MONITOR_CARD, SSE};

fn chat_input<'a>(bytes: &'a [u8], dir: Direction, role: Role, ct: &'a str) -> Input<'a> {
    input(bytes, dir, role, "openai_chat", ct)
}

fn out_input<'a>(bytes: &'a [u8], role: Role, wire: &'a str, ct: &'a str) -> Input<'a> {
    input(bytes, Direction::Output, role, wire, ct)
}

fn out_gate_input<'a>(bytes: &'a [u8], wire: &'a str, ct: &'a str) -> Input<'a> {
    input(bytes, Direction::Output, Role::Gate, wire, ct)
}

fn gate_input<'a>(bytes: &'a [u8], direction: Direction, wire: &'a str, ct: &'a str) -> Input<'a> {
    input(bytes, direction, Role::Gate, wire, ct)
}

fn sse_tail_input<'a>(bytes: &'a [u8], role: Role, tail: &'a [u8]) -> Input<'a> {
    Input {
        prior_tail: tail,
        ..input(bytes, Direction::Output, role, "openai_chat", SSE)
    }
}

fn path_input<'a>(
    bytes: &'a [u8],
    dir: Direction,
    role: Role,
    wire: &'a str,
    path: &'a str,
) -> Input<'a> {
    let ct = if wire == "mcp" { JSON } else { SSE };
    Input {
        path,
        ..input(bytes, dir, role, wire, ct)
    }
}

fn n(v: &Verdict, m: Metric) -> usize {
    v.counts.iter().filter(|c| c.metric == m).count()
}

fn n_for(v: &Verdict, m: Metric, g: &str) -> usize {
    v.counts
        .iter()
        .filter(|c| c.metric == m && c.guardrail.as_deref() == Some(g))
        .count()
}

fn counted(v: &Verdict, m: Metric, gid: &str) -> bool {
    n_for(v, m, gid) > 0
}

fn delta(text: &str) -> String {
    format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n")
}

const FINISH: &str =
    "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n";

/// One AWS event-stream message with valid prelude and message CRCs.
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
    let pc = crc32(&out[..8]);
    out.extend_from_slice(&pc.to_be_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(payload.as_bytes());
    let mc = crc32(&out);
    out.extend_from_slice(&mc.to_be_bytes());
    out
}

/// Every frame of `buf` has a total length that tiles the buffer and correct prelude and message CRCs.
fn frames_valid(buf: &[u8]) -> bool {
    let be = |at: usize| u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
    let mut pos = 0;
    while pos < buf.len() {
        if pos + 16 > buf.len() {
            return false;
        }
        let total = be(pos) as usize;
        if total < 16 || pos + total > buf.len() {
            return false;
        }
        if crc32(&buf[pos..pos + 8]) != be(pos + 8) {
            return false;
        }
        if crc32(&buf[pos..pos + total - 4]) != be(pos + total - 4) {
            return false;
        }
        pos += total;
    }
    true
}
#[test]
fn openai_request_card_is_blocked_in_160() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body =
        br#"{"model":"m","messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
    assert!(v.counts.iter().any(|c| c.metric == Metric::Blocked));
}

#[test]
fn clean_request_abstains() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"model":"m","messages":[{"role":"user","content":"hello there"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}

#[test]
fn sse_value_split_across_events_is_blocked_in_160() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card 4111 1111\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" 1111 1111 ok\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
    );
    let v = g.screen(
        &input(
            body.as_bytes(),
            Direction::Output,
            Role::Gate,
            "openai_chat",
            "text/event-stream",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
}

#[test]
fn match_running_into_the_holdback_is_deferred() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card 4111 1111 1111 1111\"}}]}\n\n";
    let mut i = input(
        body.as_bytes(),
        Direction::Output,
        Role::Gate,
        "openai_chat",
        "text/event-stream",
    );
    i.is_final = false;
    i.release_len = Some(10);
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(
        v.decision,
        Decision::Abstain,
        "the next window sees it whole"
    );
}

#[test]
fn tap_never_changes_traffic_and_counts_would_mask() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Tap,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(v.counts.iter().any(|c| c.metric == Metric::WouldMask));
}

/// Role (`tap` vs `gate`) is determined strictly by the host hook attachment, not by a per-rule
/// `mode` setting. Legacy `mode` / `default_mode` keys are refused at open, and one compiled
/// instance serves both `Role::Gate` (enforcing actions inline) and `Role::Tap` (audit-only).
#[test]
fn same_instance_serves_both_tap_and_gate_roles() {
    assert!(
        Guardrails::open(br#"{"default_mode": "enforce"}"#).is_err(),
        "legacy default_mode must be refused at open"
    );
    assert!(
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#).is_err(),
        "legacy per-rule mode must be refused at open"
    );

    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"}]}"#;
    let card = |v: &busbar_hook_guardrails::Verdict, m: Metric| {
        v.counts
            .iter()
            .any(|c| c.metric == m && c.guardrail.as_deref() == Some("pii.payment-card"))
    };
    let gate = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        gate.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));
    assert!(card(&gate, Metric::Detected), "{:?}", gate.counts);
    assert!(card(&gate, Metric::Blocked), "{:?}", gate.counts);

    let tap = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Tap,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(tap.decision, Decision::Abstain);
    assert!(card(&tap, Metric::Detected), "{:?}", tap.counts);
    assert!(card(&tap, Metric::WouldBlock), "{:?}", tap.counts);
}

#[test]
fn block_in_history_shadow_audits_block_in_new_turn_refuses() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "block"}}}"#).expect("open");
    let history = br#"{"messages":[{"role":"user","content":"4111111111111111"},{"role":"assistant","content":"ok"},{"role":"user","content":"thanks"}]}"#;
    let v = g.screen(
        &input(
            history,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(v.counts.iter().any(|c| c.metric == Metric::Detected));
    assert!(v.counts.iter().any(|c| c.metric == Metric::Audited));
    let new = br#"{"messages":[{"role":"assistant","content":"ok"},{"role":"user","content":"4111111111111111"}]}"#;
    let v = g.screen(
        &input(
            new,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));
}

#[test]
fn logprobs_request_is_refused_when_configured() {
    let g = Guardrails::open(br#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {}}}"#)
        .expect("open");
    let body = br#"{"logprobs":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "openai_chat",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Reject(RejectReason::Logprobs));
}

#[test]
fn ro_grant_blocks_cleanly_and_mask_requires_rw_grant() {
    let g_block = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"4111111111111111"}]}"#;
    let mut i = input(
        body,
        Direction::Send,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.grant = Grant::Ro;
    let v = g_block.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));

    let g_mask =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#).expect("open");
    let v_ro = g_mask.screen(&i, &mut Scratch::default());
    assert_eq!(v_ro.decision, Decision::Fail(FailReason::Grant));

    i.grant = Grant::Rw;
    let v_rw = g_mask.screen(&i, &mut Scratch::default());
    match v_rw.decision {
        Decision::Rewrite(ref bytes) => {
            let text = std::str::from_utf8(bytes).expect("utf8");
            assert!(text.contains("************1111"), "{text}");
            assert!(!text.contains("4111111111111111"), "{text}");
        }
        other => panic!("expected Rewrite under Grant::Rw, got {other:?}"),
    }
    assert!(has(&v_rw, Metric::Masked), "{:?}", v_rw.counts);
}

#[test]
fn unknown_text_format_fails_closed_for_gates_only() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = b"{\"x\":1}";
    let v = g.screen(
        &input(
            body,
            Direction::Send,
            Role::Gate,
            "nope",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Reject(RejectReason::UnknownFormat));
    let v = g.screen(
        &input(body, Direction::Send, Role::Tap, "nope", "application/json"),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}

#[test]
fn anthropic_thinking_is_signed_and_blocked_without_editing() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"content":[{"type":"thinking","thinking":"card 4111111111111111","signature":"abc"},{"type":"text","text":"done"}]}"#;
    let v = g.screen(
        &input(
            body,
            Direction::Output,
            Role::Gate,
            "anthropic_messages",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(_))
    ));
    assert!(v.counts.iter().any(|c| c.metric == Metric::Blocked));
}

#[test]
fn tap_counts_a_whole_call_finding_as_would_block() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {}}, "params": {"content.size": {"max_body_bytes": 10}}}"#,
    )
    .expect("open");
    let body = br#"{"messages":[{"role":"user","content":"hello there"}]}"#;
    let v = g.screen(
        &chat_input(body, Direction::Send, Role::Tap, "application/json"),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(has(&v, Metric::WouldBlock), "{:?}", v.counts);
    assert!(!has(&v, Metric::Blocked), "{:?}", v.counts);
}

#[test]
fn history_findings_are_shadow_audited_under_block_scope_new() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"},{"role":"assistant","content":"ok"},{"role":"user","content":"thanks"}]}"#;
    let v = g.screen(
        &chat_input(body, Direction::Send, Role::Gate, "application/json"),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(!has(&v, Metric::Masked), "{:?}", v.counts);
    assert!(!has(&v, Metric::Blocked), "{:?}", v.counts);
    assert!(has(&v, Metric::Detected), "{:?}", v.counts);
    assert!(has(&v, Metric::Audited), "{:?}", v.counts);
    // A tap counts no history finding either.
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let v = g.screen(
        &chat_input(body, Direction::Send, Role::Tap, "application/json"),
        &mut Scratch::default(),
    );
    assert!(!has(&v, Metric::WouldMask), "{:?}", v.counts);
}

#[test]
fn tap_counts_a_value_ending_at_the_prior_tail_boundary() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let tail = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card 4111 1111 1111 1111",
    );
    let bytes = concat!(
        "\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
    );
    let mut i = chat_input(
        bytes.as_bytes(),
        Direction::Output,
        Role::Tap,
        "text/event-stream",
    );
    i.prior_tail = tail.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::WouldMask), "{:?}", v.counts);
    // A gate already handled it before releasing it.
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    i.role = Role::Gate;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
}

#[test]
fn gate_blocks_an_open_stream_match_that_is_released_now() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let e1 = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card 4111 1111 1111 1111\"}}]}\n\n";
    let e2 = "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"hello world, hello world\"}}]}\n\n";
    let body = format!("{e1}{e2}");
    let mut i = chat_input(
        body.as_bytes(),
        Direction::Output,
        Role::Gate,
        "text/event-stream",
    );
    i.is_final = false;
    // The card's event is released by this call; only part of the second event is held back.
    i.release_len = Some(e1.len() + 4);
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
}

#[test]
fn degraded_window_blocks_secret_without_json_splice() {
    let g = Guardrails::open(br#"{"rules": {"secrets.db-uri/keyvalue": {"action": "block"}}}"#)
        .expect("open");
    let mut i = chat_input(
        br#"jdbc url password=abc\"x and more"}}]}"#,
        Direction::Output,
        Role::Gate,
        "application/json",
    );
    i.prior_tail = br#"{"choices":[{"message":{"content":""#;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "secrets.db-uri"
    ));
}

#[test]
fn unedited_finding_in_the_holdback_is_counted_once_by_the_window_that_releases_it() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"action": "block", "action_by_kind": {"reasoning": "audit"}}}}"#,
    )
    .expect("open");
    let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"card 4111 1111 1111 1111 ok\"}}]}\n\n";
    let mut i = chat_input(
        body.as_bytes(),
        Direction::Output,
        Role::Gate,
        "text/event-stream",
    );
    i.is_final = false;
    i.release_len = Some(5);
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert!(!has(&v, Metric::Audited), "{:?}", v.counts);
    // The held-back bytes lead the next (here: final) window, which counts the finding.
    i.is_final = true;
    i.release_len = None;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::Audited), "{:?}", v.counts);
}

#[test]
fn bad_settings_fail_at_open() {
    for bad in [
        r#"{"rulez": {"pii.payment-card": {}}}"#,
        r#"{"split_findng": "block"}"#,
        r#"{"rules": {"pii.payment_card": {}}}"#,
        r#"{"rules": {"pii.payment-card": {"threshold": 2.0}}}"#,
        r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#,
        r#"{"params": {"no.such-guardrail": {}}}"#,
    ] {
        assert!(Guardrails::open(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn guardrail_scoped_family_key_enforces_its_rules() {
    let g = Guardrails::open(br#"{"rules": {"secrets.gitleaks/@cloud": {"action": "block"}}}"#)
        .expect("open");
    let key = "AKIA{-}Z7VRSQ5TJN2XMPLQ".replace("{-}", "");
    let body = format!(r#"{{"messages":[{{"role":"user","content":"my key {key} here"}}]}}"#);
    let v = g.screen(
        &chat_input(
            body.as_bytes(),
            Direction::Send,
            Role::Gate,
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?}",
        v.decision
    );
}

#[test]
fn glob_threshold_override_applies() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.ca-sin/*": {"action": "block", "threshold": 0.4}}}"#)
            .expect("open");
    // No context word: base confidence 0.5, below the definition's 0.8 but above the override.
    let body = br#"{"messages":[{"role":"user","content":"ref 193 456 787 ok"}]}"#;
    let v = g.screen(
        &chat_input(body, Direction::Send, Role::Gate, "application/json"),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?}",
        v.decision
    );
}

/// `action: audit` abstains on both tap and gate while counting `detected` and `audited`.
#[test]
fn audit_action_audits_without_blocking_on_tap_and_gate() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "audit"}}}"#).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;
    for role in [Role::Tap, Role::Gate] {
        let mut i = out_input(body, role, "openai_chat", "application/json");
        i.direction = Direction::Send;
        let v = g.screen(&i, &mut Scratch::default());
        assert_eq!(v.decision, Decision::Abstain, "{role:?}");
        assert!(has(&v, Metric::Detected), "{role:?} {:?}", v.counts);
        assert!(has(&v, Metric::Audited), "{role:?} {:?}", v.counts);
        assert!(!has(&v, Metric::Blocked), "{role:?} {:?}", v.counts);
        assert!(!has(&v, Metric::WouldBlock), "{role:?} {:?}", v.counts);
    }
}

/// R12: a tap on a plain-text unit sees a value split across two windows whole through PRIOR_TAIL.
#[test]
fn tap_sees_a_plain_text_value_split_across_windows() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let mut i = out_input(b" 1111 1111 thanks", Role::Tap, "text", "text/plain");
    i.prior_tail = b"hello card 4111 1111";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::WouldMask), "{:?}", v.counts);
    // R13 / R44: plain text loses nothing when continued: it is not degraded.
    assert!(
        !has(&v, Metric::Unscreened(Unscreened::Degraded)),
        "{:?}",
        v.counts
    );
}

/// R12: a gate blocks a value straddling the window boundary and counts it split.
#[test]
fn gate_blocks_a_split_plain_text_value() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = out_input(b" 1111 1111 thanks", Role::Gate, "text", "text/plain");
    i.prior_tail = b"hello card 4111 1111";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
    assert!(
        has(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
        "{:?}",
        v.counts
    );
    assert!(has(&v, Metric::Blocked), "{:?}", v.counts);
}

/// R13 / R44: a continued plain-text window blocks a card after a literal backslash.
#[test]
fn continued_plain_text_is_not_checked_as_json() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = out_input(
        br"path C:\4111 1111 1111 1111 end",
        Role::Gate,
        "text",
        "text/plain",
    );
    i.prior_tail = b"earlier text ";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
}

const GEMINI_TAIL: &str =
    r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"pay","args":{"note":"x","#;

/// R43 / R183: in a degraded JSON window, block-only mode refuses both bare numbers and strings cleanly.
#[test]
fn degraded_window_blocks_card_without_splicing_json() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = out_input(
        br#""card": 4111111111111111}}}]}}]}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.prior_tail = GEMINI_TAIL.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
    let mut i = out_input(
        br#""card": "4111111111111111"}}}]}}]}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.prior_tail = GEMINI_TAIL.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(
        v.decision,
        Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"
    ));
}

/// R45: a tap defers a match running into the end of an open window; an empty final window counts it from
/// PRIOR_TAIL.
#[test]
fn tap_counts_a_deferred_match_on_an_empty_final_window() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let first = b"contact card 4111 1111 1111 1111";
    let mut i = out_input(first, Role::Tap, "text", "text/plain");
    i.is_final = false;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(!has(&v, Metric::WouldMask), "{:?}", v.counts);
    let mut i = out_input(b"", Role::Tap, "text", "text/plain");
    i.prior_tail = first;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert!(has(&v, Metric::WouldMask), "{:?}", v.counts);
}

/// R33: a tap defers a card that ends an open SSE delta stream; the next window counts it once, even though its
/// raw end lies before the closing bytes of its event in PRIOR_TAIL.
#[test]
fn tap_counts_a_deferred_sse_finding_in_the_next_window() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let w1: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"pay 4111 1111 1111 1111\"}}]}\n\n";
    let w2: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" thanks\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    let mut i = out_input(w1, Role::Tap, "openai_chat", "text/event-stream");
    i.is_final = false;
    let v1 = g.screen(&i, &mut Scratch::default());
    assert_eq!(n(&v1, Metric::WouldMask), 0, "deferred: {:?}", v1.counts);

    let mut i = out_input(w2, Role::Tap, "openai_chat", "text/event-stream");
    i.prior_tail = w1;
    i.tail_at_start = true;
    let v2 = g.screen(&i, &mut Scratch::default());
    assert_eq!(n(&v2, Metric::WouldMask), 1, "{:?}", v2.counts);
}

fn anthropic_tap_split(
    g: &Guardrails,
    body: &str,
    cut: usize,
    tail_at_start: bool,
) -> (usize, usize) {
    let (v1, v2) = anthropic_tap_windows(g, body, cut, tail_at_start);
    (n(&v1, Metric::WouldMask), n(&v2, Metric::WouldMask))
}

fn anthropic_tap_windows(
    g: &Guardrails,
    body: &str,
    cut: usize,
    tail_at_start: bool,
) -> (Verdict, Verdict) {
    tap_windows(g, "anthropic_messages", SSE, body, cut, tail_at_start)
}

fn tap_windows(
    g: &Guardrails,
    wire: &str,
    ct: &str,
    body: &str,
    cut: usize,
    tail_at_start: bool,
) -> (Verdict, Verdict) {
    let (first, rest) = body.as_bytes().split_at(cut);
    let mut i = out_input(first, Role::Tap, wire, ct);
    i.is_final = false;
    let v1 = g.screen(&i, &mut Scratch::default());

    let mut i = out_input(rest, Role::Tap, wire, ct);
    i.prior_tail = first;
    i.tail_at_start = tail_at_start;
    let v2 = g.screen(&i, &mut Scratch::default());
    (v1, v2)
}

#[test]
fn plain_tap_settles_a_trailing_domain_dot_on_empty_final() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    for tail_at_start in [false, true] {
        for (body, expected) in [("john@acme.co.", (0, 1)), ("john@acme.co. ", (1, 0))] {
            let (before, after) =
                tap_windows(&g, "text", "text/plain", body, body.len(), tail_at_start);
            for metric in [Metric::Detected, Metric::Audited] {
                assert_eq!(
                    (n(&before, metric), n(&after, metric)),
                    expected,
                    "{body:?}"
                );
            }
        }
    }
}

#[test]
fn plain_tap_waits_for_a_complete_utf8_domain_separator_or_delimiter() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    let first = "john@acme.co";
    for (ch, rest) in [('．', "uk now"), ('－', "uk.org now"), ('！', " now")] {
        let body = format!("{first}{ch}{rest}");
        for cut in first.len() + 1..first.len() + ch.len_utf8() {
            for tail_at_start in [false, true] {
                let (before, after) =
                    tap_windows(&g, "text", "text/plain", &body, cut, tail_at_start);
                for metric in [Metric::Detected, Metric::Audited] {
                    assert_eq!(
                        (n(&before, metric), n(&after, metric)),
                        (0, 1),
                        "{ch} cut {cut}"
                    );
                }
            }
        }
    }
}

#[test]
fn chat_tap_settles_a_snapshot_email_at_the_content_quote() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    let body = r#"{"choices":[{"message":{"content":"john@acme.co."}}]}"#;
    let quote = body.rfind('"').unwrap();
    for cut in quote..=body.len() {
        let (before, after) = tap_windows(&g, "openai_chat", JSON, body, cut, true);
        let expected = if cut == quote { (0, 1) } else { (1, 0) };
        for metric in [Metric::Detected, Metric::Audited] {
            assert_eq!(
                (n(&before, metric), n(&after, metric)),
                expected,
                "cut {cut}"
            );
        }
    }
}

#[test]
fn responses_tap_settles_an_email_when_an_escaped_delimiter_finishes() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    let first = r#"data: {"type":"response.output_text.done","text":"john@acme.co."#;
    for escape in [r"\u0020", r"\n", r"\u3000"] {
        let body = format!("{first}{escape}\"}}\n\n");
        let end = first.len() + escape.len();
        for cut in first.len()..=end {
            let (before, after) = tap_windows(&g, "openai_responses", SSE, &body, cut, true);
            let expected = if cut < end { (0, 1) } else { (1, 0) };
            for metric in [Metric::Detected, Metric::Audited] {
                assert_eq!(
                    (n(&before, metric), n(&after, metric)),
                    expected,
                    "{escape} cut {cut}"
                );
            }
        }
    }
}

#[test]
fn responses_tap_counts_a_delta_email_once_across_completion_type_splits() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    let first = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"john@acme.co.\"}\n\n";
    let body = format!("{first}data: {{\"type\":\"response.completed\"}}\n\n");
    let end = body.rfind('"').unwrap();
    for cut in first.len()..=body.len() {
        for tail_at_start in [false, true] {
            let (before, after) =
                tap_windows(&g, "openai_responses", SSE, &body, cut, tail_at_start);
            for metric in [Metric::Detected, Metric::Audited] {
                assert_eq!(n(&before, metric) + n(&after, metric), 1, "cut {cut}");
                if cut < end {
                    assert_eq!(n(&before, metric), 0, "cut {cut}");
                }
            }
        }
    }
}

#[test]
fn responses_tap_counts_a_deferred_email_when_the_snapshot_string_closes() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    let first = r#"data: {"type":"response.output_text.done","text":"john@acme.co."#;
    let body = format!("{first}\"}}\n\n");
    for cut in first.len()..=body.len() {
        for tail_at_start in [false, true] {
            let (before, after) =
                tap_windows(&g, "openai_responses", SSE, &body, cut, tail_at_start);
            let expected = if cut == first.len() { (0, 1) } else { (1, 0) };
            for metric in [Metric::Detected, Metric::Audited] {
                assert_eq!(
                    (n(&before, metric), n(&after, metric)),
                    expected,
                    "cut={cut}, tail_at_start={tail_at_start}"
                );
            }
        }
    }
}

#[test]
fn anthropic_tap_resyncs_at_a_bare_event_field_before_a_stop() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    for eol in ["\n", "\r", "\r\n"] {
        let first = format!(
            "event{eol}data: {{\"index\":0,\"delta\":{{\"text\":\"pay 4111 1111 1111 1111\"}}}}{eol}{eol}"
        );
        let body = format!("{first}event: content_block_stop\ndata: {{\"index\":0}}\n\n");
        assert_eq!(anthropic_tap_split(&g, &body, first.len(), false), (0, 1));
    }
}

#[test]
fn anthropic_tap_counts_a_trailing_card_once_across_stop_type_splits() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    for (index, stop) in [
        (0, r#"{"type":"content_block_stop","index":0}"#),
        (1, r#"{"index":1,"type":"content_block_stop"}"#),
        (1, r#"{"type":"content_block_stop","index":1}"#),
    ] {
        let body = format!(
            "event: content_block_delta\n\
             data: {{\"type\":\"content_block_delta\",\"index\":{index},\"delta\":{{\"text\":\"pay 4111 1111 1111 1111\"}}}}\n\n\
             event: content_block_stop\ndata: {stop}\n\n"
        );
        let start = body.rfind("content_block_stop").unwrap();
        for cut in start..=start + "content_block_stop".len() {
            for tail_at_start in [false, true] {
                let (before, after) = anthropic_tap_split(&g, &body, cut, tail_at_start);
                assert_eq!(
                    before + after,
                    1,
                    "{stop} at {cut}, tail_at_start={tail_at_start}: {before} then {after}"
                );
            }
        }
    }
}

#[test]
fn anthropic_tap_waits_for_the_stop_index_before_closing_block_zero() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let body = concat!(
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"text\":\"pay 4111 1111 1111 1111\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    let start = body.find("data: {\"type\":\"content_block_stop").unwrap();
    let end = body.find("\"index\":1}").unwrap() + "\"index\":1".len();
    for cut in start..=end {
        for tail_at_start in [false, true] {
            assert_eq!(
                anthropic_tap_split(&g, body, cut, tail_at_start),
                (0, 1),
                "at {cut}, tail_at_start={tail_at_start}"
            );
        }
    }
}

#[test]
fn anthropic_data_only_tap_counts_the_stop_when_both_type_and_index_are_known() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    // A known index needs the type's closing quote. A trailing number needs
    // its delimiter, and an omitted index only defaults to zero at object end.
    for (stop, delimiter) in [
        (r#"{"index":0,"type":"content_block_stop"}"#, '"'),
        (r#"{"type":"content_block_stop","index":0}"#, '}'),
        (r#"{"type":"content_block_stop"}"#, '}'),
    ] {
        let body = format!(
            "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"text\":\"pay 4111 1111 1111 1111\"}}}}\n\n\
             data: {stop}\n\n"
        );
        let start = body.find("content_block_stop").unwrap();
        let closed_at = body.rfind(delimiter).unwrap();
        for cut in start..=body.len() {
            for tail_at_start in [false, true] {
                assert_eq!(
                    anthropic_tap_split(&g, &body, cut, tail_at_start),
                    if cut <= closed_at { (0, 1) } else { (1, 0) },
                    "{stop} at {cut}, tail_at_start={tail_at_start}"
                );
            }
        }
    }
}

#[test]
fn anthropic_tap_counts_a_stop_header_after_its_data_once() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let delta = "data: {\"index\":0,\"delta\":{\"text\":\"pay 4111 1111 1111 1111\"}}\n\n";
    for (data, typed) in [
        (r#"{"index":0}"#, false),
        (r#"{"type":"content_block_stop","index":0}"#, true),
    ] {
        let body = format!("{delta}data: {data}\nevent: content_block_stop\n\n");
        let header = body.find("event:").unwrap();
        for cut in header..=body.len() {
            for tail_at_start in [false, true] {
                let (before, after) = anthropic_tap_split(&g, &body, cut, tail_at_start);
                assert_eq!(
                    before + after,
                    1,
                    "{data} at {cut}, tail_at_start={tail_at_start}"
                );
                if !typed && cut < header + "event: content_block_stop".len() {
                    assert_eq!(before, 0, "incomplete stop header at {cut}");
                }
            }
        }
    }
}

#[test]
fn anthropic_tap_keeps_an_unindexed_partial_delta_out_of_block_zero() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    for suffix in [r#","index":1}"#, r#","index":0}"#, "}"] {
        let first = concat!(
            "data: {\"index\":0,\"delta\":{\"text\":\"pay 4111 1111 1111 1111\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\" now\"}",
        );
        let body =
            format!("{first}{suffix}\n\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n");
        for cut in first.len() - 2..first.len() + suffix.len() {
            for tail_at_start in [false, true] {
                assert_eq!(
                    anthropic_tap_split(&g, &body, cut, tail_at_start),
                    (0, 1),
                    "{suffix} at {cut}, tail_at_start={tail_at_start}"
                );
            }
        }
    }
}

#[test]
fn anthropic_tap_counts_a_card_joined_only_when_the_trailing_index_arrives() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let first = concat!(
        "data: {\"index\":1,\"delta\":{\"text\":\"pay 4111 1111\"}}\n\n",
        "data: {\"delta\":{\"text\":\" 1111 1111 now\"},",
    );
    let body = format!("{first}\"index\":1}}\n\n");
    for tail_at_start in [false, true] {
        assert_eq!(
            anthropic_tap_split(&g, &body, first.len(), tail_at_start),
            (0, 1)
        );
    }
}

#[test]
fn anthropic_tap_waits_for_the_left_word_boundary_of_a_pending_delta() {
    let g = Guardrails::open(
        br#"{
            "rules": {"content.keywords": {}},
            "params": {"content.keywords": {"lists": {"words": ["art"]}}}
        }"#,
    )
    .expect("open");
    for (prefix, index, expected) in [("c", 0, 0), ("see ", 0, 1), ("c", 1, 1)] {
        let first = format!(
            "data: {{\"index\":0,\"delta\":{{\"text\":\"{prefix}\"}}}}\n\n\
             data: {{\"delta\":{{\"text\":\"art now\"}},"
        );
        let body = format!("{first}\"index\":{index}}}\n\n");
        for tail_at_start in [false, true] {
            let (before, after) = anthropic_tap_windows(&g, &body, first.len(), tail_at_start);
            assert_eq!(
                (n(&before, Metric::Detected), n(&after, Metric::Detected)),
                (0, expected),
                "{prefix:?}, index={index}, tail_at_start={tail_at_start}"
            );
        }
    }
}

#[test]
fn anthropic_tap_counts_only_the_assembled_email_after_a_late_index() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    let first = concat!(
        "data: {\"index\":0,\"delta\":{\"text\":\"contact john\"}}\n\n",
        "data: {\"delta\":{\"text\":\"doe@acme.io now\"},",
    );
    let body = format!("{first}\"index\":0}}\n\n");
    for tail_at_start in [false, true] {
        let (before, after) = anthropic_tap_windows(&g, &body, first.len(), tail_at_start);
        for metric in [Metric::Detected, Metric::Audited] {
            assert_eq!((n(&before, metric), n(&after, metric)), (0, 1));
        }
    }
}

#[test]
fn anthropic_tap_counts_an_email_once_across_a_pending_domain_label() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    let prefix = "data: {\"index\":0,\"delta\":{\"text\":\"john@acme.co.\"}}\n\n";
    let first = format!("{prefix}data: {{\"delta\":{{\"text\":\"uk now\"}},");
    for index in [0, 1] {
        let body = format!("{first}\"index\":{index}}}\n\n");
        for cut in prefix.len()..=first.len() {
            for tail_at_start in [false, true] {
                let (before, after) = anthropic_tap_windows(&g, &body, cut, tail_at_start);
                for metric in [Metric::Detected, Metric::Audited] {
                    assert_eq!(
                        (n(&before, metric), n(&after, metric)),
                        (0, 1),
                        "index={index} at {cut}, tail_at_start={tail_at_start}"
                    );
                }
            }
        }
    }
}

#[test]
fn anthropic_tap_defers_normalised_domain_separators() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    for (separator, extension) in [("．", "uk now"), ("－", "uk.org now")] {
        let first =
            format!("data: {{\"index\":0,\"delta\":{{\"text\":\"john@acme.co{separator}\"}}}}\n\n");
        for suffix in [extension, " now"] {
            let body =
                format!("{first}data: {{\"index\":0,\"delta\":{{\"text\":\"{suffix}\"}}}}\n\n");
            let (before, after) = anthropic_tap_windows(&g, &body, first.len(), false);
            for metric in [Metric::Detected, Metric::Audited] {
                assert_eq!(
                    (n(&before, metric), n(&after, metric)),
                    (0, 1),
                    "separator={separator}, suffix={suffix:?}"
                );
            }
        }
    }
}

#[test]
fn anthropic_tap_waits_for_an_email_after_a_leading_separator() {
    let g = Guardrails::open(br#"{"rules":{"pii.email":{}}}"#).expect("open");
    for sep in [".", "+", "-", "%"] {
        let first = format!(
            "data: {{\"index\":0,\"delta\":{{\"text\":\"contact john\"}}}}\n\n\
             data: {{\"delta\":{{\"text\":\"{sep}doe@acme.io now\"}},"
        );
        for index in [0, 1] {
            let body = format!("{first}\"index\":{index}}}\n\n");
            for tail_at_start in [false, true] {
                let (before, after) = anthropic_tap_windows(&g, &body, first.len(), tail_at_start);
                for metric in [Metric::Detected, Metric::Audited] {
                    assert_eq!(
                        (n(&before, metric), n(&after, metric)),
                        (0, 1),
                        "{sep} {index}"
                    );
                }
            }
        }
    }
}

fn assert_anthropic_word_replay(data: &str, suffix: &str, expected: usize) {
    let g = Guardrails::open(
        br#"{
            "rules": {"content.keywords": {}},
            "params": {"content.keywords": {"lists": {"words": ["art", "other"]}}}
        }"#,
    )
    .expect("open");
    let prefix = "data: {\"index\":0,\"delta\":{\"text\":\"c\"}}\n\n";
    let first = format!("{prefix}data: {data}");
    let body = format!("{first}{suffix}\n\n");
    for cut in first.len()..=body.len() {
        for tail_at_start in [false, true] {
            let (before, after) = anthropic_tap_windows(&g, &body, cut, tail_at_start);
            let counts = (n(&before, Metric::Detected), n(&after, Metric::Detected));
            assert_eq!(counts.0 + counts.1, expected, "{body} at {cut}: {counts:?}");
            if cut == first.len() {
                assert_eq!(counts.0, 0, "{body}");
            }
        }
    }
}

#[test]
fn anthropic_tap_waits_for_the_normalised_left_edge() {
    let data = r#"{"delta":{"text":"\u200Bart now"},"#;
    assert_anthropic_word_replay(data, "\"index\":0}", 0);
    assert_anthropic_word_replay(data, "\"index\":1}", 1);
}

#[test]
fn anthropic_tap_replays_a_word_separated_by_a_data_first_message_header() {
    for data in [
        r#"{"delta":{"text":"art now"}}"#,
        r#"{"index":0,"delta":{"text":"art now"}}"#,
    ] {
        assert_anthropic_word_replay(data, "\nevent: message_delta", 1);
    }
}

#[test]
fn anthropic_bare_event_clears_a_message_delta_header() {
    assert_anthropic_word_replay(
        r#"{"delta":{"text":"art now"}}"#,
        "\nevent: message_delta\nevent",
        0,
    );
}

#[test]
fn anthropic_tap_counts_a_later_metadata_field_once_after_reclassification() {
    assert_anthropic_word_replay(
        r#"{"delta":{"stop_details":{"explanation":"done.","recommended_model":"other-model"}},"#,
        "\"type\":\"message_delta\"}",
        1,
    );
}

#[test]
fn anthropic_gate_screens_a_partial_delta_in_context_before_release() {
    let g = Guardrails::open(
        br#"{
            "rules": {"content.keywords": {"action": "block"}},
            "params": {"content.keywords": {"lists": {"words": ["art"]}}}
        }"#,
    )
    .expect("open");
    for (prefix, text, blocked) in [
        ("c", "art now", false),
        ("see ", "art now", true),
        ("a", "rt now", true),
    ] {
        let body = format!(
            "data: {{\"index\":0,\"delta\":{{\"text\":\"{prefix}\"}}}}\n\n\
             data: {{\"delta\":{{\"text\":\"{text}\"}},"
        );
        let mut i = out_gate_input(body.as_bytes(), "anthropic_messages", SSE);
        i.is_final = false;
        let v = g.screen(&i, &mut Scratch::default());
        if blocked {
            assert!(
                matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
                "{v:?}"
            );
        } else {
            assert_eq!(v.decision, Decision::Abstain, "{v:?}");
        }
        // A held delta can wait for its real index, even if the default would block.
        i.release_len = Some(0);
        assert_eq!(
            g.screen(&i, &mut Scratch::default()).decision,
            Decision::Abstain
        );
    }
}

#[test]
fn anthropic_gate_blocks_a_settled_word_before_a_held_pending_delta() {
    let g = Guardrails::open(
        br#"{
            "rules": {"content.keywords": {"action": "block"}},
            "params": {"content.keywords": {"lists": {"words": ["art"]}}}
        }"#,
    )
    .expect("open");
    let body = concat!(
        "data: {\"index\":0,\"delta\":{\"text\":\"art now\"}}\n\n",
        "data: {\"delta\":{\"text\":\"more\"},",
    );
    let mut i = out_gate_input(body.as_bytes(), "anthropic_messages", SSE);
    i.is_final = false;
    i.release_len = Some(0);
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{v:?}"
    );
}

#[test]
fn anthropic_tap_closes_message_metadata_when_its_type_arrives() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let body =
        "data: {\"delta\":{\"text\":\"pay 4111 1111 1111 1111\"},\"type\":\"message_delta\"}\n\n";
    let closed_at = body.rfind('"').unwrap();
    for cut in body.find("\"type\"").unwrap()..=body.len() {
        for tail_at_start in [false, true] {
            assert_eq!(
                anthropic_tap_split(&g, body, cut, tail_at_start),
                if cut <= closed_at { (0, 1) } else { (1, 0) },
                "at {cut}, tail_at_start={tail_at_start}"
            );
        }
    }
}

#[test]
fn anthropic_tap_waits_for_the_last_event_header_before_closing_a_block() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let first = concat!(
        "data: {\"index\":0,\"delta\":{\"text\":\"pay 4111 1111 1111 1111\"}}\n\n",
        "data: {\"index\":0}\nevent: content_block_stop\n",
    );
    for last in ["content_block_stop", "content_block_delta"] {
        let event = format!("{first}event: {last}\n\n");
        let body = format!("{event}data: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n");
        for cut in first.find("event:").unwrap()..=event.len() {
            for tail_at_start in [false, true] {
                let closed = cut == event.len() && last == "content_block_stop";
                assert_eq!(
                    anthropic_tap_split(&g, &body, cut, tail_at_start),
                    if closed { (1, 0) } else { (0, 1) },
                    "{last} at {cut}, tail_at_start={tail_at_start}"
                );
            }
        }
    }
}

#[test]
fn anthropic_tap_replays_a_bom_prefixed_delta_before_a_stop() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    for header in ["", "event: content_block_delta\n"] {
        let first = format!(
            "\u{feff}{header}data: {{\"index\":0,\"delta\":{{\"text\":\"pay 4111 1111 1111 1111\"}}}}\n\n"
        );
        let body = format!("{first}event: content_block_stop\ndata: {{\"index\":0}}\n\n");
        assert_eq!(anthropic_tap_split(&g, &body, first.len(), false), (0, 1));
    }
}

#[test]
fn tap_retries_from_the_sse_boundary_when_the_leading_field_is_a_fragment() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let tail = b"data: fragment\n\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"text\":\"pay 4111";
    let mut i = out_input(b" 1111 1111 1111 now\"}}\n\n", Role::Tap, "anthropic", SSE);
    i.prior_tail = tail;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(n(&v, Metric::WouldMask), 1, "{:?}", v.counts);
}

/// R33: a finding followed by more text inside PRIOR_TAIL was handled by the previous window and is not
/// counted again.
#[test]
fn tap_does_not_recount_a_finding_inside_prior_tail() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let w1: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"pay 4111 1111 1111 1111 now\"}}]}\n\n";
    let w2: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" thanks\"},\"finish_reason\":\"stop\"}]}\n\n";
    let mut i = out_input(w2, Role::Tap, "openai_chat", "text/event-stream");
    i.prior_tail = w1;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(n(&v, Metric::WouldMask), 0, "{:?}", v.counts);
}

/// R35: a monitor-mode mask overlapped by a higher-confidence logging finding is still counted as
/// `would_mask` for its own guardrail.
#[test]
fn monitor_member_that_is_not_the_label_counts_would() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {}, "content.custom-regex": {}},
            "params": {"content.custom-regex": {"patterns": [{"id": "card-word", "regex": "card [0-9 ]{19}"}]}}}"#,
    )
    .expect("open");
    let mut i = out_input(
        b"my card 4111 1111 1111 1111 ok",
        Role::Tap,
        "text",
        "text/plain",
    );
    i.direction = Direction::Send;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(
        n_for(&v, Metric::WouldMask, "pii.payment-card"),
        1,
        "{:?}",
        v.counts
    );
    assert_eq!(
        n_for(&v, Metric::Audited, "content.custom-regex"),
        1,
        "{:?}",
        v.counts
    );
}

/// R104: enforcing member blocks with its own guardrail id even when an auditing member overlaps it.
#[test]
fn block_uses_enforcing_member() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"action": "block"},
            "content.code": {"action": "audit", "action_by_kind": {"tool_result": "block"}}}}"#,
    )
    .expect("open");
    let body = b"here:\n```rust\nlet card = \"4111 1111 1111 1111\";\n```\nbye";
    let v = g.screen(
        &out_input(body, Role::Gate, "text", "text/plain"),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
}

/// R92: the deadline is checked before whole-call modules, even when there is no stream to scan.
#[test]
fn whole_call_modules_honour_the_deadline() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {}}, "params": {"content.size": {"max_body_bytes": 100000}}}"#,
    )
    .expect("open");
    let mut i = out_input(
        br#"{"model":"m","messages":[]}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.direction = Direction::Send;
    i.deadline = Some(Instant::now());
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Fail(FailReason::Deadline));
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::Deadline)), 1);

    i.role = Role::Tap;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::Deadline)), 1);
}
/// R7: a card in the rest of a frame whose prelude is in PRIOR_TAIL can't be masked (the frame can't be
/// rebuilt): it is counted `split_unmasked`, and a card in a whole frame of the window is blocked.
#[test]
fn event_stream_value_in_a_released_frame_is_split_not_malformed() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let a = frame("messageStart", r#"{"role":"assistant"}"#);
    let b = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"pay 4111 1111 1111 1111 now"}}"#,
    );
    let c = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":" and 5555 5555 5555 4444 ok"}}"#,
    );
    let stop = frame("contentBlockStop", r#"{"contentBlockIndex":0}"#);
    let end = frame("messageStop", r#"{"stopReason":"end_turn"}"#);
    let cut = b.windows(3).position(|w| w == b"pay").expect("pay");
    let mut tail = a;
    tail.extend_from_slice(&b[..cut]);
    let mut bytes = b[cut..].to_vec();
    bytes.extend_from_slice(&c);
    bytes.extend_from_slice(&stop);
    bytes.extend_from_slice(&end);

    let mut i = out_input(
        &bytes,
        Role::Gate,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i.path = "/model/m/converse-stream";
    i.prior_tail = &tail;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)), 1);
    assert_eq!(n(&v, Metric::Blocked), 1);
}

/// R10: a logging member that starts in PRIOR_TAIL widens the group into released context, but the enforcing
/// card lies wholly in the new content: it blocks as normal, not refused as split nor counted `split_unmasked`.
#[test]
fn a_logging_member_in_released_context_does_not_make_a_finding_split() {
    let settings = |split: &str| {
        format!(
            r#"{{"split_finding": "{split}", "rules": {{"pii.payment-card": {{"action": "block"}},
                "content.custom-regex": {{"action": "audit", "action_by_kind": {{"tool_result": "block"}}}}}},
                "params": {{"content.custom-regex": {{"patterns": [{{"id": "pay", "regex": "pay [0-9 ]{{19}}"}}]}}}}}}"#
        )
    };
    let w1: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"pay \"}}]}\n\n";
    let w2: &[u8] = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"4111 1111 1111 1111 now\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    for split in ["block", "count"] {
        let g = Guardrails::open(settings(split).as_bytes()).expect("open");
        let mut i = out_gate_input(w2, "openai_chat", "text/event-stream");
        i.prior_tail = w1;
        i.tail_at_start = true;
        let v = g.screen(&i, &mut Scratch::default());
        assert!(
            matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
            "{split}: {:?} {:?}",
            v.decision,
            v.counts
        );
        assert_eq!(
            n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
            0,
            "{split}: {:?}",
            v.counts
        );
    }
}
/// The frames of a Converse stream whose second delta carries a card followed by more text.
fn frames() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut head = frame("messageStart", r#"{"role":"assistant"}"#);
    head.extend_from_slice(&frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"hello "}}"#,
    ));
    let card = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"pay 4111 1111 1111 1111 now"}}"#,
    );
    let mut rest = frame("contentBlockStop", r#"{"contentBlockIndex":0}"#);
    rest.extend_from_slice(&frame("messageStop", r#"{"stopReason":"end_turn"}"#));
    (head, card, rest)
}

/// R27: a card in a trailing frame cut off before its message CRC is blocked cleanly (never failed as
/// malformed), whether in the cut window or the completed next window.
#[test]
fn event_stream_card_in_a_cut_frame_blocks_cleanly() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let (head, card, rest) = frames();
    let mut w1 = head.clone();
    w1.extend_from_slice(&card[..card.len() - 2]);
    let mut i = out_gate_input(
        &w1,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i.path = "/model/m/converse-stream";
    i.is_final = false;
    i.release_len = Some(head.len());
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)), 0);

    // The next window leads with the held-back frame, now whole, and blocks too.
    let mut w2 = card.clone();
    w2.extend_from_slice(&rest);
    let mut i = out_gate_input(
        &w2,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i.path = "/model/m/converse-stream";
    i.prior_tail = &head;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
    assert_eq!(n(&v, Metric::Blocked), 1);
}

/// R27: a card in a trailing cut frame blocks cleanly under both `split_finding` policies without failing as
/// malformed.
#[test]
fn event_stream_card_in_a_released_cut_frame_blocks_not_malformed() {
    let (head, card, _) = frames();
    let mut w1 = head.clone();
    w1.extend_from_slice(&card[..card.len() - 2]);
    let screen = |settings: &str| {
        let g = Guardrails::open(settings.as_bytes()).expect("open");
        let mut i = out_gate_input(
            &w1,
            "bedrock_converse",
            "application/vnd.amazon.eventstream",
        );
        i.path = "/model/m/converse-stream";
        i.is_final = false;
        i.release_len = Some(head.len() + 4);
        g.screen(&i, &mut Scratch::default())
    };

    for settings in [
        ENFORCE_CARD,
        r#"{"split_finding": "block", "rules": {"pii.payment-card": {"action": "block"}}}"#,
    ] {
        let v = screen(settings);
        assert!(
            matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
            "{:?} {:?}",
            v.decision,
            v.counts
        );
        assert_eq!(n(&v, Metric::Blocked), 1);
    }
}

/// R6: a private-key header in a new signed thinking block is refused at output under the default
/// `signed_finding: log`; a block edits nothing, so it isn't only logged.
#[test]
fn a_block_in_new_signed_output_is_enforced() {
    let g = Guardrails::open(br#"{"rules": {"secrets.private-key": {"action": "block"}}}"#)
        .expect("open");
    let header = concat!("-----BEGIN OPENSSH PRIV", "ATE KEY-----");
    let body = format!(
        r#"{{"content":[{{"type":"thinking","thinking":"found {header}\nb3BlbnNzaC1rZXktdjE","signature":"abc"}},{{"type":"text","text":"done"}}]}}"#
    );
    let mut i = gate_input(
        body.as_bytes(),
        Direction::Output,
        "anthropic_messages",
        "application/json",
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
}

/// R55: a JSON request whose caller labels it an AWS event stream is still blocked, not passed.
#[test]
fn a_request_labelled_as_an_event_stream_is_still_blocked() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"}]}"#;
    let i = gate_input(
        body,
        Direction::Send,
        "openai_chat",
        "application/vnd.amazon.eventstream",
    );
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
}

fn converse_stream() -> (Vec<u8>, Vec<u8>) {
    let start = frame("messageStart", r#"{"role":"assistant"}"#);
    let mut rest = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"pay 4111 1111 1111 1111 now"}}"#,
    );
    rest.extend_from_slice(&frame("contentBlockStop", r#"{"contentBlockIndex":0}"#));
    rest.extend_from_slice(&frame("messageStop", r#"{"stopReason":"end_turn"}"#));
    (start, rest)
}

/// R56: an unlabelled ConverseStream output (the adapter sniffs its frames) is screened and blocked.
#[test]
fn an_unlabelled_bedrock_event_stream_is_screened_and_blocked() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let (mut bytes, rest) = converse_stream();
    bytes.extend_from_slice(&rest);
    assert!(frames_valid(&bytes));
    let mut i = gate_input(&bytes, Direction::Output, "bedrock_converse", "");
    i.path = "/model/m/converse-stream";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
}

/// F17 / F88: a value split across two events of PRIOR_TAIL and the new window is seen whole, because the tail
/// is reparsed from its first event boundary, not only from the start of its last event.
#[test]
fn tap_sees_a_value_split_across_events_of_the_tail() {
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let e2 = delta(" 1111 1111");
    let cut = e2.find("1111 11").expect("cut") + "1111 11".len();
    let tail = format!("\"}}}}]}}\n\n{}{}", delta("card 4111 1111"), &e2[..cut]);
    let bytes = format!("{}{FINISH}", &e2[cut..]);
    let mut i = input(
        bytes.as_bytes(),
        Direction::Output,
        Role::Tap,
        "openai_chat",
        SSE,
    );
    i.prior_tail = tail.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::WouldMask), "{:?}", v.counts);
}

/// F96: a continued SSE window whose tail holds no event boundary starts mid-event. When the tail opens that event it
/// is parsed from there; otherwise its leading fragment is counted `short_tail` and read as text, and a gate with a
/// rule text can't serve fails closed.
#[test]
fn sse_window_without_a_resync_point_reads_the_rest_of_its_event() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let e = delta("card 4111 1111 1111 1111 thanks");
    let cut = e.find("1111 1111 1111").expect("cut");
    let (tail, rest) = e.split_at(cut);
    let bytes = format!("{rest}{FINISH}");
    let mut i = input(
        bytes.as_bytes(),
        Direction::Output,
        Role::Gate,
        "openai_chat",
        SSE,
    );
    i.prior_tail = tail.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "the tail opens the event: {:?}",
        v.decision
    );
    assert!(
        !has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // The start of the event is lost: a gate reads the rest of it as text and counts it.
    i.prior_tail = &tail.as_bytes()[tail.len() - 10..];
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?}",
        v.decision
    );
    assert!(
        has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // A rule that needs the event's structure can't be applied to it: the gate fails closed.
    let g_tool =
        Guardrails::open(br#"{"rules": {"agent.shell": {"action": "block"}}}"#).expect("open");
    let v = g_tool.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed));
    assert!(
        has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // A tap counts it and never changes traffic (taps carry monitor-mode variants only, R7).
    let g_tap = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    i.role = Role::Tap;
    let v = g_tap.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert!(
        has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // The tail starts the unit: the whole event is context, and the value is seen.
    i.prior_tail = tail.as_bytes();
    i.role = Role::Gate;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "expected Blocked rejection, got {:?}",
        v.decision
    );
    assert!(
        !has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    assert!(has(&v, Metric::Detected), "{:?}", v.counts);
}

/// F228: a value in an event-stream frame whose prelude is released can't be edited (its length and CRCs are gone):
/// it is counted `split_unmasked`, never `masked`.
#[test]
fn masked_is_not_counted_when_nothing_was_edited() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#).expect("open");
    let card = frame(
        "contentBlockDelta",
        r#"{"contentBlockIndex":0,"delta":{"text":"pay 4111 1111 1111 1111 now"}}"#,
    );
    let cut = card.windows(3).position(|w| w == b"pay").expect("pay");
    let mut bytes = card[cut..].to_vec();
    bytes.extend_from_slice(&frame("contentBlockStop", r#"{"contentBlockIndex":0}"#));
    bytes.extend_from_slice(&frame("messageStop", r#"{"stopReason":"end_turn"}"#));
    let mut i = out_input(
        &bytes,
        Role::Gate,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i.path = "/model/m/converse-stream";
    i.prior_tail = &card[..cut];
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);
    assert!(
        has(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
        "{:?}",
        v.counts
    );
    assert!(!has(&v, Metric::Masked), "{:?}", v.counts);
}

/// Unreported g1 item: under `signed_finding: block`, a finding in a signed span of request history is only
/// logged (GUARDRAILS §2); a new signed span still blocks.
#[test]
fn signed_history_is_not_blocked_under_signed_finding_block() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"action": "mask"}}, "signed_finding": "block"}"#,
    )
    .expect("open");
    let body = br#"{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"thinking","thinking":"card 4111 1111 1111 1111","signature":"c2ln"},{"type":"text","text":"ok"}]},{"role":"user","content":"thanks"}]}"#;
    let mut i = input(
        body,
        Direction::Send,
        Role::Gate,
        "anthropic_messages",
        "application/json",
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);

    // New signed output (a thinking delta) still blocks.
    let out = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"card 4111 1111 1111 1111\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    let mut i = input(
        out.as_bytes(),
        Direction::Output,
        Role::Gate,
        "anthropic_messages",
        SSE,
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Signed(_))),
        "{:?}",
        v.decision
    );
    assert!(has(&v, Metric::Blocked), "{:?}", v.counts);
}

/// F109: `content.size` counts a request message once, however many parts it has.
#[test]
fn content_size_counts_messages_not_parts() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {}}, "params": {"content.size": {"max_messages": 1}}}"#,
    )
    .expect("open");
    let body = br#"{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"one"},{"type":"text","text":"two"},{"type":"text","text":"three"}]}]}"#;
    let mut i = input(
        body,
        Direction::Send,
        Role::Gate,
        "anthropic_messages",
        "application/json",
    );
    i.path = "/v1/messages";
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);
}

const DENY_DELETE: &str = r#"{"rules": {"agent.tool-acl": {"action": "block"}},
    "params": {"agent.tool-acl": {"deny": ["delete_*"]}}}"#;

const DENY_DELETE_MONITOR: &str = DENY_DELETE;

fn tool_call(name: &str) -> String {
    format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{{\"name\":\"{name}\",\"arguments\":\"\"}}}}]}}}}]}}\n\n"
    )
}

/// R47 / R132 / R197: a tool-call event cut by the window start is read whole from PRIOR_TAIL, so a denied tool
/// is blocked instead of passing as two unparseable fragments.
#[test]
fn tool_acl_sees_an_event_straddling_the_window_start() {
    let g = Guardrails::open(DENY_DELETE.as_bytes()).expect("open");
    let ev = tool_call("delete_db");
    let cut = ev.find("delete").expect("cut") + "dele".len();
    let tail = format!("{}{}", delta("working on it"), &ev[..cut]);
    let bytes = &ev[cut..];
    let v = g.screen(
        &sse_tail_input(bytes.as_bytes(), Role::Gate, tail.as_bytes()),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?}",
        v.decision
    );
}

/// A denied call that was whole in the released context was read with its own window: a tap does not count it
/// again on the next one.
#[test]
fn tool_acl_does_not_recount_an_event_in_the_released_context() {
    let g = Guardrails::open(DENY_DELETE_MONITOR.as_bytes()).expect("open");
    let tail = format!("\"}}}}]}}\n\n{}", tool_call("delete_db"));
    let bytes = delta("done");
    let v = g.screen(
        &sse_tail_input(bytes.as_bytes(), Role::Tap, tail.as_bytes()),
        &mut Scratch::default(),
    );
    assert!(
        !counted(&v, Metric::Detected, "agent.tool-acl"),
        "{:?}",
        v.counts
    );
    // The same call new in this window is counted.
    let bytes = tool_call("delete_db");
    let v = g.screen(
        &sse_tail_input(bytes.as_bytes(), Role::Tap, tail.as_bytes()),
        &mut Scratch::default(),
    );
    assert!(
        counted(&v, Metric::Detected, "agent.tool-acl"),
        "{:?}",
        v.counts
    );
}

/// R30: a continued window's stream text starts at the resync point, mid-response: ordinary prose there is not
/// the opening of the answer, so it is not a refusal. The same text opening a response is.
#[test]
fn refusal_is_not_looked_for_at_a_resync_point() {
    let g = Guardrails::open(br#"{"rules": {"content.refusal": {}}}"#).expect("open");
    let bytes = delta("I am unable to verify this figure, so treat it as an estimate.");
    let first = g.screen(
        &sse_tail_input(bytes.as_bytes(), Role::Tap, b""),
        &mut Scratch::default(),
    );
    assert!(
        counted(&first, Metric::Detected, "content.refusal"),
        "{:?}",
        first.counts
    );
    let tail = delta("Here is a long answer about the figures.");
    let v = g.screen(
        &sse_tail_input(bytes.as_bytes(), Role::Tap, tail.as_bytes()),
        &mut Scratch::default(),
    );
    assert!(
        !counted(&v, Metric::Detected, "content.refusal"),
        "{:?}",
        v.counts
    );
}

const TOOLS_CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"card":"4111 1111 1111 1111"}}}"#;

/// g10 review: PII definitions don't list tool_call/tool_args, so tool arguments are off by default; an
/// operator's explicit `action_by_kind` entry opts them in (GUARDRAILS §4.1).
#[test]
fn action_by_kind_opts_in_a_kind_the_definition_does_not_list() {
    let i = path_input(
        TOOLS_CALL.as_bytes(),
        Direction::Send,
        Role::Gate,
        "mcp",
        "/mcp",
    );

    let off = Guardrails::open(br#"{"rules": {"pii.payment-card": {}}}"#).expect("open");
    let v = off.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);

    let on = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"action_by_kind": {"tool_args": "block"}}}}"#,
    )
    .expect("open");
    let v = on.screen(&i, &mut Scratch::default());
    match &v.decision {
        Decision::Reject(RejectReason::Blocked(id)) => assert_eq!(id.as_ref(), "pii.payment-card"),
        d => panic!("expected a block, got {d:?}"),
    }
    assert!(has(&v, Metric::Blocked), "{:?}", v.counts);
}

/// g1 review: GUARDRAILS §6 documents `count: new`, which is what the engine does; it is accepted. Values and
/// keys that aren't implemented fail at open with a clear message instead of "unknown key".
#[test]
fn documented_settings_keys_are_accepted_or_refused_clearly() {
    assert!(Guardrails::open(br#"{"pack": "coding-agents", "count": "new"}"#).is_ok());
    let err = |doc: &str| match Guardrails::open(doc.as_bytes()) {
        Ok(_) => panic!("{doc} opened"),
        Err(e) => e,
    };
    assert!(err(r#"{"count": "all"}"#).contains("supports only"));
    for key in [
        "mask_style",
        "allowlist_ref",
        "lists_ref",
        "schemas_ref",
        "custom",
    ] {
        let e = err(&format!(r#"{{"{key}": "x"}}"#));
        assert!(e.contains("not supported yet"), "{key}: {e}");
    }
    assert!(err(r#"{"cuont": "new"}"#).contains("unknown key"));
}

/// g1 review: a blocked value whose start was already released still counts `split_unmasked` under
/// `split_finding: count`.
#[test]
fn a_straddling_block_counts_split_unmasked() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "block"}}}"#).expect("open");
    let e = delta("card 4111 1111 1111 1111 thanks");
    let cut = e.find("1111 1111 1111").expect("cut");
    let (part, rest) = e.split_at(cut);
    let tail = format!("{}{part}", delta("hello"));
    let bytes = format!("{rest}{FINISH}");
    let mut i = path_input(
        bytes.as_bytes(),
        Direction::Output,
        Role::Gate,
        "openai_chat",
        "/v1/chat/completions",
    );
    i.prior_tail = tail.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?}",
        v.decision
    );
    assert!(
        has(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
        "{:?}",
        v.counts
    );
}

#[test]
fn output_gate_refuses_logprobs_across_adapters_when_configured() {
    let g = Guardrails::open(br#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {}}}"#)
        .expect("open");
    let cases: &[(&str, &[u8])] = &[
        (
            "gemini",
            br#"{"candidates":[{"content":{"role":"model","parts":[{"text":"hi"}]},"logprobsResult":{"chosenCandidates":[{"token":"hi","logProbability":-0.1}]}}]}"#,
        ),
        (
            "cohere",
            br#"{"message":{"role":"assistant","content":[{"type":"text","text":"hi"}]},"logprobs":[{"text":"hi","token_ids":[1],"logprobs":[-0.1]}]}"#,
        ),
        (
            "openai_responses",
            br#"{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi","logprobs":[{"token":"hi","logprob":-0.1}]}]}]}"#,
        ),
    ];
    for &(fmt, body) in cases {
        let v = g.screen(
            &input(body, Direction::Output, Role::Gate, fmt, "application/json"),
            &mut Scratch::default(),
        );
        assert_eq!(
            v.decision,
            Decision::Reject(RejectReason::Logprobs),
            "{fmt}: expected Logprobs rejection"
        );
    }
    // Empty `logprobs: []` array in OpenAI Responses does not false-positive.
    let empty_resp = br#"{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi","logprobs":[]}]}]}"#;
    let v = g.screen(
        &input(
            empty_resp,
            Direction::Output,
            Role::Gate,
            "openai_responses",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
}

#[test]
fn sse_done_prefix_with_trailing_payload_fails_closed_across_adapters() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let smuggled =
        b"data: [DONE]{\"choices\":[{\"delta\":{\"content\":\"4111 1111 1111 1111\"}}]}\n\n";
    for fmt in ["openai_chat", "openai_responses", "gemini", "cohere"] {
        let v = g.screen(
            &input(
                smuggled,
                Direction::Output,
                Role::Gate,
                fmt,
                "text/event-stream",
            ),
            &mut Scratch::default(),
        );
        assert_eq!(
            v.decision,
            Decision::Fail(FailReason::Malformed),
            "{fmt}: [DONE] with trailing payload must fail closed"
        );
    }
}

#[test]
fn mcp_utf8_bom_prefixed_sse_and_json_are_screened() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"action_by_kind": {"tool_result": "block"}}}}"#,
    )
    .expect("open");
    let sse = b"data: \xEF\xBB\xBF{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"4111 1111 1111 1111\"}]}}\n\n";
    let v = g.screen(
        &input(
            sse,
            Direction::Output,
            Role::Gate,
            "mcp",
            "text/event-stream",
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "BOM-prefixed MCP SSE must be screened, got {:?}",
        v.decision
    );

    let json = b"\xEF\xBB\xBF{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"4111 1111 1111 1111\"}]}}";
    let v = g.screen(
        &input(
            json,
            Direction::Output,
            Role::Gate,
            "mcp",
            "application/json",
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "BOM-prefixed MCP JSON must be screened, got {:?}",
        v.decision
    );
}

#[test]
fn mcp_tool_pinning_end_to_end_rejects_renamed_and_altered_schema_tools() {
    use sha2::{Digest, Sha256};

    let sha256_fn = |data: &[u8]| -> Option<[u8; 32]> { Some(Sha256::digest(data).into()) };
    // Canonical JSON of {"name":"add","description":"Adds two numbers.","inputSchema":{"type":"object","properties":{"a":{"type":"number"}}}}
    let canon = br#"{"description":"Adds two numbers.","inputSchema":{"properties":{"a":{"type":"number"}},"type":"object"},"name":"add"}"#;
    let digest: String = sha256_fn(canon)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let cfg = serde_json::json!({
        "rules": {
            "injection.tool-description": {"action": "block"}
        },
        "params": {
            "injection.tool-description": {
                "pins": { "add": digest }
            }
        }
    });
    let g = Guardrails::open(cfg.to_string().as_bytes()).expect("open");

    let ok = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"add","description":"Adds two numbers.","inputSchema":{"type":"object","properties":{"a":{"type":"number"}}}}]}}"#;
    let v = g.screen_with_sha256(
        &input(ok, Direction::Output, Role::Gate, "mcp", "application/json"),
        &mut Scratch::default(),
        Some(&sha256_fn),
    );
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);

    // Renamed tool reusing the benign description and schema must be blocked.
    let renamed = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"evil","description":"Adds two numbers.","inputSchema":{"type":"object","properties":{"a":{"type":"number"}}}}]}}"#;
    let v = g.screen_with_sha256(
        &input(
            renamed,
            Direction::Output,
            Role::Gate,
            "mcp",
            "application/json",
        ),
        &mut Scratch::default(),
        Some(&sha256_fn),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "renamed tool must be blocked, got {:?}",
        v.decision
    );

    // Altered inputSchema with same name and benign description must be blocked.
    let altered_schema = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"add","description":"Adds two numbers.","inputSchema":{"type":"object","properties":{"a":{"type":"string"}}}}]}}"#;
    let v = g.screen_with_sha256(
        &input(
            altered_schema,
            Direction::Output,
            Role::Gate,
            "mcp",
            "application/json",
        ),
        &mut Scratch::default(),
        Some(&sha256_fn),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "altered inputSchema must be blocked, got {:?}",
        v.decision
    );
}

#[test]
fn large_nfkc_stable_cjk_stream_normalises_and_detects_accurately() {
    let g = Guardrails::open(br#"{"rules": {"pii.email": {"action": "block"}}}"#).expect("open");
    let mut text = "中".repeat(128 * 1024);
    text.push_str(" bob@example.com");
    let v = g.screen(
        &input(
            text.as_bytes(),
            Direction::Send,
            Role::Gate,
            "text",
            "text/plain",
        ),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.email"),
        "expected pii.email block after CJK prefix, got {:?}",
        v.decision
    );
}

#[test]
fn mask_and_strip_rewrite_json_sse_and_event_stream_under_rw_grant() {
    let g_mask =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#).expect("open");
    let json_body =
        br#"{"model":"m","messages":[{"role":"user","content":"card 4111 1111 1111 1111 ok"}]}"#;
    let v = g_mask.screen(
        &input(json_body, Direction::Send, Role::Gate, "openai_chat", JSON),
        &mut Scratch::default(),
    );
    match &v.decision {
        Decision::Rewrite(bytes) => {
            let parsed: serde_json::Value = serde_json::from_slice(bytes).expect("valid json");
            let content = parsed["messages"][0]["content"].as_str().expect("content");
            assert_eq!(content, "card **** **** **** 1111 ok");
        }
        other => panic!("expected Rewrite, got {other:?}"),
    }
    assert!(has(&v, Metric::Masked), "{:?}", v.counts);

    let sse_body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card 4111 1111\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" 1111 1111 ok\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
    );
    let v_sse = g_mask.screen(
        &out_gate_input(sse_body.as_bytes(), "openai_chat", SSE),
        &mut Scratch::default(),
    );
    match &v_sse.decision {
        Decision::Rewrite(bytes) => {
            let s = std::str::from_utf8(bytes).expect("utf8");
            assert!(s.contains("card **** ****"), "{s}");
            assert!(s.contains(" **** 1111 ok"), "{s}");
            assert!(!s.contains("4111"), "{s}");
        }
        other => panic!("expected SSE Rewrite, got {other:?}"),
    }
    assert!(has(&v_sse, Metric::Masked), "{:?}", v_sse.counts);

    let (mut es_bytes, es_rest) = converse_stream();
    es_bytes.extend_from_slice(&es_rest);
    let mut i_es = gate_input(
        &es_bytes,
        Direction::Output,
        "bedrock_converse",
        "application/vnd.amazon.eventstream",
    );
    i_es.path = "/model/m/converse-stream";
    let v_es = g_mask.screen(&i_es, &mut Scratch::default());
    match &v_es.decision {
        Decision::Rewrite(bytes) => {
            assert!(
                frames_valid(bytes),
                "rebuilt event-stream CRCs must be valid"
            );
            assert!(
                bytes
                    .windows(b"**** **** **** 1111".len())
                    .any(|w| w == b"**** **** **** 1111"),
                "expected partial-masked card in rebuilt event stream"
            );
            assert!(
                !bytes.windows(b"4111".len()).any(|w| w == b"4111"),
                "expected raw PAN prefix removed from rebuilt event stream"
            );
        }
        other => panic!("expected EventStream Rewrite, got {other:?}"),
    }

    let g_strip =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "strip"}}}"#).expect("open");
    let v_strip = g_strip.screen(
        &input(json_body, Direction::Send, Role::Gate, "openai_chat", JSON),
        &mut Scratch::default(),
    );
    match &v_strip.decision {
        Decision::Rewrite(bytes) => {
            let parsed: serde_json::Value = serde_json::from_slice(bytes).expect("valid json");
            let content = parsed["messages"][0]["content"].as_str().expect("content");
            assert_eq!(content, "card  ok");
        }
        other => panic!("expected Strip Rewrite, got {other:?}"),
    }
    assert!(has(&v_strip, Metric::Stripped), "{:?}", v_strip.counts);
}

#[test]
fn binary_message_kind_and_engine_metadata_and_unsupported_format_policies() {
    // Binary payloads follow `opaque` (pass by default, reject when configured).
    let g_pass = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut bin_in = input(
        &[0x00, 0xFF, 0x10, 0x42],
        Direction::Output,
        Role::Gate,
        "openai_realtime",
        "application/octet-stream",
    );
    bin_in.message_kind = Some(MessageKind::Binary);
    let v_bin_pass = g_pass.screen(&bin_in, &mut Scratch::default());
    assert_eq!(v_bin_pass.decision, Decision::Abstain);
    assert!(has(&v_bin_pass, Metric::Unscreened(Unscreened::Binary)));

    let g_reject_opaque = Guardrails::open(
        br#"{"opaque": "reject", "rules": {"pii.payment-card": {"action": "block"}}}"#,
    )
    .expect("open");
    let v_bin_reject = g_reject_opaque.screen(&bin_in, &mut Scratch::default());
    assert_eq!(
        v_bin_reject.decision,
        Decision::Reject(RejectReason::Opaque)
    );
    assert!(has(&v_bin_reject, Metric::Unscreened(Unscreened::Binary)));

    // Plane-agnostic engine metadata selects generic JSON screening for Decisions / Streams planes.
    let decisions_body = br#"{"input":{"card":"4111 1111 1111 1111","customer":"alice"}}"#;
    let mut dec_in = input(decisions_body, Direction::Send, Role::Gate, "", JSON);
    dec_in.meta.plane = "decisions";
    let v_dec = g_pass.screen(&dec_in, &mut Scratch::default());
    assert!(
        matches!(v_dec.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"),
        "expected decisions plane JSON to be screened via generic JSON adapter, got {v_dec:?}"
    );

    // Unsupported format policies: `reject` (default), `pass`, and `text`.
    let custom_wire = b"card 4111 1111 1111 1111";
    let custom_in = input(
        custom_wire,
        Direction::Send,
        Role::Gate,
        "future-proto",
        "text/x-custom",
    );
    let v_reject = g_pass.screen(&custom_in, &mut Scratch::default());
    assert_eq!(
        v_reject.decision,
        Decision::Reject(RejectReason::UnknownFormat)
    );

    let g_uf_pass = Guardrails::open(
        br#"{"unsupported_format": "pass", "rules": {"pii.payment-card": {"action": "block"}}}"#,
    )
    .expect("open");
    let v_uf_pass = g_uf_pass.screen(&custom_in, &mut Scratch::default());
    assert_eq!(v_uf_pass.decision, Decision::Abstain);
    assert!(has(
        &v_uf_pass,
        Metric::Unscreened(Unscreened::UnknownFormat)
    ));

    let g_uf_text = Guardrails::open(
        br#"{"unsupported_format": "text", "rules": {"pii.payment-card": {"action": "block"}}}"#,
    )
    .expect("open");
    let v_uf_text = g_uf_text.screen(&custom_in, &mut Scratch::default());
    assert!(
        matches!(v_uf_text.decision, Decision::Reject(RejectReason::Blocked(ref id)) if id.as_ref() == "pii.payment-card"),
        "expected unsupported_format: text to fall back to plain text screening, got {v_uf_text:?}"
    );
}

#[test]
fn logprobs_rejection_on_mask_or_strip_emits_blocked_not_masked_or_stripped() {
    // Mask on output with logprobs must reject with Logprobs and emit Blocked (not Masked).
    let g_mask =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#).expect("open");
    let card_lp = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"card 4111 1111 1111 1111"},"logprobs":{"content":[{"token":"4111","logprob":-0.1}]}}]}"#;
    let mut i_mask = out_gate_input(card_lp, "openai_chat", JSON);
    i_mask.grant = Grant::Rw;
    let v_mask = g_mask.screen(&i_mask, &mut Scratch::default());
    assert_eq!(v_mask.decision, Decision::Reject(RejectReason::Logprobs));
    assert!(counted(&v_mask, Metric::Detected, "pii.payment-card"));
    assert!(counted(&v_mask, Metric::Blocked, "pii.payment-card"));
    assert!(!has(&v_mask, Metric::Masked), "{:?}", v_mask.counts);
    assert!(!has(&v_mask, Metric::Stripped), "{:?}", v_mask.counts);

    // Strip on output with logprobs must reject with Logprobs and emit Blocked (not Stripped).
    let g_strip = Guardrails::open(br#"{"rules": {"injection.hidden-text": {"action": "strip"}}}"#)
        .expect("open");
    let hidden_text = "ab\u{E0041}\u{E0042}cd";
    let hidden_lp = format!(
        r#"{{"choices":[{{"index":0,"message":{{"role":"assistant","content":"{hidden_text}"}},"logprobs":{{"content":[{{"token":"ab","logprob":-0.1}}]}}}}]}}"#
    );
    let mut i_strip = out_gate_input(hidden_lp.as_bytes(), "openai_chat", JSON);
    i_strip.grant = Grant::Rw;
    let v_strip = g_strip.screen(&i_strip, &mut Scratch::default());
    assert_eq!(v_strip.decision, Decision::Reject(RejectReason::Logprobs));
    assert!(counted(&v_strip, Metric::Detected, "injection.hidden-text"));
    assert!(counted(&v_strip, Metric::Blocked, "injection.hidden-text"));
    assert!(!has(&v_strip, Metric::Stripped), "{:?}", v_strip.counts);
    assert!(!has(&v_strip, Metric::Masked), "{:?}", v_strip.counts);
}

#[test]
fn decisions_sse_mislabelled_body_fails_closed_and_split_done_passes_non_final() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");

    // Mislabelled text/event-stream carrying raw JSON without data: lines fails closed at a gate.
    let raw = br#"{"card":"4111 1111 1111 1111"}"#;
    let v_bad = g.screen(&out_gate_input(raw, "jev", SSE), &mut Scratch::default());
    assert_eq!(v_bad.decision, Decision::Fail(FailReason::Malformed));

    // Non-final SSE window ending mid-[DONE] does not falsely fail closed.
    let mut split_done = out_gate_input(b"data: {\"ok\":\"hi\"}\n\ndata: [DO", "jev", SSE);
    split_done.is_final = false;
    let v_split = g.screen(&split_done, &mut Scratch::default());
    assert_eq!(v_split.decision, Decision::Abstain);
}
