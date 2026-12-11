// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end behaviour of `screen` on real wire shapes, streaming windows, framing, and settings regressions.

mod common;

use std::time::Instant;

use busbar_hook_guardrails::framing::crc32;
use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch,
    Unscreened, Verdict,
};
use common::{input, rewrite, JSON, SSE};

const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;
const MONITOR_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#;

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

fn has(v: &Verdict, m: Metric) -> bool {
    v.counts.iter().any(|c| c.metric == m)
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

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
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
fn openai_request_card_is_partially_masked() {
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
    assert_eq!(
        rewrite(v.decision),
        r#"{"model":"m","messages":[{"role":"user","content":"card **** **** **** 1111"}]}"#
    );
    assert!(v.counts.iter().any(|c| c.metric == Metric::Masked));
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
fn sse_value_split_across_events_is_masked_in_each_event() {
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
    assert_eq!(
        rewrite(v.decision),
        concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card **** ****\"}}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" **** 1111 ok\"}}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        )
    );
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

/// R7: an enforce-mode variant belongs to the gate alone. A tap in the same scope neither counts `would_mask`
/// for it nor counts it `detected` a second time.
#[test]
fn tap_does_not_count_an_enforce_mode_finding() {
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
    assert!(card(&gate, Metric::Detected), "{:?}", gate.counts);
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
    assert!(!card(&tap, Metric::WouldMask), "{:?}", tap.counts);
    assert!(!card(&tap, Metric::Detected), "{:?}", tap.counts);
}

#[test]
fn block_in_history_masks_block_in_new_turn_refuses() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action": "block"}}}"#,
    )
    .expect("open");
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
    assert_eq!(
        rewrite(v.decision),
        r#"{"messages":[{"role":"user","content":"************1111"},{"role":"assistant","content":"ok"},{"role":"user","content":"thanks"}]}"#
    );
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
    let g = Guardrails::open(
        br#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {"mode": "enforce"}}}"#,
    )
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
fn ro_grant_fails_closed_when_a_mask_is_needed() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"4111111111111111"}]}"#;
    let mut i = input(
        body,
        Direction::Send,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.grant = Grant::Ro;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(matches!(v.decision, Decision::Fail(_)));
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
fn anthropic_thinking_is_signed_and_never_edited() {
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
    assert_eq!(v.decision, Decision::Abstain);
    assert!(v
        .counts
        .iter()
        .any(|c| c.metric == Metric::Unscreened(busbar_hook_guardrails::Unscreened::Signed)));
}

#[test]
fn tap_counts_a_whole_call_finding_as_would_block() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "monitor"}}, "params": {"content.size": {"max_body_bytes": 10}}}"#,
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
fn history_findings_are_masked_but_not_counted() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"},{"role":"assistant","content":"ok"},{"role":"user","content":"thanks"}]}"#;
    let v = g.screen(
        &chat_input(body, Direction::Send, Role::Gate, "application/json"),
        &mut Scratch::default(),
    );
    assert!(matches!(v.decision, Decision::Rewrite(_)));
    assert!(!has(&v, Metric::Masked), "{:?}", v.counts);
    assert!(!has(&v, Metric::Detected), "{:?}", v.counts);
    // A tap carries the card only in monitor mode (R7), and counts no history finding either.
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
fn gate_masks_an_open_stream_match_that_is_released_now() {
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
    let mut want = String::from(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"card **** **** **** 1111\"}}]}\n\n",
    );
    want.push_str(e2);
    assert_eq!(v.decision, Decision::Rewrite(want.into_bytes()));
}

#[test]
fn degraded_window_never_cuts_a_json_escape() {
    let g = Guardrails::open(
        br#"{"rules": {"secrets.db-uri/keyvalue": {"mode": "enforce", "action": "mask"}}}"#,
    )
    .expect("open");
    let mut i = chat_input(
        br#"jdbc url password=abc\"x and more"}}]}"#,
        Direction::Output,
        Role::Gate,
        "application/json",
    );
    i.prior_tail = br#"{"choices":[{"message":{"content":""#;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed));
}

#[test]
fn unedited_finding_in_the_holdback_is_counted_once_by_the_window_that_releases_it() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action": "mask", "action_by_kind": {"reasoning": "log"}}}}"#,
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
    assert!(!has(&v, Metric::Logged), "{:?}", v.counts);
    // The held-back bytes lead the next (here: final) window, which counts the finding.
    i.is_final = true;
    i.release_len = None;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::Logged), "{:?}", v.counts);
}

#[test]
fn bad_settings_fail_at_open() {
    for bad in [
        r#"{"rulez": {"pii.payment-card": {"mode": "enforce"}}}"#,
        r#"{"split_findng": "block"}"#,
        r#"{"rules": {"pii.payment_card": {"mode": "enforce"}}}"#,
        r#"{"rules": {"pii.payment-card": {"mode": "enforce", "threshold": 2.0}}}"#,
        r#"{"params": {"no.such-guardrail": {}}}"#,
    ] {
        assert!(Guardrails::open(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn guardrail_scoped_family_key_enforces_its_rules() {
    let g = Guardrails::open(
        br#"{"rules": {"secrets.gitleaks/@cloud": {"mode": "enforce", "action": "block"}}}"#,
    )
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
        Guardrails::open(br#"{"rules": {"pii.ca-sin/*": {"mode": "enforce", "threshold": 0.4}}}"#)
            .expect("open");
    // No context word: base confidence 0.5, below the definition's 0.8 but above the override.
    let body = br#"{"messages":[{"role":"user","content":"ref 193 456 787 ok"}]}"#;
    let v = g.screen(
        &chat_input(body, Direction::Send, Role::Gate, "application/json"),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Rewrite(_)),
        "{:?}",
        v.decision
    );
}

/// R11: a monitor-mode variant whose action is `alert` counts `would_alert`, never `alerted`.
#[test]
fn monitor_alert_counts_would_alert() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "monitor", "action": "alert"}}}"#,
    )
    .expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}"#;
    let mut i = out_input(body, Role::Tap, "openai_chat", "application/json");
    i.direction = Direction::Send;
    let v = g.screen(&i, &mut Scratch::default());
    assert!(has(&v, Metric::WouldAlert), "{:?}", v.counts);
    assert!(!has(&v, Metric::Alerted), "{:?}", v.counts);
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

/// R12: a gate masks the content part of a value straddling the window boundary and counts it split.
#[test]
fn gate_masks_the_new_part_of_a_split_plain_text_value() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = out_input(b" 1111 1111 thanks", Role::Gate, "text", "text/plain");
    i.prior_tail = b"hello card 4111 1111";
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Rewrite(b" **** 1111 thanks".to_vec()));
    assert!(
        has(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
        "{:?}",
        v.counts
    );
}

/// R13 / R44: a continued plain-text window is not held to JSON escape rules: a value right after a literal
/// backslash is masked, not refused.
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
    assert_eq!(
        v.decision,
        Decision::Rewrite(br"path C:\**** **** **** 1111 end".to_vec())
    );
}

const GEMINI_TAIL: &str =
    r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"pay","args":{"note":"x","#;

/// R43 / R183: in a degraded JSON window, a value held as a bare JSON number is structure: the gate fails
/// closed instead of splicing a mask into it.
#[test]
fn degraded_window_never_masks_a_bare_json_number() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let mut i = out_input(
        br#""card": 4111111111111111}}}]}}]}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.prior_tail = GEMINI_TAIL.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed));
    // The same value inside a string is masked.
    let mut i = out_input(
        br#""card": "4111111111111111"}}}]}}]}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.prior_tail = GEMINI_TAIL.as_bytes();
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(
        v.decision,
        Decision::Rewrite(br#""card": "************1111"}}}]}}]}"#.to_vec())
    );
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
        n_for(&v, Metric::Logged, "content.custom-regex"),
        1,
        "{:?}",
        v.counts
    );
}

/// R104: a mask applies to the enforcing finding's span, not to a whole code block a logging member overlaps.
#[test]
fn mask_covers_only_enforcing_members() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce"},
            "content.code": {"mode": "enforce", "action": "log", "action_by_kind": {"tool_result": "mask"}}}}"#,
    )
    .expect("open");
    let body = b"here:\n```rust\nlet card = \"4111 1111 1111 1111\";\n```\nbye";
    let v = g.screen(
        &out_input(body, Role::Gate, "text", "text/plain"),
        &mut Scratch::default(),
    );
    let want = b"here:\n```rust\nlet card = \"**** **** **** 1111\";\n```\nbye".to_vec();
    assert_eq!(v.decision, Decision::Rewrite(want), "{:?}", v.counts);
}

/// R92: the deadline is checked before whole-call modules, even when there is no stream to scan.
#[test]
fn whole_call_modules_honour_the_deadline() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "enforce"}}, "params": {"content.size": {"max_body_bytes": 100000}}}"#,
    )
    .expect("open");
    let mut i = out_input(
        br#"{"model":"m"}"#,
        Role::Gate,
        "openai_chat",
        "application/json",
    );
    i.direction = Direction::Send;
    i.deadline = Some(Instant::now());
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Fail(FailReason::Deadline));

    // A tap carries content.size only in monitor mode (R7).
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "monitor"}}, "params": {"content.size": {"max_body_bytes": 100000}}}"#,
    )
    .expect("open");
    i.role = Role::Tap;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::Deadline)), 1);
}
/// R7: a card in the rest of a frame whose prelude is in PRIOR_TAIL can't be masked (the frame can't be
/// rebuilt): it is counted `split_unmasked`, and a card in a whole frame of the window is still masked.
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
    let Decision::Rewrite(x) = &v.decision else {
        panic!("{:?} {:?}", v.decision, v.counts);
    };
    assert!(
        x.starts_with(&b[cut..]),
        "the released frame's rest is unchanged"
    );
    assert!(!contains(x, b"5555 5555 5555 4444"));
    assert!(contains(x, b"**** **** **** 4444"));
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)), 1);
    assert_eq!(n(&v, Metric::Masked), 1);
}

/// R10: a logging member that starts in PRIOR_TAIL widens the group into released context, but the enforcing
/// card lies wholly in the new content: it is masked, not refused as split nor counted `split_unmasked`.
#[test]
fn a_logging_member_in_released_context_does_not_make_a_finding_split() {
    let settings = |split: &str| {
        format!(
            r#"{{"split_finding": "{split}", "rules": {{"pii.payment-card": {{"mode": "enforce"}},
                "content.custom-regex": {{"mode": "enforce", "action": "log", "action_by_kind": {{"tool_result": "mask"}}}}}},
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
        let Decision::Rewrite(x) = &v.decision else {
            panic!("{split}: {:?} {:?}", v.decision, v.counts);
        };
        assert!(!contains(x, b"4111 1111 1111 1111"), "{split}");
        assert!(contains(x, b"**** **** **** 1111"), "{split}");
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

/// R27: a card in a trailing frame cut off before its message CRC, with the whole frame in the held-back tail, is
/// left to the next window (where the frame is whole and is masked), not failed as malformed.
#[test]
fn event_stream_card_in_a_held_back_cut_frame_is_deferred() {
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
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)), 0);

    // The next window leads with the held-back frame, now whole.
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
    let Decision::Rewrite(x) = &v.decision else {
        panic!("{:?} {:?}", v.decision, v.counts);
    };
    assert!(!contains(x, b"4111 1111 1111 1111"));
    assert!(contains(x, b"**** **** **** 1111"));
    assert_eq!(n(&v, Metric::Masked), 1);
}

/// R27: when the cut frame's prelude is released by this call, the card can't be masked in either window: it is
/// handled as split (counted, or refused under `split_finding: block`), not failed as malformed.
#[test]
fn event_stream_card_in_a_released_cut_frame_is_split() {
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

    let v = screen(ENFORCE_CARD);
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);
    assert_eq!(n(&v, Metric::Unscreened(Unscreened::SplitUnmasked)), 1);
    assert_eq!(n(&v, Metric::Masked), 0);

    let v =
        screen(r#"{"split_finding": "block", "rules": {"pii.payment-card": {"mode": "enforce"}}}"#);
    assert!(
        matches!(
            v.decision,
            Decision::Reject(busbar_hook_guardrails::RejectReason::Split(_))
        ),
        "{:?} {:?}",
        v.decision,
        v.counts
    );
}

/// R6: a private-key header in a new signed thinking block is refused at output under the default
/// `signed_finding: log`; a block edits nothing, so it isn't only logged.
#[test]
fn a_block_in_new_signed_output_is_enforced() {
    let g = Guardrails::open(br#"{"rules": {"secrets.private-key": {"mode": "enforce"}}}"#)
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

/// R55: a JSON request whose caller labels it an AWS event stream is still masked, not passed unedited.
#[test]
fn a_request_labelled_as_an_event_stream_is_still_masked() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let body = br#"{"messages":[{"role":"user","content":"card 4111111111111111"}]}"#;
    let i = gate_input(
        body,
        Direction::Send,
        "openai_chat",
        "application/vnd.amazon.eventstream",
    );
    let v = g.screen(&i, &mut Scratch::default());
    let Decision::Rewrite(x) = &v.decision else {
        panic!("{:?} {:?}", v.decision, v.counts);
    };
    assert!(!contains(x, b"4111111111111111"));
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

/// R56: an unlabelled ConverseStream output (the adapter sniffs its frames) is masked with its frames rebuilt:
/// lengths and CRCs stay valid.
#[test]
fn an_unlabelled_bedrock_event_stream_is_rebuilt_after_a_mask() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let (mut bytes, rest) = converse_stream();
    bytes.extend_from_slice(&rest);
    assert!(frames_valid(&bytes));
    let mut i = gate_input(&bytes, Direction::Output, "bedrock_converse", "");
    i.path = "/model/m/converse-stream";
    let v = g.screen(&i, &mut Scratch::default());
    let Decision::Rewrite(x) = &v.decision else {
        panic!("{:?} {:?}", v.decision, v.counts);
    };
    assert!(!contains(x, b"4111 1111 1111 1111"));
    assert!(frames_valid(x), "frames must be rebuilt");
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

/// F96: a continued SSE window whose tail holds no event boundary starts mid-event: its leading fragment can't
/// be screened, so it is counted `short_tail` and a gate fails closed, unless core states the tail starts the
/// unit.
#[test]
fn sse_window_without_a_resync_point_fails_closed() {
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
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed));
    assert!(
        has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // A tap counts it and never changes traffic.
    i.role = Role::Tap;
    let v = g.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain);
    assert!(
        has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    // The tail starts the unit: the whole event is context, and the value is seen.
    i.role = Role::Gate;
    i.tail_at_start = true;
    let v = g.screen(&i, &mut Scratch::default());
    assert_ne!(v.decision, Decision::Fail(FailReason::Malformed));
    assert!(
        !has(&v, Metric::Unscreened(Unscreened::ShortTail)),
        "{:?}",
        v.counts
    );
    assert!(has(&v, Metric::Detected), "{:?}", v.counts);
}

/// F228: a value whose only piece starts in released context can't be edited: it is counted `split_unmasked`,
/// never `masked`.
#[test]
fn masked_is_not_counted_when_nothing_was_edited() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let e = delta("card 4111 1111 1111 1111 thanks");
    let cut = e.find("1111 1111 1111").expect("cut");
    let (part, rest) = e.split_at(cut);
    let tail = format!("{}{part}", delta("hello"));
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
        has(&v, Metric::Unscreened(Unscreened::SplitUnmasked)),
        "{:?}",
        v.counts
    );
    assert!(!has(&v, Metric::Masked), "{:?}", v.counts);
    assert_eq!(v.decision, Decision::Abstain);
}

/// Unreported g1 item: under `signed_finding: block`, a finding in a signed span of request history is only
/// logged (GUARDRAILS §2); a new signed span still blocks.
#[test]
fn signed_history_is_not_blocked_under_signed_finding_block() {
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}, "signed_finding": "block"}"#,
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
}

/// F109: `content.size` counts a request message once, however many parts it has.
#[test]
fn content_size_counts_messages_not_parts() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "enforce"}}, "params": {"content.size": {"max_messages": 1}}}"#,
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

const DENY_DELETE: &str = r#"{"rules": {"agent.tool-acl": {"mode": "enforce"}},
    "params": {"agent.tool-acl": {"deny": ["delete_*"]}}}"#;

/// The same deny list in monitor mode: the variant a tap carries (R7).
const DENY_DELETE_MONITOR: &str = r#"{"rules": {"agent.tool-acl": {"mode": "monitor"}},
    "params": {"agent.tool-acl": {"deny": ["delete_*"]}}}"#;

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
    let g =
        Guardrails::open(br#"{"rules": {"content.refusal": {"mode": "enforce"}}}"#).expect("open");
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

    let off =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#).expect("open");
    let v = off.screen(&i, &mut Scratch::default());
    assert_eq!(v.decision, Decision::Abstain, "{:?}", v.counts);

    let on = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action_by_kind": {"tool_args": "mask"}}}}"#,
    )
    .expect("open");
    let v = on.screen(&i, &mut Scratch::default());
    match &v.decision {
        Decision::Rewrite(out) => {
            let out = String::from_utf8_lossy(out);
            assert!(!out.contains("4111 1111 1111 1111"), "{out}");
        }
        d => panic!("expected a rewrite, got {d:?}"),
    }
    assert!(has(&v, Metric::Masked), "{:?}", v.counts);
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
    let g = Guardrails::open(
        br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action": "block"}}}"#,
    )
    .expect("open");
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
