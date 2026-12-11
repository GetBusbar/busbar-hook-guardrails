// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 1, group g1: engine counting, deferral, degraded edits and settings validation.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch,
};

const ENFORCE_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "enforce"}}}"#;
const MONITOR_CARD: &str = r#"{"rules": {"pii.payment-card": {"mode": "monitor"}}}"#;

fn input<'a>(bytes: &'a [u8], dir: Direction, role: Role, ct: &'a str) -> Input<'a> {
    Input {
        bytes,
        direction: dir,
        role,
        grant: Grant::Rw,
        wire_format: "openai_chat",
        content_type: ct,
        path: "/v1/chat/completions",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
    }
}

fn has(v: &busbar_hook_guardrails::Verdict, m: Metric) -> bool {
    v.counts.iter().any(|c| c.metric == m)
}

#[test]
fn tap_counts_a_whole_call_finding_as_would_block() {
    let g = Guardrails::open(
        br#"{"rules": {"content.size": {"mode": "monitor"}}, "params": {"content.size": {"max_body_bytes": 10}}}"#,
    )
    .expect("open");
    let body = br#"{"messages":[{"role":"user","content":"hello there"}]}"#;
    let v = g.screen(
        &input(body, Direction::Send, Role::Tap, "application/json"),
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
        &input(body, Direction::Send, Role::Gate, "application/json"),
        &mut Scratch::default(),
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(!has(&v, Metric::Masked), "{:?}", v.counts);
    assert!(!has(&v, Metric::Blocked), "{:?}", v.counts);
    assert!(has(&v, Metric::Detected), "{:?}", v.counts);
    assert!(has(&v, Metric::Logged), "{:?}", v.counts);
    // A tap carries the card only in monitor mode (R7), and counts no history finding either.
    let g = Guardrails::open(MONITOR_CARD.as_bytes()).expect("open");
    let v = g.screen(
        &input(body, Direction::Send, Role::Tap, "application/json"),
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
    let mut i = input(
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
    let mut i = input(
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
    let g = Guardrails::open(
        br#"{"rules": {"secrets.db-uri/keyvalue": {"mode": "enforce", "action": "block"}}}"#,
    )
    .expect("open");
    let mut i = input(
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
        br#"{"rules": {"pii.payment-card": {"mode": "enforce", "action": "block", "action_by_kind": {"reasoning": "log"}}}}"#,
    )
    .expect("open");
    let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"card 4111 1111 1111 1111 ok\"}}]}\n\n";
    let mut i = input(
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
        &input(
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
        &input(body, Direction::Send, Role::Gate, "application/json"),
        &mut Scratch::default(),
    );
    assert!(
        matches!(v.decision, Decision::Reject(RejectReason::Blocked(_))),
        "{:?}",
        v.decision
    );
}
