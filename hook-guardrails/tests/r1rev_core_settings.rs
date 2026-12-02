// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 1 review, core group: per-guardrail opt-in of kinds a definition does not list, the §6
//! settings keys, and `split_unmasked` on a straddling block.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch, Unscreened,
    Verdict,
};

fn input<'a>(
    bytes: &'a [u8],
    dir: Direction,
    role: Role,
    wire: &'a str,
    path: &'a str,
) -> Input<'a> {
    Input {
        bytes,
        direction: dir,
        role,
        grant: Grant::Rw,
        wire_format: wire,
        content_type: if wire == "mcp" {
            "application/json"
        } else {
            "text/event-stream"
        },
        path,
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
    }
}

fn has(v: &Verdict, m: Metric) -> bool {
    v.counts.iter().any(|c| c.metric == m)
}

const TOOLS_CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"card":"4111 1111 1111 1111"}}}"#;

/// g10 review: PII definitions don't list tool_call/tool_args, so tool arguments are off by default; an
/// operator's explicit `action_by_kind` entry opts them in (GUARDRAILS §4.1).
#[test]
fn action_by_kind_opts_in_a_kind_the_definition_does_not_list() {
    let i = input(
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

fn delta(text: &str) -> String {
    format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n")
}

const FINISH: &str =
    "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n";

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
    let mut i = input(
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
