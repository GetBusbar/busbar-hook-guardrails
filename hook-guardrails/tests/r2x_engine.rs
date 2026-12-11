// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Codeaudit round 2, cross items: whole-call modules see an SSE event straddling the window start whole (and
//! do not re-read events in the released context), and `content.refusal` does not take the resync point of a
//! continued window for the start of the answer.

use busbar_hook_guardrails::{
    Decision, Direction, Grant, Guardrails, Input, Metric, RejectReason, Role, Scratch, Verdict,
};

const SSE: &str = "text/event-stream";

const DENY_DELETE: &str = r#"{"rules": {"agent.tool-acl": {"mode": "enforce"}},
    "params": {"agent.tool-acl": {"deny": ["delete_*"]}}}"#;

/// The same deny list in monitor mode: the variant a tap carries (R7).
const DENY_DELETE_MONITOR: &str = r#"{"rules": {"agent.tool-acl": {"mode": "monitor"}},
    "params": {"agent.tool-acl": {"deny": ["delete_*"]}}}"#;

fn input<'a>(bytes: &'a [u8], role: Role, tail: &'a [u8]) -> Input<'a> {
    Input {
        bytes,
        direction: Direction::Output,
        role,
        grant: Grant::Rw,
        wire_format: "openai_chat",
        content_type: SSE,
        path: "/v1/chat/completions",
        prior_tail: tail,
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
    }
}

fn counted(v: &Verdict, m: Metric, gid: &str) -> bool {
    v.counts
        .iter()
        .any(|c| c.metric == m && c.guardrail.as_deref() == Some(gid))
}

fn delta(text: &str) -> String {
    format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n")
}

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
        &input(bytes.as_bytes(), Role::Gate, tail.as_bytes()),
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
        &input(bytes.as_bytes(), Role::Tap, tail.as_bytes()),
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
        &input(bytes.as_bytes(), Role::Tap, tail.as_bytes()),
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
        Guardrails::open(br#"{"rules": {"content.refusal": {"mode": "monitor"}}}"#).expect("open");
    let bytes = delta("I am unable to verify this figure, so treat it as an estimate.");
    let first = g.screen(
        &input(bytes.as_bytes(), Role::Tap, b""),
        &mut Scratch::default(),
    );
    assert!(
        counted(&first, Metric::Detected, "content.refusal"),
        "{:?}",
        first.counts
    );
    let tail = delta("Here is a long answer about the figures.");
    let v = g.screen(
        &input(bytes.as_bytes(), Role::Tap, tail.as_bytes()),
        &mut Scratch::default(),
    );
    assert!(
        !counted(&v, Metric::Detected, "content.refusal"),
        "{:?}",
        v.counts
    );
}
