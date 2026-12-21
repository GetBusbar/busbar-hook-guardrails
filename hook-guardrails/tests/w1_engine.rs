// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Windows, masking and scope settings end to end: continued documents and streams, which action wins, and edits
//! that keep the wire format valid.

pub mod common;

use std::time::{Duration, Instant};

use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Guardrails, Input, MessageKind, Metric, RejectReason, Role,
    Scratch, Unscreened, Verdict,
};
use common::{has_metric as has, input, open, ENFORCE_CARD, JSON, SSE};
use serde_json::Value;

const MASK_CARD: &str = r#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#;
/// The wire bytes core holds back and the released bytes it lends again (`output_overlap_bytes`).
const OVERLAP: usize = 16 * 1024;

fn screen(g: &Guardrails, i: &Input<'_>) -> Verdict {
    g.screen(i, &mut Scratch::default())
}

fn output<'a>(bytes: &'a [u8], ct: &'a str) -> Input<'a> {
    input(bytes, Direction::Output, Role::Gate, "openai_chat", ct)
}

fn send(bytes: &[u8]) -> Input<'_> {
    input(bytes, Direction::Send, Role::Gate, "openai_chat", JSON)
}

fn unscreened(v: &Verdict, u: Unscreened) -> bool {
    has(v, Metric::Unscreened(u))
}

fn blocked(v: &Verdict, gid: &str) -> bool {
    matches!(&v.decision, Decision::Reject(RejectReason::Blocked(id)) if id.as_ref() == gid)
}

fn rewritten(v: &Verdict) -> String {
    match &v.decision {
        Decision::Rewrite(b) => String::from_utf8(b.clone()).expect("utf-8"),
        other => panic!("expected a rewrite, got {other:?} {:?}", v.counts),
    }
}

/// Release `body` through an output gate the way core does: every read is added to the held-back bytes, all but
/// the last `OVERLAP` bytes of the answer are released, and the last `OVERLAP` released bytes are lent again.
fn release(g: &Guardrails, like: Input<'_>, body: &[u8], read: usize) -> Result<Vec<u8>, Decision> {
    let (mut out, mut held, mut tail) = (Vec::new(), Vec::new(), Vec::new());
    let last = body.len().div_ceil(read) - 1;
    for (k, chunk) in body.chunks(read).enumerate() {
        held.extend_from_slice(chunk);
        let is_final = k == last;
        let free = |held: &[u8]| {
            if is_final {
                held.len()
            } else {
                held.len().saturating_sub(OVERLAP)
            }
        };
        let v = screen(
            g,
            &Input {
                bytes: &held,
                prior_tail: &tail,
                release_len: Some(free(&held)),
                is_final,
                ..like
            },
        );
        match v.decision {
            Decision::Abstain => {}
            Decision::Rewrite(x) => held = x,
            d => return Err(d),
        }
        let n = free(&held);
        out.extend_from_slice(&held[..n]);
        tail.extend(held.drain(..n));
        let drop = tail.len().saturating_sub(OVERLAP);
        tail.drain(..drop);
    }
    Ok(out)
}

fn delta(text: &str) -> String {
    format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n")
}

// ---- Continued JSON documents ----

/// The start of a non-streamed answer whose content goes on in the next window.
const DOC_HEAD: &str =
    r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"Here is your card"#;

fn continued<'a>(head: &'a str, rest: &'a str) -> Input<'a> {
    Input {
        prior_tail: head.as_bytes(),
        ..output(rest.as_bytes(), JSON)
    }
}

#[test]
fn a_value_next_to_an_escape_is_found_in_a_continued_json_window() {
    let g = open(ENFORCE_CARD);
    for rest in [
        r#":\n4111111111111111 ok"}}]}"#,
        r#":\t4111111111111111\n"}}]}"#,
        r#": \u0034111111111111111 ok"}}]}"#,
    ] {
        let v = screen(&g, &continued(DOC_HEAD, rest));
        assert!(blocked(&v, "pii.payment-card"), "{rest}: {v:?}");
        assert!(unscreened(&v, Unscreened::Degraded), "{v:?}");
    }
    // The escape may also lie across the window boundary.
    let head = format!("{DOC_HEAD}:\\");
    let v = screen(&g, &continued(&head, r#"n4111111111111111 ok"}}]}"#));
    assert!(blocked(&v, "pii.payment-card"), "{v:?}");
}

#[test]
fn a_value_in_tool_arguments_is_found_in_a_continued_json_window() {
    let g = open(ENFORCE_CARD);
    let head = r#"{"choices":[{"index":0,"message":{"tool_calls":[{"function":{"name":"pay","arguments":"{\"note\":\"x"#;
    let rest = r#":\\n4111111111111111\"}"}}]}}]}"#;
    let v = screen(&g, &continued(head, rest));
    assert!(blocked(&v, "pii.payment-card"), "{v:?}");
}

#[test]
fn masking_a_continued_json_window_keeps_the_document_valid() {
    let g = open(MASK_CARD);
    let rest = r#":\n4111111111111111 \"ok\""}}]}"#;
    let out = rewritten(&screen(&g, &continued(DOC_HEAD, rest)));
    assert!(!out.contains("4111111"), "{out}");
    let doc: Value = serde_json::from_str(&format!("{DOC_HEAD}{out}")).expect("valid JSON");
    let text = doc["choices"][0]["message"]["content"]
        .as_str()
        .expect("text");
    assert!(text.starts_with("Here is your card:\n"), "{text}");
    assert!(text.ends_with(" \"ok\""), "{text}");
}

#[test]
fn a_mask_over_a_bare_number_in_a_continued_json_window_fails_closed() {
    let g = open(MASK_CARD);
    let head = r#"{"choices":[{"message":{"content":"x"},"extra":{"#;
    let v = screen(&g, &continued(head, r#""card": 4111111111111111}}]}"#));
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed), "{v:?}");
}

#[test]
fn a_rule_that_enforces_only_on_tool_calls_fails_a_continued_json_window() {
    let g = open(
        r#"{"rules": {"pii.payment-card": {"action": "audit", "action_by_kind": {"tool_call": "block"}}}}"#,
    );
    let v = screen(&g, &continued(DOC_HEAD, r#" and nothing else"}}]}"#));
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed), "{v:?}");
    assert!(unscreened(&v, Unscreened::Degraded), "{v:?}");
}

// ---- Continued streams ----

#[test]
fn a_clean_sse_stream_passes_when_its_first_release_is_a_piece_of_an_event() {
    let g = open(ENFORCE_CARD);
    let chat: String = (0..900).map(|k| delta(&format!("word{k} "))).collect();
    let anthropic: String = (0..500)
        .map(|k| {
            format!("event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"word{k} \"}}}}\n\n")
        })
        .collect();
    for (wire, body) in [("openai_chat", chat), ("anthropic_messages", anthropic)] {
        // Reads whose first release ends inside a field name, an event name and a payload.
        for past in [3, 12, 40] {
            let like = input(b"", Direction::Output, Role::Gate, wire, SSE);
            let out = release(&g, like, body.as_bytes(), OVERLAP + past);
            assert_eq!(
                out.as_deref(),
                Ok(body.as_bytes()),
                "{wire}, {past} bytes past the holdback"
            );
        }
    }
}

#[test]
fn a_value_split_between_the_first_release_and_the_next_window_is_still_seen() {
    let g = open(ENFORCE_CARD);
    let event = delta("card 4111 1111 1111 1111 thanks");
    let cut = event.find("1111 1111 1111").expect("cut");
    let (tail, rest) = event.split_at(cut);
    let v = screen(
        &g,
        &Input {
            prior_tail: tail.as_bytes(),
            ..output(rest.as_bytes(), SSE)
        },
    );
    assert!(blocked(&v, "pii.payment-card"), "{v:?}");
    assert!(!unscreened(&v, Unscreened::ShortTail), "{v:?}");
}

/// Text that only looks like a field an adapter skips must not let the rest of the line through unread.
#[test]
fn a_tail_that_opens_like_a_skipped_sse_field_is_not_trusted() {
    let g = open(ENFORCE_CARD);
    for tail in ["event: the ", ": ", "id: ", "retry: "] {
        let v = screen(
            &g,
            &Input {
                prior_tail: tail.as_bytes(),
                ..output(b"card 4111 1111 1111 1111\"}}]}\n\n", SSE)
            },
        );
        assert!(blocked(&v, "pii.payment-card"), "{tail:?}: {v:?}");
    }
}

fn completed(text: &str) -> String {
    format!(
        "event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"r1\",\"object\":\"response\",\"status\":\"completed\",\"output\":[{{\"type\":\"message\",\"id\":\"m1\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"{text}\"}}]}}]}}}}\n\n"
    )
}

#[test]
fn an_event_longer_than_the_tail_is_screened_and_does_not_cut_the_stream() {
    let like = Input {
        path: "/v1/responses",
        ..input(b"", Direction::Output, Role::Gate, "openai_responses", SSE)
    };
    let words = "some ordinary words ".repeat(3_000);
    let clean = completed(&words);
    let block = open(ENFORCE_CARD);
    let out = release(&block, like, clean.as_bytes(), 4_096);
    assert_eq!(out.as_deref(), Ok(clean.as_bytes()));

    let dirty = completed(&format!("{words}pay\\n4111111111111111 now {words}"));
    let out = release(&block, like, dirty.as_bytes(), 4_096);
    assert!(
        matches!(out, Err(Decision::Reject(RejectReason::Blocked(_)))),
        "the card passed"
    );

    let mask = open(MASK_CARD);
    let out = release(&mask, like, dirty.as_bytes(), 4_096).expect("released");
    let out = String::from_utf8(out).expect("utf-8");
    assert!(!out.contains("4111111"), "the card passed");
    let data = out
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("data");
    let event: Value = serde_json::from_str(data).expect("valid JSON");
    assert_eq!(event["type"], "response.completed");
}

/// The rest of an event whose start is lost can't be read as a tool call, so a rule that needs one fails closed.
#[test]
fn a_lost_event_start_still_fails_a_gate_that_needs_structure() {
    let shell = open(r#"{"rules": {"agent.shell": {"action": "block"}}}"#);
    let refuse = open(r#"{"refuse_logprobs": true}"#);
    for g in [&shell, &refuse] {
        let v = screen(
            g,
            &Input {
                prior_tail: b"ordinary text ",
                ..output(b"goes on\"}}]}\n\n", SSE)
            },
        );
        assert_eq!(v.decision, Decision::Fail(FailReason::Malformed), "{v:?}");
        assert!(unscreened(&v, Unscreened::ShortTail), "{v:?}");
    }
    // An event whose last byte before the blank line is released has nothing left to read.
    let v = screen(
        &shell,
        &Input {
            prior_tail: b"ordinary text\"}}]}\n",
            ..output(format!("\n{}", delta("next")).as_bytes(), SSE)
        },
    );
    assert_eq!(v.decision, Decision::Abstain, "{v:?}");
}

const GEMINI_PATH: &str = "/v1beta/models/gemini:streamGenerateContent";

fn gemini_element(text: &str) -> String {
    format!(
        "{{\"candidates\":[{{\"content\":{{\"parts\":[{{\"text\":\"{text}\"}}],\"role\":\"model\"}},\"index\":0}}]}}"
    )
}

#[test]
fn a_gemini_array_stream_is_followed_from_its_first_release() {
    let g = open(ENFORCE_CARD);
    let like = Input {
        path: GEMINI_PATH,
        ..input(b"", Direction::Output, Role::Gate, "gemini", JSON)
    };
    let elements: Vec<String> = (0..400)
        .map(|k| gemini_element(&format!("word{k} ")))
        .collect();
    let body = format!("[{}]", elements.join(",\r\n"));
    for past in [20, 60] {
        let out = release(&g, like, body.as_bytes(), OVERLAP + past);
        assert_eq!(
            out.as_deref(),
            Ok(body.as_bytes()),
            "{past} bytes past the holdback"
        );
    }
    // A window that starts exactly on the separator.
    let head = gemini_element("ordinary text");
    let tail = &head[head.len() - 30..];
    for (text, block) in [("more text", false), ("card 4111 1111 1111 1111 ok", true)] {
        let bytes = format!(",{}]", gemini_element(text));
        let v = screen(
            &g,
            &Input {
                bytes: bytes.as_bytes(),
                prior_tail: tail.as_bytes(),
                ..like
            },
        );
        assert_eq!(blocked(&v, "pii.payment-card"), block, "{v:?}");
        assert!(block || v.decision == Decision::Abstain, "{v:?}");
    }
}

// ---- Which findings act ----

#[test]
fn many_findings_in_two_messages_stay_fast() {
    let g = open(
        r#"{"rules": {"url.domains": {"action": "audit"}}, "params": {"url.domains": {"deny": ["a.io"]}}}"#,
    );
    let text = "a.io ".repeat(100_000);
    let body = format!(
        r#"{{"messages":[{{"role":"system","content":"{text}"}},{{"role":"user","content":"{text}"}}]}}"#
    );
    let start = Instant::now();
    let v = screen(&g, &send(body.as_bytes()));
    assert!(has(&v, Metric::Detected), "nothing was found");
    // A pass over every pair of findings takes minutes in a test build.
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_block_that_does_not_apply_to_history_leaves_the_mask_in_place() {
    let g = open(
        r#"{"rules": {"pii.payment-card": {"action": "mask"}, "content.custom-regex": {"action": "block"}},
            "params": {"content.custom-regex": {"patterns": [{"id": "number", "regex": "card [0-9 ]{19}"}]}}}"#,
    );
    let history = br#"{"messages":[{"role":"user","content":"my card 4111 1111 1111 1111 ok"},{"role":"assistant","content":"fine"},{"role":"user","content":"thanks"}]}"#;
    let v = screen(&g, &send(history));
    let out = rewritten(&v);
    assert!(!out.contains("4111 1111 1111"), "{out}");
    assert!(
        v.counts.iter().any(|c| c.metric == Metric::Audited
            && c.guardrail.as_deref() == Some("content.custom-regex")),
        "{:?}",
        v.counts
    );
    // In the new turn the block applies.
    let new = br#"{"messages":[{"role":"user","content":"my card 4111 1111 1111 1111 ok"}]}"#;
    let v = screen(&g, &send(new));
    assert!(blocked(&v, "content.custom-regex"), "{v:?}");
}

#[test]
fn a_partial_mask_never_shows_the_end_of_a_longer_finding() {
    let g = open(r#"{"pack": "payment-cards"}"#);
    let body = br#"{"messages":[{"role":"user","content":"swipe 4111111111111111=25121011234567890 done"}]}"#;
    let out = rewritten(&screen(&g, &send(body)));
    assert!(!out.contains("7890"), "{out}");
    assert!(out.contains("swipe [CARD-TRACK] done"), "{out}");
    // A card number alone keeps its last four digits.
    let body = br#"{"messages":[{"role":"user","content":"pay 4111111111111111 now"}]}"#;
    let out = rewritten(&screen(&g, &send(body)));
    assert!(out.contains("pay ************1111 now"), "{out}");
}

// ---- Edits that keep the wire format valid ----

fn tool_call(arguments: &str) -> String {
    let arguments = serde_json::to_string(arguments).expect("string");
    format!(
        r#"{{"choices":[{{"index":0,"message":{{"role":"assistant","content":null,"tool_calls":[{{"id":"c1","type":"function","function":{{"name":"run","arguments":{arguments}}}}}]}}}}]}}"#
    )
}

fn arguments_of(out: &str) -> Value {
    let doc: Value = serde_json::from_str(out).expect("outer JSON");
    let args = doc["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        .as_str()
        .expect("arguments");
    serde_json::from_str(args).unwrap_or_else(|e| panic!("inner JSON: {e}: {args}"))
}

#[test]
fn masking_tool_arguments_keeps_the_inner_json_valid() {
    let g = open(r#"{"pack": "coding-agents"}"#);
    let body = tool_call(r#"{"cmd":"sqlcmd \"Server=db;Password=hunter2\""}"#);
    let out = rewritten(&screen(&g, &output(body.as_bytes(), JSON)));
    assert_eq!(
        arguments_of(&out)["cmd"],
        "sqlcmd \"Server=db;Password=[DB-PASSWORD]\""
    );
    // The same value at the end of a line, before an escaped line break.
    let body = tool_call(r#"{"env":"SERVER=db;PWD=hunter2\nUSER=x"}"#);
    let out = rewritten(&screen(&g, &output(body.as_bytes(), JSON)));
    let args = arguments_of(&out);
    let env = args["env"].as_str().expect("env");
    assert!(!env.contains("hunter2"), "{env}");
}

#[test]
fn a_masked_number_in_tool_arguments_becomes_a_string() {
    let g = open(
        r#"{"rules": {"pii.payment-card": {"action": "mask", "action_by_kind": {"tool_call": "mask"}}}}"#,
    );
    let body = tool_call(r#"{"card": 4111111111111111, "n": 1}"#);
    let out = rewritten(&screen(&g, &output(body.as_bytes(), JSON)));
    let args = arguments_of(&out);
    assert_eq!(args["card"], "[CARD]");
    assert_eq!(args["n"], 1);
    // A free-form tool's text is not JSON and is masked as text.
    let body = tool_call("{ pay 4111111111111111; }");
    let out = rewritten(&screen(&g, &output(body.as_bytes(), JSON)));
    assert!(!out.contains("4111111"), "{out}");
}

#[test]
fn a_mask_that_starts_in_released_bytes_covers_the_rest_of_the_value() {
    let g = open(MASK_CARD);
    let event = delta("card 4111 1111 1111 1111 thanks");
    let cut = event.find("1111 1111 1111").expect("cut");
    let (part, rest) = event.split_at(cut);
    let tail = format!("{}{part}", delta("hello"));
    let i = Input {
        prior_tail: tail.as_bytes(),
        ..output(rest.as_bytes(), SSE)
    };
    let v = screen(&g, &i);
    let out = rewritten(&v);
    assert!(!out.contains("1111 1111"), "{out}");
    assert!(out.starts_with("**** **** 1111 thanks"), "{out}");
    assert!(unscreened(&v, Unscreened::SplitUnmasked), "{v:?}");
    assert!(has(&v, Metric::Masked), "{v:?}");

    let g =
        open(r#"{"split_finding": "block", "rules": {"pii.payment-card": {"action": "mask"}}}"#);
    let v = screen(&g, &i);
    assert!(
        matches!(&v.decision, Decision::Reject(RejectReason::Split(id)) if id.as_ref() == "pii.payment-card"),
        "{v:?}"
    );
    assert!(unscreened(&v, Unscreened::SplitUnmasked), "{v:?}");
}

#[test]
fn the_text_fallback_keeps_a_json_body_valid() {
    let g = open(
        r#"{"unsupported_format": "text", "rules": {"pii.payment-card": {"action": "mask"}}}"#,
    );
    let body = |b: &'static [u8]| input(b, Direction::Send, Role::Gate, "future-proto", JSON);
    let out = rewritten(&screen(&g, &body(br#"{"note":"card:\n4111111111111111"}"#)));
    let doc: Value = serde_json::from_str(&out).expect("valid JSON");
    assert_eq!(doc["note"], "card:\n************1111");
    let v = screen(&g, &body(br#"{"card":4111111111111111}"#));
    assert_eq!(v.decision, Decision::Fail(FailReason::Malformed), "{v:?}");
    // Plain text has nothing to keep valid.
    let mut i = body(b"card 4111111111111111");
    i.content_type = "text/x-custom";
    assert_eq!(rewritten(&screen(&g, &i)), "card ************1111");
}

#[test]
fn a_mask_rule_leaves_a_signed_span_and_audits_it() {
    let g = open(MASK_CARD);
    let body = br#"{"content":[{"type":"thinking","thinking":"card 4111 1111 1111 1111","signature":"c2ln"},{"type":"text","text":"done"}]}"#;
    let v = screen(
        &g,
        &Input {
            path: "/v1/messages",
            ..input(
                body,
                Direction::Output,
                Role::Gate,
                "anthropic_messages",
                JSON,
            )
        },
    );
    assert_eq!(v.decision, Decision::Abstain, "{v:?}");
    assert!(unscreened(&v, Unscreened::Signed), "{v:?}");
    assert!(has(&v, Metric::Audited), "{v:?}");
    assert!(!has(&v, Metric::Masked), "{v:?}");
}

// ---- Scope settings ----

#[test]
fn opaque_reject_holds_in_a_direction_no_rule_applies_to() {
    let audio = br#"{"choices":[{"index":0,"message":{"role":"assistant","audio":{"id":"a1","data":"AAAA"}}}]}"#;
    for settings in [
        r#"{"opaque": "reject"}"#,
        r#"{"opaque": "reject", "rules": {"injection.prompt-override": {"action": "block"}}}"#,
    ] {
        let g = open(settings);
        let mut frame = output(&[0, 1, 2, 3], "application/octet-stream");
        frame.message_kind = Some(MessageKind::Binary);
        for i in [frame, output(audio, JSON)] {
            let v = screen(&g, &i);
            assert_eq!(
                v.decision,
                Decision::Reject(RejectReason::Opaque),
                "{settings}"
            );
            assert!(unscreened(&v, Unscreened::Binary), "{settings}: {v:?}");
        }
        let v = screen(&g, &output(delta("hello").as_bytes(), SSE));
        assert_eq!(v.decision, Decision::Abstain, "{settings}");
    }
}

#[test]
fn unknown_content_types_follow_unsupported_format() {
    let g = open(ENFORCE_CARD);
    let body = br#"{"card":"4111 1111 1111 1111"}"#;
    let with = |ct: &'static str, kind: Option<MessageKind>| {
        let mut i = input(body, Direction::Send, Role::Gate, "future-proto", ct);
        i.message_kind = kind;
        screen(&g, &i)
    };
    for ct in [
        "application/ndjson",
        "application/x-amz-json-1.1",
        "application/x-jsonlines",
        "multipart/form-data; boundary=x",
        "application/x-something-new",
    ] {
        let v = with(ct, None);
        assert_eq!(
            v.decision,
            Decision::Reject(RejectReason::UnknownFormat),
            "{ct}"
        );
    }
    let v = with("application/octet-stream", Some(MessageKind::Text));
    assert_eq!(v.decision, Decision::Reject(RejectReason::UnknownFormat));
    for ct in ["application/octet-stream", "application/pdf", "image/png"] {
        let v = with(ct, None);
        assert_eq!(v.decision, Decision::Abstain, "{ct}");
        assert!(unscreened(&v, Unscreened::Binary), "{ct}");
    }
}

#[test]
fn an_audit_rule_that_runs_out_of_budget_does_not_fail_the_gate() {
    let body = "a@b.co ".repeat(1_200);
    let i = input(
        body.as_bytes(),
        Direction::Send,
        Role::Gate,
        "text",
        "text/plain",
    );
    let v = screen(
        &open(r#"{"rules": {"pii.email": {"action": "audit"}}}"#),
        &i,
    );
    assert_eq!(v.decision, Decision::Abstain);
    assert!(unscreened(&v, Unscreened::BudgetExhausted));
    // One that enforces still fails closed.
    let v = screen(&open(r#"{"rules": {"pii.email": {"action": "mask"}}}"#), &i);
    assert!(
        matches!(&v.decision, Decision::Fail(FailReason::BudgetExhausted(id)) if id.as_ref() == "pii.email"),
        "{:?}",
        v.decision
    );
}
