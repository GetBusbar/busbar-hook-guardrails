// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OpenAI Chat, OpenAI Responses and generic JSON adapters: text that used to go out unscreened, and events and
//! keys that used to be skipped in silence.

pub mod common;

use busbar_hook_guardrails::adapters::{
    json_generic, openai_chat, openai_responses, Adapter, Cx, ParseError, Parsed,
};
use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Input, Metric, RejectReason, Role, Scratch, SpanKind, Verdict,
};
use common::{find, has, has_new, input, open, texts, ENFORCE_CARD, JSON, MONITOR_CARD, SSE};

const CARD: &str = "4111111111111111";
const MASK_CARD: &str = r#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#;
const OPAQUE_REJECT: &str = r#"{"opaque": "reject", "rules": {"pii.payment-card": {}}}"#;

fn try_chat(body: &str, direction: Direction, ct: &str) -> Result<Parsed, ParseError> {
    common::try_parse_at(
        &openai_chat::ADAPTER,
        body.as_bytes(),
        direction,
        "/v1/chat/completions",
        ct,
    )
}

fn chat(body: &str, direction: Direction, ct: &str) -> Parsed {
    try_chat(body, direction, ct).expect("parse")
}

fn try_responses(body: &str, direction: Direction, ct: &str) -> Result<Parsed, ParseError> {
    common::try_parse_at(
        &openai_responses::ADAPTER,
        body.as_bytes(),
        direction,
        "/v1/responses",
        ct,
    )
}

fn responses(body: &str, direction: Direction, ct: &str) -> Parsed {
    try_responses(body, direction, ct).expect("parse")
}

fn json_sse(body: &str) -> Parsed {
    common::parse_at(
        &json_generic::ADAPTER,
        body.as_bytes(),
        Direction::Output,
        "/v1/events",
        SSE,
    )
}

fn events(events: &[&str]) -> String {
    events.iter().map(|e| format!("data: {e}\n\n")).collect()
}

fn gate(settings: &str, wire: &str, direction: Direction, ct: &str, body: &str) -> Decision {
    open(settings)
        .screen(
            &input(body.as_bytes(), direction, Role::Gate, wire, ct),
            &mut Scratch::default(),
        )
        .decision
}

fn blocked(d: &Decision) -> bool {
    matches!(d, Decision::Reject(RejectReason::Blocked(_)))
}

fn rewritten(d: Decision) -> String {
    match d {
        Decision::Rewrite(b) => String::from_utf8(b).expect("utf8"),
        other => panic!("expected a rewrite, got {other:?}"),
    }
}

/// The stream whose whole text is `text` is screened as metadata of `kind`.
fn assert_meta(p: &Parsed, kind: SpanKind, text: &str) {
    let st = find(p, text);
    assert_eq!((st.kind, st.new, st.meta), (kind, true, true), "{text}");
}

// ---------------------------------------------------------------------------------------------------------
// OpenAI Chat

#[test]
fn chat_citation_annotations_are_screened() {
    let note = r#"{"type":"url_citation","url_citation":{"url":"https://denied.example/x","title":"cited title","start_index":0}}"#;
    let whole = format!(
        r#"{{"choices":[{{"index":0,"message":{{"role":"assistant","content":"ok","annotations":[{note}]}}}}]}}"#
    );
    let delta = events(&[&format!(
        r#"{{"choices":[{{"index":0,"delta":{{"content":"ok","annotations":[{note}]}}}}]}}"#
    )]);
    for (body, ct) in [(&whole, JSON), (&delta, SSE)] {
        let p = chat(body, Direction::Output, ct);
        assert_meta(&p, SpanKind::Assistant, "https://denied.example/x");
        assert_meta(&p, SpanKind::Assistant, "cited title");
        assert!(!find(&p, "ok").meta);
        assert!(!texts(&p).iter().any(|t| t == "url_citation"), "{ct}");
        let d = gate(
            r#"{"rules":{"url.domains":{"action":"block"}},"params":{"url.domains":{"deny":["denied.example"]}}}"#,
            "openai_chat",
            Direction::Output,
            ct,
            body,
        );
        assert!(blocked(&d), "{ct}: {d:?}");
    }
}

#[test]
fn chat_whole_message_beside_a_delta_is_masked_too() {
    let body = events(&[
        &format!(
            r#"{{"choices":[{{"index":0,"delta":{{"content":"card {CARD}"}},"message":{{"role":"assistant","content":"card {CARD}"}}}}]}}"#
        ),
        &format!(
            r#"{{"choices":[{{"index":0,"delta":{{"content":" ok"}},"message":{{"role":"assistant","content":"card {CARD} ok"}},"finish_reason":"stop"}}]}}"#
        ),
    ]);
    let out = rewritten(gate(
        MASK_CARD,
        "openai_chat",
        Direction::Output,
        SSE,
        &body,
    ));
    assert!(!out.contains(CARD), "{out}");
}

#[test]
fn chat_message_fields_in_a_stream_event_are_screened() {
    let body = events(&[
        r#"{"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"text","text":"part text"}],"refusal":"refused","reasoning":"thought","reasoning_details":[{"type":"reasoning.text","text":"detail","signature":"c2ln"}],"tool_calls":[{"function":{"name":"f","arguments":"{\"a\":1}"}}],"audio":{"transcript":"spoken","data":"UklG"}}}]}"#,
    ]);
    let p = chat(&body, Direction::Output, SSE);
    for (kind, text) in [
        (SpanKind::Assistant, "part text"),
        (SpanKind::Assistant, "refused"),
        (SpanKind::Reasoning, "thought"),
        (SpanKind::Reasoning, "detail"),
        (SpanKind::ToolCall, r#"{"a":1}"#),
        (SpanKind::Transcript, "spoken"),
    ] {
        assert!(has_new(&p, kind, text), "{text}: {:?}", texts(&p));
    }
    assert!(find(&p, "detail").signed);
    assert!(!find(&p, "thought").signed);
    assert_eq!(p.opaque_parts, 1);
}

#[test]
fn chat_whole_messages_are_the_reply_only_without_deltas() {
    let settings = r#"{"rules":{"content.json-schema":{"action":"block"}},"params":{"content.json-schema":{"default":{"type":"object","required":["ok"]}}}}"#;
    let run = |evs: &[&str]| {
        gate(
            settings,
            "openai_chat",
            Direction::Output,
            SSE,
            &events(evs),
        )
    };
    // Cumulative copies of an unfinished reply are not validated.
    let d = run(&[
        r#"{"choices":[{"index":0,"delta":{"content":"{\"ok\":"},"message":{"content":"{\"ok\":"}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"content":"1}"},"message":{"content":"{\"ok\":1}"}}]}"#,
    ]);
    assert_eq!(d, Decision::Abstain);
    // Without any delta text the last message is what the client reads.
    let first = r#"{"choices":[{"index":0,"message":{"content":"{\"ok\":"}}]}"#;
    let d = run(&[
        first,
        r#"{"choices":[{"index":0,"message":{"content":"{\"ok\":1}"}}]}"#,
    ]);
    assert_eq!(d, Decision::Abstain);
    let d = run(&[
        first,
        r#"{"choices":[{"index":0,"message":{"content":"[]"}}]}"#,
    ]);
    assert!(blocked(&d), "{d:?}");
}

#[test]
fn chat_reasoning_details_are_screened() {
    let whole = format!(
        r#"{{"choices":[{{"index":0,"message":{{"content":"ok","reasoning":"card {CARD}","reasoning_details":[{{"type":"reasoning.text","text":"card {CARD}","signature":null}},{{"type":"reasoning.summary","summary":"sum {CARD}"}}]}}}}]}}"#
    );
    let out = rewritten(gate(
        MASK_CARD,
        "openai_chat",
        Direction::Output,
        JSON,
        &whole,
    ));
    assert!(!out.contains(CARD), "{out}");

    // Streamed details join by index, apart from `reasoning` and from each other.
    let body = events(&[
        r#"{"choices":[{"index":0,"delta":{"reasoning_details":[{"index":0,"text":"card 4111 1111"},{"text":"other ","index":1}]}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"reasoning_details":[{"index":1,"text":"detail"}]}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"reasoning_details":[{"index":0,"text":" 1111 1111"}]}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"reasoning_details":[{"index":1,"signature":"c2ln"}]},"finish_reason":"stop"}]}"#,
    ]);
    let p = chat(&body, Direction::Output, SSE);
    let card = find(&p, "card 4111 1111 1111 1111");
    assert_eq!(
        (card.kind, card.signed, card.open),
        (SpanKind::Reasoning, false, false)
    );
    let other = find(&p, "other detail");
    assert!(other.signed && !other.open);

    let request = r#"{"messages":[{"role":"user","content":"q"},{"role":"assistant","content":"a","reasoning_details":[{"type":"reasoning.text","text":"signed thought","signature":"c2ln"},{"type":"reasoning.summary","summary":"plain summary"}]},{"role":"user","content":"next"}]}"#;
    let p = chat(request, Direction::Send, JSON);
    for (text, signed) in [("signed thought", true), ("plain summary", false)] {
        let st = find(&p, text);
        assert_eq!(
            (st.kind, st.new, st.signed),
            (SpanKind::Reasoning, false, signed)
        );
    }
}

#[test]
fn chat_reasoning_and_reasoning_content_do_not_interleave() {
    let body = events(&[
        r#"{"choices":[{"index":0,"delta":{"reasoning":"4111 1111 ","reasoning_content":"4111 1111 "}}]}"#,
        r#"{"choices":[{"index":0,"delta":{"reasoning":"1111 1111","reasoning_content":"1111 1111"},"finish_reason":"stop"}]}"#,
    ]);
    let p = chat(&body, Direction::Output, SSE);
    assert_eq!(texts(&p), ["4111 1111 1111 1111", "4111 1111 1111 1111"]);
    assert!(p.streams.iter().all(|s| !s.open));
}

#[test]
fn verbose_transcription_segments_are_screened() {
    let body = format!(
        r#"{{"task":"transcribe","text":"card {CARD}","segments":[{{"id":0,"text":" card {CARD}"}}]}}"#
    );
    let out = rewritten(gate(
        MASK_CARD,
        "openai_chat",
        Direction::Output,
        JSON,
        &body,
    ));
    assert!(!out.contains(CARD), "{out}");
}

#[test]
fn transcription_words_are_screened_as_one_text() {
    let body = r#"{"text":"ok","words":[{"word":"card","start":0.1},{"word":"4111"},{"word":"1111"},{"word":" 1111"},{"word":"1111"}]}"#;
    let p = chat(body, Direction::Output, JSON);
    assert!(has(&p, SpanKind::Transcript, "card 4111 1111 1111 1111"));
    let d = gate(ENFORCE_CARD, "openai_chat", Direction::Output, JSON, body);
    assert!(blocked(&d), "{d:?}");
}

/// A value masked in `text` can be cut anywhere in `words`, so a gate that edits refuses the response.
#[test]
fn an_edit_fails_closed_when_the_transcription_has_words() {
    let clean = r#"{"text":"no card","words":[{"word":"no"},{"word":"card"}]}"#;
    let d = gate(MASK_CARD, "openai_chat", Direction::Output, JSON, clean);
    assert_eq!(d, Decision::Abstain);

    let body = format!(
        r#"{{"text":"card {CARD}","words":[{{"word":"card"}},{{"word":"411111111"}},{{"word":"1111111"}}]}}"#
    );
    let d = gate(MASK_CARD, "openai_chat", Direction::Output, JSON, &body);
    assert!(
        matches!(d, Decision::Reject(_) | Decision::Fail(_)),
        "{d:?}"
    );
}

#[test]
fn chat_error_text_is_metadata() {
    let error = r#"{"error":{"message":"bad input: alice","type":"invalid_request_error","param":"messages","code":"c1"}}"#;
    for (body, ct) in [(error.to_owned(), JSON), (events(&[error]), SSE)] {
        let p = chat(&body, Direction::Output, ct);
        assert_eq!(texts(&p), ["bad input: alice"], "{ct}");
        assert_meta(&p, SpanKind::Assistant, "bad input: alice");
    }
    let p = chat(r#"{"error":"plain words"}"#, Direction::Output, JSON);
    assert_meta(&p, SpanKind::Assistant, "plain words");
}

#[test]
fn speech_instructions_and_revised_prompts_are_screened() {
    let p = chat(
        r#"{"model":"tts","input":"read me","voice":"alloy","instructions":"speak softly"}"#,
        Direction::Send,
        JSON,
    );
    let st = find(&p, "speak softly");
    assert_eq!((st.kind, st.new), (SpanKind::System, false));
    assert!(!texts(&p).iter().any(|t| t == "alloy"));

    let p = chat(
        r#"{"created":1,"data":[{"revised_prompt":"a cat, revised","url":"https://img.example/1.png"},{"b64_json":"iVBORw0KGgo="}]}"#,
        Direction::Output,
        JSON,
    );
    assert_meta(&p, SpanKind::Assistant, "a cat, revised");
    assert_eq!(p.opaque_parts, 2);
}

#[test]
fn chat_user_metadata_and_names_are_screened() {
    let body = r#"{"user":"alice@example.com","metadata":{"team":"bob@example.com"},"messages":[{"role":"system","name":"sys-name","content":"s"},{"role":"user","name":"carol@example.com","content":"hi"}]}"#;
    let p = chat(body, Direction::Send, JSON);
    for text in ["alice@example.com", "bob@example.com", "carol@example.com"] {
        assert_meta(&p, SpanKind::User, text);
    }
    assert_eq!(find(&p, "carol@example.com").msg, Some(1));
    assert!(!find(&p, "sys-name").new);
    let d = gate(
        r#"{"rules":{"pii.email":{"action":"block"}}}"#,
        "openai_chat",
        Direction::Send,
        JSON,
        r#"{"user":"alice@example.com","messages":[{"role":"user","content":"hi"}]}"#,
    );
    assert!(blocked(&d), "{d:?}");
}

#[test]
fn chat_response_images_are_opaque() {
    let image = r#"{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}"#;
    let part = format!(r#"{{"content":[{{"type":"text","text":"look"}},{image}]}}"#);
    let images = format!(r#"{{"content":"look","images":[{image}]}}"#);
    for message in [&part, &images] {
        for (body, ct) in [
            (
                format!(r#"{{"choices":[{{"index":0,"message":{message}}}]}}"#),
                JSON,
            ),
            (
                events(&[&format!(
                    r#"{{"choices":[{{"index":0,"delta":{message}}}]}}"#
                )]),
                SSE,
            ),
        ] {
            assert_eq!(
                chat(&body, Direction::Output, ct).opaque_parts,
                1,
                "{ct} {message}"
            );
            let d = gate(OPAQUE_REJECT, "openai_chat", Direction::Output, ct, &body);
            assert_eq!(d, Decision::Reject(RejectReason::Opaque), "{ct} {message}");
        }
    }
    // Text, thinking and citation-number parts are not opaque.
    let p = chat(
        r#"{"choices":[{"message":{"content":[{"type":"thinking","thinking":[{"type":"text","text":"why"}]},{"type":"reference","reference_ids":[1]},{"type":"text","text":"ok"}]}}]}"#,
        Direction::Output,
        JSON,
    );
    assert_eq!(p.opaque_parts, 0);
}

#[test]
fn chat_image_parts_count_once_across_window_splits() {
    let body = events(&[
        r#"{"choices":[{"index":0,"delta":{"images":[{"image_url":{"url":"AAAA"}}],"content":[{"type":"image_url"}]}}]}"#,
    ]);
    for cut in 1..body.len() {
        let mut cx = common::cx(Direction::Output, "/v1/chat/completions", SSE);
        cx.is_final = false;
        let first = common::parse(&openai_chat::ADAPTER, &body.as_bytes()[..cut], &cx);
        cx.is_final = true;
        cx.prefix_len = cut;
        let next = common::parse(&openai_chat::ADAPTER, body.as_bytes(), &cx);
        assert_eq!(first.opaque_parts + next.opaque_parts, 2, "cut {cut}");
    }
}

/// How often a tap counted a finding in each of two windows split at `cut`.
fn tap_split(wire: &str, body: &str, cut: usize) -> (usize, usize) {
    let g = open(MONITOR_CARD);
    let (first, rest) = body.as_bytes().split_at(cut);
    let detected = |v: &Verdict| {
        v.counts
            .iter()
            .filter(|c| c.metric == Metric::Detected)
            .count()
    };
    let before = g.screen(
        &Input {
            is_final: false,
            ..input(first, Direction::Output, Role::Tap, wire, SSE)
        },
        &mut Scratch::default(),
    );
    let after = g.screen(
        &Input {
            prior_tail: first,
            tail_at_start: true,
            ..input(rest, Direction::Output, Role::Tap, wire, SSE)
        },
        &mut Scratch::default(),
    );
    (detected(&before), detected(&after))
}

#[test]
fn chat_tap_counts_a_deferred_finding_once_wherever_the_finish_event_splits() {
    let text = events(&[&format!(
        r#"{{"choices":[{{"index":1,"delta":{{"content":"card {CARD}"}}}}]}}"#
    )]);
    for (choice, settles) in [
        (r#"{"index":1,"delta":{},"finish_reason":"stop"}"#, "\"stop"),
        (r#"{"delta":{},"finish_reason":"stop","index":1}"#, "1}"),
    ] {
        let body = format!(
            "{text}{}",
            events(&[&format!(r#"{{"choices":[{choice}]}}"#)])
        );
        let settled = body.rfind(settles).expect("settling byte") + 1;
        for cut in text.len()..body.len() {
            let want = if cut <= settled { (0, 1) } else { (1, 0) };
            assert_eq!(
                tap_split("openai_chat", &body, cut),
                want,
                "{choice} cut {cut}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Keys in another case

#[test]
fn case_variants_of_read_keys_fail_closed() {
    for body in [
        r#"{"Messages":[{"role":"user","content":"x"}],"input":"y"}"#,
        r#"{"messages":[{"role":"user","Content":"x"}]}"#,
        r#"{"messages":[{"role":"user","content":[{"type":"text","TEXT":"x"}]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"function":{"Arguments":"{}"}}]}]}"#,
    ] {
        assert!(try_chat(body, Direction::Send, JSON).is_err(), "{body}");
        let d = gate(ENFORCE_CARD, "openai_chat", Direction::Send, JSON, body);
        assert_eq!(d, Decision::Fail(FailReason::Malformed), "{body}");
    }
    let choice = r#"{"choices":[{"index":0,"message":{"Content":"x"}}]}"#;
    assert!(try_chat(choice, Direction::Output, JSON).is_err());
    let delta = events(&[r#"{"choices":[{"index":0,"delta":{"Content":"x"}}]}"#]);
    assert!(try_chat(&delta, Direction::Output, SSE).is_err());

    for body in [
        r#"{"Input":"x","instructions":"y"}"#,
        r#"{"input":[{"role":"user","Content":"x"}]}"#,
        r#"{"input":[{"role":"user","content":[{"type":"input_text","Text":"x"}]}]}"#,
    ] {
        assert!(
            try_responses(body, Direction::Send, JSON).is_err(),
            "{body}"
        );
    }
    let item = r#"{"output":[{"type":"message","Content":[{"type":"output_text","text":"x"}]}]}"#;
    assert!(try_responses(item, Direction::Output, JSON).is_err());
    let event = events(&[r#"{"type":"response.output_text.delta","Delta":"x"}"#]);
    assert!(try_responses(&event, Direction::Output, SSE).is_err());
}

#[test]
fn free_form_objects_keep_their_own_key_spelling() {
    let chat_body = r#"{"messages":[{"role":"user","content":"hi"}],"metadata":{"Content":"a","User":"b"},"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"Content":{"type":"string","Description":"d"},"Messages":{"type":"string"}}}}}],"response_format":{"type":"json_schema","json_schema":{"name":"r","schema":{"properties":{"Text":{"type":"string"}}}}}}"#;
    assert!(try_chat(chat_body, Direction::Send, JSON).is_ok());
    let body = r#"{"input":[{"type":"tool_search_call","arguments":{"Type":"a","Content":"b"}},{"type":"local_shell_call","action":{"command":["ls"],"env":{"Text":"c","URL":"d"}}},{"role":"user","content":"hi"}],"metadata":{"Input":"e"},"prompt":{"id":"p","variables":{"Text":"f"}},"tools":[{"type":"function","parameters":{"properties":{"Description":{"type":"string"}}}}],"text":{"format":{"type":"json_schema","schema":{"properties":{"Format":{"type":"string"}}}}}}"#;
    assert!(try_responses(body, Direction::Send, JSON).is_ok());
}

// ---------------------------------------------------------------------------------------------------------
// OpenAI Responses

#[test]
fn responses_patch_paths_and_working_directories_are_tool_calls() {
    let patch = r#"{"type":"apply_patch_call","operation":{"type":"delete_file","path":"../../.ssh/authorized_keys"}}"#;
    let shell = r#"{"type":"local_shell_call","action":{"type":"exec","command":["ls"],"working_directory":"/etc/ssh"}}"#;
    for (body, ct) in [
        (format!(r#"{{"output":[{patch},{shell}]}}"#), JSON),
        (
            events(&[
                &format!(
                    r#"{{"type":"response.output_item.done","output_index":0,"item":{patch}}}"#
                ),
                &format!(
                    r#"{{"type":"response.output_item.done","output_index":1,"item":{shell}}}"#
                ),
            ]),
            SSE,
        ),
    ] {
        let p = responses(&body, Direction::Output, ct);
        assert!(has(&p, SpanKind::ToolCall, "../../.ssh/authorized_keys"));
        assert!(has(&p, SpanKind::ToolCall, "/etc/ssh"));
        assert!(!texts(&p).iter().any(|t| t == "delete_file" || t == "exec"));
    }
}

#[test]
fn responses_error_text_is_metadata() {
    let error = r#"{"code":"server_error","message":"echo of input"}"#;
    let whole = format!(r#"{{"status":"failed","error":{error},"output":[]}}"#);
    let p = responses(&whole, Direction::Output, JSON);
    assert_eq!(texts(&p), ["echo of input"]);
    assert_meta(&p, SpanKind::Assistant, "echo of input");
    for event in [
        format!(
            r#"{{"type":"response.failed","response":{{"status":"failed","error":{error},"output":[]}}}}"#
        ),
        r#"{"type":"error","code":"server_error","message":"echo of input","param":null}"#
            .to_owned(),
        format!(r#"{{"error":{error}}}"#),
    ] {
        let p = responses(&events(&[&event]), Direction::Output, SSE);
        assert_eq!(texts(&p), ["echo of input"], "{event}");
        assert_meta(&p, SpanKind::Assistant, "echo of input");
        assert_eq!(p.opaque_parts, 0, "{event}");
    }
}

#[test]
fn responses_reopened_input_decides_what_is_new() {
    let p = responses(
        r#"{"input":[{"role":"user","content":"a"},{"role":"user","content":"b"},{"role":"assistant","content":"c"},{"role":"user","content":"d"}],"input":[{"role":"user","content":"live"}]}"#,
        Direction::Send,
        JSON,
    );
    assert!(has_new(&p, SpanKind::User, "live"));
    // The superseded items are still screened, as live text: a receiver that keeps the first copy reads them.
    assert!(has_new(&p, SpanKind::User, "d"));
}

#[test]
fn responses_trailing_output_items_leave_the_user_turn_new() {
    for tail in [
        r#"{"role":"assistant","content":"Sure,"}"#,
        r#"{"type":"reasoning","summary":[]},{"role":"assistant","content":"Sure,"}"#,
    ] {
        let body = format!(
            r#"{{"input":[{{"role":"user","content":"old"}},{{"role":"assistant","content":"a"}},{{"role":"user","content":"card {CARD}"}},{tail}]}}"#
        );
        let p = responses(&body, Direction::Send, JSON);
        assert!(!find(&p, "old").new);
        assert!(!find(&p, "a").new);
        assert!(find(&p, &format!("card {CARD}")).new, "{tail}");
        let d = gate(
            ENFORCE_CARD,
            "openai_responses",
            Direction::Send,
            JSON,
            &body,
        );
        assert!(blocked(&d), "{tail}: {d:?}");
    }
}

#[test]
fn responses_structured_output_descriptions_are_tool_descriptions() {
    let p = responses(
        r#"{"input":"hi","text":{"format":{"type":"json_schema","name":"r","description":"poison one","schema":{"type":"object","properties":{"a":{"type":"string","description":"poison two"}}}}}}"#,
        Direction::Send,
        JSON,
    );
    assert!(has_new(&p, SpanKind::ToolDescription, "poison one"));
    assert!(has_new(&p, SpanKind::ToolDescription, "poison two"));
    assert_eq!(p.streams.len(), 3);
}

#[test]
fn responses_tool_search_calls_are_model_output_with_object_arguments() {
    let call = r#"{"type":"tool_search_call","execution":"client","arguments":{"goal":"find tools","filters":["crm"],"account":4111111111111111}}"#;
    let p = responses(
        &format!(
            r#"{{"input":[{{"role":"user","content":"old"}},{call},{{"type":"tool_search_output","tools":[]}},{{"role":"user","content":"new"}}]}}"#
        ),
        Direction::Send,
        JSON,
    );
    assert!(!find(&p, "old").new);
    assert!(find(&p, "new").new);
    for text in ["find tools", "crm", CARD] {
        let st = find(&p, text);
        assert_eq!((st.kind, st.new), (SpanKind::ToolCall, false), "{text}");
    }
}

#[test]
fn responses_events_without_a_known_shape_fail() {
    for event in [
        format!(r#"{{"whatever":"card {CARD}"}}"#),
        format!(r#"{{"type":"text-generation","text":"card {CARD}"}}"#),
        format!(r#"{{"choices":[{{"index":0,"delta":{{"content":"card {CARD}"}}}}]}}"#),
        "{}".to_owned(),
    ] {
        let body = events(&[&event]);
        let d = gate(
            ENFORCE_CARD,
            "openai_responses",
            Direction::Output,
            SSE,
            &body,
        );
        assert_eq!(d, Decision::Fail(FailReason::Malformed), "{event}");
    }
    // Keepalives have nothing to screen.
    let p = responses(
        &events(&[r#"{"type":"keepalive","sequence_number":3}"#]),
        Direction::Output,
        SSE,
    );
    assert_eq!((p.streams.len(), p.opaque_parts), (0, 0));
}

#[test]
fn responses_unknown_event_text_is_counted_once() {
    for event in [
        r#"{"type":"response.new_thing.done","item_id":"i","payload":"unread words"}"#,
        r#"{"payload":{"deep":"unread words"},"type":"response.new_thing.done"}"#,
        r#"{"type":"response.new_thing.done","text":"unread words"}"#,
        r#"{"type":"acme:progress","note":"unread words"}"#,
    ] {
        let body = events(&[event]);
        let d = gate(
            OPAQUE_REJECT,
            "openai_responses",
            Direction::Output,
            SSE,
            &body,
        );
        assert_eq!(d, Decision::Reject(RejectReason::Opaque), "{event}");
        for cut in 1..body.len() {
            let mut cx = common::cx(Direction::Output, "/v1/responses", SSE);
            cx.is_final = false;
            let first = common::parse(&openai_responses::ADAPTER, &body.as_bytes()[..cut], &cx);
            cx.is_final = true;
            cx.prefix_len = cut;
            let next = common::parse(&openai_responses::ADAPTER, body.as_bytes(), &cx);
            assert_eq!(
                first.opaque_parts + next.opaque_parts,
                1,
                "{event} cut {cut}"
            );
        }
    }
}

#[test]
fn responses_documented_lifecycle_events_pass_uncounted() {
    let response = r#"{"id":"resp_1","object":"response","status":"in_progress","model":"m","instructions":"be brief","output":[],"tool_choice":"auto"}"#;
    let mut evs = Vec::new();
    for name in [
        "created",
        "queued",
        "in_progress",
        "completed",
        "incomplete",
        "failed",
    ] {
        evs.push(format!(
            r#"{{"type":"response.{name}","sequence_number":1,"response":{response}}}"#
        ));
    }
    for name in [
        "mcp_call.in_progress",
        "mcp_call.completed",
        "mcp_call.failed",
        "mcp_list_tools.in_progress",
        "mcp_list_tools.completed",
        "mcp_list_tools.failed",
        "web_search_call.in_progress",
        "web_search_call.searching",
        "web_search_call.completed",
        "file_search_call.in_progress",
        "file_search_call.searching",
        "file_search_call.completed",
        "code_interpreter_call.in_progress",
        "code_interpreter_call.interpreting",
        "code_interpreter_call.completed",
        "image_generation_call.in_progress",
        "image_generation_call.generating",
        "image_generation_call.completed",
        "audio.done",
    ] {
        evs.push(format!(
            r#"{{"type":"response.{name}","output_index":0,"item_id":"i","sequence_number":2}}"#
        ));
    }
    for ev in &evs {
        let p = responses(&events(&[ev]), Direction::Output, SSE);
        assert_eq!((p.streams.len(), p.opaque_parts), (0, 0), "{ev}");
    }
}

// ---------------------------------------------------------------------------------------------------------
// Generic JSON

#[test]
fn generic_json_numbers_are_screened() {
    let body = r#"{"card":4111111111111111,"count":12}"#;
    for direction in [Direction::Send, Direction::Output] {
        let d = gate(ENFORCE_CARD, "json", direction, JSON, body);
        assert!(blocked(&d), "{d:?}");
        let out = rewritten(gate(MASK_CARD, "json", direction, JSON, body));
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid json");
        assert!(v["card"].is_string(), "{out}");
        assert!(!out.contains(CARD), "{out}");
        assert_eq!(v["count"], 12);
    }
    let d = gate(
        ENFORCE_CARD,
        "json",
        Direction::Output,
        SSE,
        &events(&[body]),
    );
    assert!(blocked(&d), "{d:?}");
}

#[test]
fn generic_json_interleaved_messages_join_by_identity() {
    // Two messages take turns: by path alone the card is spliced with the other message's text.
    let ag_ui = events(&[
        r#"{"type":"TEXT_MESSAGE_CONTENT","messageId":"m1","delta":"card 4111 1111"}"#,
        r#"{"type":"TEXT_MESSAGE_CONTENT","delta":"hello","messageId":"m2"}"#,
        r#"{"type":"TEXT_MESSAGE_CONTENT","messageId":"m1","delta":" 1111 1111"}"#,
        r#"{"type":"TEXT_MESSAGE_CONTENT","messageId":"m2","delta":" there"}"#,
        "[DONE]",
    ]);
    let p = json_sse(&ag_ui);
    for text in ["card 4111 1111 1111 1111", "hello there"] {
        assert!(!find(&p, text).open, "{text}");
    }
    let d = gate(ENFORCE_CARD, "ag-ui", Direction::Output, SSE, &ag_ui);
    assert!(blocked(&d), "{d:?}");

    // `n: 2`: one choice moves within its array.
    let choices = events(&[
        r#"{"choices":[{"index":0,"text":"zero "},{"index":1,"text":"card 4111 1111"}]}"#,
        r#"{"choices":[{"index":1,"text":" 1111 1111"}]}"#,
        r#"{"choices":[{"index":0,"text":"more"}]}"#,
    ]);
    let p = json_sse(&choices);
    find(&p, "card 4111 1111 1111 1111");
    find(&p, "zero more");
}

#[test]
fn generic_json_counting_indexes_still_join_by_path() {
    let body = events(&[
        r#"{"index":0,"delta":"card 4111 1111"}"#,
        r#"{"index":1,"delta":" 1111 1111"}"#,
    ]);
    find(&json_sse(&body), "card 4111 1111 1111 1111");
}

#[test]
fn generic_json_one_message_adds_no_extra_streams() {
    let body = events(&[
        r#"{"messageId":"m1","delta":"one "}"#,
        r#"{"messageId":"m1","delta":"two"}"#,
    ]);
    let p = json_sse(&body);
    let joined = texts(&p).into_iter().filter(|t| t == "one two").count();
    assert_eq!(joined, 1);
}

// ---------------------------------------------------------------------------------------------------------
// SSE framing

#[test]
fn windows_of_ignored_sse_fields_pass() {
    let adapters: [&dyn Adapter; 3] = [
        &openai_chat::ADAPTER,
        &openai_responses::ADAPTER,
        &json_generic::ADAPTER,
    ];
    for a in adapters {
        let run = |body: &[u8], is_final: bool| {
            let cx = Cx {
                is_final,
                ..common::cx(Direction::Output, "/v1/x", SSE)
            };
            common::try_parse(a, body, &cx)
        };
        for body in [
            "x-ping: 1\n\n",
            "retry\n\n",
            "id\n\n",
            ": hi\nx-ping: 1\n\n",
        ] {
            for is_final in [false, true] {
                assert!(
                    run(body.as_bytes(), is_final).is_ok(),
                    "{} {body:?}",
                    a.name()
                );
            }
        }
        assert!(run(b"x-pi", false).is_ok(), "{}", a.name());
        // JSON and prose under an SSE content type still fail.
        for body in [
            "{\"card\": 1}",
            "[{\"card\": 1}]",
            "x-ping: 1\n{\"card\": 1}",
            "\"card\": 1",
            "my card is 4111\n\n",
        ] {
            for is_final in [false, true] {
                assert!(
                    run(body.as_bytes(), is_final).is_err(),
                    "{} {body:?}",
                    a.name()
                );
            }
        }
    }
}
