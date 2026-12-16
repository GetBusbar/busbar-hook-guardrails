// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regressions for three bypasses: masked values leaking through logprob tokens, body shapes an adapter
//! doesn't recognise passing with nothing screened, and caller-supplied `thought` / signature / reasoning
//! markers taking a user turn out of screening.

pub mod common;

use busbar_hook_guardrails::adapters::{
    anthropic, bedrock, cohere, gemini, openai_chat, openai_responses, Adapter, ParseError, Parsed,
};
use busbar_hook_guardrails::{
    Decision, Direction, FailReason, Guardrails, Input, RejectReason, Role, Scratch, SpanKind,
};
use common::{find, has_new, input, ENFORCE_CARD, JSON, SSE};

const PAN: &str = "card 4111 1111 1111 1111";

/// Wire formats whose adapters now require a known top-level key.
const WIRES: [&str; 5] = [
    "openai_chat",
    "gemini",
    "cohere",
    "anthropic_messages",
    "responses",
];

fn decide(g: &Guardrails, i: &Input<'_>) -> Decision {
    g.screen(i, &mut Scratch::default()).decision
}

fn send_gate(g: &Guardrails, wire: &str, body: &[u8]) -> Decision {
    decide(g, &input(body, Direction::Send, Role::Gate, wire, JSON))
}

fn out_gate(g: &Guardrails, wire: &str, ct: &str, body: &[u8]) -> Decision {
    decide(g, &input(body, Direction::Output, Role::Gate, wire, ct))
}

fn parse_send(adapter: &dyn Adapter, path: &str, body: &[u8]) -> Result<Parsed, ParseError> {
    common::try_parse(adapter, body, &common::cx(Direction::Send, path, JSON))
}

fn parse_out(adapter: &dyn Adapter, ct: &str, body: &[u8]) -> Result<Parsed, ParseError> {
    common::try_parse(adapter, body, &common::cx(Direction::Output, "/x", ct))
}

fn send_streams(adapter: &dyn Adapter, path: &str, body: &[u8]) -> Parsed {
    parse_send(adapter, path, body).expect("parse")
}

fn is_malformed(r: Result<Parsed, ParseError>) -> bool {
    matches!(r, Err(ParseError::Malformed(_)))
}

fn is_blocked(d: &Decision) -> bool {
    matches!(d, Decision::Reject(RejectReason::Blocked(_)))
}

fn blocked_send(g: &Guardrails, wire: &str, body: &str) {
    let d = send_gate(g, wire, body.as_bytes());
    assert!(is_blocked(&d), "{wire} {body}: {d:?}");
}

fn blocked_out(g: &Guardrails, wire: &str, ct: &str, body: &str) {
    let d = out_gate(g, wire, ct, body.as_bytes());
    assert!(is_blocked(&d), "{wire} {body}: {d:?}");
}

// ---------------------------------------------------------------------------------------------------------
// Logprobs refusal: 1.6.0 never edits (mask/strip enforce as block), so logprobs are refused only when
// `refuse_logprobs: true` is set.

/// A response carrying logprobs is refused by an output gate when `refuse_logprobs: true`, before scanning.
#[test]
fn masking_output_gate_rejects_responses_carrying_logprobs() {
    let g = Guardrails::open(
        br#"{"refuse_logprobs": true, "rules": {"pii.payment-card": {"action": "block"}}}"#,
    )
    .expect("open");
    let chat = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"logprobs":{"content":[{"token":"hello","logprob":-0.1}]}}]}"#;
    let legacy = br#"{"choices":[{"index":0,"text":"hello","logprobs":{"tokens":["hello"],"token_logprobs":[-0.1],"text_offset":[0]}}]}"#;
    let sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},",
        "\"logprobs\":{\"content\":[{\"token\":\"hello\",\"logprob\":-0.1}]}}]}\n\n",
        "data: [DONE]\n\n",
    );
    let gemini_cand = br#"{"candidates":[{"content":{"role":"model","parts":[{"text":"hi"}]},"logprobsResult":{"chosenCandidates":[{"token":"hi","logProbability":-0.1}]}}]}"#;
    let gemini_top = br#"{"candidates":[{"content":{"role":"model","parts":[{"text":"hi"}]}}],"logprobsResult":{"chosenCandidates":[{"token":"hi","logProbability":-0.1}]}}"#;
    let cohere = br#"{"message":{"role":"assistant","content":[{"type":"text","text":"hi"}]},"logprobs":[{"text":"hi","token_ids":[1],"logprobs":[-0.1]}]}"#;
    let cases: [(&str, &str, &[u8]); 6] = [
        ("openai_chat", JSON, chat),
        ("openai_chat", JSON, legacy),
        ("openai_chat", SSE, sse.as_bytes()),
        ("gemini", JSON, gemini_cand),
        ("gemini", JSON, gemini_top),
        ("cohere", JSON, cohere),
    ];
    for (wire, ct, body) in cases {
        let d = out_gate(&g, wire, ct, body);
        assert_eq!(d, Decision::Reject(RejectReason::Logprobs), "{wire}");
    }
}

/// Without `refuse_logprobs`, clean responses carrying logprobs are scanned normally instead of blindly rejected.
#[test]
fn logprobs_are_refused_only_where_a_mask_could_leak() {
    let card = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let lp = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"{\"ok\":true}"},"logprobs":{"content":[{"token":"{\"ok\":true}","logprob":-0.1}]}}]}"#;

    // Without `refuse_logprobs`, a clean response carrying logprobs abstains (mask defaults enforce as block).
    assert_eq!(out_gate(&card, "openai_chat", JSON, lp), Decision::Abstain);

    // No logprobs data (`null`): screened as usual.
    let null_lp = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"logprobs":null}]}"#;
    let d = out_gate(&card, "openai_chat", JSON, null_lp);
    assert_eq!(d, Decision::Abstain);

    // A request asking for logprobs is not refused by the send gate (no `refuse_logprobs`).
    let ask = br#"{"logprobs":true,"messages":[{"role":"user","content":"hi"}]}"#;
    assert_eq!(send_gate(&card, "openai_chat", ask), Decision::Abstain);

    // A tap never refuses.
    let tap = input(lp, Direction::Output, Role::Tap, "openai_chat", JSON);
    assert_eq!(decide(&card, &tap), Decision::Abstain);

    // An output gate whose variants only block has nothing to leak.
    let schema = Guardrails::open(
        br#"{"rules": {"content.json-schema": {"action": "block"}}, "params": {"content.json-schema": {"default": {"type": "object"}}}}"#,
    )
    .expect("open");
    let d = out_gate(&schema, "openai_chat", JSON, lp);
    assert_eq!(d, Decision::Abstain);
}

// ---------------------------------------------------------------------------------------------------------
// Unknown body shapes fail closed; the legitimate shapes they hid are screened.

/// A complete body (or stream event) with none of the top-level keys an adapter reads fails the parse.
#[test]
fn unrecognised_bodies_fail_closed() {
    let unknown = format!(r#"{{"model":"m","whatever":"{PAN}"}}"#);
    let unknown = unknown.as_bytes();
    let adapters: [&dyn Adapter; 5] = [
        &openai_chat::ADAPTER,
        &gemini::ADAPTER,
        &cohere::ADAPTER,
        &anthropic::ADAPTER,
        &openai_responses::ADAPTER,
    ];
    for a in adapters {
        let send = parse_send(a, "/x", unknown);
        assert!(is_malformed(send), "{} send", a.name());
        let output = parse_out(a, JSON, unknown);
        assert!(is_malformed(output), "{} output", a.name());
    }
    let sse = format!("data: {{\"whatever\":\"{PAN}\"}}\n\n");
    let streamed: [&dyn Adapter; 3] = [&openai_chat::ADAPTER, &gemini::ADAPTER, &cohere::ADAPTER];
    for a in streamed {
        let r = parse_out(a, SSE, sse.as_bytes());
        assert!(is_malformed(r), "{} sse", a.name());
    }
    // A Gemini JSON-array stream element too.
    let array = br#"[{"whatever":"x"}]"#;
    assert!(is_malformed(parse_out(&gemini::ADAPTER, JSON, array)));

    // A gate fails such a body instead of abstaining on zero streams.
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    for wire in WIRES {
        let d = send_gate(&g, wire, unknown);
        assert_eq!(d, Decision::Fail(FailReason::Malformed), "{wire}");
    }
}

/// The non-chat shapes these adapters are routed (legacy completions, embeddings, Gemini embed, Cohere v1,
/// Anthropic Text Completions) are read, so their text is screened rather than failed or passed.
#[test]
fn legacy_and_embedding_shapes_are_screened() {
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    blocked_send(
        &g,
        "openai_chat",
        r#"{"model":"m","prompt":"card 4111 1111 1111 1111"}"#,
    );
    blocked_send(
        &g,
        "openai_chat",
        r#"{"model":"m","prompt":["hi","card 4111 1111 1111 1111"]}"#,
    );
    blocked_send(
        &g,
        "openai_chat",
        r#"{"model":"m","input":"card 4111 1111 1111 1111"}"#,
    );
    blocked_send(
        &g,
        "openai_chat",
        r#"{"model":"m","input":["card 4111 1111 1111 1111"]}"#,
    );
    blocked_send(
        &g,
        "gemini",
        r#"{"content":{"parts":[{"text":"card 4111 1111 1111 1111"}]}}"#,
    );
    blocked_send(
        &g,
        "gemini",
        r#"{"requests":[{"content":{"parts":[{"text":"card 4111 1111 1111 1111"}]}}]}"#,
    );
    blocked_send(
        &g,
        "cohere",
        r#"{"model":"m","message":"card 4111 1111 1111 1111"}"#,
    );
    blocked_send(
        &g,
        "cohere",
        r#"{"chat_history":[{"role":"USER","message":"card 4111 1111 1111 1111"}]}"#,
    );
    blocked_send(
        &g,
        "cohere",
        r#"{"model":"m","texts":["card 4111 1111 1111 1111"]}"#,
    );
    blocked_send(
        &g,
        "anthropic_messages",
        r#"{"model":"m","prompt":"Human: card 4111 1111 1111 1111"}"#,
    );

    blocked_out(
        &g,
        "openai_chat",
        JSON,
        r#"{"choices":[{"index":0,"text":"card 4111 1111 1111 1111"}]}"#,
    );
    let legacy_sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"text\":\"card 4111 1111\"}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"text\":\" 1111 1111\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    blocked_out(&g, "openai_chat", SSE, legacy_sse);
    blocked_out(
        &g,
        "cohere",
        JSON,
        r#"{"response_id":"r","text":"card 4111 1111 1111 1111"}"#,
    );
    blocked_out(
        &g,
        "anthropic_messages",
        JSON,
        r#"{"completion":"card 4111 1111 1111 1111"}"#,
    );
}

/// Recognised bodies that carry no text (an embedding, a token count, an error) still parse.
#[test]
fn recognised_textless_bodies_still_parse() {
    let ok: [(&dyn Adapter, &str); 7] = [
        (&openai_chat::ADAPTER, r#"{"data":[]}"#),
        (&openai_chat::ADAPTER, r#"{"error":{}}"#),
        (&gemini::ADAPTER, r#"{"embedding":{"values":[]}}"#),
        (&gemini::ADAPTER, r#"{"totalTokens":3}"#),
        (&cohere::ADAPTER, r#"{"embeddings":{}}"#),
        (&anthropic::ADAPTER, r#"{"input_tokens":12}"#),
        (&openai_responses::ADAPTER, r#"{"deleted":true}"#),
    ];
    for (a, body) in ok {
        let p = parse_out(a, JSON, body.as_bytes()).expect("parse");
        assert!(p.streams.is_empty(), "{} {body}", a.name());
    }
    // A Cohere stream event without a `type` member is named by its SSE `event:` line.
    let named = concat!(
        "event: content-delta\n",
        "data: {\"index\":0,\"delta\":{\"message\":{\"content\":{\"text\":\"hi\"}}}}\n\n",
    );
    let p = parse_out(&cohere::ADAPTER, SSE, named.as_bytes());
    assert_eq!(find(&p.expect("parse"), "hi").kind, SpanKind::Assistant);
}

/// Cohere Chat v1 turns keep their kinds and history.
#[test]
fn cohere_v1_request_kinds() {
    let body = br#"{"message":"now","preamble":"be terse","chat_history":[{"role":"USER","message":"old q"},{"role":"CHATBOT","message":"old a"},{"role":"USER","message":"follow up"}]}"#;
    let p = send_streams(&cohere::ADAPTER, "/v1/chat", body);
    assert!(has_new(&p, SpanKind::User, "now"));
    let s = find(&p, "be terse");
    assert_eq!((s.kind, s.new), (SpanKind::System, false));
    let s = find(&p, "old q");
    assert_eq!((s.kind, s.new), (SpanKind::User, false));
    let s = find(&p, "old a");
    assert_eq!((s.kind, s.new), (SpanKind::Assistant, false));
    assert!(has_new(&p, SpanKind::User, "follow up"));
}

// ---------------------------------------------------------------------------------------------------------
// Reasoning and signature markers are honoured on model turns only.

/// Gemini: `thought: true` and `thoughtSignature` on a user (or system) part don't make it reasoning or
/// signed; on a model part they still do.
#[test]
fn gemini_thought_and_signature_only_count_on_model_parts() {
    let body = br#"{"systemInstruction":{"parts":[{"text":"sys thought","thought":true}]},"contents":[{"role":"model","parts":[{"text":"model plan","thought":true},{"text":"model text","thoughtSignature":"c2ln"}]},{"role":"user","parts":[{"text":"user thought","thought":true},{"text":"user signed","thoughtSignature":"c2ln"}]}]}"#;
    let p = send_streams(&gemini::ADAPTER, "/v1beta/m:generateContent", body);
    let s = find(&p, "model plan");
    assert_eq!((s.kind, s.signed), (SpanKind::Reasoning, true));
    let s = find(&p, "model text");
    assert_eq!((s.kind, s.signed), (SpanKind::Assistant, true));
    let s = find(&p, "user thought");
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::User, true, false));
    let s = find(&p, "user signed");
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::User, true, false));
    let s = find(&p, "sys thought");
    assert_eq!((s.kind, s.signed), (SpanKind::System, false));

    // A card in a user part marked signed or thought is blocked, not logged as signed.
    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    for marker in [r#""thoughtSignature":"c2ln""#, r#""thought":true"#] {
        let body = format!(r#"{{"contents":[{{"parts":[{{"text":"{PAN}",{marker}}}]}}]}}"#);
        blocked_send(&g, "gemini", &body);
    }
}

/// Anthropic: a `thinking` block in a user turn is screened as user text, not signed reasoning.
#[test]
fn anthropic_user_thinking_block_is_user_text() {
    let body = br#"{"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"model thinking","signature":"s"}]},{"role":"user","content":[{"type":"thinking","thinking":"card 4111 1111 1111 1111","signature":"s"}]}]}"#;
    let p = send_streams(&anthropic::ADAPTER, "/v1/messages", body);
    let s = find(&p, "model thinking");
    assert_eq!((s.kind, s.signed), (SpanKind::Reasoning, true));
    let s = find(&p, PAN);
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::User, true, false));

    let g = Guardrails::open(ENFORCE_CARD.as_bytes()).expect("open");
    let d = send_gate(&g, "anthropic_messages", body);
    assert!(is_blocked(&d), "{d:?}");
}

/// Bedrock Converse: `reasoningContent` in a user turn is user text, not signed reasoning.
#[test]
fn bedrock_user_reasoning_is_user_text() {
    let body = br#"{"messages":[{"role":"assistant","content":[{"reasoningContent":{"reasoningText":{"text":"model reasoning","signature":"s"}}}]},{"role":"user","content":[{"reasoningContent":{"reasoningText":{"text":"user reasoning","signature":"s"}}}]}]}"#;
    let p = send_streams(&bedrock::ADAPTER, "/model/m/converse", body);
    let s = find(&p, "model reasoning");
    assert_eq!((s.kind, s.signed), (SpanKind::Reasoning, true));
    let s = find(&p, "user reasoning");
    assert_eq!((s.kind, s.new, s.signed), (SpanKind::User, true, false));
}

/// OpenAI Chat and Cohere: a reasoning field on a user message is that message's text.
#[test]
fn reasoning_fields_on_user_messages_are_user_text() {
    let chat = br#"{"messages":[{"role":"assistant","content":"a","reasoning_content":"model reasoning"},{"role":"user","content":"q","reasoning_content":"user reasoning"}]}"#;
    let p = send_streams(&openai_chat::ADAPTER, "/v1/chat/completions", chat);
    assert_eq!(find(&p, "model reasoning").kind, SpanKind::Reasoning);
    assert!(has_new(&p, SpanKind::User, "user reasoning"));

    let cohere = br#"{"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"model thinking"}]},{"role":"user","content":[{"type":"thinking","thinking":"user thinking"}]}]}"#;
    let p = send_streams(&cohere::ADAPTER, "/v2/chat", cohere);
    assert_eq!(find(&p, "model thinking").kind, SpanKind::Reasoning);
    assert!(has_new(&p, SpanKind::User, "user thinking"));
}
