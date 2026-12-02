// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round-1 review regressions (group g5): duplicate A2A part discriminators and media types can't switch off
//! screening, and the A2A and MCP indexed lookups give the same results on many-element documents.
//!
//! The many-element tests check results only, on documents small enough to parse in milliseconds in a debug
//! build. That the lookups do bounded work is checked without a clock by the work-counting unit tests in
//! `src/adapters/a2a.rs` and `src/adapters/mcp.rs` (R220).

use busbar_hook_guardrails::adapters::{a2a, mcp, Adapter, Cx, ParseError, Parsed};
use busbar_hook_guardrails::{Direction, SpanKind};

fn try_parse(
    a: &dyn Adapter,
    body: &[u8],
    direction: Direction,
    content_type: &str,
) -> Result<Parsed, ParseError> {
    let cx = Cx {
        direction,
        path: "/x",
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    a.parse(body, &cx, &mut out).map(|()| out)
}

fn texts(p: &Parsed) -> Vec<(SpanKind, bool, String)> {
    p.streams
        .iter()
        .map(|s| (s.kind, s.new, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}
#[test]
fn a2a_duplicate_discriminator_still_screens_text() {
    // A second `kind`, or a `type` beside `kind`: a receiver keeping the first copy reads a text part.
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[
        {"kind":"text","text":"leak-one","kind":"file"},
        {"kind":"text","type":"data","text":"leak-two"},
        {"type":"text","kind":"file","text":"leak-three"}
    ]}}}"#;
    let p = try_parse(&a2a::ADAPTER, body, Direction::Send, "application/json").expect("parse");
    let t = texts(&p);
    for s in ["leak-one", "leak-two", "leak-three"] {
        assert!(
            t.contains(&(SpanKind::User, true, s.to_string())),
            "{s} not screened: {t:?}"
        );
    }

    // The same at output, in an artifact-update stream event.
    let ev = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"leak-four\",\"kind\":\"file\"}]}}}\n\n";
    let p = try_parse(
        &a2a::ADAPTER,
        ev.as_bytes(),
        Direction::Output,
        "text/event-stream",
    )
    .expect("parse");
    assert!(p.streams.iter().any(|s| s.text == b"leak-four"));
}

#[test]
fn a2a_duplicate_media_type_still_decodes_text() {
    // `bGVhaw==` is "leak". A receiver keeping the first `mimeType` reads text/plain.
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[
        {"kind":"file","file":{"mimeType":"text/plain","mimeType":"image/png","bytes":"bGVhaw=="}}
    ]}}}"#;
    let p = try_parse(&a2a::ADAPTER, body, Direction::Send, "application/json").expect("parse");
    assert_eq!(texts(&p), vec![(SpanKind::User, true, "leak".to_string())]);
    assert_eq!(p.opaque_parts, 0);
}

#[test]
fn a2a_history_roles_many_messages() {
    // F270/F318/F356: roles are looked up per holder, with the role before or after the parts.
    const N: usize = 3000;
    let mut body = String::with_capacity(N * 64);
    body.push_str(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"task\",\"id\":\"t\",\"history\":[",
    );
    for i in 0..N {
        if i > 0 {
            body.push(',');
        }
        // Every 1000th message has text; the role comes after the parts on odd ones.
        let text = if i % 1000 < 2 {
            format!("h{i}")
        } else {
            String::new()
        };
        if i.is_multiple_of(2) {
            body.push_str(&format!(
                "{{\"role\":\"user\",\"parts\":[{{\"kind\":\"text\",\"text\":\"{text}\"}}]}}"
            ));
        } else {
            body.push_str(&format!(
                "{{\"parts\":[{{\"kind\":\"text\",\"text\":\"{text}\"}}],\"role\":\"agent\"}}"
            ));
        }
    }
    body.push_str("]}}");
    let p = try_parse(
        &a2a::ADAPTER,
        body.as_bytes(),
        Direction::Output,
        "application/json",
    )
    .expect("parse");
    let t = texts(&p);
    assert_eq!(t.len(), 2 * N / 1000);
    assert!(t.contains(&(SpanKind::User, false, "h0".to_string())));
    assert!(t.contains(&(SpanKind::AgentMessage, false, "h1".to_string())));
    assert!(t.contains(&(SpanKind::User, false, "h2000".to_string())));
    assert!(t.contains(&(SpanKind::AgentMessage, false, "h2001".to_string())));
}

#[test]
fn a2a_artifact_join_many_artifacts() {
    // F319: artifact chunks are joined by id. Ids are 32 bytes and differ only at the end.
    const N: usize = 3000;
    let mut body = String::with_capacity(N * 96);
    for i in 0..N {
        body.push_str(&format!(
            "data: {{\"result\":{{\"artifact\":{{\"artifactId\":\"artifact-{i:023}\",\"parts\":[{{\"text\":\"\"}}]}}}}}}\n\n"
        ));
    }
    body.push_str(&format!(
        "data: {{\"result\":{{\"artifact\":{{\"artifactId\":\"artifact-{:023}\",\"parts\":[{{\"text\":\"tail\"}}]}},\"append\":true}}}}\n\n",
        7
    ));
    let p = try_parse(
        &a2a::ADAPTER,
        body.as_bytes(),
        Direction::Output,
        "text/event-stream",
    )
    .expect("parse");
    assert_eq!(p.streams.len(), N);
    assert_eq!(p.streams[7].text, b"tail");
    assert!(p.streams.iter().all(|s| s.open));
}

#[test]
fn mcp_elicitation_answers_many_entries() {
    // F271: accepted answers are looked up per entry.
    const N: usize = 3000;
    let mut body = String::with_capacity(N * 56);
    body.push_str("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"inputResponses\":{");
    for i in 0..N {
        if i > 0 {
            body.push(',');
        }
        let v = if i.is_multiple_of(1000) {
            format!("e{i}")
        } else {
            String::new()
        };
        body.push_str(&format!(
            "\"k{i:07}\":{{\"content\":{{\"v\":\"{v}\"}},\"action\":\"accept\"}}"
        ));
    }
    // A sampling answer: only the block's text, not its `type`.
    body.push_str(
        ",\"s\":{\"role\":\"assistant\",\"content\":{\"type\":\"text\",\"text\":\"sampled\"}}}}}",
    );
    let p = try_parse(
        &mcp::ADAPTER,
        body.as_bytes(),
        Direction::Send,
        "application/json",
    )
    .expect("parse");
    let t = texts(&p);
    assert_eq!(t.len(), N / 1000 + 1);
    assert!(t.contains(&(SpanKind::User, true, "e0".to_string())));
    assert!(t.contains(&(SpanKind::User, true, "e2000".to_string())));
    assert!(t.contains(&(SpanKind::User, true, "sampled".to_string())));
    assert!(!t.iter().any(|(_, _, s)| s == "text" || s == "assistant"));
}

#[test]
fn mcp_blob_media_types_many_blobs() {
    // F320: each blob's media type is looked up by its owner.
    const N: usize = 3000;
    let mut body = String::with_capacity(N * 64);
    body.push_str("{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"contents\":[");
    for i in 0..N {
        if i > 0 {
            body.push(',');
        }
        // `dGV4dA==` is "text".
        let mime = if i.is_multiple_of(1000) {
            "text/plain"
        } else {
            "image/png"
        };
        body.push_str(&format!(
            "{{\"uri\":\"f{i}\",\"blob\":\"dGV4dA==\",\"mimeType\":\"{mime}\"}}"
        ));
    }
    body.push_str("]}}");
    let p = try_parse(
        &mcp::ADAPTER,
        body.as_bytes(),
        Direction::Output,
        "application/json",
    )
    .expect("parse");
    assert_eq!(p.streams.len(), N / 1000);
    assert!(p
        .streams
        .iter()
        .all(|s| s.kind == SpanKind::ToolResult && s.text == b"text"));
    assert_eq!(p.opaque_parts as usize, N - N / 1000);
}
