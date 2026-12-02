// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round-1 review regressions (group g5): duplicate A2A part discriminators and media types can't switch off
//! screening, and the A2A and MCP lookups do bounded work on large documents.
//!
//! The bounded-work tests run the parse on a worker thread and fail when it doesn't finish within
//! [`LIMIT`]. Each document is sized so the indexed lookups finish in a few seconds even in a debug build, while
//! the old linear scans (about 3e10 to 9e10 comparisons over multi-megabyte arrays) take minutes. Most strings
//! are empty, so they cost a lookup but make no stream, and memory stays small.

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use busbar_hook_guardrails::adapters::{a2a, mcp, Adapter, Cx, ParseError, Parsed};
use busbar_hook_guardrails::{Direction, SpanKind};

/// The time a bounded-work parse may take.
const LIMIT: u64 = 30;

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

/// Run `f` on a worker thread; fail when it gives no result within [`LIMIT`] seconds.
fn bounded<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(Duration::from_secs(LIMIT)) {
        Ok(v) => v,
        Err(e) => panic!("{what}: no result within {LIMIT}s ({e:?}): the lookup is not bounded"),
    }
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
fn a2a_history_roles_bounded_work() {
    // F270/F318/F356: one role lookup per message and per part, indexed by holder.
    const N: usize = 300_000;
    let (len, ok) = bounded("a2a history roles", || {
        let mut body = String::with_capacity(N * 64);
        body.push_str("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"task\",\"id\":\"t\",\"history\":[");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            // Every 10000th message has text; the role comes after the parts on odd ones.
            let text = if i % 10_000 < 2 {
                format!("h{i}")
            } else {
                String::new()
            };
            if i % 2 == 0 {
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
        let ok = t.contains(&(SpanKind::User, false, "h0".to_string()))
            && t.contains(&(SpanKind::AgentMessage, false, "h1".to_string()))
            && t.contains(&(SpanKind::User, false, "h290000".to_string()))
            && t.contains(&(SpanKind::AgentMessage, false, "h290001".to_string()));
        (t.len(), ok)
    });
    assert_eq!(len, 2 * N / 10_000);
    assert!(ok);
}

#[test]
fn a2a_artifact_join_bounded_work() {
    // F319: one artifact-id lookup per event, indexed by id. Ids are 32 bytes and differ only at the end.
    const N: usize = 250_000;
    let (len, joined, open) = bounded("a2a artifact join", || {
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
        let joined = p.streams.get(7).is_some_and(|s| s.text == b"tail");
        let open = p.streams.iter().all(|s| s.open);
        (p.streams.len(), joined, open)
    });
    assert_eq!(len, N);
    assert!(joined);
    assert!(open);
}

#[test]
fn mcp_elicitation_answers_bounded_work() {
    // F271: one accepted-answer lookup per `action` and per answer string, hashed.
    const N: usize = 300_000;
    let (len, ok) = bounded("mcp elicitation answers", || {
        let mut body = String::with_capacity(N * 56);
        body.push_str("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"inputResponses\":{");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            let v = if i % 10_000 == 0 {
                format!("e{i}")
            } else {
                String::new()
            };
            body.push_str(&format!(
                "\"k{i:07}\":{{\"content\":{{\"v\":\"{v}\"}},\"action\":\"accept\"}}"
            ));
        }
        // A sampling answer: only the block's text, not its `type`.
        body.push_str(",\"s\":{\"role\":\"assistant\",\"content\":{\"type\":\"text\",\"text\":\"sampled\"}}}}}");
        let p = try_parse(
            &mcp::ADAPTER,
            body.as_bytes(),
            Direction::Send,
            "application/json",
        )
        .expect("parse");
        let t = texts(&p);
        let ok = t.contains(&(SpanKind::User, true, "e0".to_string()))
            && t.contains(&(SpanKind::User, true, "e290000".to_string()))
            && t.contains(&(SpanKind::User, true, "sampled".to_string()))
            && !t.iter().any(|(_, _, s)| s == "text" || s == "assistant");
        (t.len(), ok)
    });
    assert_eq!(len, N / 10_000 + 1);
    assert!(ok);
}

#[test]
fn mcp_blob_media_types_bounded_work() {
    // F320: one media-type lookup per blob, hashed by owner. Non-text blobs made the old scan read every
    // `mimeType` in the message.
    const N: usize = 300_000;
    let (len, opaque, ok) = bounded("mcp blob media types", || {
        let mut body = String::with_capacity(N * 64);
        body.push_str("{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"contents\":[");
        for i in 0..N {
            if i > 0 {
                body.push(',');
            }
            // `dGV4dA==` is "text".
            let mime = if i % 10_000 == 0 {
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
        let ok = p
            .streams
            .iter()
            .all(|s| s.kind == SpanKind::ToolResult && s.text == b"text");
        (p.streams.len(), p.opaque_parts, ok)
    });
    assert_eq!(len, N / 10_000);
    assert_eq!(opaque as usize, N - N / 10_000);
    assert!(ok);
}
