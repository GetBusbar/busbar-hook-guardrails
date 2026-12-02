// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round-1 regressions (group g5) for the A2A and MCP adapters: malformed stream events fail, duplicate part
//! keys are all screened, and large documents keep their kinds with the indexed lookups.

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
fn f216_a2a_malformed_stream_event_fails() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"one\"}]},]}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"two\"}]}}}\n\n",
    );
    assert!(try_parse(
        &a2a::ADAPTER,
        body.as_bytes(),
        Direction::Output,
        "text/event-stream"
    )
    .is_err());

    // Cut off at the end of the window: read as far as it goes.
    let cut = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"par";
    let p = try_parse(
        &a2a::ADAPTER,
        cut.as_bytes(),
        Direction::Output,
        "text/event-stream",
    )
    .expect("parse");
    assert_eq!(
        texts(&p),
        vec![(SpanKind::AgentMessage, true, "par".to_string())]
    );
}

#[test]
fn f215_a2a_duplicate_text_and_bytes_are_all_screened() {
    // `bGVhaw==` is "leak", `b2s=` is "ok".
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[
        {"kind":"text","text":"leak-me","text":"ok"},
        {"kind":"file","file":{"mimeType":"text/plain","bytes":"bGVhaw==","bytes":"b2s="}}
    ]}}}"#;
    let p = try_parse(&a2a::ADAPTER, body, Direction::Send, "application/json").expect("parse");
    let t = texts(&p);
    assert!(t.contains(&(SpanKind::User, true, "leak-me".to_string())));
    assert!(t.contains(&(SpanKind::User, true, "ok".to_string())));
    assert!(t.contains(&(SpanKind::User, true, "leak".to_string())));
    assert_eq!(t.iter().filter(|(_, _, s)| s == "ok").count(), 2);
    assert_eq!(p.opaque_parts, 0);
}

#[test]
// Behaviour guard: kinds under the indexed lookup. Bounded work: src/adapters/a2a.rs tests::history_roles_one_lookup_per_part.
fn f270_a2a_long_history_keeps_roles() {
    let mut body = String::from(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"task\",\"id\":\"t\",\"history\":[",
    );
    for i in 0..3000 {
        if i > 0 {
            body.push(',');
        }
        // The role comes after the parts on odd entries.
        if i % 2 == 0 {
            body.push_str(&format!(
                "{{\"role\":\"user\",\"parts\":[{{\"kind\":\"text\",\"text\":\"h{i}\"}}]}}"
            ));
        } else {
            body.push_str(&format!(
                "{{\"parts\":[{{\"kind\":\"text\",\"text\":\"h{i}\"}}],\"role\":\"agent\"}}"
            ));
        }
    }
    body.push_str("],\"status\":{\"state\":\"completed\",\"message\":{\"role\":\"agent\",\"parts\":[{\"kind\":\"text\",\"text\":\"done\"}]}}}}");
    let p = try_parse(
        &a2a::ADAPTER,
        body.as_bytes(),
        Direction::Output,
        "application/json",
    )
    .expect("parse");
    let t = texts(&p);
    assert_eq!(t.len(), 3001);
    assert!(t.contains(&(SpanKind::User, false, "h0".to_string())));
    assert!(t.contains(&(SpanKind::AgentMessage, false, "h1".to_string())));
    assert!(t.contains(&(SpanKind::User, false, "h2998".to_string())));
    assert!(t.contains(&(SpanKind::AgentMessage, false, "h2999".to_string())));
    assert!(t.contains(&(SpanKind::AgentMessage, true, "done".to_string())));
}

#[test]
// Behaviour guard: join and restart under the index. Bounded work: src/adapters/a2a.rs tests::artifact_join_one_lookup_per_chunk.
fn f319_a2a_many_artifacts_join_and_restart() {
    let mut body = String::new();
    for i in 0..500 {
        body.push_str(&format!("data: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"kind\":\"artifact-update\",\"artifact\":{{\"artifactId\":\"a{i}\",\"parts\":[{{\"kind\":\"text\",\"text\":\"x{i}\"}}]}},\"append\":false}}}}\n\n"));
    }
    body.push_str("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a7\",\"parts\":[{\"kind\":\"text\",\"text\":\"-more\"}]},\"append\":true,\"lastChunk\":true}}\n\n");
    body.push_str("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a9\",\"parts\":[{\"kind\":\"text\",\"text\":\"fresh\"}]},\"append\":false}}\n\n");
    let p = try_parse(
        &a2a::ADAPTER,
        body.as_bytes(),
        Direction::Output,
        "text/event-stream",
    )
    .expect("parse");
    let find = |s: &str| p.streams.iter().find(|st| st.text == s.as_bytes());
    assert!(!find("x7-more").expect("joined").open);
    // A non-append chunk closes the old stream and starts a new one.
    assert!(!find("x9").expect("old").open);
    assert!(find("fresh").expect("new").open);
    assert!(find("x499").expect("last").open);
    assert_eq!(p.streams.len(), 501);
}

#[test]
fn f209_mcp_malformed_stream_event_fails_non_json_is_skipped() {
    let bad = concat!(
        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"one\"}]},NaN}\n\n",
        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"two\"}]}}\n\n",
    );
    assert!(try_parse(
        &mcp::ADAPTER,
        bad.as_bytes(),
        Direction::Output,
        "text/event-stream"
    )
    .is_err());

    // The legacy transport's `endpoint` event and an empty priming event carry no message.
    let ok = concat!(
        "event: endpoint\ndata: /messages?sessionId=abc\n\n",
        "id: 1\ndata:\n\n",
        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"two\"}]}}\n\n",
    );
    let p = try_parse(
        &mcp::ADAPTER,
        ok.as_bytes(),
        Direction::Output,
        "text/event-stream",
    )
    .expect("parse");
    assert_eq!(
        texts(&p),
        vec![(SpanKind::ToolResult, true, "two".to_string())]
    );
}

#[test]
// Behaviour guard: kinds under the hashed lookups. Bounded work: src/adapters/mcp.rs tests::elicitation_answers_one_lookup_per_string and tests::blob_media_types_one_lookup_per_blob.
fn f271_mcp_many_answers_and_blobs_keep_their_kinds() {
    let mut body = String::from("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"inputResponses\":{");
    for i in 0..2000 {
        if i > 0 {
            body.push(',');
        }
        if i % 2 == 0 {
            // Elicitation answer: every content string.
            body.push_str(&format!(
                "\"k{i}\":{{\"content\":{{\"v\":\"e{i}\"}},\"action\":\"accept\"}}"
            ));
        } else {
            // Sampling answer: only the block's text.
            body.push_str(&format!(
                "\"k{i}\":{{\"role\":\"assistant\",\"content\":{{\"type\":\"text\",\"text\":\"s{i}\"}}}}"
            ));
        }
    }
    body.push_str("}}}");
    let cx = |d| try_parse(&mcp::ADAPTER, body.as_bytes(), d, "application/json");
    let t = texts(&cx(Direction::Send).expect("parse"));
    assert_eq!(t.len(), 2000);
    assert!(t.contains(&(SpanKind::User, true, "e0".to_string())));
    assert!(t.contains(&(SpanKind::User, true, "s1".to_string())));
    assert!(t.contains(&(SpanKind::User, true, "e1998".to_string())));
    assert!(t.contains(&(SpanKind::User, true, "s1999".to_string())));
    assert!(!t.iter().any(|(_, _, s)| s == "text" || s == "assistant"));

    // `dGV4dA==` is "text".
    let mut res = String::from("{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"contents\":[");
    for i in 0..1000 {
        if i > 0 {
            res.push(',');
        }
        let mime = if i % 2 == 0 {
            "text/plain"
        } else {
            "image/png"
        };
        res.push_str(&format!(
            "{{\"uri\":\"file:///{i}\",\"blob\":\"dGV4dA==\",\"mimeType\":\"{mime}\"}}"
        ));
    }
    res.push_str("]}}");
    let p = try_parse(
        &mcp::ADAPTER,
        res.as_bytes(),
        Direction::Output,
        "application/json",
    )
    .expect("parse");
    assert_eq!(p.streams.len(), 500);
    assert!(p
        .streams
        .iter()
        .all(|s| s.kind == SpanKind::ToolResult && s.text == b"text"));
    assert_eq!(p.opaque_parts, 500);
}
