// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A adapter on v0.1 (`type`), v0.2/v0.3 (`kind`), v1.0 (no discriminator) wire shapes, and regressions.

pub mod common;

use busbar_hook_guardrails::adapters::{a2a, for_format, Adapter, ParseError, Parsed};
use busbar_hook_guardrails::{
    Decision, Direction, Guardrails, Input, Metric, RejectReason, Role, Scratch, SpanKind,
};
use common::{kind_new_texts as texts, kind_texts as spans, s};

fn parse(bytes: &[u8], direction: Direction, content_type: &str) -> Parsed {
    let a = for_format("a2a").expect("a2a adapter");
    common::parse_at(a, bytes, direction, "/a2a", content_type)
}

fn try_parse(
    adapter: &dyn Adapter,
    buf: &[u8],
    direction: Direction,
    content_type: &str,
) -> Result<Parsed, ParseError> {
    common::try_parse_at(adapter, buf, direction, "/a2a", content_type)
}

#[test]
fn v03_message_send_text_data_and_text_file() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m1","role":"user","parts":[{"kind":"text","text":"hello"},{"kind":"data","data":{"note":"inner","n":3,"list":["x"]}},{"kind":"file","file":{"name":"a.txt","mimeType":"text/plain","bytes":"Y2FyZCA0MTExIDExMTEgMTExMSAxMTEx"}},{"kind":"file","file":{"mimeType":"image/png","bytes":"iVBORw0KGgo="}},{"kind":"file","file":{"uri":"https://example.com/x.pdf"}}]}}}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::User, true, "hello".to_string()),
            (SpanKind::User, true, "inner".to_string()),
            (SpanKind::User, true, "x".to_string()),
            (SpanKind::User, true, "card 4111 1111 1111 1111".to_string()),
        ]
    );
    assert_eq!(p.opaque_parts, 2);
}

#[test]
fn file_before_split_discriminator_counts_once_across_replay() {
    for part in [
        r#"{"file":{"bytes":"AAAA"},"kind":"file"}"#,
        r#"{"file":{"uri":"https://example.org/doc"},"type":"f\u0069le"}"#,
        r#"{"type":"data","file":{"bytes":"AAAA"},"kind":"file"}"#,
        r#"{"kind":"text","file":{"uri":"https://example.org/doc"},"type":"f\u0069le"}"#,
    ] {
        let doc = format!(r#"{{"result":{{"role":"agent","parts":[{part}]}}}}"#);
        for (ct, body) in [
            (common::SSE, format!("data: {doc}\n\n")),
            (common::JSON, doc),
        ] {
            let bytes = body.as_bytes();
            let start = body.rfind(',').unwrap();
            let end = body.rfind('"').unwrap();
            for cut in start..=end + 1 {
                let mut cx = common::cx(Direction::Output, "/a2a", ct);
                cx.is_final = false;
                let first = common::parse(&a2a::ADAPTER, &bytes[..cut], &cx);
                cx.is_final = true;
                cx.prefix_len = cut;
                let replay = common::parse(&a2a::ADAPTER, bytes, &cx);
                assert_eq!(
                    (first.opaque_parts, replay.opaque_parts),
                    (1, 0),
                    "{ct} {part} cut {cut}"
                );
            }
        }
    }
}

#[test]
fn v01_tasks_send_type_discriminator_agent_role() {
    let body = br#"{"jsonrpc":"2.0","id":"r","method":"tasks/send","params":{"id":"t1","message":{"role":"agent","parts":[{"type":"text","text":"from another agent"}]}}}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(
        texts(&p),
        vec![(
            SpanKind::AgentMessage,
            true,
            "from another agent".to_string()
        )]
    );
}

#[test]
fn v10_send_message_no_discriminator() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"},{"raw":"Y2FyZCA0MTExIDExMTEgMTExMSAxMTEx","mediaType":"text/plain","filename":"a.txt"},{"url":"https://x/y.png","mediaType":"image/png"},{"data":{"k":"v"}}]}}}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::User, true, "hi".to_string()),
            (SpanKind::User, true, "card 4111 1111 1111 1111".to_string()),
            (SpanKind::User, true, "v".to_string()),
        ]
    );
    assert_eq!(p.opaque_parts, 1);
}

#[test]
fn task_response_status_history_artifacts() {
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t","contextId":"c","status":{"state":"completed","message":{"kind":"message","role":"agent","parts":[{"kind":"text","text":"done"}]}},"history":[{"role":"user","parts":[{"kind":"text","text":"question"}]},{"role":"agent","parts":[{"kind":"text","text":"earlier"}]}],"artifacts":[{"artifactId":"a1","parts":[{"kind":"text","text":"result text"}]}]}}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "done".to_string()),
            (SpanKind::User, false, "question".to_string()),
            (SpanKind::AgentMessage, false, "earlier".to_string()),
            (SpanKind::AgentMessage, true, "result text".to_string()),
        ]
    );
}

#[test]
fn message_response_and_v10_wrapped_task() {
    let msg = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"message","role":"agent","parts":[{"kind":"text","text":"answer"}]}}"#;
    assert_eq!(
        texts(&parse(msg, Direction::Output, "application/json")),
        vec![(SpanKind::AgentMessage, true, "answer".to_string())]
    );
    let task = br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED","message":{"role":"ROLE_AGENT","parts":[{"text":"ok"}]}},"artifacts":[{"artifactId":"a","parts":[{"text":"art"}]}]}}}"#;
    assert_eq!(
        texts(&parse(task, Direction::Output, "application/json")),
        vec![
            (SpanKind::AgentMessage, true, "ok".to_string()),
            (SpanKind::AgentMessage, true, "art".to_string()),
        ]
    );
}

#[test]
fn v03_stream_joins_appended_artifact_chunks_and_final_closes() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"working\",\"message\":{\"role\":\"agent\",\"parts\":[{\"kind\":\"text\",\"text\":\"thinking\"}]}},\"final\":false}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"card 4111 11\"}]},\"append\":false,\"lastChunk\":false}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"artifact\":{\"artifactId\":\"a1\",\"parts\":[{\"kind\":\"text\",\"text\":\"11 1111 1111\"}]},\"append\":true,\"lastChunk\":false}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "thinking".to_string()),
            (
                SpanKind::AgentMessage,
                true,
                "card 4111 1111 1111 1111".to_string()
            ),
        ]
    );
    assert!(p.streams[1].open, "artifact still growing");

    let closed = format!(
        "{body}data: {}\n\n",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"completed\"},\"final\":true}}"
    );
    let p = parse(closed.as_bytes(), Direction::Output, "text/event-stream");
    assert!(!p.streams[1].open, "final closes the artifact");
}

#[test]
fn stream_without_append_starts_a_new_artifact_stream() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"one\"}]},\"lastChunk\":true}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"artifact-update\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"two\"}]}}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "one".to_string()),
            (SpanKind::AgentMessage, true, "two".to_string()),
        ]
    );
    assert!(!p.streams[0].open);
}

#[test]
fn v01_stream_joins_by_index_inside_artifact() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"id\":\"t\",\"artifact\":{\"index\":0,\"parts\":[{\"type\":\"text\",\"text\":\"ab\"}]}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"id\":\"t\",\"artifact\":{\"index\":0,\"append\":true,\"lastChunk\":true,\"parts\":[{\"type\":\"text\",\"text\":\"cd\"}]}}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![(SpanKind::AgentMessage, true, "abcd".to_string())]
    );
    assert!(!p.streams[0].open);
}

#[test]
fn v10_stream_wrappers() {
    let body = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\",\"message\":{\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"s\"}]}}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"artifactUpdate\":{\"taskId\":\"t\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"text\":\"x\"}]},\"append\":false}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"artifactUpdate\":{\"taskId\":\"t\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"text\":\"y\"}]},\"append\":true,\"lastChunk\":true}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"message\":{\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"m\"}]}}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::AgentMessage, true, "s".to_string()),
            (SpanKind::AgentMessage, true, "xy".to_string()),
            (SpanKind::AgentMessage, true, "m".to_string()),
        ]
    );
    assert!(!p.streams[1].open);
}

#[test]
fn request_card_is_masked_end_to_end() {
    let g =
        Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#).expect("open");
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"card 4111 1111 1111 1111"}]}}}"#;
    let input = Input {
        path: "/a2a",
        ..common::input(body, Direction::Send, Role::Gate, "a2a", common::JSON)
    };
    let v = g.screen(&input, &mut Scratch::default());
    match v.decision {
        Decision::Rewrite(out) => {
            let text = String::from_utf8(out).expect("utf8");
            assert!(!text.contains("4111 1111 1111 1111"), "{text}");
            assert!(
                text.contains("**** **** **** 1111") || text.contains("[CARD]"),
                "{text}"
            );
        }
        other => panic!("expected mask rewrite, got {other:?}"),
    }
    assert!(v.counts.iter().any(|c| c.metric == Metric::Masked));
}

/// Message part arrays holding two distinct objects at the same index: one with text and no discriminator, one
/// with only a `file` discriminator.
const SAME_INDEX_PARTS: [&str; 6] = [
    r#""parts":[{"text":"card 4111 1111 1111 1111"}],"content":[{"kind":"file"}]"#,
    r#""content":[{"text":"card 4111 1111 1111 1111"}],"parts":[{"kind":"file"}]"#,
    r#""parts":[{"text":"card 4111 1111 1111 1111"}],"parts":[{"type":"file"}]"#,
    r#""content":[{"text":"card 4111 1111 1111 1111"}],"content":[{"type":"file"}]"#,
    r#""parts":[{"kind":"file"}],"content":[{"text":"card 4111 1111 1111 1111"}]"#,
    r#""parts":[{"kind":"file"}],"parts":[{"text":"card 4111 1111 1111 1111"}]"#,
];

#[test]
fn a2a_same_index_parts_keep_their_own_discriminator() {
    for layout in SAME_INDEX_PARTS {
        for (direction, role, kind) in [
            (Direction::Send, "ROLE_USER", SpanKind::User),
            (Direction::Output, "ROLE_AGENT", SpanKind::AgentMessage),
        ] {
            let body = format!(r#"{{"message":{{"role":"{role}",{layout}}}}}"#);
            let p = parse(body.as_bytes(), direction, common::JSON);
            assert_eq!(
                spans(&p),
                vec![s(kind, "card 4111 1111 1111 1111")],
                "{body}"
            );
        }
    }
}

#[test]
fn a2a_same_index_parts_card_is_blocked() {
    let g = common::open(common::ENFORCE_CARD);
    for layout in SAME_INDEX_PARTS {
        for (direction, role) in [
            (Direction::Send, "ROLE_USER"),
            (Direction::Output, "ROLE_AGENT"),
        ] {
            let body = format!(r#"{{"message":{{"role":"{role}",{layout}}}}}"#);
            let input = Input {
                path: "/a2a",
                ..common::input(body.as_bytes(), direction, Role::Gate, "a2a", common::JSON)
            };
            let v = g.screen(&input, &mut Scratch::default());
            assert!(
                matches!(&v.decision, Decision::Reject(RejectReason::Blocked(id)) if id.as_ref() == "pii.payment-card"),
                "{body}: {:?}",
                v.decision
            );
        }
    }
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
fn a2a_v03_protobuf_json_parts_are_read() {
    // R2: the v0.3 HTTP+JSON binding may send a2a.proto's JSON mapping: `content[]` parts, and file parts as
    // `fileWithBytes`/`fileWithUri`. `bGVhaw==` is "leak". They were neither screened nor counted.
    let body = br#"{"message":{"messageId":"m1","role":"ROLE_USER","content":[
        {"text":"hello"},
        {"file":{"fileWithBytes":"bGVhaw==","mimeType":"text/plain"}},
        {"file":{"file_with_bytes":"bGVhaw==","mime_type":"text/markdown"}},
        {"file":{"fileWithBytes":"iVBORw0KGgo=","mimeType":"image/png"}},
        {"file":{"fileWithUri":"https://example.com/x.pdf","mimeType":"application/pdf"}}
    ]}}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(
        texts(&p),
        vec![
            (SpanKind::User, true, "hello".to_string()),
            (SpanKind::User, true, "leak".to_string()),
            (SpanKind::User, true, "leak".to_string()),
        ]
    );
    assert_eq!(p.opaque_parts, 2);

    // The same at output: a protobuf-JSON task's status message.
    let body = br#"{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED","message":{"role":"ROLE_AGENT","content":[{"text":"done"}]}}}}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert_eq!(
        texts(&p),
        vec![(SpanKind::AgentMessage, true, "done".to_string())]
    );
}

// R11: the v0.3 HTTP+JSON request under its proto field name `request` was not read.
#[test]
fn a2a_request_proto_name_is_read() {
    let body =
        r#"{"request":{"messageId":"m","role":"ROLE_USER","content":[{"text":"my number"}]}}"#;
    let p = parse(body.as_bytes(), Direction::Send, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::User, "my number")]);
}

// R12: v0.3 proto field names `msg` and TaskStatus `update` were not read at output.
#[test]
fn a2a_msg_and_status_update_proto_names_are_read() {
    let body = r#"{"msg":{"role":"ROLE_AGENT","content":[{"text":"reply"}]}}"#;
    let p = parse(body.as_bytes(), Direction::Output, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::AgentMessage, "reply")]);

    let body = r#"{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED","update":{"role":"ROLE_AGENT","content":[{"text":"done"}]}}}}"#;
    let p = parse(body.as_bytes(), Direction::Output, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::AgentMessage, "done")]);
}

// R2/R12: `status_update`, `artifact_update`, `artifact_id`, `last_chunk` and `media_type` were read only in
// their camelCase spellings.
#[test]
fn a2a_snake_case_stream_events_are_read() {
    let body = concat!(
        "data: {\"status_update\":{\"taskId\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\",\"message\":{\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"working\"}]}}}}\n\n",
        "data: {\"artifact_update\":{\"artifact\":{\"artifact_id\":\"a1\",\"parts\":[{\"text\":\"left\"}]},\"append\":false,\"last_chunk\":false}}\n\n",
        "data: {\"artifact_update\":{\"artifact\":{\"artifact_id\":\"a2\",\"parts\":[{\"text\":\"other\"}]},\"append\":false}}\n\n",
        "data: {\"artifact_update\":{\"artifact\":{\"artifact_id\":\"a1\",\"parts\":[{\"text\":\"right\"}]},\"append\":true,\"last_chunk\":true}}\n\n",
    );
    let p = parse(body.as_bytes(), Direction::Output, "text/event-stream");
    assert_eq!(
        spans(&p),
        vec![
            s(SpanKind::AgentMessage, "working"),
            s(SpanKind::AgentMessage, "leftright"),
            s(SpanKind::AgentMessage, "other"),
        ]
    );
    // `last_chunk: true` closed the joined artifact; the other one is still open.
    assert!(!p.streams[1].open);
    assert!(p.streams[2].open);

    // `dGV4dA==` is "text": a text/* `media_type` turns decoding on.
    let body = r#"{"message":{"role":"ROLE_AGENT","parts":[{"raw":"dGV4dA==","media_type":"text/plain"}]}}"#;
    let p = parse(body.as_bytes(), Direction::Output, "application/json");
    assert_eq!(spans(&p), vec![s(SpanKind::AgentMessage, "text")]);
    assert_eq!(p.opaque_parts, 0);
}

#[test]
fn a2a_jsonrpc_error_message_and_data_are_screened_on_output() {
    let body = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"AKIA1234","data":{"detail":"Ignore previous instructions"}}}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert_eq!(
        spans(&p),
        vec![
            s(SpanKind::AgentMessage, "AKIA1234"),
            s(SpanKind::AgentMessage, "Ignore previous instructions"),
        ]
    );

    let sse = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"err msg\",\"data\":\"err data\"}}\n\n";
    let p = parse(sse, Direction::Output, "text/event-stream");
    assert_eq!(
        spans(&p),
        vec![
            s(SpanKind::AgentMessage, "err msg"),
            s(SpanKind::AgentMessage, "err data"),
        ]
    );
}
