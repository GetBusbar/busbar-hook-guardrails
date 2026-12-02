// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bedrock adapter regressions (codeaudit round 5, group g4): event-stream resync never skips the window's own
//! bytes (R41), a top-level non-object output body fails (R53), and InvokeModel stream chunks read search result
//! titles (R52), text editor diff lines (R3) and `message_start` content (R51) like the Anthropic adapter.

use base64::Engine;
use busbar_hook_guardrails::adapters::{bedrock, Adapter, Cx, ParseError, Parsed};
use busbar_hook_guardrails::{Direction, SpanKind};

const ES: &str = "application/vnd.amazon.eventstream";
const CONVERSE_STREAM: &str = "/model/m/converse-stream";
const INVOKE_STREAM: &str = "/model/m/invoke-with-response-stream";

fn cx<'a>(direction: Direction, path: &'a str, content_type: &'a str) -> Cx<'a> {
    Cx {
        direction,
        path,
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

fn try_parse(buf: &[u8], c: &Cx<'_>) -> (Result<(), ParseError>, Parsed) {
    let mut out = Parsed::default();
    let r = bedrock::ADAPTER.parse(buf, c, &mut out);
    (r, out)
}

fn spans(out: &Parsed) -> Vec<(SpanKind, String)> {
    out.streams
        .iter()
        .map(|s| (s.kind, String::from_utf8_lossy(&s.text).into_owned()))
        .collect()
}

/// One event-stream message (CRCs zeroed: the adapter doesn't check them).
fn frame(event: &str, payload: &str) -> Vec<u8> {
    let mut h = Vec::new();
    for (name, value) in [
        (":event-type", event),
        (":content-type", "application/json"),
        (":message-type", "event"),
    ] {
        h.push(name.len() as u8);
        h.extend_from_slice(name.as_bytes());
        h.push(7);
        h.extend_from_slice(&(value.len() as u16).to_be_bytes());
        h.extend_from_slice(value.as_bytes());
    }
    let total = 12 + h.len() + payload.len() + 4;
    let mut out = Vec::new();
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(h.len() as u32).to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&h);
    out.extend_from_slice(payload.as_bytes());
    out.extend_from_slice(&[0; 4]);
    out
}

fn delta(text: &str) -> Vec<u8> {
    frame(
        "contentBlockDelta",
        &format!(r#"{{"contentBlockIndex":0,"delta":{{"text":"{text}"}}}}"#),
    )
}

/// An InvokeModelWithResponseStream `chunk` message carrying one Anthropic event.
fn chunk(event: &str) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(event.as_bytes());
    frame("chunk", &format!(r#"{{"bytes":"{b64}"}}"#))
}

/// R41 (a): a buffer that starts at the unit's first byte must start on a message. A first message the adapter
/// can't read (a JSON-array payload) fails instead of being skipped to the next one.
#[test]
fn unit_start_must_be_a_message() {
    let skipped = frame(
        "contentBlockDelta",
        r#"[{"contentBlockIndex":0,"delta":{"text":"skipped words"}}]"#,
    );
    let body = [skipped, delta("seen"), delta(" more")].concat();
    let (r, out) = try_parse(&body, &cx(Direction::Output, CONVERSE_STREAM, ES));
    assert!(r.is_err(), "parsed {:?}", spans(&out));
}

/// R41 (b) / R48: in a continued window, a message whose start is no longer in the released tail leaves the
/// window's own bytes unframed: they fail instead of returning nothing to screen.
#[test]
fn lost_message_start_fails_the_window() {
    let big = delta(&"x".repeat(400));
    // The released tail and the window hold only the middle of the message.
    let buf = &big[40..300];
    let c = Cx {
        prefix_len: 100,
        continued: true,
        ..cx(Direction::Output, CONVERSE_STREAM, ES)
    };
    let (r, out) = try_parse(buf, &c);
    assert!(r.is_err(), "parsed {:?}", spans(&out));

    // Resyncing inside the released tail still works.
    let first = delta("released");
    let mut buf = first[7..].to_vec();
    let released = buf.len();
    buf.extend(delta("window words"));
    let c = Cx {
        prefix_len: released,
        continued: true,
        ..cx(Direction::Output, CONVERSE_STREAM, ES)
    };
    let (r, out) = try_parse(&buf, &c);
    r.expect("parse");
    assert!(
        spans(&out).contains(&(SpanKind::Assistant, "window words".to_string())),
        "{:?}",
        spans(&out)
    );
}

/// R53: an output body that is a top-level array or string is no Bedrock body: it fails instead of passing as
/// an error body with nothing to screen. A real error body still parses with nothing to screen.
#[test]
fn non_object_output_body_fails() {
    let c = cx(Direction::Output, "/model/m/invoke", "application/json");
    for body in [&br#"["model text"]"#[..], br#""model text""#] {
        let (r, out) = try_parse(body, &c);
        assert!(r.is_err(), "parsed {:?}", spans(&out));
    }
    let (r, out) = try_parse(
        br#"{"message":"throttled","__type":"ThrottlingException"}"#,
        &c,
    );
    r.expect("error body");
    assert!(out.streams.is_empty());
}

/// R52 / R3 / R51: InvokeModel stream chunks read what the Anthropic adapter reads.
#[test]
fn invoke_chunks_read_titles_diff_lines_and_message_start_content() {
    let body = [
        chunk(
            r#"{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[{"type":"text","text":"prefilled words"},{"type":"tool_use","id":"t","name":"x","input":{"q":"start input words"}}]}}"#,
        ),
        chunk(
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"web_search_tool_result","tool_use_id":"s","content":[{"type":"web_search_result","url":"https://example.com","title":"search title words","encrypted_content":"e"}]}}"#,
        ),
        chunk(r#"{"type":"content_block_stop","index":0}"#),
        chunk(
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text_editor_code_execution_tool_result","tool_use_id":"e","content":{"type":"text_editor_code_execution_str_replace_result","lines":["- old line words","+ new line words"]}}}"#,
        ),
        chunk(r#"{"type":"content_block_stop","index":1}"#),
    ]
    .concat();
    let (r, out) = try_parse(&body, &cx(Direction::Output, INVOKE_STREAM, ES));
    r.expect("parse");
    let got = spans(&out);
    for want in [
        (SpanKind::Assistant, "prefilled words"),
        (SpanKind::ToolCall, "start input words"),
        (SpanKind::ToolResult, "search title words"),
        (SpanKind::ToolResult, "- old line words"),
        (SpanKind::ToolResult, "+ new line words"),
    ] {
        assert!(
            got.contains(&(want.0, want.1.to_string())),
            "{want:?} not in {got:?}"
        );
    }
    assert!(out.streams.iter().all(|s| s.signed));
}
