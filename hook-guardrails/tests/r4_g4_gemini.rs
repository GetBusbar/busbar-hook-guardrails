// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Gemini adapter regressions (codeaudit round 4, group g4): a duplicate candidate `index` key resolves to its
//! last copy (R8), and a stream event whose candidate `index` is not a whole `u32` fails instead of joining
//! the candidate at its array position (R9, R26).

use busbar_hook_guardrails::adapters::{gemini, Adapter, Cx, ParseError, Parsed};
use busbar_hook_guardrails::Direction;

fn cx(content_type: &str) -> Cx<'_> {
    Cx {
        direction: Direction::Output,
        path: "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    }
}

fn try_parse(buf: &[u8], content_type: &str) -> (Result<(), ParseError>, Parsed) {
    let mut out = Parsed::default();
    let r = gemini::ADAPTER.parse(buf, &cx(content_type), &mut out);
    (r, out)
}

fn texts(out: &Parsed) -> Vec<String> {
    out.streams
        .iter()
        .map(|s| String::from_utf8_lossy(&s.text).into_owned())
        .collect()
}

/// Two SSE events for one candidate; `index2` is the second event's raw `index` member(s).
fn two_events(index2: &str) -> String {
    format!(
        "data: {{\"candidates\":[{{\"index\":1,\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"alpha \"}}]}}}}]}}\n\n\
         data: {{\"candidates\":[{{{index2},\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"beta\"}}]}}}}]}}\n\n"
    )
}

/// R8: `{"index":0,"index":1}` is candidate 1 to the client, so its text joins candidate 1's stream.
#[test]
fn duplicate_candidate_index_is_last_wins() {
    let body = two_events(r#""index":0,"index":1"#);
    let (r, out) = try_parse(body.as_bytes(), "text/event-stream");
    r.expect("parse");
    assert!(
        texts(&out).iter().any(|t| t == "alpha beta"),
        "{:?}",
        texts(&out)
    );
}

/// R9, R26: a string, fractional or out-of-range candidate index fails the stream; `null` still falls back to
/// the array position.
#[test]
fn bad_candidate_index_fails_the_stream() {
    for bad in [
        r#""index":"1""#,
        r#""index":1.5"#,
        r#""index":1e20"#,
        r#""index":-1"#,
    ] {
        let body = two_events(bad);
        let (r, _) = try_parse(body.as_bytes(), "text/event-stream");
        assert!(r.is_err(), "{bad} should fail");
    }
    let body = two_events(r#""index":null"#);
    try_parse(body.as_bytes(), "text/event-stream")
        .0
        .expect("null index parses");

    // The JSON-array stream too.
    let arr =
        br#"[{"candidates":[{"index":1,"content":{"role":"model","parts":[{"text":"alpha "}]}}]},
        {"candidates":[{"index":"1","content":{"role":"model","parts":[{"text":"beta"}]}}]}]"#;
    let (r, _) = try_parse(arr, "application/json");
    assert!(r.is_err());
}
