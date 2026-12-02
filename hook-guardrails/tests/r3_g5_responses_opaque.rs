// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round-3 regressions: Responses API image and non-text parts that were neither screened nor counted opaque.

use busbar_hook_guardrails::adapters::{openai_responses, Adapter, Cx, Parsed};
use busbar_hook_guardrails::Direction;

fn parse(body: &[u8], direction: Direction, content_type: &str) -> Parsed {
    let cx = Cx {
        direction,
        path: "/v1/responses",
        content_type,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    openai_responses::ADAPTER
        .parse(body, &cx, &mut out)
        .expect("parse");
    out
}

// R66: only input_image and input_audio parts were counted; any other non-text part type was dropped silently.
#[test]
fn unknown_part_types_are_opaque() {
    let body = br#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_video","video_url":"https://example.com/v.mp4"},{"type":"input_image","image_url":"https://example.com/a.png"}]}]}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(p.opaque_parts, 2);
    assert!(p.streams.iter().any(|s| s.text == b"hi"));

    // Text parts are not counted.
    let body = br#"{"id":"r","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"a"},{"type":"refusal","refusal":"b"}]},{"type":"reasoning","summary":[{"type":"summary_text","text":"c"}],"content":[{"type":"reasoning_text","text":"d"}]}]}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert_eq!(p.opaque_parts, 0);
}

// R31: a computer_call_output screenshot and an image_generation_call image matched no path.
#[test]
fn screenshots_and_generated_images_are_opaque() {
    let body = br#"{"model":"m","input":[{"type":"computer_call_output","call_id":"c","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,AAAA"}}]}"#;
    let p = parse(body, Direction::Send, "application/json");
    assert_eq!(p.opaque_parts, 1);

    let body = br#"{"id":"r","output":[{"type":"image_generation_call","id":"ig","status":"completed","result":"iVBORw0KGgo="}]}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert_eq!(p.opaque_parts, 1);

    // Still generating: no image yet.
    let body = br#"{"id":"r","output":[{"type":"image_generation_call","id":"ig","status":"in_progress","result":""}]}"#;
    let p = parse(body, Direction::Output, "application/json");
    assert_eq!(p.opaque_parts, 0);

    let body = b"event: response.image_generation_call.partial_image\ndata: {\"type\":\"response.image_generation_call.partial_image\",\"output_index\":0,\"item_id\":\"ig\",\"partial_image_index\":0,\"partial_image_b64\":\"iVBORw0KGgo=\"}\n\n";
    let p = parse(body, Direction::Output, "text/event-stream");
    assert_eq!(p.opaque_parts, 1);
}
