// SPDX-License-Identifier: Apache-2.0
//! Every adapter, both directions, plain and streamed: never panics, and every segment stays inside the buffer.
#![no_main]
use busbar_hook_guardrails::adapters::{for_format, Cx, Parsed};
use busbar_hook_guardrails::Direction;
use libfuzzer_sys::fuzz_target;

const FORMATS: &[&str] = &[
    "openai_chat",
    "anthropic_messages",
    "openai_responses",
    "gemini",
    "bedrock_converse",
    "cohere",
    "mcp",
    "a2a",
    "text",
];
const TYPES: &[&str] = &[
    "application/json",
    "text/event-stream",
    "application/vnd.amazon.eventstream",
];

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let fmt = FORMATS[data[0] as usize % FORMATS.len()];
    let ct = TYPES[(data[1] as usize) % TYPES.len()];
    let dir = if data[1] & 0x80 == 0 {
        Direction::Send
    } else {
        Direction::Output
    };
    let buf = &data[2..];
    let cx = Cx {
        direction: dir,
        path: "/v1/x",
        content_type: ct,
        prefix_len: 0,
        continued: false,
        is_final: true,
    };
    let mut out = Parsed::default();
    let _ = for_format(fmt).expect("format").parse(buf, &cx, &mut out);
    for st in &out.streams {
        for s in &st.segs {
            assert!((s.raw_start + s.raw_len) as usize <= buf.len());
            assert!((s.dec_start + s.dec_len) as usize <= st.text.len());
        }
    }
});
