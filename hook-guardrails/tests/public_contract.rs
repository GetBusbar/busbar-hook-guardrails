// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exercise the public adapter, framing and plugin name contracts together.

use busbar_hook_guardrails::adapters::{push_base64, text::raw_stream};
use busbar_hook_guardrails::framing::{crc32, rebuild_event_stream, whole_frames_end, Unframeable};
use busbar_hook_guardrails::json::read_string;
use busbar_hook_guardrails::rewrite::Edit;
use busbar_hook_guardrails::{SpanKind, ALIAS, NAME};

#[test]
fn plugin_package_and_configuration_alias_agree() {
    assert_eq!(ALIAS, "guardrails");
    assert_eq!(NAME.strip_prefix("busbar-hook-"), Some(ALIAS));
}

#[test]
fn append_complete_base64_only_and_leave_partial_input_untouched() {
    let mut stream = raw_stream(b"prefix:", SpanKind::User, true);
    let partial = br#""dGVzdA=="#;
    assert!(!push_base64(&mut stream, partial, read_string(partial, 0)));
    assert_eq!(stream.text, b"prefix:");
    assert!(stream.open);
    let input = br#""dGVzdA\u003d\u003d""#;
    assert!(push_base64(&mut stream, input, read_string(input, 0)));
    assert_eq!(stream.text, b"prefix:test");
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = ((payload.len() + 16) as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(&crc32(&bytes).to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&crc32(&bytes).to_be_bytes());
    bytes
}

#[test]
fn edited_frame_preserves_the_partial_tail_and_refuses_edits_in_it() {
    let first = frame(b"before");
    let next = frame(b"unfinished");
    let tail = &next[..next.len() - 2];
    let input = [first.as_slice(), tail].concat();
    let end = whole_frames_end(&input, 0);
    assert_eq!(end, first.len());
    let edit = Edit {
        start: 12,
        end: end - 4,
        with: b"new".to_vec(),
    };
    let result = rebuild_event_stream(&input, 0, &[edit]).expect("edit complete frame");
    assert_eq!(result, [frame(b"new").as_slice(), tail].concat());
    let invalid = Edit {
        start: end + 12,
        end: end + 13,
        with: b"x".to_vec(),
    };
    assert_eq!(
        rebuild_event_stream(&input, 0, &[invalid]),
        Err(Unframeable)
    );
}

#[test]
fn frame_rebuild_refuses_invalid_offsets_and_unconsumed_edits() {
    let input = frame(b"abc");
    let edit = |start, end| Edit {
        start,
        end,
        with: vec![b'x'],
    };
    let end = input.len();
    for edits in [
        vec![edit(end, end)],
        vec![edit(end + 1, end + 2)],
        vec![edit(14, 13)],
        vec![edit(12, 14), edit(13, 15)],
        vec![edit(14, 15), edit(12, 13)],
    ] {
        assert_eq!(rebuild_event_stream(&input, 0, &edits), Err(Unframeable));
    }
    assert_eq!(rebuild_event_stream(&input, end + 1, &[]), Err(Unframeable));
    assert_eq!(whole_frames_end(&input, usize::MAX), usize::MAX);
}
