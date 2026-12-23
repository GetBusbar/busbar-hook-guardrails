// SPDX-License-Identifier: Apache-2.0
//! The JSON walker and string decoder never panic, and decoded maps stay in bounds.
#![no_main]
use busbar_hook_guardrails::json::{self, JStr, PathSeg, Visitor};
use libfuzzer_sys::fuzz_target;

struct V;
impl<'a> Visitor<'a> for V {
    fn string(&mut self, _p: &[PathSeg<'a>], _s: JStr) {}
}

fuzz_target!(|data: &[u8]| {
    let _ = json::walk(data, 0, &mut V);
    let (text, map, consumed) = json::decode(data);
    assert!(consumed <= data.len());
    if let Some(m) = map {
        assert_eq!(m.len(), text.len() + 1);
        assert!(m.iter().all(|&o| (o as usize) <= data.len()));
    }
});
