// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! False-positive budget (GUARDRAILS §9, W0f): on benign text, no guardrail may change traffic at its
//! defaults more than once per MB.
//!
//! The built-in corpus is generated deterministically: support-chat prose, order and ticket numbers,
//! epoch timestamps, versions, UUIDs and git hashes, prices, dates without birth context, ordinary URLs,
//! and code in several languages. None of it contains a real identifier or secret by construction. Point
//! `GUARDRAILS_CORPUS` at a directory of real benign text (logs, code, chat exports) to run the same budget
//! over it in CI.

use std::collections::{BTreeMap, BTreeSet};

use busbar_hook_guardrails::registry;
use busbar_hook_guardrails::testkit::CorpusScanner;
use busbar_hook_guardrails::{Direction, SpanKind};

/// A tiny deterministic generator (xorshift), so the corpus is identical on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[(self.next() % xs.len() as u64) as usize]
    }
    fn digits(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(b'0' + (self.next() % 10) as u8))
            .collect()
    }
    fn hex(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(b"0123456789abcdef"[(self.next() % 16) as usize]))
            .collect()
    }
}

const WORDS: &[&str] = &[
    "the",
    "order",
    "shipped",
    "yesterday",
    "and",
    "should",
    "arrive",
    "soon",
    "please",
    "check",
    "your",
    "account",
    "settings",
    "we",
    "updated",
    "the",
    "release",
    "notes",
    "for",
    "this",
    "version",
    "thanks",
    "for",
    "reaching",
    "out",
    "our",
    "team",
    "will",
    "follow",
    "up",
    "with",
    "details",
    "about",
    "pricing",
    "latency",
    "improved",
    "after",
    "the",
    "deploy",
    "logs",
    "show",
    "a",
    "timeout",
    "in",
    "the",
    "worker",
    "retry",
    "succeeded",
    "invoice",
    "attached",
    "meeting",
    "moved",
    "to",
    "Thursday",
    "dashboard",
    "metrics",
];

const CODE: &[&str] = &[
    "fn main() {\n    let total: u64 = items.iter().map(|i| i.price).sum();\n    println!(\"{total}\");\n}\n",
    "def handler(event, context):\n    rows = fetch(event['id'])\n    return {'count': len(rows)}\n",
    "const res = await fetch(`/api/orders/${id}`);\nif (!res.ok) throw new Error(res.statusText);\n",
    "SELECT id, status FROM orders WHERE created_at > now() - interval '1 day' LIMIT 50;\n",
    "for i in range(10):\n    print(i * i)\n",
];

const URLS: &[&str] = &[
    "https://docs.example.com/guides/getting-started",
    "https://github.com/example/project/issues/1234",
    "https://www.example.org/blog/2025/05/release-notes",
    "https://status.example.net/incidents",
];

const TOOL_ARGS: &[&str] = &[
    r#"{"command":"ls -la /tmp/build"}"#,
    r#"{"path":"src/main.rs","line":42}"#,
    r#"{"query":"SELECT id, name FROM orders WHERE id = 10 LIMIT 5"}"#,
    r#"{"url":"https://api.example.com/v1/status"}"#,
];

fn corpus(bytes: usize, seed: u64) -> String {
    let mut r = Rng(seed);
    let mut s = String::with_capacity(bytes + 256);
    while s.len() < bytes {
        let n = 6 + (r.next() % 14) as usize;
        for _ in 0..n {
            s.push_str(r.pick(WORDS));
            s.push(' ');
        }
        match r.next() % 13 {
            0 => s.push_str(&format!("order #{} ", r.digits(8))),
            1 => s.push_str(&format!("ticket {}-{} ", r.digits(4), r.digits(5))),
            2 => s.push_str(&format!(
                "at {} ",
                1_700_000_000_000u64 + r.next() % 99_999_999_999
            )),
            3 => s.push_str(&format!(
                "v{}.{}.{} ",
                r.next() % 9,
                r.next() % 30,
                r.next() % 50
            )),
            4 => s.push_str(&format!(
                "{}-{}-4{}-a{}-{} ",
                r.hex(8),
                r.hex(4),
                r.hex(3),
                r.hex(3),
                r.hex(12)
            )),
            5 => s.push_str(&format!("commit {} ", r.hex(40))),
            6 => s.push_str(&format!("${}.{:02} ", r.next() % 5000, r.next() % 100)),
            7 => s.push_str(&format!(
                "on 2025-0{}-1{} ",
                1 + r.next() % 9,
                r.next() % 10
            )),
            8 => s.push_str(&format!("{} ", r.pick(URLS))),
            9 => s.push_str(r.pick(CODE)),
            10 => {
                s.push_str(r.pick(TOOL_ARGS));
                s.push(' ');
            }
            _ => {}
        }
        s.push_str(".\n");
    }
    s
}

fn budget(sc: &CorpusScanner, text: &str, kind: SpanKind) -> Vec<String> {
    let mb = text.len() as f64 / 1_000_000.0;
    let mut per: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Scan in 16 KiB chunks, like windows.
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + 16 * 1024).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        for (g, v, m) in sc.findings(&text[start..end], kind) {
            per.entry(g).or_default().push(format!("{v}: {m:?}"));
        }
        start = end;
    }
    per.into_iter()
        .filter(|(_, hits)| hits.len() as f64 > mb.max(1.0))
        .map(|(g, hits)| {
            format!(
                "{g}: {} findings in {mb:.2} MB, e.g. {:?}",
                hits.len(),
                &hits[..hits.len().min(3)]
            )
        })
        .collect()
}

#[test]
fn generated_corpus_stays_within_budget_both_directions() {
    // The budget is per MB (floor 1), so 1 MB checks the same rate as a larger corpus while keeping the
    // unoptimised test-profile run short.
    let text = corpus(1_000_000, 0x9E37_79B9_7F4A_7C15);
    let cat = registry::catalogue().expect("catalogue");
    let mut failures = Vec::new();
    for dir in [Direction::Send, Direction::Output] {
        let mut kinds = BTreeSet::new();
        for d in &cat.definitions {
            if d.applies_to.directions.contains(&dir) {
                kinds.extend(d.applies_to.kinds.iter().copied());
            }
        }
        let sc = CorpusScanner::new(dir).expect("scanner");
        // Positive control: confirm the scanner actually fires on a known sensitive value.
        let control = sc.findings("card 4111 1111 1111 1111", SpanKind::User);
        assert!(
            control.iter().any(|(g, _, _)| g == "pii.payment-card"),
            "positive control failed for {dir:?}: {control:?}"
        );
        for kind in kinds {
            failures.extend(budget(&sc, &text, kind));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn external_corpus_stays_within_budget() {
    let Ok(dir) = std::env::var("GUARDRAILS_CORPUS") else {
        return; // Optional: CI sets it when a labelled corpus is available.
    };
    let mut text = String::new();
    let mut files = 0usize;
    for e in std::fs::read_dir(&dir).expect("corpus dir") {
        let path = e.expect("corpus dir entry").path();
        if path.is_dir() {
            continue;
        }
        let t = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("corpus file {}: {err}", path.display()));
        text.push_str(&t);
        text.push('\n');
        files += 1;
    }
    // A configured corpus that loads nothing would pass with zero coverage.
    assert!(
        files > 0 && text.len() > files,
        "GUARDRAILS_CORPUS={dir} loaded no text"
    );
    let sc = CorpusScanner::new(Direction::Send).expect("scanner");
    let failures = budget(&sc, &text, SpanKind::User);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
