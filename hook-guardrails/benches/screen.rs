// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hot-path benchmarks (CI only). Targets (GUARDRAILS §9): clean-text gate throughput >= 500 MB/s, p99 per
//! 16 KiB window < 1 ms with the standard catalogue enabled.

use busbar_hook_guardrails::{
    registry, Decision, Direction, EngineMeta, Grant, Guardrails, Input, Role, Scratch,
};
use criterion::{criterion_group, criterion_main, Criterion, Throughput};

fn all_enforced() -> Vec<u8> {
    let cat = registry::catalogue().expect("catalogue");
    let rules: Vec<String> = cat
        .definitions
        .iter()
        // Explicitly enabling a params-only guardrail without params is refused at open.
        .filter(|d| {
            !matches!(
                d.id.as_str(),
                "leak.canary"
                    | "content.custom-regex"
                    | "content.size"
                    | "content.tool-args-schema"
            )
        })
        .map(|d| format!("\"{}\": {{}}", d.id))
        .collect();
    format!("{{\"rules\": {{{}}}}}", rules.join(",")).into_bytes()
}

fn sse_window(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 128);
    let words = [
        "the ", "quick ", "brown ", "fox ", "jumps ", "over ", "lazy ", "dogs ", "and ", "runs ",
    ];
    let mut i = 0;
    while out.len() < n {
        out.extend_from_slice(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"");
        out.extend_from_slice(words[i % words.len()].as_bytes());
        out.extend_from_slice(b"\"}}]}\n\n");
        i += 1;
    }
    out
}

fn bench(c: &mut Criterion) {
    let g = Guardrails::open(&all_enforced()).expect("open");
    let window = sse_window(16 * 1024);
    let body = {
        let text = "lorem ipsum dolor sit amet ".repeat(600);
        format!("{{\"messages\":[{{\"role\":\"user\",\"content\":\"{text}\"}}]}}").into_bytes()
    };
    let output = Input {
        bytes: &window,
        direction: Direction::Output,
        role: Role::Gate,
        grant: Grant::Rw,
        wire_format: "openai_chat",
        content_type: "text/event-stream",
        path: "/v1/chat/completions",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
        message_kind: None,
        meta: EngineMeta::default(),
    };
    let send = Input {
        bytes: &body,
        direction: Direction::Send,
        role: Role::Gate,
        grant: Grant::Rw,
        wire_format: "openai_chat",
        content_type: "application/json",
        path: "/v1/chat/completions",
        prior_tail: b"",
        tail_at_start: false,
        release_len: None,
        is_final: true,
        deadline: None,
        message_kind: None,
        meta: EngineMeta::default(),
    };
    // The inputs are clean text: anything but Abstain means the bench would time an early return (a parse
    // failure or a refusal) instead of the full scan.
    for (name, input) in [("output", &output), ("send", &send)] {
        let d = g.screen(input, &mut Scratch::default()).decision;
        assert_eq!(
            d,
            Decision::Abstain,
            "{name} bench input is not screened clean"
        );
    }
    let mut grp = c.benchmark_group("screen");
    grp.throughput(Throughput::Bytes(window.len() as u64));
    grp.bench_function("output_gate_sse_16k_clean", |b| {
        let mut s = Scratch::default();
        b.iter(|| g.screen(&output, &mut s))
    });
    grp.throughput(Throughput::Bytes(body.len() as u64));
    grp.bench_function("send_gate_json_clean", |b| {
        let mut s = Scratch::default();
        b.iter(|| g.screen(&send, &mut s))
    });
    // Two messages with many findings each: the cost of telling duplicates across streams apart.
    let dense = Guardrails::open(
        br#"{"rules": {"url.domains": {"action": "audit"}}, "params": {"url.domains": {"deny": ["a.io"]}}}"#,
    )
    .expect("open");
    let body = {
        let text = "a.io ".repeat(20_000);
        format!(
            "{{\"messages\":[{{\"role\":\"system\",\"content\":\"{text}\"}},{{\"role\":\"user\",\"content\":\"{text}\"}}]}}"
        )
        .into_bytes()
    };
    let findings = Input {
        bytes: &body,
        ..send
    };
    grp.throughput(Throughput::Bytes(body.len() as u64));
    grp.bench_function("send_gate_many_findings", |b| {
        let mut s = Scratch::default();
        b.iter(|| dense.screen(&findings, &mut s))
    });
    grp.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
