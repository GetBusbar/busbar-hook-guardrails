// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for the agent and URL modules, where a fixture file cannot hold the case: generated texts, and
//! what a gate decides. Text-level cases are in `definitions/<id>/fixtures.yaml`.

pub mod common;

use std::sync::Arc;

use busbar_hook_guardrails::testkit::run_fixtures;
use busbar_hook_guardrails::{Decision, Direction, RejectReason, Role, Scratch};
use common::{input, open, JSON};
use serde_json::json;

/// What a gate with `settings` decides about a model reply that calls a tool with `args`.
fn tool_call(settings: &str, args: &str) -> Decision {
    let body = json!({"choices": [{"index": 0, "message": {
        "role": "assistant",
        "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "t", "arguments": args}}],
    }}]})
    .to_string();
    let call = input(
        body.as_bytes(),
        Direction::Output,
        Role::Gate,
        "openai_chat",
        JSON,
    );
    open(settings)
        .screen(&call, &mut Scratch::default())
        .decision
}

fn blocked(id: &str) -> Decision {
    Decision::Reject(RejectReason::Blocked(Arc::from(id)))
}

/// Run one generated fixture case of the guardrail `id`: `extra` is one more line of it, `expect` its expected
/// findings, one list item per line. Returns the mismatches.
fn run_case(id: &str, extra: &str, text: &str, expect: &str) -> Vec<String> {
    // A JSON string is also a YAML double-quoted scalar.
    let text = serde_json::to_string(text).expect("a string serialises");
    let yaml = format!(
        "cases:\n  - name: generated\n    {extra}\n    text: {text}\n    expect:\n{expect}"
    );
    run_fixtures(id, &yaml, None).expect("case runs")
}

#[test]
fn an_apostrophe_in_nested_quotes_does_not_fail_an_auditing_gate() {
    let settings = r#"{"rules": {"agent.sql": {}}}"#;
    let inner = json!({"msg": "Click \"Don't show again\" to continue"}).to_string();
    let args = json!({"path": "en.json", "content": inner}).to_string();
    assert_eq!(tool_call(settings, &args), Decision::Abstain);
}

#[test]
fn port_mappings_and_clock_times_pass_a_gate_at_its_defaults() {
    let settings = r#"{"rules": {"agent.ssrf": {}}}"#;
    for args in [
        json!({"command": "docker run -p 8080:80 nginx"}),
        json!({"start": "10:30", "aspect_ratio": "16:9", "netmask": "255.255.255.0"}),
    ] {
        let args = args.to_string();
        assert_eq!(tool_call(settings, &args), Decision::Abstain, "{args}");
    }
    for target in ["http://2130706433:80/", "2130706433:80", "0:8080"] {
        let args = json!({ "target": target }).to_string();
        assert_eq!(tool_call(settings, &args), blocked("agent.ssrf"), "{args}");
    }
}

#[test]
fn a_program_and_its_arguments_in_two_fields_are_blocked() {
    let settings = r#"{"rules": {"agent.shell": {"action": "block"}}}"#;
    for args in [
        json!({"command": "rm", "args": ["-rf", "/"]}),
        json!({"cmd": "cat", "argv": ["/etc/shadow"]}),
    ] {
        let args = args.to_string();
        assert_eq!(tool_call(settings, &args), blocked("agent.shell"), "{args}");
    }
    let args = json!({"command": "ls", "args": ["-la", "/"]}).to_string();
    assert_eq!(tool_call(settings, &args), Decision::Abstain);
}

/// Every reading of the text around it finds the same string, so its statements must be counted once and not once
/// per reading at every level: 40 statements are far below the finding cap, 64 times as many are above it.
#[test]
fn sql_nested_under_every_dialect_reading_is_analysed_once() {
    // A dollar-quoted string and a nested comment: each dialect family reads these its own way, and all of them end
    // before the string after them.
    let level = |inner: &str| {
        let quoted = serde_json::to_string(inner).expect("a string serialises");
        format!("$a$ $a$ /* /* */ */ {quoted}")
    };
    let mut text = "DROP TABLE t; ".repeat(40);
    for _ in 0..3 {
        text = level(&text);
    }
    let mut expect = String::new();
    for (n, variant, matched) in [
        (40, "ddl-destructive", "DROP TABLE"),
        (39, "stacked", "; DROP"),
    ] {
        let line = format!("      - {{ variant: {variant}, match: \"{matched}\" }}\n");
        expect.push_str(&line.repeat(n));
    }
    let failures = run_case("agent.sql", "kind: tool_call", &text, &expect);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Marks that a host may hold do not use up the places looked at for its end.
#[test]
fn a_denied_host_is_found_after_many_marks() {
    let marks = "_a".repeat(200);
    let url = format!("https://x{marks}.evil.com");
    let failures = run_case(
        "url.domains",
        "params: { deny: [\"*.evil.com\"] }",
        &format!("{url}\u{2014}then https://good.org{marks}"),
        &format!("      - {{ variant: denied, match: \"{url}\" }}\n"),
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Formats that carry the arguments as an object lend each string on its own; the program and its arguments are
/// still one command.
#[test]
fn a_program_and_its_arguments_in_an_object_are_blocked_in_every_format() {
    let g = open(r#"{"rules": {"agent.shell": {"action": "block"}}}"#);
    let decide = |direction, wire: &str, path: &str, ct: &str, body: &str| {
        let mut call = input(body.as_bytes(), direction, Role::Gate, wire, ct);
        call.path = path;
        g.screen(&call, &mut Scratch::default()).decision
    };
    for (args, bad) in [
        (json!({"command": "rm", "args": ["-rf", "/"]}), true),
        (json!({"argv": ["rm", "-rf", "/"]}), true),
        (json!({"command": "ls", "args": ["-la", "/"]}), false),
    ] {
        let want = if bad {
            blocked("agent.shell")
        } else {
            Decision::Abstain
        };
        let mcp = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "exec", "arguments": args}})
        .to_string();
        let anthropic = json!({"id": "m", "type": "message", "role": "assistant", "model": "c",
            "content": [{"type": "tool_use", "id": "t", "name": "exec", "input": args}]})
        .to_string();
        let gemini = json!({"candidates": [{"index": 0, "content": {"role": "model",
            "parts": [{"functionCall": {"name": "exec", "args": args}}]}}]})
        .to_string();
        let sse = format!("data: {gemini}\r\n\r\n");
        let array = format!("[{gemini}]");
        let generate = "/v1beta/models/g:generateContent";
        let stream = "/v1beta/models/g:streamGenerateContent";
        for (direction, wire, path, ct, body) in [
            (Direction::Send, "mcp", "/mcp", JSON, &mcp),
            (
                Direction::Output,
                "anthropic_messages",
                "/v1/messages",
                JSON,
                &anthropic,
            ),
            (Direction::Output, "gemini", generate, JSON, &gemini),
            (
                Direction::Output,
                "gemini",
                stream,
                "text/event-stream",
                &sse,
            ),
            (Direction::Output, "gemini", stream, JSON, &array),
        ] {
            assert_eq!(decide(direction, wire, path, ct, body), want, "{body}");
        }
    }
}
