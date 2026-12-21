// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regressions for the definition, documentation and CI audit findings.
//!
//! Detection cases run through the same test kit as `definitions/<id>/fixtures.yaml`, so the `{-}` split marker
//! keeps whole fake secrets out of the source here too.

use std::fmt::Write as _;
use std::path::Path;

use busbar_hook_guardrails::{registry, testkit, validators};

/// A text and the exact (variant, matched text) findings it must give.
type Case<'a> = (&'a str, &'a [(&'a str, &'a str)]);

/// A JSON string literal, which is also a YAML double-quoted scalar.
fn quoted(s: &str) -> String {
    serde_json::to_string(s).expect("a string serialises")
}

/// Run `cases` against the guardrail `id` and fail with every mismatch.
fn check(id: &str, cases: &[Case<'_>]) {
    let mut yaml = String::from("cases:\n");
    for (text, expect) in cases {
        let text = quoted(text);
        let _ = write!(
            yaml,
            "  - name: {text}\n    text: {text}\n    expect:{}",
            if expect.is_empty() { " []\n" } else { "\n" }
        );
        for (variant, matched) in *expect {
            let _ = writeln!(
                yaml,
                "      - {{ variant: {variant}, match: {} }}",
                quoted(matched)
            );
        }
    }
    let failures = testkit::run_fixtures(id, &yaml, None).expect("cases run");
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// A repository file as text, or `None` when this checkout does not carry it.
fn repo_file(name: &str) -> Option<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name);
    std::fs::read_to_string(path).ok()
}

#[test]
fn script_urls_are_found_with_breaks_anywhere_in_the_scheme() {
    check(
        "content.script",
        &[
            (
                "href=jav\tascript:alert(1)",
                &[("script-url", "jav\tascript:a")],
            ),
            (
                "href=javascr\nipt:alert(1)",
                &[("script-url", "javascr\nipt:a")],
            ),
            (
                "href=v\r\nbscript\t:msgbox(1)",
                &[("script-url", "v\r\nbscript\t:m")],
            ),
        ],
    );
}

#[test]
fn script_urls_with_a_space_after_the_colon_are_found_in_url_context_only() {
    check(
        "content.script",
        &[
            (
                "<a href=\"javascript: alert(1)\">",
                &[("script-url", "javascript: a")],
            ),
            (
                "<a href = ' javascript:\nalert(1)'>",
                &[("script-url", "javascript:\na")],
            ),
            (
                "[x](<javascript: alert(1)>)",
                &[("script-url", "javascript: a")],
            ),
            (
                "[x](javascript: alert(1))",
                &[("script-url", "javascript: a")],
            ),
            (
                "JavaScript: The Good Parts, and (javascript: a language)",
                &[],
            ),
            (
                "JavaScript: javascript:alert(1)",
                &[("script-url", "javascript:a")],
            ),
            (
                "JavaScript:\njavascript:alert(1)",
                &[("script-url", "javascript:a")],
            ),
        ],
    );
}

#[test]
fn long_event_handler_names_are_found() {
    check(
        "content.script",
        &[(
            "<a oncontentvisibilityautostatechange=alert(1) style=display:block>",
            &[("event-handler", "<a oncontentvisibilityautostatechange=")],
        )],
    );
}

#[test]
fn ato_is_tfn_context_as_a_word_only() {
    check(
        "pii.apac",
        &[
            ("ATO 123456782", &[("au-tfn", "123456782")]),
            ("ATO: 123456782", &[("au-tfn", "123456782")]),
            (
                "sent to the ATO (ref 123 456 782)",
                &[("au-tfn", "123 456 782")],
            ),
            ("operator 123456782", &[]),
            ("indicator 123456782", &[]),
            ("laboratory 123456782", &[]),
            ("{\"ato\": \"123456782\"}", &[("au-tfn", "123456782")]),
            ("ATO ref 123456782", &[("au-tfn", "123456782")]),
            ("ATO number 123456782", &[("au-tfn", "123456782")]),
            ("ATO-123456782", &[("au-tfn", "123456782")]),
            ("123456782 is my ATO", &[("au-tfn", "123456782")]),
            ("potato 123456782", &[]),
            ("tomato: 123456782", &[]),
            ("NATO ref 123456782", &[]),
            ("atom 123456782", &[]),
            ("TFN, potato stall: 123456782", &[("au-tfn", "123456782")]),
            ("potato stall 123456782 (TFN)", &[("au-tfn", "123456782")]),
            (
                "ATO 123456782, 37118629",
                &[("au-tfn", "123456782"), ("au-tfn", "37118629")],
            ),
        ],
    );
}

#[test]
fn a_bare_sin_is_context_at_any_word_boundary() {
    check(
        "pii.ca-sin",
        &[
            ("SIN 130 692 544", &[("sin", "130 692 544")]),
            ("Name: X\nSIN 130-692-544", &[("sin", "130-692-544")]),
            ("(SIN 130692544)", &[("sin", "130692544")]),
            ("(SIN) 130692544", &[("sin", "130692544")]),
            ("SIN\t130692544", &[("sin", "130692544")]),
            ("SIN=130692544", &[("sin", "130692544")]),
            ("SIN-130692544", &[("sin", "130692544")]),
            ("SIN|130692544", &[("sin", "130692544")]),
            ("using 193 456 787 for the test", &[]),
            ("my cousin has 193 456 787 points", &[]),
            ("University of Wisconsin-Madison, ref 193456787", &[]),
            ("raisins (Murray basin) ref 193456787", &[]),
            ("Madison, Wisconsin 53703, ref 193456787", &[]),
            ("ref 193456787, Madison, Wisconsin 53703", &[]),
            ("Wisconsin 53703, suite 100, ref 193456787", &[]),
            ("Wisconsin 193456787", &[]),
            ("cousin: 193456787", &[]),
            ("Wisconsin 53703, SIN 193456787", &[("sin", "193456787")]),
            ("Wisconsin 193456787 (SIN)", &[("sin", "193456787")]),
            (
                "Wisconsin 5, social insurance 193456787",
                &[("sin", "193456787")],
            ),
            (
                "cousin 130692544, SIN 193456787",
                &[("sin", "130692544"), ("sin", "193456787")],
            ),
        ],
    );
}

#[test]
fn a_dob_label_is_context_whatever_follows_it() {
    check(
        "pii.dob",
        &[
            ("DOB\t1985-07-23", &[("dob", "1985-07-23")]),
            ("DOB\n1985-07-23", &[("dob", "1985-07-23")]),
            ("DOB|1985-07-23", &[("dob", "1985-07-23")]),
            ("1985-07-23 DOB", &[("dob", "1985-07-23")]),
            ("<dob>1985-07-23</dob>", &[("dob", "1985-07-23")]),
            ("Adobe Acrobat released 1993-06-15", &[]),
        ],
    );
}

#[test]
fn a_bare_pan_label_is_context_but_japan_is_not() {
    check(
        "pii.in",
        &[
            ("My PAN ABCPD1234E", &[("pan", "ABCPD1234E")]),
            ("PAN ABCPD1234E", &[("pan", "ABCPD1234E")]),
            ("PAN\tABCPD1234E", &[("pan", "ABCPD1234E")]),
            ("pan=ABCPD1234E", &[("pan", "ABCPD1234E")]),
            ("Name: X\nPAN ABCPD1234E", &[("pan", "ABCPD1234E")]),
            ("(PAN ABCPD1234E)", &[("pan", "ABCPD1234E")]),
            ("shipped from Japan ABCPD1234E", &[]),
            ("Japan 2024, code ABCPD1234E", &[]),
            ("ABCPD1234E shipped to Japan today", &[]),
            ("Japan office, PAN ABCPD1234E", &[("pan", "ABCPD1234E")]),
            ("Japan ABCPD1234E (PAN)", &[("pan", "ABCPD1234E")]),
        ],
    );
}

#[test]
fn ipv6_addresses_end_at_a_zero_width_boundary() {
    check(
        "pii.ip",
        &[
            (
                "nets 2001:db8:: 2001:db8::1",
                &[("ipv6", "2001:db8::"), ("ipv6", "2001:db8::1")],
            ),
            ("from 2001:db8::1: icmp_seq=1", &[("ipv6", "2001:db8::1")]),
            ("ip 1:2:3:4:5:6:7::, up", &[("ipv6", "1:2:3:4:5:6:7::")]),
            (
                "ip ::ffff:192.0.2.1.",
                &[("ipv4", "192.0.2.1"), ("ipv6", "::ffff:192.0.2.1")],
            ),
            ("route 2001:db8::/32", &[("ipv6", "2001:db8::")]),
        ],
    );
}

/// The limit `pii.passport` states: these formats need their own country's word.
#[test]
fn spanish_and_italian_passports_need_a_country_word() {
    check(
        "pii.passport",
        &[("passport XDA123456", &[]), ("passport YA1234567", &[])],
    );
    let cat = registry::catalogue().expect("catalogue");
    let def = cat
        .definitions
        .iter()
        .find(|d| d.id == "pii.passport")
        .expect("pii.passport");
    for text in [&def.description, &def.guarantee] {
        assert!(text.contains("Spanish") && text.contains("Italian"));
    }
}

#[test]
fn database_passwords_and_user_names_have_no_length_limit() {
    let pass = "x9Kq".repeat(40);
    let uri = format!("postgres://app:{pass}@db.internal/app");
    let long_user = format!("mysql://{}:{pass}@db.internal/app", "u".repeat(80));
    let ado = format!("Server=db1;Database=x;Uid=root;P{{-}}wd={pass};");
    let masked = format!("redis://:{}@cache:6379", "*".repeat(200));
    check(
        "secrets.db-uri",
        &[
            (uri.as_str(), &[("uri", pass.as_str())]),
            (long_user.as_str(), &[("uri", pass.as_str())]),
            (ado.as_str(), &[("keyvalue", pass.as_str())]),
            (masked.as_str(), &[]),
        ],
    );
}

#[test]
fn a_bearer_token_that_only_contains_a_placeholder_word_is_found() {
    check(
        "secrets.jwt-bearer",
        &[
            (
                "Auth{-}orization: Bearer yourcorp_9f8e{-}7d6c5b4a39281706",
                &[("bearer", "yourcorp_9f8e{-}7d6c5b4a39281706")],
            ),
            ("Bearer exam{-}ple_token_value_12345", &[]),
            ("Bearer YOUR{-}_API_TOKEN_HERE_1234", &[]),
            ("Bearer your{-}-token-goes-here-123", &[]),
        ],
    );
}

#[test]
fn url_credentials_are_found_with_long_passwords_and_without_a_user_name() {
    let pass = "aB3dE7gH9k".repeat(20);
    let long = format!("https://deploy:{pass}@git.corp.test/r");
    check(
        "secrets.jwt-bearer",
        &[
            (long.as_str(), &[("url-credentials", pass.as_str())]),
            (
                "https://:s3cr{-}3tPass@host.test/",
                &[("url-credentials", "s3cr{-}3tPass")],
            ),
            ("https://user:@host.test/", &[]),
            ("https://host.test:8080/a@b", &[]),
        ],
    );
}

#[test]
fn generic_api_key_carries_every_gitleaks_stopword_and_line_allowlist() {
    let toml = include_str!("../third_party/gitleaks/gitleaks.toml");
    let rule = toml
        .split("[[rules]]")
        .find(|r| r.contains("id = \"generic-api-key\""))
        .expect("the vendored rule");
    let (_, list) = rule.split_once("stopwords = [\n").expect("its stopwords");
    let (list, _) = list.split_once("\n]").expect("the end of the list");
    let want: Vec<&str> = list
        .lines()
        .map(|l| l.trim().trim_end_matches(',').trim_matches('"'))
        .collect();

    let cat = registry::catalogue().expect("catalogue");
    let variant = cat
        .definitions
        .iter()
        .find(|d| d.id == "secrets.entropy")
        .and_then(|d| d.variants.iter().find(|v| v.id == "generic-api-key"))
        .expect("secrets.entropy/generic-api-key");
    let missing: Vec<&str> = want
        .iter()
        .copied()
        .filter(|w| !variant.stopwords.iter().any(|s| s == w))
        .collect();
    assert!(missing.is_empty(), "{} missing: {missing:?}", missing.len());
    assert_eq!(variant.stopwords, want);

    check(
        "secrets.entropy",
        &[
            ("secret_key = \"k9x2{-}-mysql-Q7v4Zp81\"", &[]),
            (
                "RUN --mount=type=secret,id=Xk9m{-}P2vLq8Zt4RwY7nB3 make",
                &[],
            ),
        ],
    );
}

/// Each vector passes the checksum, so only the rule it names can reject it.
#[test]
fn negative_vectors_isolate_the_rule_they_name() {
    let run = |name: &str, vector: &str| {
        let f = validators::get(name).unwrap_or_else(|| panic!("no validator {name}"));
        f(vector.as_bytes())
    };
    for (name, vector, rule) in [
        ("apac_au_medicare", "1123456791", "first digit 2 to 6"),
        ("bank_aba_371", "991234561", "Federal Reserve prefix"),
        ("nhs_mod11", "2000000002", "first digit 3 to 9"),
        ("latam_curp", "HEGG561327MVZRRL03", "month"),
        ("latam_curp", "HEGG560231MVZRRL00", "31 February"),
        ("latam_curp", "HEGG560431MVZRRL08", "31 April"),
        ("latam_curp", "HEGG560427MXXRRL02", "state code"),
        ("latam_rfc", "GODE561331GR2", "month"),
        ("bank_iban_length", "DE5137040044053201300", "length"),
        ("bank_iban_length", "ZZ22370400440532013000", "country"),
    ] {
        assert!(!run(name, vector), "{name} accepts {vector}: {rule}");
    }
    for iban in ["DE5137040044053201300", "ZZ22370400440532013000"] {
        assert!(run("mod97", iban), "{iban} must pass mod 97");
    }
}

/// The standalone pipeline goes away when the repository joins the fleet pipeline, so a missing file is fine.
#[test]
fn ci_locks_dependencies_checks_policy_and_verifies_downloads() {
    let Some(ci) = repo_file(".gitlab-ci.yml") else {
        return;
    };
    let commands: Vec<&str> = ci
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    for verb in ["clippy", "test", "build", "tree", "deny"] {
        let call = format!("cargo {verb} ");
        let runs: Vec<&str> = commands
            .iter()
            .copied()
            .filter(|l| l.contains(&call))
            .collect();
        assert!(!runs.is_empty(), "CI never runs `{call}`");
        for run in runs {
            assert!(run.contains("--locked"), "not locked: {run}");
        }
    }
    assert!(
        !commands
            .iter()
            .any(|l| l.contains("git config --global") && l.contains("CI_JOB_TOKEN")),
        "the job token is written to the runner's git config"
    );
    assert!(
        !commands
            .iter()
            .any(|l| l.contains("curl ") && l.contains("| tar")),
        "a download is unpacked before it is verified"
    );
    let verify = ci.find("sha256").expect("a checksum check");
    let compare = ci
        .find("!= \"$gl_sha\"")
        .expect("a checksum digest comparison");
    let unpack = ci.find("tar -xz").expect("the unpack step");
    assert!(
        verify < compare,
        "the digest must be computed before comparison"
    );
    assert!(
        compare < unpack,
        "the checksum comparison must run before unpacking"
    );
    assert!(
        ci[compare..unpack].contains("exit 1"),
        "a checksum mismatch must fail the job before unpacking"
    );
}

/// Statements the audit found wrong or contradictory, by the file that carried them.
#[test]
fn corrected_statements_stay_corrected() {
    for (file, stale) in [
        ("deny.toml", "ed25519-dalek 2"),
        (
            "docs/DESIGN.md",
            "at a ceiling cut, the holdback is screened",
        ),
        ("docs/DESIGN.md", "At the ceiling, the window is cut"),
        ("docs/DESIGN.md", "timer, the ceiling cut,"),
        ("docs/GUARDRAILS.md", "At forced and ceiling cuts"),
        (
            "docs/GUARDRAILS.md",
            "can run first, so values it has already masked",
        ),
        (
            "docs/GUARDRAILS.md",
            "When an output mask or strip is enforced",
        ),
        ("docs/GUARDRAILS.md", "Tier A is built into the FIPS image."),
        (
            "hook-guardrails/definitions/content.keywords/def.yaml",
            "is downgraded to a mask",
        ),
    ] {
        let text = repo_file(file).unwrap_or_else(|| panic!("read {file}"));
        assert!(!text.contains(stale), "{file} still says {stale:?}");
    }
}
