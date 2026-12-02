// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! pii.email's pattern fits the NFA size limit in both directions (R38). The meta regex builds a forward and a
//! reverse NFA; the domain-label class sits under bounded repeats (`{1,63}` inside `{1,8}`), so a large Unicode
//! class there such as `\p{Alphabetic}` exceeds the 10 MiB default that `compile.rs` builds with.

use busbar_hook_guardrails::registry;
use regex_automata::meta::Regex;
use regex_automata::nfa::thompson::{Compiler, Config, WhichCaptures};

/// The meta regex default NFA size limit, which `compile.rs` builds definition patterns with.
const META_DEFAULT_NFA_LIMIT: usize = 10 * (1 << 20);

fn email_pattern() -> &'static str {
    let cat = registry::catalogue().expect("catalogue");
    let d = cat
        .definitions
        .iter()
        .find(|d| d.id == "pii.email")
        .expect("pii.email");
    let v = d
        .variants
        .iter()
        .find(|v| v.id == "email")
        .expect("email variant");
    v.pattern.as_deref().expect("email pattern")
}

#[test]
fn email_pattern_fits_the_nfa_size_limit_forward_and_reverse() {
    let p = email_pattern();
    for reverse in [false, true] {
        let built = Compiler::new()
            .configure(
                Config::new()
                    .nfa_size_limit(Some(META_DEFAULT_NFA_LIMIT))
                    .reverse(reverse)
                    .which_captures(WhichCaptures::None),
            )
            .build(p);
        if let Err(e) = built {
            panic!("pii.email NFA (reverse: {reverse}) does not fit: {e}");
        }
    }
}

#[test]
fn email_pattern_finds_long_idn_labels_and_stops_at_cjk_punctuation() {
    let re = Regex::new(email_pattern()).expect("pii.email compiles");
    let label = "д".repeat(63);
    let text = format!("mail user@{label}.пример.рф now");
    let m = re.find(text.as_str()).expect("idn address");
    assert_eq!(&text[m.range()], format!("user@{label}.пример.рф"));
    let text = "请联系bob@example.com。www.example.org";
    let m = re.find(text).expect("address before 。");
    assert_eq!(&text[m.range()], "bob@example.com");
}
