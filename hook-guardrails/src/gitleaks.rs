// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Gitleaks rules (MIT, v8.30.1), generated at build time from the vendored config (W0g), as variants of
//! `secrets.gitleaks`. Each rule is a variant `secrets.gitleaks/<rule id>` in one curated family (`@cloud`,
//! `@scm`, `@payments`…), so `secrets.gitleaks/aws-*` and `secrets.gitleaks/@cloud` keys work.

use crate::def::{AllowlistDef, Class, Condition, ConfidenceDef, RegexTarget, VariantDef};
use crate::types::Action;

/// One converted rule.
#[derive(Clone, Copy, Debug)]
pub struct GitleaksRule {
    /// Gitleaks rule id.
    pub id: &'static str,
    /// The regex, already adjusted (huge finite repeats collapsed to `{n,}`, ASCII classes; parity notes in W0g).
    pub regex: &'static str,
    /// The secret group (0 = whole match).
    pub secret_group: usize,
    /// Minimum entropy.
    pub entropy: Option<f32>,
    /// Keywords (prefilter).
    pub keywords: &'static [&'static str],
    /// Curated families.
    pub families: &'static [&'static str],
    /// Per-rule allowlist regexes.
    pub allow_regexes: &'static [&'static str],
    /// Per-rule allowlist stopwords.
    pub allow_stopwords: &'static [&'static str],
    /// What allowlist regexes match.
    pub allow_target: RegexTarget,
    /// How the allowlist combines.
    pub allow_condition: Condition,
    /// The default action (path-dependent rules stay `log`, GUARDRAILS §4.2).
    pub default_action: Action,
}

include!(concat!(env!("OUT_DIR"), "/gitleaks_gen.rs"));

/// The global allowlist regexes Gitleaks applies to every rule's secret (13 in v8.30.1), translated by W0g
/// (ASCII `\d`/`\w`, literal braces escaped; repeats left unbounded: they only run on a candidate's secret).
static GLOBAL_ALLOW: &[&str] = &[
    r"(?i)^(?:true|false|null)$",
    r"^(?i:a+|b+|c+|d+|e+|f+|g+|h+|i+|j+|k+|l+|m+|n+|o+|p+|q+|r+|s+|t+|u+|v+|w+|x+|y+|z+|\*+|\.+)$",
    r"^\$(?:(?-u:\d)+|\{(?-u:\d)+\})$",
    r"^\$(?:[A-Z_]+|[a-z_]+)$",
    r"^\$\{(?:[A-Z_]+|[a-z_]+)\}$",
    r"^\{\{[ \t]*[0-9A-Za-z_ ().|]+[ \t]*\}\}$",
    r#"^\$\{\{[ \t]*(?:(?:env|github|secrets|vars)(?:\.[A-Za-z](?-u:\w)+)+[0-9A-Za-z_ "'&./=|]*)[ \t]*\}\}$"#,
    r"^%(?:[A-Z_]+|[a-z_]+)%$",
    r"^%[+\-# 0]?[bcdeEfFgGoOpqstTUvxX]$",
    r"^\{(?-u:\d){0,2}\}$",
    r"^@(?:[A-Z_]+|[a-z_]+)@$",
    r"^/Users/(?i)[a-z0-9]+/[0-9A-Za-z_ ./]+$",
    r"^/(?:bin|etc|home|opt|tmp|usr|var)/[0-9A-Za-z_ ./-]+$",
];

/// The rules as `secrets.gitleaks` variants.
pub fn variants() -> Vec<VariantDef> {
    RULES
        .iter()
        .map(|r| VariantDef {
            id: r.id.to_owned(),
            class: Class::Format,
            pattern: Some(r.regex.to_owned()),
            module: None,
            validators: Vec::new(),
            keywords: r.keywords.iter().map(|s| (*s).to_owned()).collect(),
            stopwords: Vec::new(),
            allowlist: {
                let mut v = Vec::new();
                if !r.allow_regexes.is_empty() || !r.allow_stopwords.is_empty() {
                    v.push(AllowlistDef {
                        regexes: r.allow_regexes.iter().map(|s| (*s).to_owned()).collect(),
                        stopwords: r.allow_stopwords.iter().map(|s| (*s).to_owned()).collect(),
                        regex_target: r.allow_target,
                        condition: r.allow_condition,
                    });
                }
                v.push(AllowlistDef {
                    regexes: GLOBAL_ALLOW.iter().map(|s| (*s).to_owned()).collect(),
                    stopwords: Vec::new(),
                    regex_target: RegexTarget::Secret,
                    condition: Condition::Or,
                });
                v
            },
            secret_group: r.secret_group,
            entropy: r.entropy,
            context: None,
            confidence: ConfidenceDef {
                base: 0.95,
                with_context: 0.95,
            },
            default_action: r.default_action,
            default_action_by_direction: None,
            directions: None,
            kinds: None,
            families: r.families.iter().map(|s| (*s).to_owned()).collect(),
            protected: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex_automata::meta::Regex;

    #[test]
    fn global_allowlist_boolean_null_anchors_entire_secret() {
        let re = Regex::new(GLOBAL_ALLOW[0]).expect("valid regex");
        for exact in ["true", "TRUE", "false", "False", "null", "NULL"] {
            assert!(re.is_match(exact), "exact literal {exact:?} should match");
        }
        for secret in [
            "true_sk_live_123",
            "sk_false_123",
            "sk_FALSE_123",
            "sk_123_null",
            "ghp_1234567890false1234567890abcdef12",
            "AKIA1234567890NULL",
        ] {
            assert!(
                !re.is_match(secret),
                "secret {secret:?} must not be allowlisted"
            );
        }
    }
}
