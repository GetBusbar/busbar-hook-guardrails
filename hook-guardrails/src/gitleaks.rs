// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Gitleaks rules (MIT, v8.30.1), generated at build time from the vendored config (W0g), as variants of
//! `secrets.gitleaks`. Each rule is a variant `secrets.gitleaks/<rule id>` in one curated family (`@cloud`,
//! `@scm`, `@payments`...), so `secrets.gitleaks/aws-*` and `secrets.gitleaks/@cloud` keys work.

use crate::def::{AllowlistDef, Class, Condition, ConfidenceDef, RegexTarget, VariantDef};
use crate::types::Action;

/// One converted rule stored with zero pointer relocations via integer spans into the compressed string pool.
#[derive(Clone, Copy, Debug)]
pub struct GitleaksRule {
    /// Gitleaks rule id `(offset, len)` in the pool.
    pub id: (u32, u16),
    /// The translated regex `(offset, len)` in the pool.
    pub regex: (u32, u16),
    /// The secret group (0 = whole match).
    pub secret_group: u8,
    /// Minimum entropy as `f32::to_bits()` (`0` means `None`).
    pub entropy_bits: u32,
    /// Keywords `(start, len)` in `GITLEAKS_SPANS`.
    pub keywords: (u16, u16),
    /// Curated family `(offset, len)` in the pool.
    pub family: (u32, u16),
    /// Per-rule allowlist regexes `(start, len)` in `GITLEAKS_SPANS`.
    pub allow_regexes: (u16, u16),
    /// Per-rule allowlist stopwords `(start, len)` in `GITLEAKS_SPANS` (excluding global stopwords).
    pub allow_stopwords: (u16, u16),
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

fn pool_str(pool: &str, (off, len): (u32, u16)) -> &str {
    let start = off as usize;
    let end = start + usize::from(len);
    &pool[start..end]
}

fn pool_slice(pool: &str, (start, len): (u16, u16)) -> Vec<String> {
    let s = usize::from(start);
    let e = s + usize::from(len);
    GITLEAKS_SPANS[s..e]
        .iter()
        .map(|&sp| pool_str(pool, sp).to_owned())
        .collect()
}

/// The rules as `secrets.gitleaks` variants.
pub fn variants() -> Vec<VariantDef> {
    let raw = crate::registry::lz_decompress(GITLEAKS_POOL_LZ, GITLEAKS_POOL_RAW_LEN)
        .expect("valid build-time gitleaks string pool");
    let pool = std::str::from_utf8(&raw).expect("valid utf-8 gitleaks string pool");
    let global_stopwords = pool_slice(pool, GLOBAL_STOPWORDS_RANGE);

    RULES
        .iter()
        .map(|r| {
            let allow_regexes = pool_slice(pool, r.allow_regexes);
            let mut allow_stopwords = pool_slice(pool, r.allow_stopwords);
            allow_stopwords.extend(global_stopwords.iter().cloned());
            VariantDef {
                id: pool_str(pool, r.id).to_owned(),
                class: Class::Format,
                pattern: Some(pool_str(pool, r.regex).to_owned()),
                module: None,
                validators: Vec::new(),
                keywords: pool_slice(pool, r.keywords),
                stopwords: Vec::new(),
                allowlist: {
                    let mut v = Vec::new();
                    if !allow_regexes.is_empty() || !allow_stopwords.is_empty() {
                        v.push(AllowlistDef {
                            regexes: allow_regexes,
                            stopwords: allow_stopwords,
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
                secret_group: usize::from(r.secret_group),
                entropy: (r.entropy_bits != 0).then(|| f32::from_bits(r.entropy_bits)),
                context: None,
                confidence: ConfidenceDef {
                    base: 0.95,
                    with_context: 0.95,
                },
                default_action: r.default_action,
                default_action_by_direction: None,
                directions: None,
                kinds: None,
                families: vec![pool_str(pool, r.family).to_owned()],
                protected: false,
            }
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

    #[test]
    fn gitleaks_pool_is_compressed_and_decodes_all_rules() {
        assert!(GITLEAKS_POOL_LZ.len() < GITLEAKS_POOL_RAW_LEN);
        let decoded = variants();
        assert_eq!(decoded.len(), 220);
        assert!(decoded
            .iter()
            .all(|v| !v.id.is_empty() && v.pattern.is_some()));
    }
}
