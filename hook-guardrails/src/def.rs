// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The definition schema (GUARDRAILS §3). One `definitions/<id>/def.yaml` per guardrail.

use serde::Deserialize;

use crate::types::{Action, Direction, SpanKind};

/// One guardrail.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// `<category>.<name>`, at most 64 bytes.
    pub id: String,
    /// Bumped whenever detection changes.
    pub version: u32,
    /// Console title.
    pub title: String,
    /// Console description.
    #[serde(default)]
    pub description: String,
    /// Where it runs.
    pub applies_to: AppliesTo,
    /// The detection variants.
    pub variants: Vec<VariantDef>,
    /// Findings below this confidence are dropped.
    #[serde(default = "default_threshold")]
    pub threshold: f32,
    /// Breaks confidence ties between overlapping findings.
    #[serde(default)]
    pub rank: i32,
    /// How masking looks.
    #[serde(default)]
    pub mask: MaskDef,
    /// The stated guarantee (Console text).
    #[serde(default)]
    pub guarantee: String,
    /// Corpus directory for the false-positive budget.
    #[serde(default)]
    pub corpus: String,
}

fn default_threshold() -> f32 {
    0.8
}

/// Directions and span kinds a guardrail applies to.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliesTo {
    /// `send`, `output` or both.
    pub directions: Vec<Direction>,
    /// The span kinds scanned.
    pub kinds: Vec<SpanKind>,
}

/// How strong a variant's check is (GUARDRAILS §3, confidence grading).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// A checksum validator decides.
    Checksum,
    /// A format only.
    Format,
    /// Needs a context word.
    Context,
    /// An operator or curated list.
    List,
    /// Code in `src/modules`.
    Module,
}

/// One detection variant.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariantDef {
    /// Variant id, unique within the guardrail.
    pub id: String,
    /// Check strength.
    pub class: Class,
    /// The regex (regex-automata syntax). Required unless `module` is set.
    #[serde(default)]
    pub pattern: Option<String>,
    /// A module in `src/modules` that finds this variant instead of (or as well as) the pattern.
    #[serde(default)]
    pub module: Option<String>,
    /// Validators run on the secret bytes; all must pass.
    #[serde(default)]
    pub validators: Vec<String>,
    /// Prefilter keywords (case-insensitive). With keywords, the pattern only runs on spans that contain one.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// A finding whose secret contains one of these (case-insensitive) is dropped.
    #[serde(default)]
    pub stopwords: Vec<String>,
    /// Gitleaks-style allowlists.
    #[serde(default)]
    pub allowlist: Vec<AllowlistDef>,
    /// The capture group holding the secret (0 = the whole match).
    #[serde(default)]
    pub secret_group: usize,
    /// Minimum Shannon entropy (bits per byte) of the secret.
    #[serde(default)]
    pub entropy: Option<f32>,
    /// Context words near the match.
    #[serde(default)]
    pub context: Option<ContextDef>,
    /// Confidence with and without context.
    #[serde(default)]
    pub confidence: ConfidenceDef,
    /// The default action.
    pub default_action: Action,
    /// A per-direction default, overriding `default_action` (e.g. the private-key header).
    #[serde(default)]
    pub default_action_by_direction: Option<ByDirection>,
    /// Narrows the guardrail's directions for this variant.
    #[serde(default)]
    pub directions: Option<Vec<Direction>>,
    /// Narrows the guardrail's kinds for this variant.
    #[serde(default)]
    pub kinds: Option<Vec<SpanKind>>,
    /// Families this variant belongs to (`@cloud`, `@payments`…).
    #[serde(default)]
    pub families: Vec<String>,
    /// Broader keys may only strengthen this variant (GUARDRAILS §3, the private-key header).
    #[serde(default)]
    pub protected: bool,
}

/// A per-direction action.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByDirection {
    /// Action at send.
    pub send: Action,
    /// Action at output.
    pub output: Action,
}

/// A Gitleaks-style allowlist.
#[derive(Clone, Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AllowlistDef {
    /// Regexes; a hit allows the finding.
    #[serde(default)]
    pub regexes: Vec<String>,
    /// Stopwords; a hit allows the finding.
    #[serde(default)]
    pub stopwords: Vec<String>,
    /// What the regexes are matched against.
    #[serde(default)]
    pub regex_target: RegexTarget,
    /// `or` (any check allows) or `and` (all must).
    #[serde(default)]
    pub condition: Condition,
}

/// What an allowlist regex is matched against.
#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegexTarget {
    /// The secret group.
    #[default]
    Secret,
    /// The whole match.
    Match,
    /// The line containing the match.
    Line,
}

/// How an allowlist's checks combine.
#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// Any check allows.
    #[default]
    Or,
    /// All checks must allow.
    And,
}

/// Context words.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextDef {
    /// Words (case-insensitive).
    pub words: Vec<String>,
    /// Bytes searched before and after the match.
    #[serde(default = "default_window")]
    pub window: usize,
}

fn default_window() -> usize {
    48
}

/// Confidence with and without context.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfidenceDef {
    /// Without a context word.
    pub base: f32,
    /// With a context word.
    pub with_context: f32,
}

impl Default for ConfidenceDef {
    fn default() -> Self {
        ConfidenceDef {
            base: 0.9,
            with_context: 0.95,
        }
    }
}

/// How masking looks.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskDef {
    /// ASCII placeholder; must not contain `"` or `\`.
    #[serde(default = "default_placeholder")]
    pub placeholder: String,
    /// Keep the last N characters and fill the rest; spaces and hyphens are kept wherever they are, so the
    /// value's grouping stays visible (`**** **** **** 1111`).
    #[serde(default)]
    pub partial: Option<PartialMask>,
}

fn default_placeholder() -> String {
    "[REDACTED]".to_owned()
}

impl Default for MaskDef {
    fn default() -> Self {
        MaskDef {
            placeholder: default_placeholder(),
            partial: None,
        }
    }
}

/// Partial masking: the last `keep_last` characters and every space and hyphen are kept, the rest filled.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialMask {
    /// Characters kept at the end.
    pub keep_last: usize,
    /// The ASCII fill character.
    #[serde(default = "default_fill")]
    pub fill: char,
}

fn default_fill() -> char {
    '*'
}

/// A pack (GUARDRAILS §8): a preset of rule settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackDef {
    /// Pack id.
    pub id: String,
    /// Console title (outcome name, GUARDRAILS §11b).
    pub title: String,
    /// One-sentence summary for Console and the website.
    #[serde(default)]
    pub summary: String,
    /// Regulations or frameworks this pack helps with (never a compliance claim).
    #[serde(default)]
    pub helps_with: Vec<String>,
    /// What it doesn't cover (always shown).
    #[serde(default)]
    pub does_not_cover: Vec<String>,
    /// Rules by key.
    #[serde(default)]
    pub rules: std::collections::BTreeMap<String, crate::settings::RuleSettings>,
    /// Scope settings the pack sets.
    #[serde(default)]
    pub settings: crate::settings::ScopeSettings,
}

/// Parse a YAML definition (not yet validated: the registry may add generated variants first).
pub fn parse_definition(id_hint: &str, yaml: &str) -> Result<Definition, String> {
    serde_saphyr::from_str(yaml).map_err(|e| format!("definition {id_hint}: {e}"))
}

/// Parse a build-time JSON-encoded definition (not yet validated: the registry may add generated
/// variants first).
pub fn parse_definition_json(id_hint: &str, json: &str) -> Result<Definition, String> {
    serde_json::from_str(json).map_err(|e| format!("definition {id_hint}: {e}"))
}

/// Parse a YAML pack.
pub fn parse_pack(id_hint: &str, yaml: &str) -> Result<PackDef, String> {
    serde_saphyr::from_str(yaml).map_err(|e| format!("pack {id_hint}: {e}"))
}

/// Parse a build-time JSON-encoded pack.
pub fn parse_pack_json(id_hint: &str, json: &str) -> Result<PackDef, String> {
    serde_json::from_str(json).map_err(|e| format!("pack {id_hint}: {e}"))
}

/// Check a definition.
pub fn validate(d: &Definition) -> Result<(), String> {
    if d.id.len() > 64 || d.id.is_empty() {
        return Err(format!("definition {}: id must be 1..=64 bytes", d.id));
    }
    if d.variants.is_empty() {
        return Err(format!("definition {}: no variants", d.id));
    }
    if d.applies_to.directions.is_empty() || d.applies_to.kinds.is_empty() {
        return Err(format!(
            "definition {}: applies_to needs a direction and a kind",
            d.id
        ));
    }
    if !unit(d.threshold) {
        return Err(format!("definition {}: threshold must be in 0..=1", d.id));
    }
    let ph = &d.mask.placeholder;
    if !ph.is_ascii()
        || ph.contains('"')
        || ph.contains('\\')
        || ph.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!(
            "definition {}: placeholder must be printable ASCII without quote or backslash",
            d.id
        ));
    }
    if let Some(p) = d.mask.partial {
        if !p.fill.is_ascii() || p.fill.is_ascii_control() || p.fill == '"' || p.fill == '\\' {
            return Err(format!("definition {}: fill must be safe ASCII", d.id));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for v in &d.variants {
        if !seen.insert(v.id.as_str()) {
            return Err(format!("definition {}: duplicate variant {}", d.id, v.id));
        }
        if v.pattern.is_none() && v.module.is_none() {
            return Err(format!(
                "definition {}/{}: needs a pattern or a module",
                d.id, v.id
            ));
        }
        if v.directions.as_ref().is_some_and(Vec::is_empty)
            || v.kinds.as_ref().is_some_and(Vec::is_empty)
        {
            return Err(format!(
                "definition {}/{}: empty directions or kinds",
                d.id, v.id
            ));
        }
        if v.context
            .as_ref()
            .is_some_and(|c| c.window > MAX_CONTEXT_WINDOW)
        {
            return Err(format!(
                "definition {}/{}: context window must be at most {MAX_CONTEXT_WINDOW} bytes",
                d.id, v.id
            ));
        }
        if !unit(v.confidence.base) || !unit(v.confidence.with_context) {
            return Err(format!(
                "definition {}/{}: confidence must be in 0..=1",
                d.id, v.id
            ));
        }
        if v.entropy.is_some_and(|e| !(0.0..=MAX_ENTROPY).contains(&e)) {
            return Err(format!(
                "definition {}/{}: entropy must be in 0..={MAX_ENTROPY}",
                d.id, v.id
            ));
        }
    }
    Ok(())
}

/// The largest context window a definition may set, in bytes.
const MAX_CONTEXT_WINDOW: usize = 4096;

/// The most Shannon entropy a byte can carry, in bits: a higher minimum would reject every secret.
const MAX_ENTROPY: f32 = 8.0;

/// Whether `x` is a number in `0..=1` (NaN is not).
fn unit(x: f32) -> bool {
    (0.0..=1.0).contains(&x)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_fill(fill: &str) -> Definition {
        let yaml = format!(
            r#"
id: test.fill
version: 1
title: t
applies_to: {{ directions: [send], kinds: [user] }}
variants:
  - id: v
    class: format
    pattern: '[0-9]{{4}}'
    default_action: mask
mask:
  partial: {{ keep_last: 1, fill: "{fill}" }}
"#
        );
        parse_definition("test.fill", &yaml).expect("parse")
    }

    #[test]
    fn a_del_placeholder_is_refused() {
        let mut d = with_fill("*");
        assert!(validate(&d).is_ok());
        d.mask.placeholder = String::from("[X\u{7f}]");
        assert!(validate(&d).is_err());
    }

    #[test]
    fn out_of_range_definition_values_are_refused() {
        let ok = with_fill("*");
        let mut d = ok.clone();
        d.applies_to.directions.clear();
        assert!(validate(&d).is_err());
        let mut d = ok.clone();
        d.applies_to.kinds.clear();
        assert!(validate(&d).is_err());
        let mut d = ok.clone();
        d.variants[0].kinds = Some(Vec::new());
        assert!(validate(&d).is_err());
        let mut d = ok.clone();
        d.threshold = f32::NAN;
        assert!(validate(&d).is_err());
        let mut d = ok.clone();
        d.threshold = 1.5;
        assert!(validate(&d).is_err());
        let mut d = ok.clone();
        d.variants[0].confidence.base = f32::NAN;
        assert!(validate(&d).is_err());
        let mut d = ok.clone();
        d.variants[0].confidence.with_context = -0.1;
        assert!(validate(&d).is_err());
        let mut d = ok.clone();
        d.variants[0].context = Some(ContextDef {
            words: vec!["card".to_owned()],
            window: usize::MAX,
        });
        assert!(validate(&d).is_err());
        for entropy in [35.0, -1.0, f32::INFINITY, f32::NAN] {
            let mut d = ok.clone();
            d.variants[0].entropy = Some(entropy);
            assert!(validate(&d).is_err(), "entropy {entropy}");
        }
        for entropy in [0.0, 3.5, 8.0] {
            let mut d = ok.clone();
            d.variants[0].entropy = Some(entropy);
            assert!(validate(&d).is_ok(), "entropy {entropy}");
        }
        let mut d = ok;
        d.variants[0].context = Some(ContextDef {
            words: vec!["card".to_owned()],
            window: MAX_CONTEXT_WINDOW,
        });
        assert!(validate(&d).is_ok());
    }

    #[test]
    fn a_control_character_fill_is_refused() {
        assert!(validate(&with_fill("*")).is_ok());
        assert!(validate(&with_fill("\\n")).is_err());
        assert!(validate(&with_fill("\\t")).is_err());
    }
}
