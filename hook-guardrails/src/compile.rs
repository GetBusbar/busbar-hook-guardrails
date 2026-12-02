// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compile the enabled variants for one (role, direction) once, at instance open.
//!
//! Hot-path shape (GUARDRAILS §9, perf): every keyworded variant shares one Aho-Corasick automaton (SIMD
//! literal search) and only runs its own regex (over the stream) when one of its keywords hit, as Gitleaks does;
//! every keyword-less variant shares one multi-pattern regex used as a set test (`which_overlapping_matches`),
//! and only the patterns that hit run `find`. Validators, context words and allowlists run only on candidates.

use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind as AcKind};
use regex_automata::meta::Regex;
use regex_automata::{MatchKind, PatternID};

use crate::def::{Condition, ConfidenceDef, Definition, MaskDef, PackDef, RegexTarget, VariantDef};
use crate::modules::{self, ModuleInstance, OpenCx};
use crate::settings::{self, Resolved, Scope, Settings};
use crate::types::{Direction, Role, SpanKind};
use crate::validators::{self, ValidatorFn};

/// A compiled allowlist.
pub struct CAllow {
    /// Any-of regexes.
    pub regex: Option<Regex>,
    /// Stopwords (lowercased) as one automaton, when there are any.
    pub stopwords: Option<AhoCorasick>,
    /// What the regexes match.
    pub target: RegexTarget,
    /// How the checks combine.
    pub condition: Condition,
}

/// One compiled variant.
pub struct CVariant {
    /// Guardrail id.
    pub gid: Arc<str>,
    /// Variant id.
    pub vid: Arc<str>,
    /// Its own regex (for `find`), when it has a pattern.
    pub regex: Option<Regex>,
    /// Secret group.
    pub secret_group: usize,
    /// Validators.
    pub validators: Vec<ValidatorFn>,
    /// Context words and window.
    pub context: Option<(AhoCorasick, usize)>,
    /// Stopwords (lowercased) as one automaton, when there are any.
    pub stopwords: Option<AhoCorasick>,
    /// Allowlists.
    pub allow: Vec<CAllow>,
    /// Minimum entropy.
    pub entropy: Option<f32>,
    /// Confidence.
    pub confidence: ConfidenceDef,
    /// Threshold.
    pub threshold: f32,
    /// Rank.
    pub rank: i32,
    /// Mode and action per kind.
    pub resolved: Resolved,
    /// Kinds this variant runs on (action not `Off`).
    pub kinds: u16,
    /// Masking.
    pub mask: MaskDef,
}

/// An opened module and the variants it reports for.
pub struct CModule {
    /// The module name.
    pub name: String,
    /// The instance.
    pub instance: Box<dyn ModuleInstance>,
    /// The guardrail.
    pub gid: Arc<str>,
    /// (variant id, compiled variant index).
    pub variants: Vec<(Arc<str>, u32)>,
    /// Union of those variants' kinds.
    pub kinds: u16,
}

/// Everything one instance runs for one direction.
pub struct Compiled {
    /// The variants.
    pub variants: Vec<CVariant>,
    /// Keyword automaton (keyworded variants).
    pub kw: Option<AhoCorasick>,
    /// Keyword index → variant indices.
    pub kw_owner: Vec<Vec<u32>>,
    /// Set test over keyword-less patterns.
    pub unkeyed: Option<Regex>,
    /// Pattern index in `unkeyed` → variant index.
    pub unkeyed_ids: Vec<u32>,
    /// Modules.
    pub modules: Vec<CModule>,
}

impl Compiled {
    /// Nothing to run.
    pub fn is_empty(&self) -> bool {
        self.variants.is_empty()
    }
}

fn applies(def: &Definition, v: &VariantDef, dir: Direction) -> bool {
    v.directions
        .as_ref()
        .unwrap_or(&def.applies_to.directions)
        .contains(&dir)
}

fn kind_mask(def: &Definition, v: &VariantDef) -> u16 {
    v.kinds
        .as_ref()
        .unwrap_or(&def.applies_to.kinds)
        .iter()
        .fold(0u16, |m, k| m | k.bit())
}

/// Stopwords as one automaton over their lowercased forms (matched against a lowercased secret), or `None`
/// when there are none.
fn stopwords(v: &[String]) -> Result<Option<AhoCorasick>, String> {
    let words: Vec<Vec<u8>> = v
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase().into_bytes())
        .collect();
    if words.is_empty() {
        return Ok(None);
    }
    AhoCorasick::new(&words)
        .map(Some)
        .map_err(|e| format!("stopwords: {e}"))
}

/// Compile one (role, direction).
pub fn compile(
    defs: &[Definition],
    settings: &Settings,
    pack: Option<&PackDef>,
    scope: &Scope,
    role: Role,
    dir: Direction,
) -> Result<Compiled, String> {
    let mut variants: Vec<CVariant> = Vec::new();
    let mut modules_out: Vec<CModule> = Vec::new();
    let mut kw_list: Vec<String> = Vec::new();
    let mut kw_owner: Vec<Vec<u32>> = Vec::new();
    let mut unkeyed_pats: Vec<String> = Vec::new();
    let mut unkeyed_ids: Vec<u32> = Vec::new();
    // Allowlist regexes compiled so far, by their pattern list.
    let mut allow_cache: Vec<(&Vec<String>, Regex)> = Vec::new();

    for def in defs {
        let gid: Arc<str> = Arc::from(def.id.as_str());
        for v in &def.variants {
            if !applies(def, v, dir) || !settings::named(&settings.rules, pack, def, v) {
                continue;
            }
            let allowed = kind_mask(def, v);
            let resolved = settings::resolve(
                &settings.rules,
                settings.default_mode,
                pack,
                def,
                v,
                dir,
                allowed,
            );
            // A variant that enforces for any kind belongs to the gate, which counts its log kinds inline; a tap
            // carries only monitor-mode and log/alert variants (GUARDRAILS §1.1, §2, O23), so no finding is
            // counted by both.
            let keep = match role {
                Role::Gate => resolved.any_enforcing(),
                Role::Tap => resolved.any_active() && !resolved.any_enforcing(),
            };
            if !keep {
                continue;
            }
            let kinds = SpanKind::ALL
                .iter()
                .filter(|k| resolved.per_kind[k.idx()].1 != crate::types::Action::Off)
                .fold(0u16, |m, k| m | k.bit());
            let idx = variants.len() as u32;
            let regex = match &v.pattern {
                Some(p) => {
                    Some(Regex::new(p).map_err(|e| format!("{}/{}: pattern: {e}", def.id, v.id))?)
                }
                None => None,
            };
            // A secret group the pattern doesn't have would silently drop every match.
            if let Some(re) = &regex {
                if v.secret_group >= re.group_info().group_len(PatternID::ZERO) {
                    return Err(format!(
                        "{}/{}: secret_group {} is not a group of the pattern",
                        def.id, v.id, v.secret_group
                    ));
                }
            }
            let mut vals = Vec::with_capacity(v.validators.len());
            for name in &v.validators {
                vals.push(
                    validators::get(name)
                        .ok_or_else(|| format!("{}/{}: unknown validator {name}", def.id, v.id))?,
                );
            }
            let context = match &v.context {
                Some(c) if !c.words.is_empty() => Some((
                    AhoCorasickBuilder::new()
                        .ascii_case_insensitive(true)
                        .match_kind(AcKind::LeftmostFirst)
                        .build(&c.words)
                        .map_err(|e| format!("{}/{}: context: {e}", def.id, v.id))?,
                    c.window,
                )),
                _ => None,
            };
            let mut allow = Vec::with_capacity(v.allowlist.len());
            for a in &v.allowlist {
                let regex = if a.regexes.is_empty() {
                    None
                } else if let Some((_, re)) = allow_cache.iter().find(|(r, _)| **r == a.regexes) {
                    // The same list (the Gitleaks global allowlist on every rule) is compiled once.
                    Some(re.clone())
                } else {
                    let re = Regex::new_many(&a.regexes)
                        .map_err(|e| format!("{}/{}: allowlist: {e}", def.id, v.id))?;
                    allow_cache.push((&a.regexes, re.clone()));
                    Some(re)
                };
                allow.push(CAllow {
                    regex,
                    stopwords: stopwords(&a.stopwords)
                        .map_err(|e| format!("{}/{}: allowlist {e}", def.id, v.id))?,
                    target: a.regex_target,
                    condition: a.condition,
                });
            }
            let threshold = settings::threshold(&settings.rules, pack, def, v);
            let var_stopwords =
                stopwords(&v.stopwords).map_err(|e| format!("{}/{}: {e}", def.id, v.id))?;

            if let Some(p) = &v.pattern {
                if v.keywords.is_empty() {
                    unkeyed_pats.push(p.clone());
                    unkeyed_ids.push(idx);
                } else {
                    for k in &v.keywords {
                        kw_list.push(k.to_ascii_lowercase());
                        kw_owner.push(vec![idx]);
                    }
                }
            }
            if let Some(m) = &v.module {
                let vid: Arc<str> = Arc::from(v.id.as_str());
                match modules_out
                    .iter_mut()
                    .find(|cm| *cm.gid == *def.id && cm.name == *m)
                {
                    Some(cm) => {
                        cm.variants.push((vid, idx));
                        cm.kinds |= kinds;
                    }
                    None => {
                        let open = modules::opener(m)
                            .ok_or_else(|| format!("{}/{}: unknown module {m}", def.id, v.id))?;
                        let null = serde_json::Value::Null;
                        let instance = open(&OpenCx {
                            guardrail: &def.id,
                            params: settings.params.get(&def.id).unwrap_or(&null),
                            scope,
                        })
                        .map_err(|e| format!("{}/{}: module {m}: {e}", def.id, v.id))?;
                        modules_out.push(CModule {
                            name: m.clone(),
                            instance,
                            gid: gid.clone(),
                            variants: vec![(vid, idx)],
                            kinds,
                        });
                    }
                }
            }
            variants.push(CVariant {
                gid: gid.clone(),
                vid: Arc::from(v.id.as_str()),
                regex,
                secret_group: v.secret_group,
                validators: vals,
                context,
                stopwords: var_stopwords,
                allow,
                entropy: v.entropy,
                confidence: v.confidence,
                threshold,
                rank: def.rank,
                resolved,
                kinds,
                mask: def.mask.clone(),
            });
        }
    }

    let kw = if kw_list.is_empty() {
        None
    } else {
        Some(
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(AcKind::Standard)
                .build(&kw_list)
                .map_err(|e| format!("keywords: {e}"))?,
        )
    };
    let unkeyed = if unkeyed_pats.is_empty() {
        None
    } else {
        Some(
            Regex::builder()
                .configure(Regex::config().match_kind(MatchKind::All))
                .build_many(&unkeyed_pats)
                .map_err(|e| format!("pattern set: {e}"))?,
        )
    };
    Ok(Compiled {
        variants,
        kw,
        kw_owner,
        unkeyed,
        unkeyed_ids,
        modules: modules_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::def::parse_definition;
    use crate::settings::RuleSettings;
    use crate::types::{Action, Mode};

    #[test]
    fn a_secret_group_the_pattern_lacks_fails_to_compile() {
        let yaml = r#"
id: test.group
version: 1
title: t
applies_to: { directions: [send], kinds: [user] }
variants:
  - id: v
    class: format
    pattern: 'key=([a-z]{4})'
    secret_group: 2
    default_action: log
"#;
        let def = parse_definition("test.group", yaml).expect("parse");
        let mut settings = Settings::default();
        settings.rules.insert(
            "test.group".to_owned(),
            RuleSettings {
                mode: Some(Mode::Monitor),
                action: Some(Action::Log),
                ..RuleSettings::default()
            },
        );
        let scope = Scope::resolve(&settings.scope, None);
        let r = compile(
            &[def.clone()],
            &settings,
            None,
            &scope,
            Role::Tap,
            Direction::Send,
        );
        assert!(r.is_err());
        let mut ok = def;
        ok.variants[0].secret_group = 1;
        assert!(compile(&[ok], &settings, None, &scope, Role::Tap, Direction::Send).is_ok());
    }

    /// R7: an enforce-mode variant compiles into the gate only; a monitor-mode one into the tap only.
    #[test]
    fn taps_carry_only_variants_the_gate_does_not() {
        let yaml = r#"
id: test.roles
version: 1
title: t
applies_to: { directions: [send], kinds: [user] }
variants:
  - id: v
    class: format
    pattern: 'key=[a-z]{4}'
    default_action: mask
"#;
        let def = parse_definition("test.roles", yaml).expect("parse");
        let kept = |mode: Mode, role: Role| -> usize {
            let mut settings = Settings::default();
            settings.rules.insert(
                "test.roles".to_owned(),
                RuleSettings {
                    mode: Some(mode),
                    ..RuleSettings::default()
                },
            );
            let scope = Scope::resolve(&settings.scope, None);
            compile(
                std::slice::from_ref(&def),
                &settings,
                None,
                &scope,
                role,
                Direction::Send,
            )
            .expect("compile")
            .variants
            .len()
        };
        assert_eq!(kept(Mode::Enforce, Role::Gate), 1);
        assert_eq!(kept(Mode::Enforce, Role::Tap), 0);
        assert_eq!(kept(Mode::Monitor, Role::Gate), 0);
        assert_eq!(kept(Mode::Monitor, Role::Tap), 1);
    }
}
