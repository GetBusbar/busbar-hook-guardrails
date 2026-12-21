// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compile the enabled variants for one (role, direction) once, at instance open.
//!
//! Hot-path shape (GUARDRAILS §9, perf): every keyworded variant shares one Aho-Corasick automaton (SIMD
//! literal search) and only runs its own regex (over the stream) when one of its keywords hit, as Gitleaks does;
//! every keyword-less variant shares one multi-pattern regex used as a set test (`which_overlapping_matches`),
//! and only the patterns that hit run `find`. Validators, context words and allowlists run only on candidates.

use std::collections::HashMap;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind as AcKind};
use regex_automata::meta::Regex;
use regex_automata::{MatchKind, PatternID};

use crate::def::{Condition, ConfidenceDef, Definition, MaskDef, PackDef, RegexTarget, VariantDef};
use crate::modules::{self, ModuleInstance, OpenCx};
use crate::settings::{self, Resolved, Scope, Settings};
use crate::types::{Direction, Role, SpanKind};
use crate::validators::{self, ValidatorFn};

/// NFA size limit per compiled pattern / allowlist regex (16 MiB).
const PATTERN_NFA_LIMIT: usize = 16 * 1024 * 1024;
/// NFA size limit for the combined unkeyed prefilter pattern set (32 MiB).
const UNKEYED_NFA_LIMIT: usize = 32 * 1024 * 1024;
/// Hybrid DFA cache capacity per compiled regex (4 MiB).
const HYBRID_CACHE_CAPACITY: usize = 4 * 1024 * 1024;

/// A compiled allowlist.
pub struct CAllow {
    /// Any-of regexes.
    pub regex: Option<Regex>,
    /// Stopwords (lowercased) as one shared automaton, when there are any.
    pub stopwords: Option<Arc<AhoCorasick>>,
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
    /// Stopwords (lowercased) as one shared automaton, when there are any.
    pub stopwords: Option<Arc<AhoCorasick>>,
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

/// Stopwords as one shared automaton over their lowercased forms (matched against a lowercased secret), or
/// `None` when there are none. Cached per identical stopword slice so shared global stopwords (220 Gitleaks
/// rules) are compiled once instead of hundreds of times.
fn stopwords_cached<'a>(
    v: &'a [String],
    cache: &mut HashMap<&'a [String], Arc<AhoCorasick>>,
) -> Result<Option<Arc<AhoCorasick>>, String> {
    if v.is_empty() {
        return Ok(None);
    }
    if let Some(ac) = cache.get(v) {
        return Ok(Some(Arc::clone(ac)));
    }
    let words: Vec<Vec<u8>> = v
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase().into_bytes())
        .collect();
    if words.is_empty() {
        return Ok(None);
    }
    let ac = Arc::new(AhoCorasick::new(&words).map_err(|e| format!("stopwords: {e}"))?);
    cache.insert(v, Arc::clone(&ac));
    Ok(Some(ac))
}

fn build_regex(pattern: &str) -> Result<Regex, String> {
    Regex::builder()
        .configure(
            Regex::config()
                .nfa_size_limit(Some(PATTERN_NFA_LIMIT))
                .hybrid_cache_capacity(HYBRID_CACHE_CAPACITY),
        )
        .build(pattern)
        .map_err(|e| e.to_string())
}

fn build_regex_many(
    patterns: &[String],
    match_kind: MatchKind,
    nfa_limit: usize,
) -> Result<Regex, String> {
    Regex::builder()
        .configure(
            Regex::config()
                .match_kind(match_kind)
                .nfa_size_limit(Some(nfa_limit))
                .hybrid_cache_capacity(HYBRID_CACHE_CAPACITY),
        )
        .build_many(patterns)
        .map_err(|e| e.to_string())
}

/// Validates that every active variant across both directions resolves to a single mode
/// (`Mode::Enforce` for a gate, or `Mode::Monitor` for a tap), refusing mixed configs at open.
pub fn resolved_mode(
    defs: &[Definition],
    settings: &Settings,
    pack: Option<&PackDef>,
) -> Result<Option<crate::types::Mode>, String> {
    let mut has_enforce = false;
    let mut has_monitor = false;
    for def in defs {
        for v in &def.variants {
            if !settings::named(&settings.rules, pack, def, v) {
                continue;
            }
            let allowed = kind_mask(def, v);
            for dir in [Direction::Send, Direction::Output] {
                if !applies(def, v, dir) {
                    continue;
                }
                let resolved = settings::resolve(
                    &settings.rules,
                    settings.default_mode,
                    pack,
                    def,
                    v,
                    dir,
                    allowed,
                );
                for (m, a) in resolved.per_kind {
                    if a == crate::types::Action::Off {
                        continue;
                    }
                    match m {
                        crate::types::Mode::Enforce => has_enforce = true,
                        crate::types::Mode::Monitor => has_monitor = true,
                    }
                }
            }
        }
    }
    if has_enforce && has_monitor {
        return Err(
            "settings: cannot mix monitor and enforce modes in one guardrails hook; mount a separate tap (monitor) and gate (enforce) hook"
                .to_owned(),
        );
    }
    Ok(if has_enforce {
        Some(crate::types::Mode::Enforce)
    } else if has_monitor {
        Some(crate::types::Mode::Monitor)
    } else {
        None
    })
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
    // Allowlist regexes and stopword automatons compiled so far, shared by their exact slice.
    let mut allow_cache: Vec<(&Vec<String>, Regex)> = Vec::new();
    let mut stopword_cache: HashMap<&[String], Arc<AhoCorasick>> = HashMap::new();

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
            // Strict 1:1 rule: monitor is tap (off-path), enforce is gate (inline). Refuse
            // role/mode mismatches instead of silently dropping rules.
            if !resolved.any_active() {
                continue;
            }
            let has_enforce = resolved
                .per_kind
                .iter()
                .any(|(m, a)| *a != crate::types::Action::Off && *m == crate::types::Mode::Enforce);
            let has_monitor = resolved
                .per_kind
                .iter()
                .any(|(m, a)| *a != crate::types::Action::Off && *m == crate::types::Mode::Monitor);
            match role {
                Role::Gate if has_monitor => {
                    return Err(format!(
                        "{}/{}: monitor mode is only valid on a tap hook (monitor == tap, enforce == gate)",
                        def.id, v.id
                    ));
                }
                Role::Tap if has_enforce => {
                    return Err(format!(
                        "{}/{}: enforce mode is only valid on a gate hook (monitor == tap, enforce == gate)",
                        def.id, v.id
                    ));
                }
                _ => {}
            }
            let kinds = SpanKind::ALL
                .iter()
                .filter(|k| resolved.per_kind[k.idx()].1 != crate::types::Action::Off)
                .fold(0u16, |m, k| m | k.bit());
            let idx = variants.len() as u32;
            let regex = match &v.pattern {
                Some(p) => {
                    Some(build_regex(p).map_err(|e| format!("{}/{}: pattern: {e}", def.id, v.id))?)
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
                    let re =
                        build_regex_many(&a.regexes, MatchKind::LeftmostFirst, PATTERN_NFA_LIMIT)
                            .map_err(|e| format!("{}/{}: allowlist: {e}", def.id, v.id))?;
                    allow_cache.push((&a.regexes, re.clone()));
                    Some(re)
                };
                allow.push(CAllow {
                    regex,
                    stopwords: stopwords_cached(&a.stopwords, &mut stopword_cache)
                        .map_err(|e| format!("{}/{}: allowlist {e}", def.id, v.id))?,
                    target: a.regex_target,
                    condition: a.condition,
                });
            }
            let threshold = settings::threshold(&settings.rules, pack, def, v);
            let var_stopwords = stopwords_cached(&v.stopwords, &mut stopword_cache)
                .map_err(|e| format!("{}/{}: {e}", def.id, v.id))?;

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
                        if cm.instance.is_inert()
                            && settings::operator_targets(&settings.rules, def, v)
                        {
                            return Err(format!(
                                "{}: requires `params.{}` when explicitly enabled in `rules`",
                                def.id, def.id
                            ));
                        }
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
                        let explicitly_named = settings::operator_targets(&settings.rules, def, v);
                        if instance.is_inert() && explicitly_named {
                            return Err(format!(
                                "{}: requires `params.{}` when explicitly enabled in `rules`",
                                def.id, def.id
                            ));
                        }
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
            build_regex_many(&unkeyed_pats, MatchKind::All, UNKEYED_NFA_LIMIT)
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
            std::slice::from_ref(&def),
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

    /// Strict 1:1 rule: enforce compiles only for Role::Gate; monitor compiles only for Role::Tap.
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
        let run = |mode: Mode, role: Role| {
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
        };
        assert_eq!(
            run(Mode::Enforce, Role::Gate).expect("gate").variants.len(),
            1
        );
        assert!(run(Mode::Enforce, Role::Tap).is_err());
        assert!(run(Mode::Monitor, Role::Gate).is_err());
        assert_eq!(
            run(Mode::Monitor, Role::Tap).expect("tap").variants.len(),
            1
        );
    }
}
