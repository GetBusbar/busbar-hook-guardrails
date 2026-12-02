// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Instance settings and the one resolution chain for `mode` and `action` (GUARDRAILS §3).
//!
//! Layers, most specific first: operator keys, then the pack's keys, then the definition default. Inside each
//! layer: variant (`id/variant`) > glob (`id/prefix*`) > family (`@family`) > guardrail (`id`) > prefix
//! (`category.*`). The first layer that sets a field wins. Inside one layer, `action_by_kind[kind]` beats
//! `action`. A `protected` variant can only be strengthened (or set `off`) by keys broader than its exact key.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::def::{Definition, PackDef, VariantDef};
use crate::types::{Action, Direction, Mode, SpanKind};

/// One rule key's settings.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSettings {
    /// Monitor or enforce.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// The action.
    #[serde(default)]
    pub action: Option<Action>,
    /// Per-kind actions.
    #[serde(default)]
    pub action_by_kind: BTreeMap<SpanKind, Action>,
    /// Overrides the definition threshold.
    #[serde(default)]
    pub threshold: Option<f32>,
}

/// What a gate does with findings in signed spans.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignedFinding {
    /// Count only (default).
    #[default]
    Log,
    /// Refuse.
    Block,
}

/// What a gate does with a split value it can't mask whole.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SplitFinding {
    /// Mask what it can and count `split_unmasked` (default).
    #[default]
    Count,
    /// Refuse.
    Block,
}

/// What happens to parts no detector can read (images, PDFs, audio).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Opaque {
    /// Pass and count as `binary` (default, owner decision 1).
    #[default]
    Pass,
    /// A gate refuses.
    Reject,
}

/// Whether a block on history spans blocks or masks.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockScope {
    /// Block only new spans; history findings are masked (default).
    #[default]
    New,
    /// Block any span.
    All,
}

/// Scope-level settings. Each resolves operator > pack > default.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSettings {
    /// Opaque parts.
    #[serde(default)]
    pub opaque: Option<Opaque>,
    /// Signed spans.
    #[serde(default)]
    pub signed_finding: Option<SignedFinding>,
    /// Split values.
    #[serde(default)]
    pub split_finding: Option<SplitFinding>,
    /// Block scope.
    #[serde(default)]
    pub block_scope: Option<BlockScope>,
    /// Regions for national-format phone numbers.
    #[serde(default)]
    pub default_region: Option<Vec<String>>,
    /// Refuse requests that ask for logprobs (set by Console when a windowed output gate enforces).
    #[serde(default)]
    pub refuse_logprobs: Option<bool>,
}

/// The instance settings document Console writes. (`flatten` rules out `deny_unknown_fields`; the JSON Schema
/// in `settings.schema.json` refuses unknown keys at Console and at `check`.)
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Settings {
    /// The default mode for guardrails no key names.
    #[serde(default)]
    pub default_mode: Option<Mode>,
    /// The pack, if any.
    #[serde(default)]
    pub pack: Option<String>,
    /// Guardrails enabled. Empty means: every guardrail the pack or a key names.
    #[serde(default)]
    pub rules: BTreeMap<String, RuleSettings>,
    /// Scope settings.
    #[serde(flatten)]
    pub scope: ScopeSettings,
    /// Per-guardrail module parameters (lists, schemas, canaries…), keyed by guardrail id.
    #[serde(default)]
    pub params: BTreeMap<String, serde_json::Value>,
}

/// Resolved scope settings.
#[derive(Clone, Debug)]
pub struct Scope {
    /// Opaque parts.
    pub opaque: Opaque,
    /// Signed spans.
    pub signed_finding: SignedFinding,
    /// Split values.
    pub split_finding: SplitFinding,
    /// Block scope.
    pub block_scope: BlockScope,
    /// Phone regions.
    pub default_region: Vec<String>,
    /// Logprobs refusal.
    pub refuse_logprobs: bool,
}

impl Scope {
    /// Operator > pack > default.
    pub fn resolve(op: &ScopeSettings, pack: Option<&ScopeSettings>) -> Scope {
        let p = pack.cloned().unwrap_or_default();
        Scope {
            opaque: op.opaque.or(p.opaque).unwrap_or_default(),
            signed_finding: op.signed_finding.or(p.signed_finding).unwrap_or_default(),
            split_finding: op.split_finding.or(p.split_finding).unwrap_or_default(),
            block_scope: op.block_scope.or(p.block_scope).unwrap_or_default(),
            default_region: op
                .default_region
                .clone()
                .or(p.default_region)
                .unwrap_or_default(),
            refuse_logprobs: op.refuse_logprobs.or(p.refuse_logprobs).unwrap_or(false),
        }
    }
}

/// How specific a key is, for one variant. Lower is more specific.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Specificity {
    Variant = 0,
    Glob = 1,
    Family = 2,
    Guardrail = 3,
    Prefix = 4,
}

fn key_matches(key: &str, def: &Definition, v: &VariantDef) -> Option<(Specificity, usize)> {
    if let Some(fam) = key.strip_prefix('@') {
        return v
            .families
            .iter()
            .any(|f| f == fam)
            .then_some((Specificity::Family, 0));
    }
    if let Some((gid, vpart)) = key.split_once('/') {
        if gid != def.id {
            return None;
        }
        if let Some(prefix) = vpart.strip_suffix('*') {
            return v
                .id
                .starts_with(prefix)
                .then_some((Specificity::Glob, prefix.len()));
        }
        return (vpart == v.id).then_some((Specificity::Variant, 0));
    }
    if let Some(prefix) = key.strip_suffix(".*") {
        let p = format!("{prefix}.");
        return def
            .id
            .starts_with(&p)
            .then_some((Specificity::Prefix, prefix.len()));
    }
    (key == def.id).then_some((Specificity::Guardrail, 0))
}

/// The keys of one layer that apply to a variant, most specific first.
fn layer_keys<'a>(
    rules: &'a BTreeMap<String, RuleSettings>,
    def: &Definition,
    v: &VariantDef,
) -> Vec<(Specificity, &'a RuleSettings)> {
    let mut hits: Vec<(Specificity, std::cmp::Reverse<usize>, &RuleSettings)> = rules
        .iter()
        .filter_map(|(k, r)| key_matches(k, def, v).map(|(s, len)| (s, std::cmp::Reverse(len), r)))
        .collect();
    // Longer globs and prefixes are more specific inside their class.
    hits.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    hits.into_iter().map(|(s, _, r)| (s, r)).collect()
}

/// Whether any key in either layer names this variant (directly or broadly).
pub fn named(
    op: &BTreeMap<String, RuleSettings>,
    pack: Option<&PackDef>,
    def: &Definition,
    v: &VariantDef,
) -> bool {
    op.keys().any(|k| key_matches(k, def, v).is_some())
        || pack.is_some_and(|p| p.rules.keys().any(|k| key_matches(k, def, v).is_some()))
}

/// The resolved behaviour of one variant for one direction: a mode and an action per span kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// Per kind: (mode, action). `Action::Off` means not run for that kind.
    pub per_kind: [(Mode, Action); 11],
}

impl Resolved {
    /// Any kind active at all.
    pub fn any_active(&self) -> bool {
        self.per_kind.iter().any(|(_, a)| *a != Action::Off)
    }

    /// Any kind enforcing a traffic-changing action.
    pub fn any_enforcing(&self) -> bool {
        self.per_kind
            .iter()
            .any(|(m, a)| *m == Mode::Enforce && a.enforcing())
    }
}

/// Resolve one variant for one direction.
#[allow(clippy::too_many_arguments)]
pub fn resolve(
    op: &BTreeMap<String, RuleSettings>,
    op_default_mode: Option<Mode>,
    pack: Option<&PackDef>,
    def: &Definition,
    v: &VariantDef,
    dir: Direction,
    kinds_allowed: u16,
) -> Resolved {
    let op_keys = layer_keys(op, def, v);
    let pack_keys = pack
        .map(|p| layer_keys(&p.rules, def, v))
        .unwrap_or_default();

    let def_action = match (v.default_action_by_direction, dir) {
        (Some(b), Direction::Send) => b.send,
        (Some(b), Direction::Output) => b.output,
        (None, _) => v.default_action,
    };
    let default_mode = op_default_mode
        .or(pack.map(|p| p.default_mode))
        .unwrap_or(Mode::Monitor);

    let mode = op_keys
        .iter()
        .chain(pack_keys.iter())
        .find_map(|(_, r)| r.mode)
        .unwrap_or(default_mode);

    let mut per_kind = [(mode, Action::Off); 11];
    for k in SpanKind::ALL {
        if kinds_allowed & k.bit() == 0 {
            continue;
        }
        let mut chosen: Option<(Specificity, Action)> = None;
        for (spec, r) in op_keys.iter().chain(pack_keys.iter()) {
            let a = r.action_by_kind.get(&k).copied().or(r.action);
            if let Some(a) = a {
                chosen = Some((*spec, a));
                break;
            }
        }
        let action = match chosen {
            None => def_action,
            Some((spec, a)) if v.protected && spec != Specificity::Variant => {
                // Broader keys may only strengthen a protected variant, or turn it off.
                if a == Action::Off || a >= def_action {
                    a
                } else {
                    def_action
                }
            }
            Some((_, a)) => a,
        };
        per_kind[k.idx()] = (mode, action);
    }
    Resolved { per_kind }
}
