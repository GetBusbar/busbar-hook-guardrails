// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Instance settings and the one resolution chain for `mode` and `action` (GUARDRAILS §3).
//!
//! Layers, most specific first: operator keys, then the pack's keys, then the definition default. Inside each
//! layer: variant (`id/variant`) > glob (`id/prefix*`) > family in one guardrail (`id/@family`) > family
//! (`@family`) > guardrail (`id`) > prefix (`category.*`). The first layer that sets a field wins, and inside a
//! layer the most specific key that sets a field wins. On the same key, `action_by_kind[kind]` beats `action`.
//! A `protected` variant can only be strengthened (or set `off`) by keys broader than its exact key: a broader
//! key's threshold above the definition's is skipped.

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
    /// Overrides the definition threshold (kept as `f64` for exact range validation before `f32` conversion).
    #[serde(default)]
    pub threshold: Option<f64>,
}

/// What a gate does with findings in signed spans.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignedFinding {
    /// No special signed-span rejection; a `block` action still blocks (default).
    #[default]
    Log,
    /// Refuse.
    Block,
}

/// How a gate reports an enforcing match that straddles already-released bytes.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SplitFinding {
    /// Count `split_unmasked` and still block the match (default).
    #[default]
    Count,
    /// Count `split_unmasked` and reject with a split-specific reason.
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

/// Whether to block or log enforcing findings in request history.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockScope {
    /// Block only new spans and log history findings (default).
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

/// The instance settings document Console writes. (`flatten` rules out `deny_unknown_fields`, so
/// `Settings::parse` refuses unknown top-level keys itself.)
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

/// Every top-level key the settings document may carry.
const KEYS: [&str; 10] = [
    "default_mode",
    "pack",
    "rules",
    "params",
    "opaque",
    "signed_finding",
    "split_finding",
    "block_scope",
    "default_region",
    "refuse_logprobs",
];

/// GUARDRAILS §6 keys accepted only with their one implemented value (`count: new` is what the engine does).
const FIXED: [(&str, &str); 1] = [("count", "new")];

/// GUARDRAILS §6 keys that are documented but not implemented: refused with a clear message. (`mask_style` is
/// per definition today; an instance-wide style is not implemented.)
const NOT_YET: [&str; 5] = [
    "mask_style",
    "allowlist_ref",
    "lists_ref",
    "schemas_ref",
    "custom",
];

impl Settings {
    /// Parse the settings document, refusing unknown top-level keys (a misspelt key must fail at open, not
    /// silently leave a guardrail off).
    pub(crate) fn parse(json: &[u8]) -> Result<Settings, String> {
        let mut doc: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| format!("settings: {e}"))?;
        if let Some(o) = doc.as_object_mut() {
            // GUARDRAILS §6 keys whose only implemented value is the default: that value is accepted (and is what
            // the engine does), any other value fails at open rather than being silently ignored.
            for (key, only) in FIXED {
                if let Some(v) = o.remove(key) {
                    if v.as_str() != Some(only) {
                        return Err(format!(
                            "settings: `{key}` supports only \"{only}\" (other values are not implemented)"
                        ));
                    }
                }
            }
            if let Some(k) = o.keys().find(|k| NOT_YET.contains(&k.as_str())) {
                return Err(format!("settings: `{k}` is not supported yet"));
            }
            if let Some(k) = o.keys().find(|k| !KEYS.contains(&k.as_str())) {
                return Err(format!("settings: unknown key `{k}`"));
            }
            // The published schema has no nullable setting: an explicit `null` fails here as it would there.
            if let Some((k, _)) = o.iter().find(|(_, v)| v.is_null()) {
                return Err(format!("settings: `{k}` must not be null"));
            }
            for (rk, rv) in o
                .get("rules")
                .and_then(|r| r.as_object())
                .into_iter()
                .flatten()
            {
                let null_field = rv
                    .as_object()
                    .and_then(|r| r.iter().find(|(_, v)| v.is_null()));
                if let Some((f, _)) = null_field {
                    return Err(format!("settings: rule `{rk}` `{f}` must not be null"));
                }
            }
        }
        serde_json::from_value(doc).map_err(|e| format!("settings: {e}"))
    }

    /// Check the operator's keys against the catalogue: every rule key names at least one variant (directly,
    /// by glob, family, guardrail or prefix), every threshold is in `0..=1`, and every `params` key names a
    /// guardrail that takes params (has a module).
    pub(crate) fn check(&self, defs: &[Definition]) -> Result<(), String> {
        for (k, r) in &self.rules {
            let names_one = defs
                .iter()
                .any(|d| d.variants.iter().any(|v| key_matches(k, d, v).is_some()));
            if !names_one {
                return Err(format!(
                    "settings: rule key `{k}` names no guardrail, variant or family"
                ));
            }
            if let Some(t) = r.threshold {
                if !(0.0..=1.0).contains(&t) {
                    return Err(format!("settings: `{k}` threshold must be in 0..=1"));
                }
            }
        }
        if let Some(k) = self
            .params
            .keys()
            .find(|k| !defs.iter().any(|d| d.id == **k))
        {
            return Err(format!("settings: params key `{k}` names no guardrail"));
        }
        // Only a guardrail with a module reads params; on any other they would be silently ignored.
        if let Some(k) = self.params.keys().find(|k| {
            defs.iter()
                .filter(|d| d.id == **k)
                .all(|d| d.variants.iter().all(|v| v.module.is_none()))
        }) {
            return Err(format!("settings: guardrail `{k}` takes no params"));
        }
        if let Some(regions) = &self.scope.default_region {
            if regions.iter().any(String::is_empty) {
                return Err("settings: `default_region` entries must not be empty".to_owned());
            }
        }
        Ok(())
    }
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
        // `secrets.gitleaks/@cloud`: a family inside one guardrail (GUARDRAILS §3, Gitleaks addressing).
        // It outranks the same family named across guardrails.
        if let Some(fam) = vpart.strip_prefix('@') {
            return v
                .families
                .iter()
                .any(|f| f == fam)
                .then_some((Specificity::Family, 1));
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
    // Longer globs and prefixes, and guardrail-scoped families, are more specific inside their class.
    hits.sort_by_key(|h| (h.0, h.1));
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

/// Whether an explicit operator rule key (`gid`, `gid/variant`, or `gid/prefix*`, excluding broad `category.*`,
/// `@family`, `*`, and rules explicitly turned `off`) targets this variant.
pub fn operator_targets(
    op: &BTreeMap<String, RuleSettings>,
    def: &Definition,
    v: &VariantDef,
) -> bool {
    layer_keys(op, def, v).first().is_some_and(|(spec, r)| {
        matches!(
            spec,
            Specificity::Variant | Specificity::Glob | Specificity::Guardrail
        ) && (r.action != Some(Action::Off) || r.action_by_kind.values().any(|&a| a != Action::Off))
    })
}

/// The variant's confidence threshold: the first key in the chain (operator, then pack; most specific first)
/// that sets one, else the definition's. A `protected` variant's threshold is only raised by its exact key.
pub fn threshold(
    op: &BTreeMap<String, RuleSettings>,
    pack: Option<&PackDef>,
    def: &Definition,
    v: &VariantDef,
) -> f32 {
    let op_keys = layer_keys(op, def, v);
    let pack_keys = pack
        .map(|p| layer_keys(&p.rules, def, v))
        .unwrap_or_default();
    op_keys
        .iter()
        .chain(pack_keys.iter())
        .find_map(|(spec, r)| {
            r.threshold
                .map(|t| t as f32)
                .filter(|t| !v.protected || *spec == Specificity::Variant || *t <= def.threshold)
        })
        .unwrap_or(def.threshold)
}

/// The resolved behaviour of one variant for one direction: a mode and an action per span kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// Per kind: (mode, action). `Action::Off` means not run for that kind.
    pub per_kind: [(Mode, Action); SpanKind::ALL.len()],
}

impl Resolved {
    /// Any kind active at all.
    pub fn any_active(&self) -> bool {
        self.per_kind.iter().any(|(_, a)| *a != Action::Off)
    }

    /// Any kind enforcing a traffic-changing action.
    #[cfg(test)]
    fn any_enforcing(&self) -> bool {
        self.per_kind
            .iter()
            .any(|(m, a)| *m == Mode::Enforce && a.enforcing())
    }
}

/// Resolve one variant for one direction.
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

    // A protected variant's mode can only be weakened (to monitor) by its exact key; broader keys may only
    // strengthen it (GUARDRAILS §3).
    let mode = op_keys
        .iter()
        .chain(pack_keys.iter())
        .find_map(|(spec, r)| {
            r.mode
                .filter(|m| !v.protected || *spec == Specificity::Variant || *m == Mode::Enforce)
        })
        .unwrap_or(default_mode);

    let mut per_kind = [(mode, Action::Off); SpanKind::ALL.len()];
    for k in SpanKind::ALL {
        if kinds_allowed & k.bit() == 0 {
            // A kind the definition does not list stays off unless the operator opts it in with an explicit
            // `action_by_kind` entry (GUARDRAILS §4.1: tool calls and arguments are opt-in per guardrail).
            // Once opted in, resolve the winning operator action in normal specificity order across both
            // `action_by_kind` and plain `action` so a more-specific rule (for example `pii.email: { action: off }`)
            // still overrides a broader opt-in (`pii.*: { action_by_kind: { tool_args: log } }`).
            let opted_in = op_keys
                .iter()
                .any(|(_, r)| r.action_by_kind.get(&k).is_some_and(|&a| a != Action::Off));
            if opted_in {
                if let Some(a) = op_keys
                    .iter()
                    .find_map(|(_, r)| r.action_by_kind.get(&k).copied().or(r.action))
                {
                    per_kind[k.idx()] = (mode, a);
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;

    fn rules(json: &str) -> BTreeMap<String, RuleSettings> {
        serde_json::from_str(json).expect("rules")
    }

    #[test]
    fn broad_monitor_key_cannot_weaken_the_protected_header() {
        let cat = registry::catalogue().expect("catalogue");
        let def = cat
            .definitions
            .iter()
            .find(|d| d.id == "secrets.private-key")
            .expect("secrets.private-key");
        let v = def
            .variants
            .iter()
            .find(|v| v.id == "header")
            .expect("header");
        assert!(v.protected);
        let pack = cat
            .packs
            .iter()
            .find(|p| p.id == "coding-agents")
            .expect("coding-agents");
        for key in [
            r#"{"secrets.*": {"mode": "monitor"}}"#,
            r#"{"secrets.private-key": {"mode": "monitor"}}"#,
        ] {
            let r = resolve(
                &rules(key),
                None,
                Some(pack),
                def,
                v,
                Direction::Output,
                u16::MAX,
            );
            assert!(r.any_enforcing(), "{key} weakened the header");
        }
        // The exact key may weaken it.
        let r = resolve(
            &rules(r#"{"secrets.private-key/header": {"mode": "monitor"}}"#),
            None,
            Some(pack),
            def,
            v,
            Direction::Output,
            u16::MAX,
        );
        assert!(!r.any_enforcing());

        // Action half of `protected` resolution on Output (def_action = block):
        // Broad `action: log` falls back to the definition default (`block`).
        for key in [
            r#"{"secrets.*": {"action": "log"}}"#,
            r#"{"secrets.private-key": {"action": "log"}}"#,
        ] {
            let r = resolve(
                &rules(key),
                None,
                Some(pack),
                def,
                v,
                Direction::Output,
                u16::MAX,
            );
            assert_eq!(
                r.per_kind[SpanKind::Assistant.idx()],
                (Mode::Enforce, Action::Block),
                "{key} weakened protected header action"
            );
        }

        // Broad `action: off` still disables the protected variant.
        let r_off = resolve(
            &rules(r#"{"secrets.*": {"action": "off"}}"#),
            None,
            Some(pack),
            def,
            v,
            Direction::Output,
            u16::MAX,
        );
        assert_eq!(
            r_off.per_kind[SpanKind::Assistant.idx()],
            (Mode::Enforce, Action::Off)
        );
        assert!(!r_off.any_enforcing());

        // Exact key `action: log` weakens the protected variant.
        let r_exact = resolve(
            &rules(r#"{"secrets.private-key/header": {"action": "log"}}"#),
            None,
            Some(pack),
            def,
            v,
            Direction::Output,
            u16::MAX,
        );
        assert_eq!(
            r_exact.per_kind[SpanKind::Assistant.idx()],
            (Mode::Enforce, Action::Log)
        );
        assert!(!r_exact.any_enforcing());
    }

    #[test]
    fn guardrail_scoped_family_key_names_the_family() {
        let cat = registry::catalogue().expect("catalogue");
        let def = cat
            .definitions
            .iter()
            .find(|d| d.id == "secrets.gitleaks")
            .expect("secrets.gitleaks");
        let v = def
            .variants
            .iter()
            .find(|v| v.id == "aws-access-token")
            .expect("aws-access-token");
        assert!(named(
            &rules(r#"{"secrets.gitleaks/@cloud": {}}"#),
            None,
            def,
            v
        ));
        assert!(!named(
            &rules(r#"{"secrets.gitleaks/@scm": {}}"#),
            None,
            def,
            v
        ));
        assert!(!named(
            &rules(r#"{"secrets.other/@cloud": {}}"#),
            None,
            def,
            v
        ));
    }

    #[test]
    fn threshold_follows_the_resolution_chain() {
        let cat = registry::catalogue().expect("catalogue");
        let def = cat
            .definitions
            .iter()
            .find(|d| d.id == "pii.ca-sin")
            .expect("pii.ca-sin");
        let v = &def.variants[0];
        assert!(
            (threshold(&rules(r#"{"pii.*": {"threshold": 0.4}}"#), None, def, v) - 0.4).abs()
                < 1e-6
        );
        assert!(
            (threshold(
                &rules(r#"{"pii.*": {"threshold": 0.4}, "pii.ca-sin/sin": {"threshold": 0.6}}"#),
                None,
                def,
                v
            ) - 0.6)
                .abs()
                < 1e-6
        );
        assert!((threshold(&rules("{}"), None, def, v) - def.threshold).abs() < 1e-6);
    }

    #[test]
    fn unknown_keys_and_names_fail() {
        let cat = registry::catalogue().expect("catalogue");
        assert!(Settings::parse(br#"{"rulez": {}}"#).is_err());
        assert!(Settings::parse(br#"{"split_findng": "block"}"#).is_err());
        let ok = Settings::parse(br#"{"split_finding": "block", "rules": {"@cloud": {}}}"#)
            .expect("parse");
        assert!(ok.check(&cat.definitions).is_ok());
        for bad in [
            r#"{"rules": {"pii.payment_card": {"mode": "enforce"}}}"#,
            r#"{"rules": {"@nope": {}}}"#,
            r#"{"rules": {"pii.payment-card": {"threshold": 1.5}}}"#,
            r#"{"rules": {"pii.payment-card": {"threshold": 1.00000001}}}"#,
            r#"{"params": {"no.such-guardrail": {}}}"#,
            r#"{"params": {"pii.email": {"allow": ["example.com"]}}}"#,
        ] {
            let s = Settings::parse(bad.as_bytes()).expect("parse");
            assert!(s.check(&cat.definitions).is_err(), "{bad}");
        }
    }

    #[test]
    fn more_specific_plain_action_overrides_broader_opt_in_action_by_kind() {
        let cat = registry::catalogue().expect("catalogue");
        let def = cat
            .definitions
            .iter()
            .find(|d| d.id == "pii.email")
            .expect("pii.email");
        let v = &def.variants[0];
        let allowed = def
            .applies_to
            .kinds
            .iter()
            .fold(0u16, |acc, k| acc | k.bit());
        assert_eq!(allowed & SpanKind::ToolArgs.bit(), 0);

        let r = resolve(
            &rules(
                r#"{
                    "pii.*": {"action_by_kind": {"tool_args": "log"}},
                    "pii.email": {"action": "off"}
                }"#,
            ),
            None,
            None,
            def,
            v,
            Direction::Send,
            allowed,
        );
        assert_eq!(r.per_kind[SpanKind::ToolArgs.idx()].1, Action::Off);

        // Without any opt-in, a plain action does not enable a non-default kind.
        let r2 = resolve(
            &rules(
                r#"{
                    "pii.*": {"action_by_kind": {"tool_args": "off"}},
                    "pii.email": {"action": "block"}
                }"#,
            ),
            None,
            None,
            def,
            v,
            Direction::Send,
            allowed,
        );
        assert_eq!(r2.per_kind[SpanKind::ToolArgs.idx()].1, Action::Off);
    }

    /// A variant of the shipped catalogue and its definition.
    fn variant(gid: &str, vid: &str) -> (&'static Definition, &'static VariantDef) {
        let cat = registry::catalogue().expect("catalogue");
        let def = cat.definitions.iter().find(|d| d.id == gid).expect(gid);
        let v = def.variants.iter().find(|v| v.id == vid).expect(vid);
        (def, v)
    }

    #[test]
    fn guardrail_scoped_family_key_outranks_the_global_family_key() {
        let (def, v) = variant("secrets.gitleaks", "aws-access-token");
        let user = |json: &str| {
            resolve(&rules(json), None, None, def, v, Direction::Send, u16::MAX).per_kind
                [SpanKind::User.idx()]
        };
        assert_eq!(
            user(
                r#"{"@cloud": {"action": "log"}, "secrets.gitleaks/@cloud": {"action": "block"}}"#
            )
            .1,
            Action::Block
        );
        assert_eq!(
            user(
                r#"{"@cloud": {"mode": "monitor"}, "secrets.gitleaks/@cloud": {"mode": "enforce"}}"#
            )
            .0,
            Mode::Enforce
        );
        // A field only the global key sets still applies.
        assert_eq!(
            user(
                r#"{"@cloud": {"action": "log"}, "secrets.gitleaks/@cloud": {"mode": "enforce"}}"#
            ),
            (Mode::Enforce, Action::Log)
        );
        let t = threshold(
            &rules(
                r#"{"@cloud": {"threshold": 0.1}, "secrets.gitleaks/@cloud": {"threshold": 0.9}}"#,
            ),
            None,
            def,
            v,
        );
        assert!((t - 0.9).abs() < 1e-6, "{t}");
    }

    #[test]
    fn broad_threshold_cannot_weaken_the_protected_header() {
        let (def, v) = variant("secrets.private-key", "header");
        assert!(v.protected);
        for (json, want) in [
            (r#"{"secrets.*": {"threshold": 1.0}}"#, def.threshold),
            (
                r#"{"secrets.private-key": {"threshold": 1.0}}"#,
                def.threshold,
            ),
            // A lower threshold only strengthens detection.
            (r#"{"secrets.*": {"threshold": 0.5}}"#, 0.5),
            // The exact key may weaken it.
            (r#"{"secrets.private-key/header": {"threshold": 1.0}}"#, 1.0),
            // A refused threshold does not hide a broader key that strengthens.
            (
                r#"{"secrets.private-key": {"threshold": 1.0}, "secrets.*": {"threshold": 0.5}}"#,
                0.5,
            ),
        ] {
            let t = threshold(&rules(json), None, def, v);
            assert!((t - want).abs() < 1e-6, "{json}: {t}, want {want}");
        }
    }
}
