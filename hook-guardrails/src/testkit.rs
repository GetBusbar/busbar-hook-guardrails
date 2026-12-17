// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared test kit every guardrail is built against (W0e).
//!
//! Each `definitions/<id>/fixtures.yaml` lists cases; `tests/definitions.rs` runs every one. A case states the
//! text, its span kind and direction, and exactly which variants must match which substrings. An empty
//! `expect` is a negative case (no finding allowed).
//!
//! ```yaml
//! cases:
//!   - name: visa with spaces
//!     text: "card 4111 1111 1111 1111 exp 12/29"
//!     expect:
//!       - { variant: pan, match: "4111 1111 1111 1111" }
//!   - name: order number is not a card
//!     text: "order 1234 5678 9012 3456"
//!     expect: []
//! ```

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::compile::{compile, Compiled};
use crate::modules::Sha256Fn;
use crate::registry;
use crate::scan::{scan_stream, ModuleErrorKind, Scratch, StreamJob};
use crate::settings::{RuleSettings, Scope, Settings};
use crate::types::{Action, Direction, Mode, Role, SpanKind};
use crate::view::{Enc, Stream};

/// A fixtures file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixtures {
    /// The cases.
    pub cases: Vec<Case>,
}

/// One case.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Name.
    pub name: String,
    /// The text.
    pub text: String,
    /// Span kind (default `user`).
    #[serde(default)]
    pub kind: Option<SpanKind>,
    /// Direction (default: the guardrail's first).
    #[serde(default)]
    pub direction: Option<Direction>,
    /// Module params for this guardrail.
    #[serde(default)]
    pub params: Option<serde_json::Value>,
    /// Whether this case intentionally exercises module budget exhaustion.
    #[serde(default)]
    pub expect_budget_exhausted: bool,
    /// Expected findings.
    pub expect: Vec<Expect>,
}

/// An expected finding.
#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Clone)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// Variant id.
    pub variant: String,
    /// The matched text (the secret group when the variant has one).
    #[serde(rename = "match")]
    pub matched: String,
}

/// One guardrail compiled for a tap in `dir`, every variant enabled at `log`.
fn compile_definition(
    id: &str,
    dir: Direction,
    params: Option<serde_json::Value>,
) -> Result<Compiled, String> {
    let cat = registry::catalogue()?;
    let mut rules = BTreeMap::new();
    rules.insert(
        id.to_owned(),
        RuleSettings {
            mode: Some(Mode::Monitor),
            action: Some(Action::Log),
            ..RuleSettings::default()
        },
    );
    let mut settings = Settings {
        rules,
        ..Settings::default()
    };
    if let Some(p) = params {
        settings.params.insert(id.to_owned(), p);
    }
    let scope = Scope::resolve(&settings.scope, None);
    compile(&cat.definitions, &settings, None, &scope, Role::Tap, dir)
}

/// The findings of a compiled guardrail on `text`, as (variant, matched text).
fn scan_compiled(
    c: &Compiled,
    text: &str,
    kind: SpanKind,
    dir: Direction,
    sha256: Option<Sha256Fn<'_>>,
    expect_budget_exhausted: bool,
) -> Result<Vec<Expect>, String> {
    let mut st = Stream::new(kind, true, false);
    st.push(0, text.len(), Enc::Raw, text.as_bytes(), None);
    st.normalise();
    let mut scratch = Scratch::default();
    let mut found = Vec::new();
    let mut errors = Vec::new();
    let job = StreamJob {
        st: &st,
        si: 0,
        direction: dir,
        path: "/",
        deadline: None,
        continued: false,
        sha256,
    };
    scan_stream(c, job, &mut scratch, &mut found, &mut errors);
    if let Some(e) = errors.iter().find(|e| e.kind == ModuleErrorKind::Panic) {
        return Err(format!("module panicked in {}", e.gid));
    }
    let saw_budget_exhausted = errors
        .iter()
        .any(|e| e.kind == ModuleErrorKind::BudgetExhausted);
    if expect_budget_exhausted {
        if !saw_budget_exhausted {
            return Err("expected module budget exhaustion, got complete scan".into());
        }
    } else if let Some(e) = errors
        .iter()
        .find(|e| e.kind == ModuleErrorKind::BudgetExhausted)
    {
        return Err(format!("module budget exhausted in {}", e.gid));
    }
    let mut out: Vec<Expect> = found
        .iter()
        .map(|f| {
            let (a, b) = if f.decoded {
                (f.start, f.end)
            } else {
                st.to_decoded(f.start, f.end)
            };
            Expect {
                variant: c.variants[f.var as usize].vid.to_string(),
                matched: String::from_utf8_lossy(&st.text[a..b]).into_owned(),
            }
        })
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// Run one guardrail's fixtures with an optional SHA-256 test double. Returns one message per failing case.
pub fn run_fixtures(
    id: &str,
    yaml: &str,
    sha256: Option<Sha256Fn<'_>>,
) -> Result<Vec<String>, String> {
    let fx: Fixtures = serde_saphyr::from_str(yaml).map_err(|e| format!("{id} fixtures: {e}"))?;
    let cat = registry::catalogue()?;
    let def = cat
        .definitions
        .iter()
        .find(|d| d.id == id)
        .ok_or_else(|| format!("{id}: no such definition"))?;
    let Some(&first_dir) = def.applies_to.directions.first() else {
        return Err(format!("{id}: no directions"));
    };
    let mut failures = Vec::new();
    // Compiled once per (direction, params), and reused by every case that shares them.
    let mut compiled: Vec<(Direction, Option<serde_json::Value>, Compiled)> = Vec::new();
    for case in fx.cases {
        let dir = case.direction.unwrap_or(first_dir);
        let kind = case.kind.unwrap_or(SpanKind::User);
        let text = unsplit(&case.text);
        let at = match compiled
            .iter()
            .position(|(d, p, _)| *d == dir && *p == case.params)
        {
            Some(at) => at,
            None => {
                let c = compile_definition(id, dir, case.params.clone())?;
                compiled.push((dir, case.params.clone(), c));
                compiled.len() - 1
            }
        };
        let got = scan_compiled(
            &compiled[at].2,
            &text,
            kind,
            dir,
            sha256,
            case.expect_budget_exhausted,
        )?;
        let mut want: Vec<Expect> = case
            .expect
            .iter()
            .map(|e| Expect {
                variant: e.variant.clone(),
                matched: unsplit(&e.matched),
            })
            .collect();
        want.sort();
        want.dedup();
        if got != want {
            failures.push(format!(
                "{id} / {}: expected {:?}, got {:?}",
                case.name, want, got
            ));
        }
    }
    Ok(failures)
}

/// Every guardrail compiled once at its defaults, for corpus tests (W0f): scans text and reports the
/// findings whose default action would change traffic (mask, strip or block).
pub struct CorpusScanner {
    compiled: crate::compile::Compiled,
    dir: Direction,
}

impl CorpusScanner {
    /// All guardrails at their default actions, for one direction, compiled as the gate that carries them.
    pub fn new(dir: Direction) -> Result<CorpusScanner, String> {
        let cat = registry::catalogue()?;
        let rules = cat
            .definitions
            .iter()
            .filter(|d| {
                !matches!(
                    d.id.as_str(),
                    "leak.canary"
                        | "content.custom-regex"
                        | "content.size"
                        | "content.tool-args-schema"
                )
            })
            .map(|d| (d.id.clone(), RuleSettings::default()))
            .collect();
        let settings = Settings {
            rules,
            default_mode: Some(Mode::Enforce),
            ..Settings::default()
        };
        let scope = Scope::resolve(&settings.scope, None);
        let compiled = compile(&cat.definitions, &settings, None, &scope, Role::Gate, dir)?;
        Ok(CorpusScanner { compiled, dir })
    }

    /// The (guardrail, variant, matched text) of every traffic-changing finding in `text` read as `kind`.
    /// Panics when a module panics on the text, so a broken module can never pass as "no findings".
    pub fn findings(&self, text: &str, kind: SpanKind) -> Vec<(String, String, String)> {
        let mut st = Stream::new(kind, true, false);
        st.push(0, text.len(), Enc::Raw, text.as_bytes(), None);
        st.normalise();
        let mut scratch = Scratch::default();
        let mut found = Vec::new();
        let mut errors = Vec::new();
        let job = StreamJob {
            st: &st,
            si: 0,
            direction: self.dir,
            path: "/",
            deadline: None,
            continued: false,
            sha256: None,
        };
        scan_stream(&self.compiled, job, &mut scratch, &mut found, &mut errors);
        // Any module failure or budget exhaustion must fail the corpus run, not pass it.
        if let Some(e) = errors.first() {
            match e.kind {
                ModuleErrorKind::Panic => panic!("module panicked in {}", e.gid),
                ModuleErrorKind::BudgetExhausted => {
                    panic!("module budget exhausted in {}", e.gid)
                }
            }
        }
        found
            .iter()
            .filter(|f| {
                let v = &self.compiled.variants[f.var as usize];
                let (mode, action) = v.resolved.per_kind[kind.idx()];
                mode == Mode::Enforce && action.enforcing()
            })
            .map(|f| {
                let v = &self.compiled.variants[f.var as usize];
                let (a, b) = if f.decoded {
                    (f.start, f.end)
                } else {
                    st.to_decoded(f.start, f.end)
                };
                (
                    v.gid.to_string(),
                    v.vid.to_string(),
                    String::from_utf8_lossy(&st.text[a..b]).into_owned(),
                )
            })
            .collect()
    }
}

/// The marker fixtures put inside fake secrets (`AKIA{-}…`) so no repository secret scanner sees a whole
/// token in the source. It is removed before a case is scanned and before matches are compared.
pub const SPLIT: &str = "{-}";

/// A fixture string with the split marker removed.
pub fn unsplit(s: &str) -> String {
    s.replace(SPLIT, "")
}
