// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The embedded catalogue: definitions and packs, parsed once per process.

use std::sync::OnceLock;

use crate::def::{self, Definition, PackDef};

include!(concat!(env!("OUT_DIR"), "/registry_gen.rs"));

/// The parsed catalogue.
pub struct Catalogue {
    /// Every definition, sorted by id.
    pub definitions: Vec<Definition>,
    /// Every pack.
    pub packs: Vec<PackDef>,
}

static CATALOGUE: OnceLock<Result<Catalogue, String>> = OnceLock::new();

/// The catalogue (parsed on first use; a bad embedded file is a build defect the tests catch).
pub fn catalogue() -> Result<&'static Catalogue, String> {
    CATALOGUE.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn load() -> Result<Catalogue, String> {
    let mut definitions = Vec::with_capacity(DEFINITIONS.len());
    for (dir, yaml) in DEFINITIONS {
        let mut d = def::parse_definition(dir, yaml)?;
        if d.id != *dir {
            return Err(format!("definition in {dir}/ has id {}", d.id));
        }
        if d.id == "secrets.gitleaks" {
            d.variants.extend(crate::gitleaks::variants());
        }
        if d.variants.is_empty() && d.id == "secrets.gitleaks" {
            // W0g not landed yet: the guardrail exists but runs nothing.
            definitions.push(d);
            continue;
        }
        def::validate(&d)?;
        definitions.push(d);
    }
    definitions.sort_by(|a, b| a.id.cmp(&b.id));
    let mut packs = Vec::with_capacity(PACKS.len());
    for (name, yaml) in PACKS {
        packs.push(def::parse_pack(name, yaml)?);
    }
    Ok(Catalogue { definitions, packs })
}
