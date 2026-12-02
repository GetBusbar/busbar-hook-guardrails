// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generates the registries, so adding a guardrail, a pack, a validator family or a module is adding a file:
//! no shared list to edit, no merge conflicts between the agents building them.
//!
//! * `definitions/<id>/def.yaml` → `DEFINITIONS`
//! * `packs/<id>.yaml` → `PACKS`
//! * `src/validators/<family>.rs` (each exporting `VALIDATORS`) → `validators_gen.rs`
//! * `src/modules/<name>.rs` (each exporting `NAME` and `open`) → `modules_gen.rs`
//! * `third_party/gitleaks/gitleaks.toml` → `gitleaks_gen.rs` (W0g fills the conversion; until then empty)

use std::fs;
use std::path::{Path, PathBuf};

fn sorted_entries(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(_) => Vec::new(),
    };
    v.sort();
    v
}

fn lit(p: &Path) -> String {
    format!("{:?}", p.to_string_lossy())
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("out dir"));

    // Definitions.
    let defs_dir = root.join("definitions");
    println!("cargo:rerun-if-changed={}", defs_dir.display());
    let mut s = String::from("/// Every embedded definition: (directory name, def.yaml).\npub static DEFINITIONS: &[(&str, &str)] = &[\n");
    for d in sorted_entries(&defs_dir) {
        let f = d.join("def.yaml");
        if f.is_file() {
            println!("cargo:rerun-if-changed={}", f.display());
            let name = d.file_name().unwrap().to_string_lossy().into_owned();
            s.push_str(&format!("    ({name:?}, include_str!({})),\n", lit(&f)));
        }
    }
    s.push_str("];\n");

    // Packs.
    let packs_dir = root.join("packs");
    println!("cargo:rerun-if-changed={}", packs_dir.display());
    s.push_str(
        "/// Every embedded pack: (file stem, yaml).\npub static PACKS: &[(&str, &str)] = &[\n",
    );
    for f in sorted_entries(&packs_dir) {
        if f.extension().is_some_and(|e| e == "yaml") {
            println!("cargo:rerun-if-changed={}", f.display());
            let name = f.file_stem().unwrap().to_string_lossy().into_owned();
            s.push_str(&format!("    ({name:?}, include_str!({})),\n", lit(&f)));
        }
    }
    s.push_str("];\n");
    fs::write(out.join("registry_gen.rs"), s).expect("write registry");

    // Validators and modules: one file each, `mod.rs` excluded.
    for (dir, file, body) in [
        (
            "validators",
            "validators_gen.rs",
            "/// Every validator family's table.\npub static FAMILIES: &[&[(&str, super::ValidatorFn)]] = &[\n",
        ),
        (
            "modules",
            "modules_gen.rs",
            "/// Every module: (name, opener).\npub static OPENERS: &[(&str, super::Opener)] = &[\n",
        ),
    ] {
        let src = root.join("src").join(dir);
        println!("cargo:rerun-if-changed={}", src.display());
        let mut mods = String::new();
        let mut table = String::from(body);
        for f in sorted_entries(&src) {
            let stem = f.file_stem().unwrap().to_string_lossy().into_owned();
            if f.extension().is_none_or(|e| e != "rs") || stem == "mod" {
                continue;
            }
            println!("cargo:rerun-if-changed={}", f.display());
            mods.push_str(&format!("#[path = {}]\npub mod {stem};\n", lit(&f)));
            if dir == "validators" {
                table.push_str(&format!("    {stem}::VALIDATORS,\n"));
            } else {
                table.push_str(&format!("    ({stem}::NAME, {stem}::open),\n"));
            }
        }
        table.push_str("];\n");
        fs::write(out.join(file), format!("{mods}\n{table}")).expect("write gen");
    }

    // Gitleaks (W0g): the vendored MIT config, converted at build time into variant rows. Until W0g lands the
    // table is empty and `secrets.gitleaks` runs no rules.
    let gl = root
        .join("third_party")
        .join("gitleaks")
        .join("gitleaks.toml");
    println!("cargo:rerun-if-changed={}", gl.display());
    let rows = if gl.is_file() {
        gitleaks::convert(&fs::read_to_string(&gl).expect("read gitleaks.toml"))
    } else {
        String::new()
    };
    fs::write(
        out.join("gitleaks_gen.rs"),
        format!("/// Gitleaks rules as variant rows.\npub static RULES: &[GitleaksRule] = &[\n{rows}];\n"),
    )
    .expect("write gitleaks");
}

#[path = "build/gitleaks.rs"]
mod gitleaks;
