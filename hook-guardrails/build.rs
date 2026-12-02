// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generates the registries, so adding a guardrail, a pack, a validator family or a module is adding a file:
//! no shared list to edit, no merge conflicts between the agents building them.
//!
//! * `definitions/<id>/def.yaml` -> compressed `catalogue.lz` + `DEF_SPANS`
//! * `packs/<id>.yaml` -> compressed `catalogue.lz` + `PACK_SPANS`
//! * `src/validators/<family>.rs` (each exporting `VALIDATORS`) -> `validators_gen.rs`
//! * `src/modules/<name>.rs` (each exporting `NAME` and `open`) -> `modules_gen.rs`
//! * `third_party/gitleaks/gitleaks.toml` -> compressed `gitleaks.lz` + `gitleaks_gen.rs` (W0g conversion)

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Every entry of a required directory, sorted. A directory or entry that can't be read is a broken checkout:
/// the build fails rather than embed an empty table.
fn sorted_entries(dir: &Path) -> Vec<PathBuf> {
    let rd = fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    let mut v: Vec<PathBuf> = rd
        .map(|e| {
            e.unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
                .path()
        })
        .collect();
    v.sort();
    v
}

fn lit(p: &Path) -> String {
    format!("{:?}", p.to_string_lossy())
}

/// Convert an embedded YAML definition or pack to compact JSON at build time so the runtime binary
/// decodes definitions with `serde_json` and drops typed-YAML decoders from the plugin ELF.
fn yaml_to_json(path: &Path, yaml: &str) -> String {
    let value: serde_json::Value =
        serde_saphyr::from_str(yaml).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    serde_json::to_string(&value).unwrap_or_else(|e| panic!("serialize {}: {e}", path.display()))
}

/// Deterministic LZSS compressor (no external crates).
/// Token stream:
/// - `0x00..=0x7F`: literal run of `(tag + 1)` bytes (`1..=128`).
/// - `0x80..=0xFF`: back-reference match of `(tag - 0x80) + 3` bytes (`3..=130`), followed by big-endian `u16` distance (`1..=65535`).
pub(crate) fn lz_compress(src: &[u8]) -> Vec<u8> {
    let n = src.len();
    let mut out = Vec::with_capacity(n / 2);
    let mut lit_buf: Vec<u8> = Vec::new();
    let mut head: HashMap<[u8; 3], Vec<usize>> = HashMap::new();

    let flush_lit = |out: &mut Vec<u8>, lit_buf: &mut Vec<u8>| {
        for chunk in lit_buf.chunks(128) {
            out.push((chunk.len() - 1) as u8);
            out.extend_from_slice(chunk);
        }
        lit_buf.clear();
    };

    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= n {
            let key = [src[i], src[i + 1], src[i + 2]];
            if let Some(cands) = head.get(&key) {
                let start_idx = cands.len().saturating_sub(32);
                let limit = 130.min(n - i);
                for &pos in cands[start_idx..].iter().rev() {
                    let dist = i - pos;
                    if dist > 65535 {
                        break;
                    }
                    let mut mlen = 0usize;
                    while mlen < limit && src[pos + mlen] == src[i + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if mlen == limit {
                            break;
                        }
                    }
                }
            }
            head.entry(key).or_default().push(i);
        }
        if best_len >= 4 {
            flush_lit(&mut out, &mut lit_buf);
            out.push(0x80u8 + (best_len - 3) as u8);
            out.push((best_dist >> 8) as u8);
            out.push((best_dist & 0xFF) as u8);
            for k in (i + 1)..(i + best_len).min(n.saturating_sub(2)) {
                let key = [src[k], src[k + 1], src[k + 2]];
                head.entry(key).or_default().push(k);
            }
            i += best_len;
        } else {
            lit_buf.push(src[i]);
            i += 1;
        }
    }
    flush_lit(&mut out, &mut lit_buf);
    verify_roundtrip(src, &out);
    out
}

/// Fail the build immediately if a compressed blob ever fails exact round-trip verification.
fn verify_roundtrip(expected: &[u8], compressed: &[u8]) {
    let mut out = Vec::with_capacity(expected.len());
    let mut i = 0usize;
    while i < compressed.len() {
        let tag = compressed[i];
        i += 1;
        if tag < 0x80 {
            let len = usize::from(tag) + 1;
            out.extend_from_slice(&compressed[i..i + len]);
            i += len;
        } else {
            let len = usize::from(tag - 0x80) + 3;
            let dist = usize::from(u16::from_be_bytes([compressed[i], compressed[i + 1]]));
            i += 2;
            let start = out.len() - dist;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        }
    }
    assert_eq!(out, expected, "lz_compress round-trip mismatch");
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("out dir"));

    // Pack JSON-converted definitions and packs into one compressed blob with zero-pointer
    // `(name_off, name_len, json_off, json_len)` spans.
    let mut blob: Vec<u8> = Vec::new();
    let mut def_spans: Vec<(u32, u16, u32, u32)> = Vec::new();
    let mut pack_spans: Vec<(u32, u16, u32, u32)> = Vec::new();

    let defs_dir = root.join("definitions");
    println!("cargo:rerun-if-changed={}", defs_dir.display());
    for d in sorted_entries(&defs_dir) {
        let f = d.join("def.yaml");
        if f.is_file() {
            println!("cargo:rerun-if-changed={}", f.display());
            let name = d.file_name().unwrap().to_string_lossy().into_owned();
            let yaml =
                fs::read_to_string(&f).unwrap_or_else(|e| panic!("read {}: {e}", f.display()));
            let json = yaml_to_json(&f, &yaml);
            let name_off = u32::try_from(blob.len()).expect("catalogue offset fits u32");
            let name_len = u16::try_from(name.len()).expect("definition name fits u16");
            blob.extend_from_slice(name.as_bytes());
            let json_off = u32::try_from(blob.len()).expect("catalogue offset fits u32");
            let json_len = u32::try_from(json.len()).expect("definition json fits u32");
            blob.extend_from_slice(json.as_bytes());
            def_spans.push((name_off, name_len, json_off, json_len));
        }
    }

    let packs_dir = root.join("packs");
    println!("cargo:rerun-if-changed={}", packs_dir.display());
    for f in sorted_entries(&packs_dir) {
        if f.extension().is_some_and(|e| e == "yaml") {
            println!("cargo:rerun-if-changed={}", f.display());
            let name = f.file_stem().unwrap().to_string_lossy().into_owned();
            let yaml =
                fs::read_to_string(&f).unwrap_or_else(|e| panic!("read {}: {e}", f.display()));
            let json = yaml_to_json(&f, &yaml);
            let name_off = u32::try_from(blob.len()).expect("catalogue offset fits u32");
            let name_len = u16::try_from(name.len()).expect("pack name fits u16");
            blob.extend_from_slice(name.as_bytes());
            let json_off = u32::try_from(blob.len()).expect("catalogue offset fits u32");
            let json_len = u32::try_from(json.len()).expect("pack json fits u32");
            blob.extend_from_slice(json.as_bytes());
            pack_spans.push((name_off, name_len, json_off, json_len));
        }
    }

    let compressed = lz_compress(&blob);
    fs::write(out.join("catalogue.lz"), &compressed).expect("write catalogue.lz");

    let mut reg = String::new();
    let _ = writeln!(
        reg,
        "/// Compressed UTF-8 catalogue blob containing all embedded JSON definitions and packs.\n\
         const CATALOGUE_LZ: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/catalogue.lz\"));\n\
         /// Exact uncompressed byte length of [`CATALOGUE_LZ`].\n\
         const CATALOGUE_RAW_LEN: usize = {};\n\
         /// Embedded definitions as `(name_off, name_len, json_off, json_len)` into the decompressed catalogue.\n\
         const DEF_SPANS: &[(u32, u16, u32, u32)] = &[",
        blob.len()
    );
    for (no, nl, jo, jl) in &def_spans {
        let _ = writeln!(reg, "    ({no}, {nl}, {jo}, {jl}),");
    }
    reg.push_str(
        "];\n\
         /// Embedded packs as `(name_off, name_len, json_off, json_len)` into the decompressed catalogue.\n\
         const PACK_SPANS: &[(u32, u16, u32, u32)] = &[\n",
    );
    for (no, nl, jo, jl) in &pack_spans {
        let _ = writeln!(reg, "    ({no}, {nl}, {jo}, {jl}),");
    }
    reg.push_str("];\n");
    fs::write(out.join("registry_gen.rs"), reg).expect("write registry");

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

    // Gitleaks (W0g): the vendored MIT config, converted at build time into compact zero-pointer rows
    // and a compressed deduplicated string pool.
    let gl = root
        .join("third_party")
        .join("gitleaks")
        .join("gitleaks.toml");
    println!("cargo:rerun-if-changed={}", gl.display());
    let emitted = gitleaks::convert(
        &fs::read_to_string(&gl).unwrap_or_else(|e| panic!("read {}: {e}", gl.display())),
    );
    let gl_compressed = lz_compress(&emitted.pool);
    fs::write(out.join("gitleaks.lz"), &gl_compressed).expect("write gitleaks.lz");
    fs::write(out.join("gitleaks_gen.rs"), emitted.rust_src).expect("write gitleaks_gen.rs");
}

#[path = "build/gitleaks.rs"]
mod gitleaks;
