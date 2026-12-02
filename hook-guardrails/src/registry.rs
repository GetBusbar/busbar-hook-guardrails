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

/// Decompress a build-time LZSS blob emitted by `build.rs` into an exact-length byte buffer.
pub(crate) fn lz_decompress(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0usize;
    while i < src.len() {
        let tag = src[i];
        i += 1;
        if tag < 0x80 {
            let len = usize::from(tag) + 1;
            let end = i
                .checked_add(len)
                .ok_or_else(|| "compressed catalogue literal overflow".to_owned())?;
            let slice = src
                .get(i..end)
                .ok_or_else(|| "truncated compressed catalogue literal".to_owned())?;
            out.extend_from_slice(slice);
            i = end;
        } else {
            let len = usize::from(tag - 0x80) + 3;
            let hi = *src
                .get(i)
                .ok_or_else(|| "truncated compressed catalogue distance".to_owned())?;
            let lo = *src
                .get(i + 1)
                .ok_or_else(|| "truncated compressed catalogue distance".to_owned())?;
            i += 2;
            let dist = usize::from(u16::from_be_bytes([hi, lo]));
            if dist == 0 || dist > out.len() {
                return Err("invalid compressed catalogue back-reference".to_owned());
            }
            let start = out.len() - dist;
            for k in 0..len {
                let b = out[start + k];
                out.push(b);
            }
        }
    }
    if out.len() != expected_len {
        return Err(format!(
            "compressed catalogue length mismatch: got {}, expected {expected_len}",
            out.len()
        ));
    }
    Ok(out)
}

fn span_str(buf: &[u8], off: u32, len: u32) -> Result<&str, String> {
    let start = usize::try_from(off).map_err(|_| "catalogue span offset overflow".to_owned())?;
    let end = start
        .checked_add(usize::try_from(len).map_err(|_| "catalogue span len overflow".to_owned())?)
        .ok_or_else(|| "catalogue span overflow".to_owned())?;
    let bytes = buf
        .get(start..end)
        .ok_or_else(|| "catalogue span out of bounds".to_owned())?;
    std::str::from_utf8(bytes).map_err(|e| format!("catalogue utf-8 error: {e}"))
}

fn load() -> Result<Catalogue, String> {
    let blob = lz_decompress(CATALOGUE_LZ, CATALOGUE_RAW_LEN)?;
    let mut definitions = Vec::with_capacity(DEF_SPANS.len());
    for &(name_off, name_len, json_off, json_len) in DEF_SPANS {
        let dir = span_str(&blob, name_off, u32::from(name_len))?;
        let json = span_str(&blob, json_off, json_len)?;
        let mut d = def::parse_definition_json(dir, json)?;
        if d.id != dir {
            return Err(format!("definition in {dir}/ has id {}", d.id));
        }
        if d.id == "secrets.gitleaks" {
            d.variants.extend(crate::gitleaks::variants());
        }
        // An empty generated Gitleaks table (a missing `gitleaks.toml`) fails here, not silently at runtime.
        def::validate(&d)?;
        definitions.push(d);
    }
    definitions.sort_by(|a, b| a.id.cmp(&b.id));
    let mut packs = Vec::with_capacity(PACK_SPANS.len());
    for &(name_off, name_len, json_off, json_len) in PACK_SPANS {
        let name = span_str(&blob, name_off, u32::from(name_len))?;
        let json = span_str(&blob, json_off, json_len)?;
        packs.push(def::parse_pack_json(name, json)?);
    }
    Ok(Catalogue { definitions, packs })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_catalogue_roundtrips_and_rejects_corrupt_streams() {
        let raw = lz_decompress(CATALOGUE_LZ, CATALOGUE_RAW_LEN).expect("valid catalogue");
        assert_eq!(raw.len(), CATALOGUE_RAW_LEN);
        assert!(CATALOGUE_LZ.len() < CATALOGUE_RAW_LEN);
        assert!(lz_decompress(&[0x80, 0x00, 0x00], 3).is_err());
        assert!(lz_decompress(&[0x05, b'a'], 6).is_err());
    }
}
