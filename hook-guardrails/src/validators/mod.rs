// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Validators: deterministic checks on a candidate's bytes (checksums, prefixes, lengths, calendar dates).
//!
//! One file per family (`checksums.rs`, `cards.rs`, `pii_eu.rs`…), each exporting
//! `pub const VALIDATORS: &[(&str, ValidatorFn)]`. `build.rs` lists the files, so a family is added by adding
//! a file. Every validator ships with official test vectors in its own `#[cfg(test)]` module.

/// A validator: `true` when the candidate passes.
pub type ValidatorFn = fn(&[u8]) -> bool;

mod generated {
    #![allow(missing_docs, unused_imports)]
    // Family files say `use super::{digits, ValidatorFn}`; `super` is this module.
    use super::{digits, ValidatorFn};
    include!(concat!(env!("OUT_DIR"), "/validators_gen.rs"));
}

/// Find a validator by name.
pub fn get(name: &str) -> Option<ValidatorFn> {
    generated::FAMILIES
        .iter()
        .flat_map(|f| f.iter())
        .find(|(n, _)| *n == name)
        .map(|(_, f)| *f)
}

/// Every validator name (the duplicate-name check in this module's tests uses it).
pub fn names() -> impl Iterator<Item = &'static str> {
    generated::FAMILIES
        .iter()
        .flat_map(|f| f.iter())
        .map(|(n, _)| *n)
}

/// The ASCII digits of a candidate, ignoring spaces, tabs, dashes and dots. `None` if anything else appears.
pub fn digits(b: &[u8]) -> Option<smallvec::SmallVec<[u8; 32]>> {
    let mut out = smallvec::SmallVec::new();
    for &c in b {
        match c {
            b'0'..=b'9' => out.push(c - b'0'),
            b' ' | b'-' | b'.' | b'\t' => {}
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn validator_names_are_unique() {
        // `get` returns the first match, so a name reused in another family file would silently shadow it.
        let mut seen = std::collections::BTreeSet::new();
        for n in super::names() {
            assert!(seen.insert(n), "duplicate validator name {n}");
        }
        assert!(!seen.is_empty());
    }
}
