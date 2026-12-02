// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generic checksums: Luhn, ISO 7064 mod 97-10.

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[("luhn", luhn), ("mod97", mod97)];

/// Luhn (ISO/IEC 7812-1 Annex B) over the digits, separators ignored.
pub fn luhn(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() < 2 {
        return false;
    }
    let mut sum = 0u32;
    for (i, &x) in d.iter().rev().enumerate() {
        let mut v = x as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

/// ISO 7064 mod 97-10 as IBAN uses it: move the first four characters to the end, letters to numbers
/// (A=10…Z=35), remainder 1. Spaces ignored; letters case-insensitive.
pub fn mod97(b: &[u8]) -> bool {
    let s: smallvec::SmallVec<[u8; 40]> = b
        .iter()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if s.len() < 5 || !s.iter().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let mut rem = 0u32;
    for &c in s[4..].iter().chain(s[..4].iter()) {
        if c.is_ascii_digit() {
            rem = (rem * 10 + (c - b'0') as u32) % 97;
        } else {
            let v = (c - b'A' + 10) as u32;
            rem = (rem * 100 + v) % 97;
        }
    }
    rem == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_vectors() {
        assert!(luhn(b"4111 1111 1111 1111"));
        assert!(luhn(b"79927398713"));
        assert!(!luhn(b"79927398710"));
        assert!(!luhn(b"4111-1111-1111-1112"));
        assert!(!luhn(b"abc"));
    }

    #[test]
    fn mod97_vectors() {
        // ECBS examples.
        assert!(mod97(b"GB82 WEST 1234 5698 7654 32"));
        assert!(mod97(b"DE89370400440532013000"));
        assert!(!mod97(b"GB82 WEST 1234 5698 7654 33"));
    }
}
