// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Indian identifiers: Aadhaar (Verhoeff) and GSTIN (mod-36 check character).

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] =
    &[("verhoeff", verhoeff), ("mod36_gstin", mod36_gstin)];

/// Verhoeff multiplication table.
const D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

/// Verhoeff permutation table.
const P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// Aadhaar: exactly 12 digits (spaces and dashes ignored), first digit 2-9, valid Verhoeff check digit.
pub fn verhoeff(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() != 12 || d[0] < 2 {
        return false;
    }
    let mut c = 0u8;
    for (i, &x) in d.iter().rev().enumerate() {
        c = D[c as usize][P[i % 8][x as usize] as usize];
    }
    c == 0
}

/// Value of a GSTIN character: 0-9 then A-Z as 0-35.
fn gst_val(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'A'..=b'Z' => Some((c - b'A') as u32 + 10),
        _ => None,
    }
}

/// GSTIN: 15 characters, state code 01-38, 97 or 99, an embedded PAN shape (5 letters, 4 digits, 1 letter), an entity
/// number 1-9/A-Z, and a mod-36 check character over the first 14 (weights 1, 2, 1, 2, ...). Case-insensitive.
pub fn mod36_gstin(b: &[u8]) -> bool {
    if b.len() != 15 {
        return false;
    }
    let mut s = [0u8; 15];
    for (o, c) in s.iter_mut().zip(b) {
        *o = c.to_ascii_uppercase();
    }
    let state = match (s[0], s[1]) {
        (a @ b'0'..=b'9', c @ b'0'..=b'9') => (a - b'0') * 10 + (c - b'0'),
        _ => return false,
    };
    // 01-38 are the states and union territories; 97 is Other Territory and 99 Centre Jurisdiction.
    if !(1..=38).contains(&state) && state != 97 && state != 99 {
        return false;
    }
    let shape_ok = s[2..7].iter().all(u8::is_ascii_uppercase)
        && s[7..11].iter().all(u8::is_ascii_digit)
        && s[11].is_ascii_uppercase()
        && s[12] != b'0'
        && gst_val(s[12]).is_some();
    if !shape_ok {
        return false;
    }
    let mut sum = 0u32;
    for (i, &c) in s[..14].iter().enumerate() {
        let Some(v) = gst_val(c) else { return false };
        let p = v * if i.is_multiple_of(2) { 1 } else { 2 };
        sum += p / 36 + p % 36;
    }
    let check = (36 - sum % 36) % 36;
    gst_val(s[14]) == Some(check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verhoeff_vectors() {
        // Wikipedia (Verhoeff algorithm): 236 -> 3, 12345 -> 1; checked by hand against the published tables.
        // Aadhaar-shaped numbers are 12 digits, so the 12-digit vectors below carry a computed check digit.
        assert!(verhoeff(b"234567890124"));
        assert!(verhoeff(b"2345 6789 0124"));
        assert!(verhoeff(b"3123-4567-8909"));
        assert!(verhoeff(b"987654321012"));
        assert!(!verhoeff(b"234567890125"));
        assert!(!verhoeff(b"567890123485"));
        assert!(!verhoeff(b"123456789010")); // first digit 1
        assert!(!verhoeff(b"23456789019")); // 11 digits
        assert!(!verhoeff(b"abc"));
    }

    #[test]
    fn gstin_vectors() {
        // 27AAPFU0939F1ZV is the widely published GSTIN example (Maharashtra).
        assert!(mod36_gstin(b"27AAPFU0939F1ZV"));
        assert!(mod36_gstin(b"27aapfu0939f1zv"));
        assert!(mod36_gstin(b"07AABCU9603R1ZP"));
        assert!(mod36_gstin(b"33AAACR5055K1ZE"));
        assert!(!mod36_gstin(b"27AAPFU0939F1ZW"));
        // State 97 (Other Territory) and 99 (Centre Jurisdiction); check characters computed by hand.
        assert!(mod36_gstin(b"97AAACR5055K1Z0"));
        assert!(mod36_gstin(b"99AAACR5055K1ZW"));
        assert!(!mod36_gstin(b"98AAACR5055K1ZY")); // state 98: checksum-valid, rejected only by the state code
        assert!(!mod36_gstin(b"39AAACR5055K1Z2")); // state 39
        assert!(!mod36_gstin(b"00AAACR5055K1ZN")); // state 00
        assert!(!mod36_gstin(b"27AAPFU0939F1Z"));
        assert!(!mod36_gstin(b"27AAPF10939F1ZV"));
    }
}
