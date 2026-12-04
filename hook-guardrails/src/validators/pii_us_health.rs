// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! US healthcare identifier checks: NPI (Luhn with the 80840 prefix) and the DEA registration checksum.

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[("npi_luhn", npi_luhn), ("dea_check", dea_check)];

/// NPI: ten digits starting with 1 or 2, whose Luhn check holds once the constant prefix 80840 is prepended
/// (CMS NPI check digit algorithm).
pub fn npi_luhn(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() != 10 || (d[0] != 1 && d[0] != 2) {
        return false;
    }
    let mut full = [0u8; 15];
    full[..5].copy_from_slice(&[8, 0, 8, 4, 0]);
    full[5..].copy_from_slice(&d);
    let mut sum = 0u32;
    for (i, &x) in full.iter().rev().enumerate() {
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

/// DEA registration number: a registrant-type letter, a second letter (or 9), and seven digits where the last
/// equals the units digit of `d1 + d3 + d5 + 2 * (d2 + d4 + d6)`.
pub fn dea_check(b: &[u8]) -> bool {
    if b.len() != 9 {
        return false;
    }
    let first = b[0].to_ascii_uppercase();
    if !b"ABCDEFGHJKLMPRSTUX".contains(&first) {
        return false;
    }
    if !(b[1].is_ascii_alphabetic() || b[1] == b'9') {
        return false;
    }
    if !b[2..].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let d = |i: usize| (b[i] - b'0') as u32;
    let sum = d(2) + d(4) + d(6) + 2 * (d(3) + d(5) + d(7));
    sum % 10 == d(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npi_vectors() {
        // CMS NPI check digit specification example: 123456789 -> check digit 3.
        assert!(npi_luhn(b"1234567893"));
        assert!(npi_luhn(b"1245319599"));
        assert!(!npi_luhn(b"1234567890"));
        assert!(!npi_luhn(b"3234567893"));
        assert!(!npi_luhn(b"123456789"));
        assert!(!npi_luhn(b"12345678931"));
    }

    #[test]
    fn dea_vectors() {
        // DEA checksum worked example (DEA Pharmacist's Manual): digits 1234563 -> 1+3+5 + 2*(2+4+6) = 33.
        assert!(dea_check(b"AB1234563"));
        assert!(dea_check(b"ab1234563"));
        assert!(dea_check(b"BX7654329"));
        assert!(dea_check(b"M91234563"));
        assert!(!dea_check(b"AB1234567"));
        assert!(!dea_check(b"ZB1234563"));
        assert!(!dea_check(b"AB123456"));
        assert!(!dea_check(b"A11234563"));
    }
}
