// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UK identifier checks: NHS number (modulus 11) and National Insurance number (HMRC prefix rules).

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[("nhs_mod11", nhs_mod11), ("uk_nino", uk_nino)];

/// NHS number: ten digits, first digit 3-9, modulus 11 check digit. Digits 1-9 are weighted 10 down to 2;
/// check = 11 - (sum mod 11), where 11 becomes 0 and 10 makes the number invalid.
pub fn nhs_mod11(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() != 10 || d[0] < 3 {
        return false;
    }
    let sum: u32 = d[..9]
        .iter()
        .enumerate()
        .map(|(i, &x)| x as u32 * (10 - i as u32))
        .sum();
    let check = match 11 - (sum % 11) {
        11 => 0,
        c => c,
    };
    check != 10 && check == d[9] as u32
}

/// National Insurance number: two prefix letters, six digits, suffix A-D. First letter not D F I Q U V,
/// second not D F I O Q U V, prefixes BG GB NK KN TN NT ZZ are never issued. Spaces are ignored.
pub fn uk_nino(b: &[u8]) -> bool {
    let mut s = [0u8; 9];
    let mut n = 0;
    for &c in b {
        if c == b' ' {
            continue;
        }
        if n == 9 {
            return false;
        }
        s[n] = c.to_ascii_uppercase();
        n += 1;
    }
    if n != 9 {
        return false;
    }
    if !s[0].is_ascii_uppercase() || matches!(s[0], b'D' | b'F' | b'I' | b'Q' | b'U' | b'V') {
        return false;
    }
    if !s[1].is_ascii_uppercase() || matches!(s[1], b'D' | b'F' | b'I' | b'O' | b'Q' | b'U' | b'V')
    {
        return false;
    }
    if matches!(
        &s[..2],
        b"BG" | b"GB" | b"NK" | b"KN" | b"TN" | b"NT" | b"ZZ"
    ) {
        return false;
    }
    s[2..8].iter().all(|c| c.is_ascii_digit()) && matches!(s[8], b'A'..=b'D')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nhs_vectors() {
        // NHS Data Dictionary worked example and commonly published valid numbers.
        assert!(nhs_mod11(b"943 476 5919"));
        assert!(nhs_mod11(b"9434765919"));
        assert!(nhs_mod11(b"401-023-2137"));
        // Check digit 11 maps to 0.
        assert!(nhs_mod11(b"3000000070"));
        // Check digit 10 is invalid.
        assert!(!nhs_mod11(b"3000000022"));
        assert!(!nhs_mod11(b"9434765918"));
        // First digit below 3, wrong length, non-digits.
        assert!(!nhs_mod11(b"2000000008"));
        assert!(!nhs_mod11(b"943476591"));
        assert!(!nhs_mod11(b"94347659190"));
        assert!(!nhs_mod11(b"94347659x9"));
    }

    #[test]
    fn nino_vectors() {
        // HMRC NINO format rules (NI Manual NIM39110).
        assert!(uk_nino(b"AB123456C"));
        assert!(uk_nino(b"AB 12 34 56 C"));
        assert!(uk_nino(b"ab123456d"));
        assert!(uk_nino(b"OA123456A"));
        assert!(!uk_nino(b"QQ123456C"));
        assert!(!uk_nino(b"DA123456C"));
        assert!(!uk_nino(b"AO123456C"));
        assert!(!uk_nino(b"BG123456C"));
        assert!(!uk_nino(b"GB123456C"));
        assert!(!uk_nino(b"NK123456C"));
        assert!(!uk_nino(b"KN123456C"));
        assert!(!uk_nino(b"TN123456C"));
        assert!(!uk_nino(b"NT123456C"));
        assert!(!uk_nino(b"ZZ123456C"));
        assert!(!uk_nino(b"AB123456E"));
        assert!(!uk_nino(b"AB12345C"));
        assert!(!uk_nino(b"AB1234567"));
    }
}
