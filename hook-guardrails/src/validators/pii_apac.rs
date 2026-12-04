// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! APAC national identifier checks: AU TFN and Medicare, SG NRIC/FIN, JP My Number.

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[
    ("apac_au_tfn", apac_au_tfn),
    ("apac_au_medicare", apac_au_medicare),
    ("apac_sg_nric", apac_sg_nric),
    ("apac_jp_my_number", apac_jp_my_number),
];

/// Weighted sum of `d` against `w` (same length).
fn weighted(d: &[u8], w: &[u32]) -> u32 {
    d.iter().zip(w).map(|(&x, &y)| x as u32 * y).sum()
}

/// AU Tax File Number: 9 digits weighted 1,4,3,7,5,8,6,9,10 or 8 digits weighted 10,7,8,4,6,3,5,1, sum
/// divisible by 11 (ATO TFN algorithm). All zeros is a placeholder, not a number.
pub fn apac_au_tfn(b: &[u8]) -> bool {
    let Some(d) = digits(b) else {
        return false;
    };
    if d.iter().all(|&x| x == 0) {
        return false;
    }
    match d.len() {
        9 => weighted(&d, &[1, 4, 3, 7, 5, 8, 6, 9, 10]).is_multiple_of(11),
        8 => weighted(&d, &[10, 7, 8, 4, 6, 3, 5, 1]).is_multiple_of(11),
        _ => false,
    }
}

/// AU Medicare card number: 10 digits, first 2-6, digits 1-8 weighted 1,3,7,9,1,3,7,9 with the sum mod 10
/// equal to digit 9, and digit 10 (issue number) 1-9.
pub fn apac_au_medicare(b: &[u8]) -> bool {
    let Some(d) = digits(b) else {
        return false;
    };
    if d.len() != 10 || !(2..=6).contains(&d[0]) || d[9] == 0 {
        return false;
    }
    weighted(&d[..8], &[1, 3, 7, 9, 1, 3, 7, 9]) % 10 == d[8] as u32
}

/// SG NRIC/FIN: prefix S/T/F/G/M, seven digits weighted 2,7,6,5,4,3,2, offset 4 for T and G (3 for M),
/// remainder mod 11 indexes the check-letter table for the prefix.
pub fn apac_sg_nric(b: &[u8]) -> bool {
    if b.len() != 9 {
        return false;
    }
    let prefix = b[0].to_ascii_uppercase();
    let check = b[8].to_ascii_uppercase();
    let mut d = [0u8; 7];
    for (i, &c) in b[1..8].iter().enumerate() {
        if !c.is_ascii_digit() {
            return false;
        }
        d[i] = c - b'0';
    }
    let offset = match prefix {
        b'S' | b'F' => 0,
        b'T' | b'G' => 4,
        b'M' => 3,
        _ => return false,
    };
    let rem = ((weighted(&d, &[2, 7, 6, 5, 4, 3, 2]) + offset) % 11) as usize;
    let expected = match prefix {
        b'S' | b'T' => b"JZIHGFEDCBA"[rem],
        b'F' | b'G' => b"XWUTRQPNMLK"[rem],
        _ => b"KLJNPQRTUWX"[10 - rem],
    };
    check == expected
}

/// JP My Number: 12 digits; for the 11 leading digits numbered from the right (n = 1..11) the weight is n+1
/// for n <= 6 and n-5 otherwise; check digit is 0 when the sum mod 11 is 0 or 1, else 11 minus it. All zeros is a
/// placeholder, not a number.
pub fn apac_jp_my_number(b: &[u8]) -> bool {
    let Some(d) = digits(b) else {
        return false;
    };
    if d.len() != 12 || d.iter().all(|&x| x == 0) {
        return false;
    }
    let mut sum = 0u32;
    for n in 1..=11usize {
        let p = d[11 - n] as u32;
        let q = if n <= 6 { n as u32 + 1 } else { n as u32 - 5 };
        sum += p * q;
    }
    let rem = sum % 11;
    let check = if rem <= 1 { 0 } else { 11 - rem };
    d[11] as u32 == check
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors: ATO TFN examples (123 456 782 and 37118629), Services Australia Medicare number layout
    // (2123 45670 1), ICA Singapore NRIC/FIN check-letter algorithm, and the Japanese Digital Agency
    // My Number check-digit algorithm (123456789018).
    #[test]
    fn tfn() {
        assert!(apac_au_tfn(b"123 456 782"));
        assert!(apac_au_tfn(b"37118629"));
        assert!(!apac_au_tfn(b"123456783"));
        assert!(!apac_au_tfn(b"1234567820"));
    }

    #[test]
    fn medicare() {
        assert!(apac_au_medicare(b"2123 45670 1"));
        assert!(!apac_au_medicare(b"2123456711"));
        assert!(!apac_au_medicare(b"1123456701"));
        assert!(!apac_au_medicare(b"2123456700"));
    }

    #[test]
    fn nric() {
        for ok in [
            "S1234567D",
            "s1234567d",
            "T1234567J",
            "F1234567N",
            "G1234567X",
            "M1234567K",
        ] {
            assert!(apac_sg_nric(ok.as_bytes()), "{ok}");
        }
        assert!(!apac_sg_nric(b"S1234567A"));
        assert!(!apac_sg_nric(b"A1234567D"));
        assert!(!apac_sg_nric(b"S123456D"));
    }

    #[test]
    fn my_number() {
        assert!(apac_jp_my_number(b"123456789018"));
        assert!(apac_jp_my_number(b"1234 5678 9018"));
        assert!(!apac_jp_my_number(b"123456789019"));
        assert!(!apac_jp_my_number(b"12345678901"));
    }
}
