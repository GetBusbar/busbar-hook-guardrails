// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! EU national identifier checks: DE Steuer-ID, FR NIR, ES DNI/NIE, IT Codice Fiscale, NL BSN.

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[
    ("eu_steuer_id", eu_steuer_id),
    ("eu_nir_key", eu_nir_key),
    ("eu_dni_letter", eu_dni_letter),
    ("eu_nie_letter", eu_nie_letter),
    ("eu_cf_check", eu_cf_check),
    ("eu_bsn_11", eu_bsn_11),
];

/// The bytes without spaces, dashes and dots, upper-cased.
fn compact(b: &[u8]) -> smallvec::SmallVec<[u8; 24]> {
    b.iter()
        .filter(|&&c| !matches!(c, b' ' | b'-' | b'.' | b'\t'))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// German Steuer-ID: 11 digits, first not 0, exactly one digit repeated (two or three times) among the first ten,
/// never three equal digits in a row, and an ISO 7064 mod 11,10 check digit (BZSt specification).
pub fn eu_steuer_id(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() != 11 || d[0] == 0 {
        return false;
    }
    let mut counts = [0u8; 10];
    for &x in &d[..10] {
        counts[x as usize] += 1;
    }
    if counts.iter().filter(|&&c| c >= 2).count() != 1 || counts.iter().any(|&c| c > 3) {
        return false;
    }
    if d[..10].windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        return false;
    }
    let mut product = 10u32;
    for &x in &d[..10] {
        let mut sum = (x as u32 + product) % 10;
        if sum == 0 {
            sum = 10;
        }
        product = (sum * 2) % 11;
    }
    let mut check = 11 - product;
    if check == 10 {
        check = 0;
    }
    check == d[10] as u32
}

/// French NIR: 13 characters (Corsica `2A`/`2B` read as 19/18) plus a two-digit key, `97 - (n mod 97)`.
pub fn eu_nir_key(b: &[u8]) -> bool {
    let c = compact(b);
    if c.len() != 15 {
        return false;
    }
    let mut n: u64 = 0;
    let mut i = 0;
    while i < 13 {
        if i == 5 && c[5] == b'2' && matches!(c[6], b'A' | b'B') {
            n = n * 100 + if c[6] == b'A' { 19 } else { 18 };
            i += 2;
            continue;
        }
        if !c[i].is_ascii_digit() {
            return false;
        }
        n = n * 10 + (c[i] - b'0') as u64;
        i += 1;
    }
    if !c[13].is_ascii_digit() || !c[14].is_ascii_digit() {
        return false;
    }
    let key = (c[13] - b'0') as u64 * 10 + (c[14] - b'0') as u64;
    key == 97 - n % 97
}

const DNI_LETTERS: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";

/// Spanish DNI: eight digits and the letter at index `n mod 23` of `TRWAGMYFPDXBNJZSQVHLCKE`.
pub fn eu_dni_letter(b: &[u8]) -> bool {
    let c = compact(b);
    if c.len() != 9 || !c[..8].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let n = c[..8].iter().fold(0u32, |a, &x| a * 10 + (x - b'0') as u32);
    DNI_LETTERS[(n % 23) as usize] == c[8]
}

/// Spanish NIE: `X`/`Y`/`Z` (read as 0/1/2), seven digits and the DNI letter of the resulting number.
pub fn eu_nie_letter(b: &[u8]) -> bool {
    let c = compact(b);
    if c.len() != 9 || !c[1..8].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let prefix = match c[0] {
        b'X' => 0u32,
        b'Y' => 1,
        b'Z' => 2,
        _ => return false,
    };
    let n = c[1..8]
        .iter()
        .fold(prefix, |a, &x| a * 10 + (x - b'0') as u32);
    DNI_LETTERS[(n % 23) as usize] == c[8]
}

/// Values of the odd-position characters, indexed by A..Z (digits 0..9 use the same entries as A..J).
const CF_ODD: [u32; 26] = [
    1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23,
];

/// Italian Codice Fiscale: 16 characters, the last a check letter from the odd/even table sum mod 26.
pub fn eu_cf_check(b: &[u8]) -> bool {
    let c = compact(b);
    if c.len() != 16 {
        return false;
    }
    let mut sum = 0u32;
    for (i, &ch) in c[..15].iter().enumerate() {
        let v = match ch {
            b'0'..=b'9' => (ch - b'0') as u32,
            b'A'..=b'Z' => (ch - b'A') as u32,
            _ => return false,
        };
        // Positions are 1-based in the specification: the first character is "odd".
        sum += if i.is_multiple_of(2) {
            CF_ODD[v as usize]
        } else {
            v
        };
    }
    c[15] == b'A' + (sum % 26) as u8
}

/// Dutch BSN: nine digits, not all zero, passing the 11-proof (weights 9..2 and -1).
pub fn eu_bsn_11(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() != 9 || d.iter().all(|&x| x == 0) {
        return false;
    }
    let mut sum = 0i32;
    for (i, &x) in d.iter().enumerate() {
        let w = if i == 8 { -1 } else { 9 - i as i32 };
        sum += w * x as i32;
    }
    sum % 11 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steuer_id() {
        // BZSt published examples (Steueridentifikationsnummer, 65 929 970 489 and 86 095 742 719).
        assert!(eu_steuer_id(b"65929970489"));
        assert!(eu_steuer_id(b"86 095 742 719"));
        assert!(eu_steuer_id(b"47036892816"));
        assert!(!eu_steuer_id(b"65929970480"));
        assert!(!eu_steuer_id(b"12345678901"));
        assert!(!eu_steuer_id(b"05929970489"));
        assert!(!eu_steuer_id(b"6592997048"));
    }

    #[test]
    fn nir() {
        // Wikipedia (fr) example 2 69 05 49 588 157 80; Corsica keys computed with 2A=19, 2B=18.
        assert!(eu_nir_key(b"269054958815780"));
        assert!(eu_nir_key(b"2 69 05 49 588 157 80"));
        assert!(eu_nir_key(b"185052A00412356"));
        assert!(eu_nir_key(b"185052B00412383"));
        assert!(!eu_nir_key(b"269054958815781"));
        assert!(!eu_nir_key(b"185052A00412383"));
    }

    #[test]
    fn dni_nie() {
        // Ministerio del Interior algorithm; 12345678Z and X1234567L are the standard examples.
        assert!(eu_dni_letter(b"12345678Z"));
        assert!(eu_dni_letter(b"12.345.678-Z"));
        assert!(eu_dni_letter(b"00000000T"));
        assert!(!eu_dni_letter(b"12345678A"));
        assert!(eu_nie_letter(b"X1234567L"));
        assert!(eu_nie_letter(b"Y1234567X"));
        assert!(eu_nie_letter(b"z1234567r"));
        assert!(!eu_nie_letter(b"X1234567A"));
        assert!(!eu_nie_letter(b"A1234567L"));
    }

    #[test]
    fn codice_fiscale() {
        // Agenzia delle Entrate algorithm; RSSMRA85T10A562S is the standard example, the second is its omocode form.
        assert!(eu_cf_check(b"RSSMRA85T10A562S"));
        assert!(eu_cf_check(b"rssmra85t10a562s"));
        assert!(eu_cf_check(b"RSSMRA85T10A56NH"));
        assert!(!eu_cf_check(b"RSSMRA85T10A562T"));
        assert!(!eu_cf_check(b"RSSMRA85T10A562"));
    }

    #[test]
    fn bsn() {
        // Belastingdienst 11-proof; 111222333 is the commonly published test number.
        assert!(eu_bsn_11(b"111222333"));
        assert!(eu_bsn_11(b"123456782"));
        assert!(eu_bsn_11(b"123.456.782"));
        assert!(!eu_bsn_11(b"111222334"));
        assert!(!eu_bsn_11(b"000000000"));
        assert!(!eu_bsn_11(b"11122233"));
    }
}
