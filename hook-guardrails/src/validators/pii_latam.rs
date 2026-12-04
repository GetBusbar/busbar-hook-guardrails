// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Latin American identifiers: Brazilian CPF and CNPJ (numeric and the 2026 alphanumeric form) and Mexican
//! CURP and RFC.

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[
    ("latam_cpf", latam_cpf),
    ("latam_cnpj", latam_cnpj),
    ("latam_curp", latam_curp),
    ("latam_rfc", latam_rfc),
];

/// Days in a month (1-12), with `leap` controlling whether February has 29 days.
fn max_day(month: u32, leap: bool) -> u32 {
    match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `true` when `mm` is 1-12 and `dd` fits the month (using `leap` for February).
fn plausible_date(mm: u32, dd: u32, leap: bool) -> bool {
    (1..=12).contains(&mm) && (1..=max_day(mm, leap)).contains(&dd)
}

/// A two-digit ASCII number from two bytes, `None` if either is not a digit.
fn two(a: u8, b: u8) -> Option<u32> {
    if a.is_ascii_digit() && b.is_ascii_digit() {
        Some((a - b'0') as u32 * 10 + (b - b'0') as u32)
    } else {
        None
    }
}

/// Brazilian CPF: eleven digits, two mod-11 check digits (weights 10..2 then 11..2), not all one digit.
/// Separators (dots, dash) are ignored.
pub fn latam_cpf(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() != 11 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let dv = |n: usize| -> u32 {
        let sum: u32 = d[..n]
            .iter()
            .enumerate()
            .map(|(i, &x)| x as u32 * (n as u32 + 1 - i as u32))
            .sum();
        let r = sum % 11;
        if r < 2 {
            0
        } else {
            11 - r
        }
    };
    dv(9) == d[9] as u32 && dv(10) == d[10] as u32
}

/// Brazilian CNPJ: fourteen characters, the first twelve `0-9A-Z` (value = ASCII code - 48, the Receita
/// Federal alphanumeric rule from July 2026, which equals the plain digit for numeric CNPJs), the last two
/// digits. Check digits are weighted mod-11 (5,4,3,2,9,8,7,6,5,4,3,2 then 6,5,4,3,2,9,...). Dots, slash and
/// dash are ignored. An identical-character CNPJ is rejected.
pub fn latam_cnpj(b: &[u8]) -> bool {
    let mut c: smallvec::SmallVec<[u8; 16]> = smallvec::SmallVec::new();
    for &x in b {
        match x {
            b'0'..=b'9' | b'A'..=b'Z' => {
                if c.len() >= 15 {
                    return false;
                }
                c.push(x);
            }
            b'.' | b'/' | b'-' | b' ' => {}
            _ => return false,
        }
    }
    if c.len() != 14 || !c[12].is_ascii_digit() || !c[13].is_ascii_digit() {
        return false;
    }
    if c.iter().all(|&x| x == c[0]) {
        return false;
    }
    const W1: [u32; 12] = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    const W2: [u32; 13] = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    let dv = |w: &[u32]| -> u32 {
        let sum: u32 = c.iter().zip(w).map(|(&x, &w)| (x - b'0') as u32 * w).sum();
        let r = sum % 11;
        if r < 2 {
            0
        } else {
            11 - r
        }
    };
    dv(&W1) == (c[12] - b'0') as u32 && dv(&W2) == (c[13] - b'0') as u32
}

/// The Mexican state codes used in a CURP (RENAPO), including NE for born abroad.
const CURP_STATES: [&[u8; 2]; 33] = [
    b"AS", b"BC", b"BS", b"CC", b"CL", b"CM", b"CS", b"CH", b"DF", b"DG", b"GT", b"GR", b"HG",
    b"JC", b"MC", b"MN", b"MS", b"NT", b"NL", b"OC", b"PL", b"QT", b"QR", b"SP", b"SL", b"SR",
    b"TC", b"TS", b"TL", b"VZ", b"YN", b"ZS", b"NE",
];

/// CURP check-digit value of a character: 0-9, then A-N = 10-23, N-tilde = 24 (never present), O-Z = 25-36.
fn curp_val(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'A'..=b'N' => Some((c - b'A') as u32 + 10),
        b'O'..=b'Z' => Some((c - b'A') as u32 + 11),
        _ => None,
    }
}

/// Mexican CURP: 18 characters, valid state code, sex H/M/X, calendar date, and the RENAPO check digit
/// (sum of value x (18 - position) over the first 17 characters, digit = (10 - sum mod 10) mod 10).
pub fn latam_curp(b: &[u8]) -> bool {
    if b.len() != 18 {
        return false;
    }
    let mut c = [0u8; 18];
    for (o, &x) in c.iter_mut().zip(b) {
        *o = x.to_ascii_uppercase();
    }
    if !c[..4].iter().all(u8::is_ascii_uppercase) {
        return false;
    }
    let (Some(yy), Some(mm), Some(dd)) = (two(c[4], c[5]), two(c[6], c[7]), two(c[8], c[9]))
    else {
        return false;
    };
    // In RENAPO CURP, position 17 (`c[16]`) disambiguates the century: `0`-`9` for 1900-1999 (1900 is not
    // a leap year) and `A`-`Z` for 2000-2099 (2000 is a leap year).
    let leap = if yy == 0 {
        c[16].is_ascii_uppercase()
    } else {
        yy.is_multiple_of(4)
    };
    if !plausible_date(mm, dd, leap) || !matches!(c[10], b'H' | b'M' | b'X') {
        return false;
    }
    if !CURP_STATES.iter().any(|s| s[0] == c[11] && s[1] == c[12]) {
        return false;
    }
    let mut sum = 0u32;
    for (i, &x) in c[..17].iter().enumerate() {
        let Some(v) = curp_val(x) else { return false };
        sum += v * (18 - i as u32);
    }
    if !c[17].is_ascii_digit() {
        return false;
    }
    (10 - sum % 10) % 10 == (c[17] - b'0') as u32
}

/// RFC check-digit value of a character: 0-9, A-N = 10-23, `&` = 24, O-Z = 25-36, space = 37, N-tilde = 38.
fn rfc_val(c: char) -> Option<u32> {
    match c {
        '0'..='9' => Some(c as u32 - '0' as u32),
        'A'..='N' => Some(c as u32 - 'A' as u32 + 10),
        '&' => Some(24),
        'O'..='Z' => Some(c as u32 - 'A' as u32 + 11),
        ' ' => Some(37),
        'Ñ' => Some(38),
        _ => None,
    }
}

/// The SAT generic RFCs: XAXX010101000 (general public) and XEXX010101000 (foreign customers). They name no
/// taxpayer, and XEXX010101000 satisfies the check digit, so both are excluded by value.
const GENERIC_RFCS: &[&str] = &["XAXX010101000", "XEXX010101000"];

/// Mexican RFC: three (persona moral) or four (persona fisica) letters, `&` or N-tilde allowed, a calendar
/// date YYMMDD, two homoclave characters and the SAT check character (mod 11 with weights 13..2 over the
/// value padded on the left with a space to 13; result 10 is written `A`, 11 is written `0`).
pub fn latam_rfc(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    let c: smallvec::SmallVec<[char; 16]> = s.chars().flat_map(char::to_uppercase).collect();
    if c.len() != 12 && c.len() != 13 {
        return false;
    }
    if GENERIC_RFCS.iter().any(|g| c.iter().copied().eq(g.chars())) {
        return false;
    }
    let letters = c.len() - 9;
    if !c[..letters]
        .iter()
        .all(|&x| x.is_ascii_uppercase() || x == '&' || x == 'Ñ')
    {
        return false;
    }
    let d = &c[letters..letters + 6];
    if !d.iter().all(char::is_ascii_digit) {
        return false;
    }
    let n = |a: char, b: char| (a as u32 - '0' as u32) * 10 + (b as u32 - '0' as u32);
    let yy = n(d[0], d[1]);
    // RFC has no century indicator, so year 00 may be 2000 (a leap year).
    if !plausible_date(n(d[2], d[3]), n(d[4], d[5]), yy.is_multiple_of(4)) {
        return false;
    }
    if !c[letters + 6..letters + 8]
        .iter()
        .all(|&x| x.is_ascii_digit() || x.is_ascii_uppercase())
    {
        return false;
    }
    let mut sum = 0u32;
    let pad = 13 - c.len();
    for i in 0..12 {
        let ch = if i < pad { ' ' } else { c[i - pad] };
        let Some(v) = rfc_val(ch) else { return false };
        sum += v * (13 - i as u32);
    }
    let want = match 11 - sum % 11 {
        11 => '0',
        10 => 'A',
        v => char::from(b'0' + v as u8),
    };
    c[c.len() - 1] == want
}

#[cfg(test)]
mod tests {
    use super::*;

    // CPF vectors: 529.982.247-25 and 111.444.777-35 are the widely published valid test numbers;
    // 123.456.789-09 is the canonical sequential example (check digits verified by the Receita Federal
    // mod-11 rule). All-same-digit numbers pass the arithmetic but are invalid by rule.
    #[test]
    fn cpf_vectors() {
        assert!(latam_cpf(b"529.982.247-25"));
        assert!(latam_cpf(b"111.444.777-35"));
        assert!(latam_cpf(b"123.456.789-09"));
        assert!(latam_cpf(b"52998224725"));
        assert!(!latam_cpf(b"529.982.247-26"));
        assert!(!latam_cpf(b"529.982.247-35"));
        assert!(!latam_cpf(b"111.111.111-11"));
        assert!(!latam_cpf(b"000.000.000-00"));
        assert!(!latam_cpf(b"529.982.247-2"));
        assert!(!latam_cpf(b"529.982.247-2A"));
    }

    // CNPJ vectors: 11.222.333/0001-81 (the common numeric test number) and 00.000.000/0001-91 (Banco do
    // Brasil); 12.ABC.345/01DE-35 is the example in the Receita Federal / Serpro alphanumeric-CNPJ
    // calculation guide (IN RFB 2.229/2024).
    #[test]
    fn cnpj_vectors() {
        assert!(latam_cnpj(b"11.222.333/0001-81"));
        assert!(latam_cnpj(b"11222333000181"));
        assert!(latam_cnpj(b"00.000.000/0001-91"));
        assert!(latam_cnpj(b"12.ABC.345/01DE-35"));
        assert!(!latam_cnpj(b"11.222.333/0001-82"));
        assert!(!latam_cnpj(b"12.ABC.345/01DE-36"));
        assert!(!latam_cnpj(b"00.000.000/0000-00"));
        assert!(!latam_cnpj(b"12.abc.345/01de-35"));
        assert!(!latam_cnpj(b"12.ABC.345/01DE-3A"));
        assert!(!latam_cnpj(b"11.222.333/0001-8"));
    }

    // CURP vectors: HEGG560427MVZRRL04 is the RENAPO documentation example; the two BADD... values are
    // computed with the RENAPO check-digit rule (0-9, A-N, N-tilde, O-Z alphabet, weights 18..2).
    #[test]
    fn curp_vectors() {
        assert!(latam_curp(b"HEGG560427MVZRRL04"));
        assert!(latam_curp(b"hegg560427mvzrrl04"));
        assert!(latam_curp(b"BADD110313HCMLNS06"));
        assert!(latam_curp(b"BADD110313HCMLNSA6"));
        assert!(!latam_curp(b"BADD110313HCMLNS09"));
        assert!(!latam_curp(b"HEGG561327MVZRRL04"));
        assert!(!latam_curp(b"HEGG560431MVZRRL04"));
        assert!(!latam_curp(b"HEGG560427MXXRRL04"));
        assert!(!latam_curp(b"HEGG560427QVZRRL04"));
        assert!(!latam_curp(b"HEGG560427MVZRRL0"));
        // Leap-year February 29 validation, including century disambiguation for year 00 via position 17.
        assert!(!latam_curp(b"HEGG550229MVZRRL01"));
        assert!(latam_curp(b"HEGG560229MVZRRL08"));
        assert!(!latam_curp(b"HEGG000229MVZRRL06"));
        assert!(latam_curp(b"HEGG000229MVZRRLA6"));
    }

    // RFC vectors: GODE561231GR8 is the SAT documentation example for persona fisica; SAT970701NN3 is the
    // SAT's own RFC (persona moral); ABC010101AB1 is computed with the SAT algorithm. The generic RFC
    // XAXX010101000 does not satisfy the check digit; XEXX010101000 does (weighted sum 1342 = 11 * 122,
    // check `0`). Both are excluded by value, as the guarantee states.
    #[test]
    fn rfc_vectors() {
        assert!(latam_rfc(b"GODE561231GR8"));
        assert!(latam_rfc(b"gode561231gr8"));
        assert!(latam_rfc(b"SAT970701NN3"));
        assert!(latam_rfc(b"ABC010101AB1"));
        assert!(!latam_rfc(b"GODE561231GR9"));
        assert!(!latam_rfc(b"GODE561331GR8"));
        assert!(!latam_rfc(b"XAXX010101000"));
        assert!(!latam_rfc(b"XEXX010101000"));
        assert!(!latam_rfc(b"xexx010101000"));
        assert!(!latam_rfc(b"GODE561231G"));
    }
}
