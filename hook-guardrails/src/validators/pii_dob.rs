// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Date-of-birth calendar check: the candidate must be a real Gregorian date in a plausible birth-year range.

use super::ValidatorFn;

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[("pii_dob_date", pii_dob_date)];

/// Earliest plausible birth year.
const MIN_YEAR: u32 = 1900;
/// Latest plausible birth year. Hard-coded because the scanner never reads a clock; raise it (and bump the
/// definition version) when it falls behind the present.
const MAX_YEAR: u32 = 2030;

fn month_of(w: &str) -> Option<u32> {
    Some(match w {
        "january" | "januar" | "janvier" | "jan" | "enero" => 1,
        "february" | "februar" | "feb" | "février" | "fevrier" | "febrero" => 2,
        "march" | "märz" | "marz" | "mars" | "mar" | "marzo" => 3,
        "april" | "apr" | "avril" | "abril" => 4,
        "may" | "mai" | "mayo" => 5,
        "june" | "juni" | "juin" | "jun" | "junio" => 6,
        "july" | "juli" | "juillet" | "jul" | "julio" => 7,
        "august" | "aug" | "août" | "aout" | "agosto" => 8,
        "september" | "septembre" | "sept" | "sep" | "septiembre" | "setiembre" => 9,
        "october" | "oktober" | "octobre" | "oct" | "octubre" => 10,
        "november" | "novembre" | "nov" | "noviembre" => 11,
        "december" | "dezember" | "décembre" | "decembre" | "dec" | "diciembre" => 12,
        _ => return None,
    })
}

fn leap(y: u32) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn valid_ymd(y: u32, m: u32, d: u32) -> bool {
    if !(MIN_YEAR..=MAX_YEAR).contains(&y) || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    let dim = match m {
        4 | 6 | 9 | 11 => 30,
        2 if leap(y) => 29,
        2 => 28,
        _ => 31,
    };
    d <= dim
}

/// A numeric token (`5`, `05`, `1985`, `5th`, `1er`): its value and digit count.
fn number(tok: &str) -> Option<(u32, usize)> {
    let digits = tok.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let suffix = &tok[digits.len()..];
    if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !suffix.is_empty()
        && !matches!(
            suffix.to_ascii_lowercase().as_str(),
            "st" | "nd" | "rd" | "th" | "er"
        )
    {
        return None;
    }
    Some((digits.parse().ok()?, digits.len()))
}

/// `true` for a calendar-valid date (ISO `y-m-d`, `d/m/y` or `m/d/y` with a four-digit year, or `d Month y` /
/// `Month d, y`) whose year lies in 1900..=2030.
pub fn pii_dob_date(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    let mut nums: smallvec::SmallVec<[(u32, usize); 3]> = smallvec::SmallVec::new();
    let mut month = None;
    for tok in s.split(|c: char| !c.is_alphanumeric()) {
        if tok.is_empty() {
            continue;
        }
        let lower = tok.to_lowercase();
        if matches!(lower.as_str(), "of" | "de" | "del") {
            continue;
        }
        if let Some(n) = number(tok) {
            if nums.len() == 3 {
                return false;
            }
            nums.push(n);
        } else if let Some(m) = month_of(&lower) {
            if month.is_some() {
                return false;
            }
            month = Some(m);
        } else {
            return false;
        }
    }
    match (month, nums.as_slice()) {
        (Some(m), &[(a, la), (c, lc)]) => {
            if lc == 4 && la <= 2 {
                valid_ymd(c, m, a)
            } else if la == 4 && lc <= 2 {
                valid_ymd(a, m, c)
            } else {
                false
            }
        }
        (None, &[(a, la), (b, lb), (c, lc)]) => {
            if la == 4 && lb <= 2 && lc <= 2 {
                valid_ymd(a, b, c)
            } else if lc == 4 && la <= 2 && lb <= 2 {
                valid_ymd(c, b, a) || valid_ymd(c, a, b)
            } else {
                false
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors follow the Gregorian calendar rules (ISO 8601 / ISO 2015): leap years are divisible by 4,
    // except centuries not divisible by 400.
    #[test]
    fn calendar_vectors() {
        assert!(pii_dob_date(b"1985-07-23"));
        assert!(pii_dob_date(b"23/07/1985"));
        assert!(pii_dob_date(b"07/23/1985"));
        assert!(pii_dob_date(b"3.7.1985"));
        assert!(pii_dob_date(b"29 February 1988"));
        assert!(pii_dob_date(b"2000-02-29"));
        assert!(pii_dob_date(b"July 23, 1985"));
        assert!(pii_dob_date(b"5th March 1990"));
        assert!(pii_dob_date("23 de julio de 1985".as_bytes()));
        assert!(pii_dob_date("23 juillet 1985".as_bytes()));
        assert!(pii_dob_date(b"1900-01-01"));
        assert!(!pii_dob_date(b"1900-02-29"));
        assert!(!pii_dob_date(b"1985-02-29"));
        assert!(!pii_dob_date(b"1985-02-30"));
        assert!(!pii_dob_date(b"31/04/1985"));
        assert!(!pii_dob_date(b"13/13/1985"));
        assert!(!pii_dob_date(b"1899-12-31"));
        assert!(!pii_dob_date(b"2031-01-01"));
        assert!(!pii_dob_date(b"07/23/85"));
        assert!(!pii_dob_date(b"5 Marsh 1985"));
        assert!(!pii_dob_date(b"0/5/1985"));
    }
}
