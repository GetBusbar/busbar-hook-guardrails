// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ICAO Doc 9303 machine-readable zone checks (TD1, TD2, TD3): 7-3-1 check digits on the document number,
//! the dates of birth and expiry, the optional data (TD3) and the composite.

use super::ValidatorFn;

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[
    ("icao_mrz_td1", icao_mrz_td1),
    ("icao_mrz_td2", icao_mrz_td2),
    ("icao_mrz_td3", icao_mrz_td3),
];

/// Character value for the 7-3-1 scheme: digits 0-9, letters 10-35, filler `<` 0.
fn value(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'A'..=b'Z' => Some(u32::from(c - b'A') + 10),
        b'<' => Some(0),
        _ => None,
    }
}

/// The 7-3-1 check digit over the concatenation of `parts`.
fn check_digit(parts: &[&[u8]]) -> Option<u8> {
    const W: [u32; 3] = [7, 3, 1];
    let mut sum = 0u32;
    let mut i = 0usize;
    for part in parts {
        for &c in *part {
            sum += value(c)? * W[i % 3];
            i += 1;
        }
    }
    Some(b'0' + (sum % 10) as u8)
}

/// `field` followed by its check digit `cd` must agree (a filler check digit is accepted only for an empty field).
fn field_ok(field: &[u8], cd: u8) -> bool {
    if cd == b'<' {
        return field.iter().all(|&c| c == b'<');
    }
    check_digit(&[field]) == Some(cd)
}

/// The days in `month`, or `None` when there is no such month.
fn days_in(month: u8, leap: bool) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if leap => Some(29),
        2 => Some(28),
        _ => None,
    }
}

/// The value of two digits, or `None` for anything else.
fn two_digits(p: &[u8]) -> Option<u8> {
    match p {
        [a @ b'0'..=b'9', b @ b'0'..=b'9'] => Some((a - b'0') * 10 + (b - b'0')),
        _ => None,
    }
}

/// A YYMMDD field: six digits with a calendar-valid month and day. Because MRZ dates omit the century,
/// year `00` permits February 29 (for 2000).
fn date_ok(d: &[u8]) -> bool {
    d.iter().all(u8::is_ascii_digit) && birth_date_ok(d)
}

/// A YYMMDD date of birth. ICAO 9303 writes a part that is not known as `<<`, so each part is two digits or
/// `<<`; the known ones must fit the calendar.
fn birth_date_ok(d: &[u8]) -> bool {
    if d.len() != 6 {
        return false;
    }
    let (yy, mm, dd) = (&d[0..2], &d[2..4], &d[4..6]);
    let (year, month, day) = (two_digits(yy), two_digits(mm), two_digits(dd));
    if [(yy, year), (mm, month), (dd, day)]
        .iter()
        .any(|(raw, n)| n.is_none() && *raw != b"<<")
    {
        return false;
    }
    // February 29 fits an unknown year.
    let leap = year.is_none_or(|y| y.is_multiple_of(4));
    let max_day = match month {
        Some(m) => days_in(m, leap),
        None => Some(31),
    };
    max_day.is_some_and(|max| day.is_none_or(|n| (1..=max).contains(&n)))
}

fn sex_ok(c: u8) -> bool {
    matches!(c, b'M' | b'F' | b'X' | b'<')
}

/// Split the candidate into exactly `n` lines of `len` bytes (a `\r` before the newline is tolerated).
fn lines(b: &[u8], n: usize, len: usize) -> Option<smallvec::SmallVec<[&[u8]; 3]>> {
    let mut out: smallvec::SmallVec<[&[u8]; 3]> = smallvec::SmallVec::new();
    for l in b.split(|&c| c == b'\n') {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        if l.len() != len {
            return None;
        }
        out.push(l);
    }
    (out.len() == n).then_some(out)
}

/// The shared second-line fields of TD2 and TD3: `l` starts with the document number block, then nationality,
/// date of birth, sex and expiry. Returns false when any field or check digit fails.
fn common_ok(l: &[u8]) -> bool {
    field_ok(&l[0..9], l[9])
        && birth_date_ok(&l[13..19])
        && field_ok(&l[13..19], l[19])
        && sex_ok(l[20])
        && date_ok(&l[21..27])
        && field_ok(&l[21..27], l[27])
}

/// A TD3 (passport book, 2 x 44) MRZ.
pub fn icao_mrz_td3(b: &[u8]) -> bool {
    let Some(l) = lines(b, 2, 44) else {
        return false;
    };
    let l2 = l[1];
    common_ok(l2)
        && field_ok(&l2[28..42], l2[42])
        && check_digit(&[&l2[0..10], &l2[13..20], &l2[21..43]]) == Some(l2[43])
}

/// A TD2 (2 x 36) MRZ.
pub fn icao_mrz_td2(b: &[u8]) -> bool {
    let Some(l) = lines(b, 2, 36) else {
        return false;
    };
    let l2 = l[1];
    common_ok(l2) && check_digit(&[&l2[0..10], &l2[13..20], &l2[21..35]]) == Some(l2[35])
}

/// A TD1 (ID card, 3 x 30) MRZ. A document number longer than nine characters overflows into the optional
/// data of line 1 (check digit position `<`); that form is handled.
pub fn icao_mrz_td1(b: &[u8]) -> bool {
    let Some(l) = lines(b, 3, 30) else {
        return false;
    };
    let (l1, l2) = (l[0], l[1]);
    let doc_ok = if l1[14] == b'<' {
        // Extended number: characters after position 15 up to the first filler, the last being the check digit.
        let opt = &l1[15..30];
        let end = opt.iter().position(|&c| c == b'<').unwrap_or(opt.len());
        if end == 0 {
            return false;
        }
        let mut num: smallvec::SmallVec<[u8; 24]> = smallvec::SmallVec::new();
        num.extend_from_slice(&l1[5..14]);
        num.extend_from_slice(&opt[..end - 1]);
        check_digit(&[&num]) == Some(opt[end - 1])
    } else {
        field_ok(&l1[5..14], l1[14])
    };
    doc_ok
        && birth_date_ok(&l2[0..6])
        && field_ok(&l2[0..6], l2[6])
        && sex_ok(l2[7])
        && date_ok(&l2[8..14])
        && field_ok(&l2[8..14], l2[14])
        && check_digit(&[&l1[5..30], &l2[0..7], &l2[8..15], &l2[18..29]]) == Some(l2[29])
}

#[cfg(test)]
mod tests {
    use super::*;

    // ICAO Doc 9303 Part 4 (TD3) specimen, and the earlier-edition specimen with a '<' in the document number.
    const TD3: &[u8] = b"P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10";
    const TD3_OLD: &[u8] = b"P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C<3UTO6908061F9406236ZE184226B<<<<<14";
    // ICAO Doc 9303 Part 5 (TD2) specimen.
    const TD2: &[u8] =
        b"I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<\nD231458907UTO7408122F1204159<<<<<<<6";
    // ICAO Doc 9303 Part 5 (TD1) specimen.
    const TD1: &[u8] = b"I<UTOD231458907<<<<<<<<<<<<<<<\n7408122F1204159UTO<<<<<<<<<<<6\nERIKSSON<<ANNA<MARIA<<<<<<<<<<";

    #[test]
    fn specimens() {
        assert!(icao_mrz_td3(TD3));
        assert!(icao_mrz_td3(TD3_OLD));
        assert!(icao_mrz_td2(TD2));
        assert!(icao_mrz_td1(TD1));
    }

    #[test]
    fn crlf_is_tolerated() {
        let s = String::from_utf8_lossy(TD3).replace('\n', "\r\n");
        assert!(icao_mrz_td3(s.as_bytes()));
    }

    #[test]
    fn bad_check_digits_fail() {
        // Document number check digit.
        assert!(!icao_mrz_td3(b"P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C37UTO7408122F1204159ZE184226B<<<<<10"));
        // Date of birth.
        assert!(!icao_mrz_td3(b"P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408123F1204159ZE184226B<<<<<10"));
        // Composite.
        assert!(!icao_mrz_td3(b"P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<11"));
        assert!(!icao_mrz_td2(
            b"I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<\nD231458907UTO7408122F1204159<<<<<<<7"
        ));
        assert!(!icao_mrz_td1(b"I<UTOD231458908<<<<<<<<<<<<<<<\n7408122F1204159UTO<<<<<<<<<<<6\nERIKSSON<<ANNA<MARIA<<<<<<<<<<"));
        assert!(!icao_mrz_td1(b"I<UTOD231458907<<<<<<<<<<<<<<<\n7408122F1204159UTO<<<<<<<<<<<5\nERIKSSON<<ANNA<MARIA<<<<<<<<<<"));
    }

    #[test]
    fn wrong_shape_fails() {
        assert!(!icao_mrz_td3(TD2));
        assert!(!icao_mrz_td2(TD3));
        assert!(!icao_mrz_td1(TD3));
        assert!(!icao_mrz_td3(
            b"L898902C36UTO7408122F1204159ZE184226B<<<<<10"
        ));
    }

    #[test]
    fn check_digit_basics() {
        assert_eq!(check_digit(&[b"L898902C3"]), Some(b'6'));
        assert_eq!(check_digit(&[b"740812"]), Some(b'2'));
        assert_eq!(check_digit(&[b"120415"]), Some(b'9'));
        assert_eq!(check_digit(&[b"a"]), None);
    }

    #[test]
    fn calendar_dates_are_checked() {
        assert!(date_ok(b"240229"));
        assert!(date_ok(b"000229"));
        assert!(date_ok(b"250430"));
        assert!(!date_ok(b"250431"));
        assert!(!date_ok(b"250229"));
        assert!(!date_ok(b"250230"));
        assert!(!date_ok(b"250010"));
        assert!(!date_ok(b"251301"));
        assert!(!date_ok(b"250100"));
    }

    /// The TD3 specimen with another second line.
    fn td3(l2: &str) -> bool {
        icao_mrz_td3(format!("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\n{l2}").as_bytes())
    }

    #[test]
    fn g3_unknown_birth_date_parts_are_accepted() {
        // ICAO 9303 writes an unknown year, month or day of birth as `<<`. All check digits below are correct.
        for l2 in [
            "L898902C36UTO<<<<<<0F1204159ZE184226B<<<<<10",
            "L898902C36UTO74<<<<1F1204159ZE184226B<<<<<18",
            "L898902C36UTO7402<<5F1204159ZE184226B<<<<<16",
            "L898902C36UTO<<02299F1204159ZE184226B<<<<<18",
            "L898902C36UTO74<<311F1204159ZE184226B<<<<<18",
        ] {
            assert!(td3(l2), "{l2}");
        }
        assert!(icao_mrz_td2(
            b"I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<\nD231458907UTO<<<<<<0F1204159<<<<<<<6"
        ));
        assert!(icao_mrz_td1(b"I<UTOD231458907<<<<<<<<<<<<<<<\n<<<<<<0F1204159UTO<<<<<<<<<<<6\nERIKSSON<<ANNA<MARIA<<<<<<<<<<"));
        assert!(icao_mrz_td1(b"I<UTOD231458907<<<<<<<<<<<<<<<\n74<<<<1F1204159UTO<<<<<<<<<<<4\nERIKSSON<<ANNA<MARIA<<<<<<<<<<"));
    }

    #[test]
    fn g3_bad_birth_dates_and_unknown_expiry_still_fail() {
        for l2 in [
            // Half a pair, a month of 13, days past the month's end, and a day of 32.
            "L898902C36UTO7<<<<<9F1204159ZE184226B<<<<<18",
            "L898902C36UTO<<13<<2F1204159ZE184226B<<<<<12",
            "L898902C36UTO<<02303F1204159ZE184226B<<<<<18",
            "L898902C36UTO7502293F1204159ZE184226B<<<<<16",
            "L898902C36UTO74<<322F1204159ZE184226B<<<<<18",
            // An expiry date is never unknown.
            "L898902C36UTO7408122F<<<<<<0ZE184226B<<<<<10",
        ] {
            assert!(!td3(l2), "{l2}");
        }
    }
}
