// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! US SSN and ITIN structural rules (format class: these exclude impossible values, there is no checksum).

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] =
    &[("ssn_ranges", ssn_ranges), ("itin_ranges", itin_ranges)];

/// Split a candidate into (area, group, serial) numbers. `None` unless it holds exactly nine digits.
fn parts(b: &[u8]) -> Option<(u32, u32, u32)> {
    let d = digits(b)?;
    if d.len() != 9 {
        return None;
    }
    let n = |s: &[u8]| s.iter().fold(0u32, |a, &x| a * 10 + x as u32);
    Some((n(&d[0..3]), n(&d[3..5]), n(&d[5..9])))
}

/// SSN structure: area not 000, 666 or 900-999; group not 00; serial not 0000; and not one of the numbers
/// that were published in advertising or on sample cards (078-05-1120, 219-09-9999, 457-55-5462).
pub fn ssn_ranges(b: &[u8]) -> bool {
    let Some((area, group, serial)) = parts(b) else {
        return false;
    };
    if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
        return false;
    }
    !matches!(
        (area, group, serial),
        (78, 5, 1120) | (219, 9, 9999) | (457, 55, 5462)
    )
}

/// ITIN structure: area 9xx, group 50-65, 70-88, 90-92 or 94-99 (IRS Pub. 1915 / Form W-7 instructions).
pub fn itin_ranges(b: &[u8]) -> bool {
    let Some((area, group, _serial)) = parts(b) else {
        return false;
    };
    (900..=999).contains(&area) && matches!(group, 50..=65 | 70..=88 | 90..=92 | 94..=99)
}

#[cfg(test)]
mod tests {
    use super::*;

    // SSA structural rules (SSA "SSN randomization" notice, 2011) and the published advertising numbers.
    #[test]
    fn ssn_vectors() {
        assert!(ssn_ranges(b"123-45-6789"));
        assert!(ssn_ranges(b"123 45 6789"));
        assert!(!ssn_ranges(b"000-12-3456"));
        assert!(!ssn_ranges(b"666-12-3456"));
        assert!(!ssn_ranges(b"900-12-3456"));
        assert!(!ssn_ranges(b"999-12-3456"));
        assert!(!ssn_ranges(b"123-00-3456"));
        assert!(!ssn_ranges(b"123-45-0000"));
        assert!(!ssn_ranges(b"078-05-1120"));
        assert!(!ssn_ranges(b"219-09-9999"));
        assert!(!ssn_ranges(b"457-55-5462"));
        assert!(!ssn_ranges(b"123-45-678"));
        assert!(!ssn_ranges(b"12a-45-6789"));
    }

    // IRS Form W-7 instructions: ITINs start with 9 and have 50-65, 70-88, 90-92 or 94-99 in digits 4-5.
    #[test]
    fn itin_vectors() {
        assert!(itin_ranges(b"900-50-1234"));
        assert!(itin_ranges(b"912-65-1234"));
        assert!(itin_ranges(b"912-70-1234"));
        assert!(itin_ranges(b"912-88-1234"));
        assert!(itin_ranges(b"912-90-1234"));
        assert!(itin_ranges(b"912-92-1234"));
        assert!(itin_ranges(b"999-94-1234"));
        assert!(itin_ranges(b"999-99-1234"));
        assert!(!itin_ranges(b"912-49-1234"));
        assert!(!itin_ranges(b"912-66-1234"));
        assert!(!itin_ranges(b"912-69-1234"));
        assert!(!itin_ranges(b"912-89-1234"));
        assert!(!itin_ranges(b"912-93-1234"));
        assert!(!itin_ranges(b"812-70-1234"));
        assert!(!itin_ranges(b"912-70-123"));
    }
}
