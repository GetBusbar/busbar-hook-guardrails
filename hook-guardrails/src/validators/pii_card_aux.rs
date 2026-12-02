// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Magnetic-stripe track 1 and track 2 structure (ISO/IEC 7813, ISO/IEC 7811-2/-6): sentinels, field
//! separators, expiry month and a Luhn-checked PAN.

use super::checksums::luhn;
use super::ValidatorFn;

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[("track_data", track_data)];

/// A PAN of 13 to 19 digits that passes Luhn.
fn pan_ok(p: &[u8]) -> bool {
    (13..=19).contains(&p.len()) && p.iter().all(|c| c.is_ascii_digit()) && luhn(p)
}

/// `YYMMSSS` at the start: seven digits and a month of 01 to 12.
fn expiry_service_ok(r: &[u8]) -> bool {
    if r.len() < 7 || !r[..7].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let month = (r[2] - b'0') * 10 + (r[3] - b'0');
    (1..=12).contains(&month)
}

/// Track 1 after the optional `%`: `B` PAN `^` NAME `^` YYMM SSS discretionary.
fn track1(s: &[u8]) -> bool {
    let mut it = s.split(|&c| c == b'^');
    let (Some(head), Some(name), Some(rest), None) = (it.next(), it.next(), it.next(), it.next())
    else {
        return false;
    };
    let pan = match head.split_first() {
        Some((b'B', pan)) => pan,
        _ => return false,
    };
    pan_ok(pan)
        && (2..=26).contains(&name.len())
        && rest.len() <= 47
        && rest.iter().all(|c| c.is_ascii_alphanumeric())
        && expiry_service_ok(rest)
}

/// Track 2 after the optional `;`: PAN `=` YYMM SSS discretionary.
fn track2(s: &[u8]) -> bool {
    let mut it = s.split(|&c| c == b'=');
    let (Some(pan), Some(rest), None) = (it.next(), it.next(), it.next()) else {
        return false;
    };
    pan_ok(pan)
        && rest.len() <= 40
        && rest.iter().all(|c| c.is_ascii_digit())
        && expiry_service_ok(rest)
}

/// A whole track record, with or without its start (`%`, `;`) and end (`?`) sentinels.
pub fn track_data(b: &[u8]) -> bool {
    let mut s = b;
    if let [rest @ .., b'?'] = s {
        s = rest;
    }
    match s.first() {
        Some(b'%') => track1(&s[1..]),
        Some(b'B') => track1(s),
        Some(b';') => track2(&s[1..]),
        Some(c) if c.is_ascii_digit() => track2(s),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Layouts per ISO/IEC 7813 (track 1: %B PAN ^ NAME ^ YYMMSSS discretionary ?; track 2: ; PAN = YYMMSSS
    // discretionary ?). PANs are the networks' published test numbers (Visa 4111111111111111, Mastercard
    // 5555555555554444, Amex 378282246310005).
    #[test]
    fn track2_accepts() {
        assert!(track_data(b";4111111111111111=25121011234567890?"));
        assert!(track_data(b"4111111111111111=25121011234567890"));
        assert!(track_data(b";5555555555554444=3009201123456?"));
        assert!(track_data(b";378282246310005=2701201000000?"));
    }

    #[test]
    fn track1_accepts() {
        assert!(track_data(b"%B4111111111111111^DOE/JOHN^2512101123456789?"));
        assert!(track_data(b"B4111111111111111^DOE/JOHN^2512101"));
        assert!(track_data(
            b"%B378282246310005^SMITH/ANN MRS^2701201000000000000?"
        ));
    }

    #[test]
    fn rejects() {
        // Luhn failure.
        assert!(!track_data(b";4111111111111112=25121011234567890?"));
        assert!(!track_data(
            b"%B4111111111111112^DOE/JOHN^2512101123456789?"
        ));
        // Month 13 and month 00.
        assert!(!track_data(b";4111111111111111=25131011234567890?"));
        assert!(!track_data(b";4111111111111111=25001011234567890?"));
        // Too little after the separator.
        assert!(!track_data(b";4111111111111111=251210?"));
        // Short name, missing separators, extra separators.
        assert!(!track_data(b"%B4111111111111111^D^2512101123456789?"));
        assert!(!track_data(b"%B4111111111111111^DOE/JOHN"));
        assert!(!track_data(b";4111111111111111=2512101=1?"));
        // Not a track.
        assert!(!track_data(b""));
        assert!(!track_data(b"?"));
        assert!(!track_data(b"hello"));
    }
}
