// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Payment card checks: network prefix and length (ISO/IEC 7812 IINs, networks' published ranges).

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[("pan_prefix_length", pan_prefix_length)];

/// A PAN whose prefix and length match a major network.
pub fn pan_prefix_length(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    let n = d.len();
    let p = |k: usize| -> u32 { d.iter().take(k).fold(0u32, |a, &x| a * 10 + x as u32) };
    if !(12..=19).contains(&n) {
        return false;
    }
    // Visa.
    if d[0] == 4 {
        return matches!(n, 13 | 16 | 19);
    }
    // Mastercard 51–55, 2221–2720.
    if (51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4)) {
        return n == 16;
    }
    // American Express 34, 37.
    if matches!(p(2), 34 | 37) {
        return n == 15;
    }
    // Discover 6011, 644–649, 65; also 622126–622925.
    if p(4) == 6011
        || (644..=649).contains(&p(3))
        || p(2) == 65
        || (622126..=622925).contains(&p(6))
    {
        return (16..=19).contains(&n);
    }
    // JCB 3528–3589.
    if (3528..=3589).contains(&p(4)) {
        return (16..=19).contains(&n);
    }
    // Diners Club 300–305, 36, 38–39.
    if (300..=305).contains(&p(3)) || p(2) == 36 || (38..=39).contains(&p(2)) {
        return (14..=19).contains(&n);
    }
    // UnionPay 62.
    if p(2) == 62 {
        return (16..=19).contains(&n);
    }
    // Mir 2200–2204.
    if (2200..=2204).contains(&p(4)) {
        return (16..=19).contains(&n);
    }
    // Maestro 50, 56–69 (not caught above).
    if p(2) == 50 || (56..=69).contains(&p(2)) {
        return (12..=19).contains(&n);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        assert!(pan_prefix_length(b"4111111111111111"));
        assert!(pan_prefix_length(b"5555 5555 5555 4444"));
        assert!(pan_prefix_length(b"378282246310005"));
        assert!(pan_prefix_length(b"6011111111111117"));
        assert!(!pan_prefix_length(b"1234567812345678"));
        // Mir 2200–2204.
        assert!(pan_prefix_length(b"2200 7001 2345 6787"));
        assert!(!pan_prefix_length(b"2205700123456787"));
        assert!(!pan_prefix_length(b"41111111111111"));
    }
}
