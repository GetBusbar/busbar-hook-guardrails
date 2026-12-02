// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IP address checks: strict `std::net` parsing, minus addresses that identify nothing (unspecified,
//! loopback, broadcast, subnet masks).

use std::net::{Ipv4Addr, Ipv6Addr};

use super::ValidatorFn;

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] =
    &[("pii_ip_v4", pii_ip_v4), ("pii_ip_v6", pii_ip_v6)];

/// A well-formed dotted-quad IPv4 address (no leading zeros) that is not 0.0.0.0, loopback, broadcast or a
/// contiguous subnet mask. Private, link-local and documentation ranges pass.
pub fn pii_ip_v4(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    let Ok(ip) = s.parse::<Ipv4Addr>() else {
        return false;
    };
    if ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() {
        return false;
    }
    // A netmask has its set bits contiguous from the top: the inverse is 2^k - 1.
    let inv = !u32::from(ip);
    inv & inv.wrapping_add(1) != 0
}

/// A well-formed IPv6 address containing at least one decimal digit (so `a::b` paths do not count) that is
/// not `::` or `::1`.
pub fn pii_ip_v6(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    if !b.iter().any(u8::is_ascii_digit) {
        return false;
    }
    let Ok(ip) = s.parse::<Ipv6Addr>() else {
        return false;
    };
    !(ip.is_unspecified() || ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4() {
        // RFC 5737 documentation addresses and RFC 1918 private addresses.
        assert!(pii_ip_v4(b"192.0.2.1"));
        assert!(pii_ip_v4(b"198.51.100.23"));
        assert!(pii_ip_v4(b"10.0.0.1"));
        assert!(pii_ip_v4(b"192.168.1.1"));
        assert!(pii_ip_v4(b"8.8.8.8"));
        assert!(!pii_ip_v4(b"0.0.0.0"));
        assert!(!pii_ip_v4(b"127.0.0.1"));
        assert!(!pii_ip_v4(b"255.255.255.255"));
        assert!(!pii_ip_v4(b"255.255.255.0"));
        assert!(!pii_ip_v4(b"256.1.1.1"));
        assert!(!pii_ip_v4(b"1.2.3"));
        assert!(!pii_ip_v4(b"1.2.3.4.5"));
        assert!(!pii_ip_v4(b"01.2.3.4"));
    }

    #[test]
    fn v6() {
        // RFC 3849 documentation prefix; RFC 4291 text forms.
        assert!(pii_ip_v6(b"2001:db8::1"));
        assert!(pii_ip_v6(b"2001:0db8:85a3:0000:0000:8a2e:0370:7334"));
        assert!(pii_ip_v6(b"fe80::1"));
        assert!(pii_ip_v6(b"::ffff:192.0.2.1"));
        assert!(!pii_ip_v6(b"::"));
        assert!(!pii_ip_v6(b"::1"));
        assert!(!pii_ip_v6(b"a::b"));
        assert!(!pii_ip_v6(b"12:30:45"));
        assert!(!pii_ip_v6(b"aa:bb:cc:dd:ee:ff"));
    }
}
