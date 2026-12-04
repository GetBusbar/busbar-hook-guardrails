// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Email address shape checks for `pii.email`: the rules a regex can't express cheaply.
//!
//! Limits follow RFC 5321 section 4.5.3.1 (local part 64 octets, total 254 characters) and RFC 1035 /
//! RFC 5890 (labels of 1..=63, no leading or trailing hyphen). Labels and the total are counted in characters,
//! as the pattern and the guarantee count them: RFC 5890 bounds the punycode A-label in octets, not the UTF-8
//! bytes of a Unicode label, so a byte count would drop valid internationalised addresses.

use super::ValidatorFn;
use unicode_normalization::char::is_combining_mark;

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[("email_shape", email_shape)];

/// TLDs that never belong to a deliverable public address (RFC 2606, RFC 6761, RFC 6762, common LAN names).
const RESERVED_TLDS: &[&str] = &[
    "localhost",
    "example",
    "localdomain",
    "local",
    "internal",
    "invalid",
    "test",
    "lan",
    "home",
    "corp",
    "intranet",
];

/// File extensions that are not TLDs, so `image@2x.png` and `app@bundle.js` are not addresses.
const FILE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico", "tif", "tiff", "avif", "heic", "css",
    "scss", "js", "mjs", "cjs", "jsx", "tsx", "json", "html", "htm", "xml", "yml", "yaml", "toml",
    "txt", "log", "pdf", "woff", "woff2", "ttf", "eot", "otf", "map", "mp3", "mp4", "wav", "webm",
    "gz", "tgz", "tar", "rpm", "deb", "lock", "psd", "sketch", "eps", "apng", "jxl", "icns",
];

/// A syntactically plausible address: sane lengths, label shape, a letters-only TLD that isn't reserved or a
/// file extension, and not a dotted version string.
pub fn email_shape(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    if s.chars().count() > 254 || local.is_empty() || local.len() > 64 {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    // The prefix of a string literal (`f'alice@example.com'`) is not part of the address. Rejecting the candidate makes
    // the search resume after it.
    if matches!(
        local.as_bytes(),
        [
            b'b' | b'B' | b'f' | b'F' | b'r' | b'R' | b'u' | b'U',
            b'\'',
            ..
        ]
    ) {
        return false;
    }
    // The 254-character total above already holds the domain to at most 252 characters.
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for l in &labels {
        if l.is_empty() || l.chars().count() > 63 || l.starts_with('-') || l.ends_with('-') {
            return false;
        }
        // IDN labels may hold combining marks that are not Alphabetic (Indic viramas) and, under RFC 5892
        // CONTEXTJ, ZERO WIDTH NON-JOINER and JOINER.
        if !l.chars().all(|c| {
            c == '-'
                || c.is_alphanumeric()
                || is_combining_mark(c)
                || c == '\u{200C}'
                || c == '\u{200D}'
        }) {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    let tld_lower = tld.to_lowercase();
    if let Some(rest) = tld_lower.strip_prefix("xn--") {
        if rest.len() < 2 || !rest.bytes().all(|c| c == b'-' || c.is_ascii_alphanumeric()) {
            return false;
        }
    } else if tld.chars().count() < 2
        || !tld
            .chars()
            .all(|c| c.is_alphabetic() || is_combining_mark(c))
    {
        return false;
    }
    if RESERVED_TLDS.contains(&tld_lower.as_str()) || FILE_EXTENSIONS.contains(&tld_lower.as_str())
    {
        return false;
    }
    // Dotted version strings such as `pkg@1.2.final`.
    let numeric = |l: &str| l.bytes().all(|c| c.is_ascii_digit());
    if labels.len() >= 3 && numeric(labels[0]) && numeric(labels[1]) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::email_shape;

    fn ok(s: &str) -> bool {
        email_shape(s.as_bytes())
    }

    #[test]
    fn accepts_addresses() {
        // RFC 5321 / RFC 5322 style examples and plus-addressing.
        assert!(ok("alice@example.com"));
        assert!(ok("first.last+tag@mail.example.co.uk"));
        assert!(ok("x1@163.com"));
        assert!(ok("jose@bücher.de"));
        assert!(ok("me@例え.日本"));
        assert!(ok("user@example.xn--p1ai"));
    }

    #[test]
    fn rejects_non_addresses() {
        assert!(!ok("user@localhost"));
        assert!(!ok("user@host.localdomain"));
        assert!(!ok("image@2x.png"));
        assert!(!ok("react@18.2.0"));
        assert!(!ok("pkg@1.2.final"));
        assert!(!ok("user@example.c"));
        assert!(!ok("user.@example.com"));
        assert!(!ok("a..b@example.com"));
        assert!(!ok("user@-example.com"));
        assert!(!ok("user@example-.com"));
    }

    #[test]
    fn idn_marks_and_hyphenated_punycode() {
        // Indic viramas (U+094D, U+0BCD) are marks, not Alphabetic: labels and TLDs holding them are valid.
        assert!(ok("user@हिन्दी.भारत"));
        assert!(ok("user@example.இந்தியா"));
        // Delegated punycode TLDs may contain a hyphen.
        assert!(ok("anna@bank.xn--vermgensberatung-pwb"));
        // RFC 2606 reserves .example as a TLD.
        assert!(!ok("user@mail.example"));
    }

    #[test]
    fn enforces_limits() {
        let long_local = format!("{}@example.com", "a".repeat(65));
        assert!(!ok(&long_local));
        let long_label = format!("a@{}.com", "b".repeat(64));
        assert!(!ok(&long_label));
        let max_label = format!("a@{}.com", "b".repeat(63));
        assert!(ok(&max_label));
    }

    #[test]
    fn unicode_labels_are_counted_in_characters() {
        // 33 Cyrillic letters are 66 UTF-8 bytes but 33 characters: within the 63-character label limit.
        let cyrillic = format!("user@{}.com", "д".repeat(33));
        assert!(ok(&cyrillic));
        let cjk = format!("user@{}.jp", "例".repeat(30));
        assert!(ok(&cjk));
        let too_long = format!("user@{}.com", "д".repeat(64));
        assert!(!ok(&too_long));
    }

    #[test]
    fn g3_digits_and_x_as_a_first_label_are_not_an_asset_name() {
        assert!(ok("bob@10x.ai"));
        assert!(ok("alice@1x.tech"));
        assert!(ok("carol@10x.company.com"));
        for name in [
            "image@2x.png",
            "hero@3x.jpg",
            "icon@2x.psd",
            "icon@2x.sketch",
            "icon@2x.eps",
            "icon@2x.apng",
            "icon@2x.jxl",
            "icon@2x.icns",
        ] {
            assert!(!ok(name), "{name}");
        }
    }
}
