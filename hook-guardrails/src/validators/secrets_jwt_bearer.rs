// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Structural checks for `secrets.jwt-bearer`: the JWT header and the shape of a bearer token.

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;

use super::ValidatorFn;

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[
    ("jwt_bearer_header", jwt_bearer_header),
    ("jwt_bearer_token_shape", jwt_bearer_token_shape),
];

/// Unpadded base64url; tolerant of non-zero trailing bits.
const B64URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// A JWT: three dot-separated segments; the first base64url-decodes to a JSON object with a string `alg`
/// (RFC 7515 section 4.1.1); the second is valid base64url.
pub fn jwt_bearer_header(b: &[u8]) -> bool {
    let mut parts = b.split(|&c| c == b'.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if s.is_empty() {
        return false;
    }
    let Ok(header) = B64URL.decode(h) else {
        return false;
    };
    let Ok(serde_json::Value::Object(o)) = serde_json::from_slice::<serde_json::Value>(&header)
    else {
        return false;
    };
    if !o.get("alg").is_some_and(|a| a.is_string()) {
        return false;
    }
    B64URL.decode(p).is_ok()
}

/// A bearer token is not a plain word: it needs at least two of lowercase, uppercase, digit and symbol.
pub fn jwt_bearer_token_shape(b: &[u8]) -> bool {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut other = false;
    for &c in b {
        match c {
            b'a'..=b'z' => lower = true,
            b'A'..=b'Z' => upper = true,
            b'0'..=b'9' => digit = true,
            _ => other = true,
        }
    }
    [lower, upper, digit, other].iter().filter(|&&x| x).count() >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    // The jwt.io example token (RFC 7519 style HS256 sample).
    #[test]
    fn jwt_vectors() {
        assert!(jwt_bearer_header(
            b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        ));
        // RFC 7519 section 6.1 unsecured JWT header {"alg":"none"} (with a signature segment here).
        assert!(jwt_bearer_header(
            b"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.AbCdEf"
        ));
        // Header without "alg".
        assert!(!jwt_bearer_header(
            b"eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxIn0.AbCdEf"
        ));
        // Header that is not JSON.
        assert!(!jwt_bearer_header(
            b"eyJhYmNkZWZnaGlq.eyJzdWIiOiIxIn0.AbCdEf"
        ));
        // Wrong segment counts.
        assert!(!jwt_bearer_header(b"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0"));
        assert!(!jwt_bearer_header(
            b"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.a.b"
        ));
        assert!(!jwt_bearer_header(b"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."));
    }

    #[test]
    fn token_shape() {
        assert!(token_ok(b"9f8e7d6c5b4a39281706f5e4d3c2b1a0"));
        assert!(token_ok(b"AbCdEfGhIjKlMnOpQrSt"));
        assert!(!token_ok(b"authenticationrequired"));
        assert!(!token_ok(b"12345678901234567890"));
    }

    fn token_ok(b: &[u8]) -> bool {
        jwt_bearer_token_shape(b)
    }
}
