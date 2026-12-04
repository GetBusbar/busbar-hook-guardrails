// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bank identifier checks: IBAN country lengths, ABA routing 3-7-1 checksum, BIC country code.

use super::{digits, ValidatorFn};

/// This family's validators.
pub const VALIDATORS: &[(&str, ValidatorFn)] = &[
    ("bank_iban_length", bank_iban_length),
    ("bank_aba_371", bank_aba_371),
    ("bank_bic_country", bank_bic_country),
];

/// IBAN length per country (SWIFT IBAN registry): country code followed by total length.
const IBAN_LENGTHS: &str = "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BI27 BR29 BY28 CH21 CR22 CY28 CZ24 \
DE22 DJ27 DK18 DO28 EE20 EG29 ES24 FI18 FK18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HN28 HR21 HU28 IE22 IL23 IQ23 \
IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MN20 MR27 MT31 MU30 NI28 NL18 \
NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 RU33 SA24 SC31 SD18 SE24 SI19 SK24 SM27 SO23 ST25 SV28 TL23 TN24 \
TR26 UA29 VA22 VG24 XK20 YE30";

/// ISO 3166-1 alpha-2 codes plus XK (Kosovo), the country part of a BIC.
const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO \
BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER \
ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN \
IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH \
MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN \
PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ \
TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW XK";

/// The IBAN's country is registered and its length (spaces ignored) matches that country's length.
pub fn bank_iban_length(b: &[u8]) -> bool {
    let compact: smallvec::SmallVec<[u8; 40]> = b
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let cc = [
        compact[0].to_ascii_uppercase(),
        compact[1].to_ascii_uppercase(),
    ];
    IBAN_LENGTHS.split(' ').any(|e| {
        let e = e.as_bytes();
        e.len() == 4
            && e[..2] == cc
            && std::str::from_utf8(&e[2..])
                .ok()
                .and_then(|n| n.parse::<usize>().ok())
                == Some(compact.len())
    })
}

/// ABA routing number: nine digits, 3-7-1 weighted sum divisible by 10, and a Federal Reserve routing
/// prefix (00-12, 21-32, 61-72, 80). All zeros is a placeholder, not a number.
pub fn bank_aba_371(b: &[u8]) -> bool {
    let Some(d) = digits(b) else { return false };
    if d.len() != 9 || d.iter().all(|&x| x == 0) {
        return false;
    }
    let prefix = d[0] * 10 + d[1];
    if !matches!(prefix, 0..=12 | 21..=32 | 61..=72 | 80) {
        return false;
    }
    const W: [u32; 9] = [3, 7, 1, 3, 7, 1, 3, 7, 1];
    let sum: u32 = d.iter().zip(W.iter()).map(|(&x, &w)| x as u32 * w).sum();
    sum.is_multiple_of(10)
}

/// BIC structure: 4 letters (institution), 2 letters (a real ISO country), 2 alphanumerics (location),
/// optionally 3 alphanumerics (branch). Uppercase.
pub fn bank_bic_country(b: &[u8]) -> bool {
    if b.len() != 8 && b.len() != 11 {
        return false;
    }
    if !b[..6].iter().all(u8::is_ascii_uppercase)
        || !b[6..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return false;
    }
    let cc = &b[4..6];
    COUNTRIES.split(' ').any(|c| c.as_bytes() == cc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iban_length_vectors() {
        // Examples from the SWIFT IBAN registry / ECBS.
        assert!(bank_iban_length(b"GB82 WEST 1234 5698 7654 32"));
        assert!(bank_iban_length(b"DE89370400440532013000"));
        assert!(bank_iban_length(b"FR1420041010050500013M02606"));
        assert!(bank_iban_length(b"NO9386011117947"));
        assert!(bank_iban_length(b"HN88CABF00000000000250005469"));
        assert!(!bank_iban_length(b"DE8937040044053201300"));
        assert!(!bank_iban_length(b"ZZ89370400440532013000"));
    }

    #[test]
    fn aba_vectors() {
        // Published routing numbers (JPMorgan Chase NY, Wells Fargo, Bank of America CA).
        assert!(bank_aba_371(b"021000021"));
        assert!(bank_aba_371(b"121000248"));
        assert!(bank_aba_371(b"026009593"));
        assert!(!bank_aba_371(b"021000022"));
        assert!(!bank_aba_371(b"991234560"));
        assert!(!bank_aba_371(b"02100002"));
    }

    #[test]
    fn bic_vectors() {
        assert!(bank_bic_country(b"DEUTDEFF"));
        assert!(bank_bic_country(b"DEUTDEFF500"));
        assert!(bank_bic_country(b"CHASUS33"));
        assert!(!bank_bic_country(b"CONSULTS"));
        assert!(!bank_bic_country(b"deutdeff"));
        assert!(!bank_bic_country(b"DEUTDEFF5"));
    }
}
