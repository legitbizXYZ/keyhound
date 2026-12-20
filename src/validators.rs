use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidatorKind {
    LuhnCard,
    UsSsn,
    Iban,
    UsRouting,
    Email,
    Phone,
    Bip39Mnemonic,
    Base32Secret,
    AwsKeyId,
}

pub fn validate(kind: ValidatorKind, candidate: &str) -> bool {
    match kind {
        ValidatorKind::LuhnCard => validate_luhn_card(candidate),
        ValidatorKind::UsSsn => validate_us_ssn(candidate),
        ValidatorKind::Iban => validate_iban(candidate),
        ValidatorKind::UsRouting => validate_us_routing(candidate),
        ValidatorKind::Email => validate_email(candidate),
        ValidatorKind::Phone => validate_phone(candidate),
        ValidatorKind::Bip39Mnemonic => validate_bip39(candidate),
        ValidatorKind::Base32Secret => validate_base32(candidate),
        ValidatorKind::AwsKeyId => validate_aws_key_id(candidate),
    }
}

/// 3.6% of AWS key ids contain no digit, so a digit cannot be required in general.
/// `ASIA` is also a word, though: `ASIAPACIFICNORTHEAST` is 20 capital letters.
pub fn validate_aws_key_id(raw: &str) -> bool {
    !raw.starts_with("ASIA") || raw.bytes().any(|b| b.is_ascii_digit())
}

/// RFC 4648 base32 (A-Z, 2-7, case-insensitive, optional trailing `=` padding) with
/// at least 16 payload chars (>= 80 bits, the TOTP minimum).
pub fn validate_base32(raw: &str) -> bool {
    let payload = raw.trim_end_matches('=');
    if payload.len() < 16 {
        return false;
    }
    payload
        .bytes()
        .all(|b| b.is_ascii_alphabetic() || (b'2'..=b'7').contains(&b))
}

/// Strips spaces and hyphens and verifies Luhn mod-10 checksum + known card network IIN/length.
pub fn validate_luhn_card(raw: &str) -> bool {
    let digits: Vec<u8> = raw
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();

    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }

    // Reject all-identical digits (e.g. 0000000000000000)
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }

    // Verify known payment card network prefix (IIN/BIN) & length
    if !matches_card_network(&digits) {
        return false;
    }

    // Luhn mod-10 algorithm
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn matches_card_network(d: &[u8]) -> bool {
    let len = d.len();
    let p1 = d[0];
    let p2 = d[0] as u16 * 10 + d[1] as u16;
    let p4 = d[0] as u32 * 1000 + d[1] as u32 * 100 + d[2] as u32 * 10 + d[3] as u32;

    // Visa: starts with 4, length 13, 16, or 19
    if p1 == 4 && (len == 13 || len == 16 || len == 19) {
        return true;
    }
    // Mastercard: 51-55 or 2221-2720, length 16
    if len == 16 && ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) {
        return true;
    }
    // American Express: 34 or 37, length 15
    if len == 15 && (p2 == 34 || p2 == 37) {
        return true;
    }
    // Discover: 6011, 65, or 644-649, length 16 or 19
    if (len == 16 || len == 19) && (p4 == 6011 || p2 == 65 || (6440..=6499).contains(&p4)) {
        return true;
    }
    // JCB: 3528-3589, length 16-19
    if (16..=19).contains(&len) && (3528..=3589).contains(&p4) {
        return true;
    }
    // Diners Club: 300-305, 36, 38, length 14
    if len == 14 && ((3000..=3059).contains(&p4) || p2 == 36 || p2 == 38) {
        return true;
    }
    false
}

/// Validates US SSN format rules (SSA area/group/serial exclusions + known dummy SSNs).
pub fn validate_us_ssn(raw: &str) -> bool {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 9 {
        return false;
    }
    // Known example/advertising SSNs
    if matches!(
        digits.as_str(),
        "123456789"
            | "987654321"
            | "078051120"
            | "219099999"
            | "111111111"
            | "222222222"
            | "333333333"
            | "444444444"
            | "555555555"
            | "777777777"
            | "888888888"
    ) {
        return false;
    }

    let area: u16 = digits[0..3].parse().unwrap_or(0);
    let group: u16 = digits[3..5].parse().unwrap_or(0);
    let serial: u16 = digits[5..9].parse().unwrap_or(0);

    // SSA never issues area 000, 666, or 900-999; group 00; or serial 0000
    if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
        return false;
    }
    true
}

/// Validates International Bank Account Number (IBAN) using ISO 13616 mod-97 checksum.
pub fn validate_iban(raw: &str) -> bool {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if !(15..=34).contains(&cleaned.len()) {
        return false;
    }
    let bytes = cleaned.as_bytes();
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1].is_ascii_alphabetic()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }

    // Move first 4 chars to end and compute mod 97 incrementally
    let rearranged = cleaned[4..].bytes().chain(cleaned[..4].bytes());
    let mut rem: u32 = 0;
    for b in rearranged {
        if b.is_ascii_digit() {
            rem = (rem * 10 + (b - b'0') as u32) % 97;
        } else if b.is_ascii_uppercase() {
            let val = (b - b'A' + 10) as u32;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Validates 9-digit US ABA bank routing number checksum and Federal Reserve symbol.
pub fn validate_us_routing(raw: &str) -> bool {
    let digits: Vec<u32> = raw
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| (b - b'0') as u32)
        .collect();
    if digits.len() != 9 || digits.iter().all(|&d| d == 0) {
        return false;
    }
    let prefix = digits[0] * 10 + digits[1];
    let valid_prefix = (0..=12).contains(&prefix)
        || (21..=32).contains(&prefix)
        || (61..=72).contains(&prefix)
        || prefix == 80;
    if !valid_prefix {
        return false;
    }
    let checksum = 3 * (digits[0] + digits[3] + digits[6])
        + 7 * (digits[1] + digits[4] + digits[7])
        + (digits[2] + digits[5] + digits[8]);
    checksum.is_multiple_of(10)
}

/// Filters out common placeholder/system email addresses to reduce PII noise.
pub fn validate_email(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let Some((local, domain)) = lower.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.split('.').any(str::is_empty)
        || local
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    const IGNORED_DOMAINS: &[&str] = &[
        "example.com",
        "example.org",
        "example.net",
        "test.com",
        "localhost",
        "invalid",
        "users.noreply.github.com",
        "placeholder.com",
        "domain.com",
        "email.com",
        "company.com",
    ];
    if IGNORED_DOMAINS
        .iter()
        .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
    {
        return false;
    }
    const IGNORED_LOCALS: &[&str] = &[
        "noreply",
        "no-reply",
        "donotreply",
        "postmaster",
        "webmaster",
        "hostmaster",
        "mailer-daemon",
        "user",
        "username",
        "yourname",
        "someone",
    ];
    if IGNORED_LOCALS.contains(&local) {
        return false;
    }
    true
}

/// Validates phone numbers while excluding fictional 555-01xx and trivial repeated/sequential numbers.
pub fn validate_phone(raw: &str) -> bool {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if !(10..=15).contains(&digits.len()) {
        return false;
    }
    if digits.bytes().all(|b| b == digits.as_bytes()[0]) {
        return false;
    }
    let is_fictional_555 = digits.starts_with("55501")
        || (digits.len() == 10 && &digits[3..8] == "55501")
        || (digits.len() == 11 && digits.starts_with('1') && &digits[4..9] == "55501");
    if digits.contains("1234567") || digits.contains("0000000") || is_fictional_555 {
        return false;
    }
    true
}

/// Verifies a BIP-39 mnemonic: 12/15/18/21/24 English wordlist words whose
/// trailing checksum bits match the SHA-256 of the encoded entropy.
pub fn validate_bip39(candidate: &str) -> bool {
    let mut idxs = Vec::with_capacity(24);
    for w in candidate.split_ascii_whitespace() {
        match bip39_index(w) {
            Some(i) => idxs.push(i),
            None => return false,
        }
    }
    bip39_checksum_ok(&idxs)
}

fn bip39_index(word: &str) -> Option<u16> {
    if !(3..=8).contains(&word.len()) {
        return None;
    }
    let lower = word.to_ascii_lowercase();
    crate::wordlists::bip39_english::BIP39
        .binary_search(&lower.as_str())
        .ok()
        .map(|i| i as u16)
}

/// `idxs` are 11-bit word indices; true when the length is valid and the checksum matches.
fn bip39_checksum_ok(idxs: &[u16]) -> bool {
    use sha2::{Digest, Sha256};
    if !matches!(idxs.len(), 12 | 15 | 18 | 21 | 24) {
        return false;
    }
    let total_bits = idxs.len() * 11;
    let cs_bits = total_bits / 33;
    let ent_bits = total_bits - cs_bits;

    // Pack the 11-bit indices MSB-first.
    let mut bytes = vec![0u8; total_bits.div_ceil(8)];
    for (i, &idx) in idxs.iter().enumerate() {
        for b in 0..11 {
            if (idx >> (10 - b)) & 1 == 1 {
                let pos = i * 11 + b;
                bytes[pos / 8] |= 0x80 >> (pos % 8);
            }
        }
    }

    let hash = Sha256::digest(&bytes[..ent_bits / 8]);
    let mask = 0xFFu8 << (8 - cs_bits);
    (bytes[ent_bits / 8] & mask) == (hash[0] & mask)
}

/// Finds valid BIP-39 mnemonics inside a run of words (separated by whitespace,
/// punctuation or list numbering), returning non-overlapping byte spans
/// `(start, end)` into `run`, trying windows of 24, 21, 18, 15, then 12 words at
/// each start.
pub fn find_bip39(run: &str) -> Vec<(usize, usize)> {
    let mut words: Vec<(usize, usize, Option<u16>)> = Vec::new();
    let mut start = None;
    for (i, c) in run.char_indices().chain(std::iter::once((run.len(), ' '))) {
        if !c.is_ascii_alphabetic() {
            if let Some(s) = start.take() {
                words.push((s, i, bip39_index(&run[s..i])));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }

    // Outside the plain lowercase layout the prefilter also matches keyword and
    // boolean lists, so a window must look like random words there.
    let plain = run.bytes().all(|b| b.is_ascii_lowercase() || b == b' ');

    // Every valid window (longest per start). Checksums collide by chance (1 in
    // 2^CS per window), so a stray in-wordlist word next to a real phrase can form
    // a bogus overlapping window. Overlapping windows are merged into their union
    // so the real mnemonic is always fully covered (and therefore fully redacted).
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for i in 0..words.len() {
        for len in [24usize, 21, 18, 15, 12] {
            if i + len > words.len() {
                continue;
            }
            let idxs: Option<Vec<u16>> = words[i..i + len].iter().map(|w| w.2).collect();
            if idxs.is_some_and(|v| {
                // Strictly ascending words are the wordlist itself (chance for a
                // real 12-word phrase: 1 in 12!).
                let sorted = v.windows(2).all(|p| p[0] < p[1]);
                let distinct = v.iter().collect::<std::collections::HashSet<_>>().len();
                !sorted && distinct >= if plain { 2 } else { len / 2 } && bip39_checksum_ok(&v)
            }) {
                let (s, e) = (words[i].0, words[i + len - 1].1);
                match spans.last_mut() {
                    Some(last) if s < last.1 => last.1 = last.1.max(e),
                    _ => spans.push((s, e)),
                }
                break;
            }
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_luhn_card() {
        // Valid Luhn Visa / Amex / Mastercard numbers
        assert!(validate_luhn_card("4532-0151-1283-0366"));
        assert!(validate_luhn_card("5425 2334 3010 9903"));
        assert!(validate_luhn_card("378282246310005"));
        // Invalid checksum
        assert!(!validate_luhn_card("4532-0151-1283-0367"));
        // All zeros
        assert!(!validate_luhn_card("0000-0000-0000-0000"));
        // Non-card prefix
        assert!(!validate_luhn_card("9999-9999-9999-9994"));
    }

    #[test]
    fn test_us_ssn() {
        assert!(validate_us_ssn("412-89-3421"));
        assert!(!validate_us_ssn("000-12-3456"));
        assert!(!validate_us_ssn("666-12-3456"));
        assert!(!validate_us_ssn("901-12-3456"));
        assert!(!validate_us_ssn("123-45-6789"));
        assert!(!validate_us_ssn("412-00-3421"));
        assert!(!validate_us_ssn("412-89-0000"));
    }

    #[test]
    fn test_iban() {
        assert!(validate_iban("DE89 3704 0044 0532 0130 00"));
        assert!(validate_iban("GB29NWBK60161331926819"));
        assert!(!validate_iban("DE89 3704 0044 0532 0130 01"));
    }

    #[test]
    fn test_us_routing() {
        assert!(validate_us_routing("021000021")); // JPMorgan Chase NY
        assert!(!validate_us_routing("021000022"));
        assert!(!validate_us_routing("991000021"));
    }

    #[test]
    fn test_email_and_phone() {
        assert!(validate_email("alice.smith@acme-corp.io"));
        assert!(!validate_email("alice@example.com"));
        assert!(!validate_email("noreply@acme-corp.io"));
        assert!(validate_phone("+1 (415) 890-4321"));
        assert!(!validate_phone("555-0199-000"));
        assert!(!validate_phone("123-456-7890"));
    }

    #[test]
    fn test_bip39() {
        let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(validate_bip39(twelve));
        let twenty_four = format!("{} art", ["abandon"; 23].join(" "));
        assert!(validate_bip39(&twenty_four));
        // Checksum break: last word swapped.
        assert!(!validate_bip39(&twelve.replace("about", "above")));
        // In-wordlist words, bad checksum.
        assert!(!validate_bip39(
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo"
        ));
        // Wrong word counts / unknown word.
        assert!(!validate_bip39(&["abandon"; 11].join(" ")));
        assert!(!validate_bip39(&twelve.replace("about", "abouts")));
        // Trezor vectors (entropy 0x7f..): 15, 18 and 21 words.
        let t12 = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let t15 = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage wise";
        let t18 = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will";
        let t21 = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year viable";
        for t in [t12, t15, t18, t21] {
            assert!(validate_bip39(t), "{t}");
        }
    }

    #[test]
    fn test_find_bip39_subspans() {
        let t12 = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let run = format!("seed phrase {t12} extra words");
        let spans = find_bip39(&run);
        assert_eq!(spans.len(), 1);
        // The span covers the real phrase (a chance-checksum window with the
        // heading words may widen it, but never narrows it).
        assert!(run[spans[0].0..spans[0].1].contains(t12));
        // A 24-word mnemonic is covered whole.
        let t24 = format!("{} art", ["abandon"; 23].join(" "));
        let spans = find_bip39(&t24);
        assert_eq!(spans, vec![(0, t24.len())]);
        assert!(
            find_bip39("seed phrase and some other ordinary words here for a while ok").is_empty()
        );
    }

    #[test]
    fn test_validate_base32() {
        assert!(validate_base32("JBSWY3DPEHPK3PXP"));
        assert!(validate_base32("jbswy3dpehpk3pxp"));
        assert!(validate_base32("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP===="));
        assert!(!validate_base32("JBSWY3DPEHPK3PX0"));
        assert!(!validate_base32("JBSWY3DPEHPK3PX1"));
        assert!(!validate_base32("JBSWY3DPEHPK3PX8"));
        assert!(!validate_base32("JBSWY3DPEHPK3PX9"));
        assert!(!validate_base32("JBSWY3DP=EHPK3PXP"));
        assert!(!validate_base32("JBSWY3DPEHPK3PX-"));
        assert!(!validate_base32("JBSWY3DPEHPK"));
        assert!(!validate_base32("JBSWY3DPEHPK3P=="));
    }
}
