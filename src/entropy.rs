/// Computes Shannon entropy in bits per byte/character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let bytes = s.as_bytes();
    let len = bytes.len() as f64;
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Returns true if the string consists exclusively of hexadecimal characters.
pub fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns the fraction of unique characters to total length (0.0..=1.0).
pub fn char_diversity(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut seen = [false; 256];
    let mut unique = 0usize;
    for &b in s.as_bytes() {
        if !seen[b as usize] {
            seen[b as usize] = true;
            unique += 1;
        }
    }
    unique as f64 / s.len() as f64
}

/// Counts how many distinct ASCII character classes (lower, upper, digit, symbol) appear.
pub fn char_class_count(s: &str) -> u8 {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    for b in s.bytes() {
        if b.is_ascii_lowercase() {
            lower = true;
        } else if b.is_ascii_uppercase() {
            upper = true;
        } else if b.is_ascii_digit() {
            digit = true;
        } else if b.is_ascii_punctuation() {
            symbol = true;
        }
    }
    (lower as u8) + (upper as u8) + (digit as u8) + (symbol as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_low_vs_high() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaaaaaaaa"), 0.0);
        assert!(shannon_entropy("password1234") < 3.6);
        assert!(shannon_entropy("wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY") > 4.5);
    }

    #[test]
    fn test_is_hex() {
        assert!(is_hex("deadbeef0123456789abcdef"));
        assert!(!is_hex("deadbeef_xyz"));
        assert!(!is_hex(""));
    }

    #[test]
    fn test_char_classes() {
        assert_eq!(char_class_count("abcdef"), 1);
        assert_eq!(char_class_count("Abc123!"), 4);
    }
}
