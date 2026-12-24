//! The recovery key (self-host.md "The recovery key"): 32 random bytes, written for people as
//! `OXR1-` and eight groups of seven characters, the last three bytes a checksum.

use std::fmt;

use sha2::{Digest, Sha256};

/// Base32 without look-alikes (Crockford's: no I, L, O, U). Reading also takes `O` for `0` and
/// `I`, `L` for `1`, in either case.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PREFIX: &str = "OXR1-";
const CHECKSUM: usize = 3;
/// 35 bytes are 280 bits, 56 characters.
const CHARS: usize = (32 + CHECKSUM) * 8 / 5;
const GROUP: usize = 7;

/// Why a text is not a recovery key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyTextError {
    /// Not `OXR1-` and 56 characters of the alphabet.
    Malformed,
    /// The characters are there, the checksum does not fit: a typing error.
    Checksum,
}

impl fmt::Display for KeyTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("not a recovery key (OXR1- and eight groups of seven characters)"),
            Self::Checksum => f.write_str("the recovery key has a typing error (its checksum does not fit)"),
        }
    }
}

impl std::error::Error for KeyTextError {}

/// The key that encrypts the platform's own backups. Never printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryKey([u8; 32]);

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryKey({})", self.id_hex())
    }
}

impl RecoveryKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// A new key from the system's randomness.
    pub fn generate() -> std::io::Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(format!("OS randomness unavailable: {e}")))?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// What names the key in an object's header and in `platform_backups`: it tells a wrong key
    /// at once and reveals nothing of it.
    pub fn id(&self) -> [u8; 8] {
        let digest = Sha256::new().chain_update(b"oxarium recovery key id v1\0").chain_update(self.0).finalize();
        let mut id = [0u8; 8];
        id.copy_from_slice(&digest[..8]);
        id
    }

    pub fn id_hex(&self) -> String {
        self.id().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The key that encrypts the chunks, apart from the one that names it.
    pub(super) fn cipher_key(&self) -> [u8; 32] {
        Sha256::new().chain_update(b"oxarium platform backup v1\0").chain_update(self.0).finalize().into()
    }

    fn checksum(bytes: &[u8; 32]) -> [u8; CHECKSUM] {
        let digest = Sha256::new().chain_update(b"OXR1").chain_update(bytes).finalize();
        let mut sum = [0u8; CHECKSUM];
        sum.copy_from_slice(&digest[..CHECKSUM]);
        sum
    }

    /// `OXR1-` and eight groups of seven characters.
    pub fn to_text(&self) -> String {
        let mut all = [0u8; 32 + CHECKSUM];
        all[..32].copy_from_slice(&self.0);
        all[32..].copy_from_slice(&Self::checksum(&self.0));
        let mut out = String::with_capacity(PREFIX.len() + CHARS + CHARS / GROUP - 1);
        out.push_str(PREFIX);
        let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
        for b in all {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                if n > 0 && n % GROUP == 0 {
                    out.push('-');
                }
                out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
                n += 1;
            }
        }
        out
    }

    /// Reads [`Self::to_text`]'s form as people copy it from paper: case, spaces and dashes do not
    /// matter, anywhere, and `O`, `I`, `L` count as `0`, `1`, `1`, in the prefix too.
    pub fn from_text(text: &str) -> Result<Self, KeyTextError> {
        let chars: Vec<char> = text.chars().filter(|c| !c.is_whitespace() && *c != '-').map(normalise).collect();
        let rest = match chars.split_at_checked(PREFIX_CHARS.len()) {
            Some((prefix, rest)) if prefix == PREFIX_CHARS => rest,
            _ => return Err(KeyTextError::Malformed),
        };
        if rest.len() != CHARS {
            return Err(KeyTextError::Malformed);
        }
        let mut all = [0u8; 32 + CHECKSUM];
        let (mut acc, mut bits, mut out) = (0u32, 0u32, 0usize);
        for &c in rest {
            let v = value(c).ok_or(KeyTextError::Malformed)?;
            acc = (acc << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                all[out] = ((acc >> bits) & 0xff) as u8;
                out += 1;
            }
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&all[..32]);
        if all[32..] != Self::checksum(&bytes) {
            return Err(KeyTextError::Checksum);
        }
        Ok(Self(bytes))
    }
}

/// The prefix as [`normalise`] leaves it (`OXR1` becomes `0XR1`).
const PREFIX_CHARS: [char; 4] = ['0', 'X', 'R', '1'];

fn normalise(c: char) -> char {
    match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    }
}

/// The value of a character [`normalise`]d.
fn value(c: char) -> Option<u32> {
    ALPHABET.iter().position(|&a| char::from(a) == c).and_then(|p| u32::try_from(p).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> RecoveryKey {
        RecoveryKey::from_bytes(std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11)))
    }

    #[test]
    fn the_text_form_is_eight_groups_of_seven_and_reads_back() {
        let text = key().to_text();
        assert!(text.starts_with("OXR1-"), "{text}");
        let groups: Vec<&str> = text["OXR1-".len()..].split('-').collect();
        assert_eq!(groups.len(), 8, "{text}");
        assert!(groups.iter().all(|g| g.len() == 7 && g.bytes().all(|b| ALPHABET.contains(&b))), "{text}");
        assert_eq!(RecoveryKey::from_text(&text), Ok(key()));
        // Case, spaces and look-alikes do not matter.
        let body = text["OXR1-".len()..].to_ascii_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert_eq!(RecoveryKey::from_text(&format!("  oxr1-{body} ")), Ok(key()));
        // As people copy it from paper: a zero for the O, a space, no dashes at all.
        let groups = text["OXR1-".len()..].to_string();
        for typed in [
            text.replacen('O', "0", 1),
            text.replacen('-', " ", 1),
            format!("OXR1{}", groups.replace('-', "")),
            format!("oxr1 {}", groups.replace('-', " ")),
            format!("0XR1-\n{groups}\n"),
        ] {
            assert_eq!(RecoveryKey::from_text(&typed), Ok(key()), "{typed}");
        }
        let fresh = RecoveryKey::generate().unwrap();
        assert_eq!(RecoveryKey::from_text(&fresh.to_text()), Ok(fresh));
    }

    #[test]
    fn every_typing_error_in_one_character_is_told() {
        let text = key().to_text();
        for (i, c) in text.char_indices().skip("OXR1-".len()) {
            if c == '-' {
                continue;
            }
            for &other in ALPHABET {
                let other = char::from(other);
                if other == c {
                    continue;
                }
                let mut typed = text.clone();
                typed.replace_range(i..i + 1, &other.to_string());
                assert_eq!(RecoveryKey::from_text(&typed), Err(KeyTextError::Checksum), "{typed}");
            }
        }
        // Two neighbours swapped.
        let mut chars: Vec<char> = text.chars().collect();
        chars.swap(6, 7);
        let swapped: String = chars.into_iter().collect();
        if swapped != text {
            assert_eq!(RecoveryKey::from_text(&swapped), Err(KeyTextError::Checksum));
        }
    }

    #[test]
    fn what_is_not_a_key_is_told_apart_from_a_typing_error() {
        let text = key().to_text();
        for bad in
            ["", "OXR1-", "OXR2-AAAAAAA", &text[..text.len() - 1], &format!("{text}A"), &text.replace("OXR1-", "")]
        {
            assert_eq!(RecoveryKey::from_text(bad), Err(KeyTextError::Malformed), "{bad}");
        }
        assert_eq!(RecoveryKey::from_text(&text.replacen('-', "-U", 2)), Err(KeyTextError::Malformed));
    }

    #[test]
    fn the_id_names_the_key_and_debug_shows_only_it() {
        assert_ne!(key().id(), RecoveryKey::from_bytes([0; 32]).id());
        assert_eq!(key().id_hex().len(), 16);
        let shown = format!("{:?}", key());
        assert_eq!(shown, format!("RecoveryKey({})", key().id_hex()));
        assert_ne!(key().cipher_key(), *key().as_bytes());
    }
}
