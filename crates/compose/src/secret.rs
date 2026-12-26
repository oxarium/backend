//! Values that are made for an app: passwords, keys and names.

const SIGNS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &[u8; 16] = b"0123456789abcdef";
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// What kind of value is made. This library has no chance of its own: whoever calls it brings it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret {
    /// So many letters and digits.
    Password(u16),
    /// The same with a `-` in it: some apps insist on a sign.
    WithSign(u16),
    /// So many hexadecimal digits.
    Hex(u16),
    /// So many bytes in base64.
    Base64(u16),
    Uuid,
    /// `user` and six hexadecimal digits.
    Username,
    /// 16 letters and digits, a letter first.
    Login {
        small: bool,
    },
}

impl Secret {
    /// Makes one. `random` fills what it is given with random bytes.
    pub fn make(self, random: &mut dyn FnMut(&mut [u8])) -> String {
        match self {
            Self::Password(length) => signs(length, SIGNS, random),
            Self::WithSign(length) => {
                let mut text = signs(length.max(2), SIGNS, random);
                text.replace_range(1..2, "-");
                text
            }
            Self::Hex(length) => signs(length, HEX, random),
            Self::Base64(length) => {
                let mut bytes = vec![0; length.into()];
                random(&mut bytes);
                base64(&bytes)
            }
            Self::Uuid => {
                let mut bytes = [0; 16];
                random(&mut bytes);
                // Version 4: all of it is random but for these six bits.
                bytes[6] = (bytes[6] & 0x0f) | 0x40;
                bytes[8] = (bytes[8] & 0x3f) | 0x80;
                let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                let parts = [&digits[..8], &digits[8..12], &digits[12..16], &digits[16..20], &digits[20..]];
                parts.join("-")
            }
            Self::Username => format!("user{}", signs(6, HEX, random)),
            Self::Login { small } => {
                let text = format!("{}{}", signs(1, &SIGNS[..52], random), signs(15, SIGNS, random));
                if small { text.to_ascii_lowercase() } else { text }
            }
        }
    }

    /// Something of the same form, for a file that is only looked at.
    pub(crate) fn stand_in(self) -> String {
        self.make(&mut |bytes| bytes.fill(0))
    }
}

/// Each sign gets its share of 2³² numbers: none comes up more often than another by more than one
/// time in sixty million.
fn signs(length: u16, of: &[u8], random: &mut dyn FnMut(&mut [u8])) -> String {
    let mut bytes = vec![0; usize::from(length) * 4];
    random(&mut bytes);
    let sign = |four: &[u8; 4]| {
        let number = u64::from(u32::from_be_bytes(*four));
        char::from(of[((number * of.len() as u64) >> 32) as usize])
    };
    bytes.as_chunks().0.iter().map(sign).collect()
}

fn base64(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for three in bytes.chunks(3) {
        let number = (0..3).fold(0_usize, |n, at| (n << 8) | usize::from(three.get(at).copied().unwrap_or(0)));
        for at in 0..4 {
            let sign = char::from(BASE64[(number >> (18 - 6 * at)) & 63]);
            text.push(if at > three.len() { '=' } else { sign });
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        // No chance at all, but every byte differs.
        let mut last = 0_u8;
        let mut random = |bytes: &mut [u8]| {
            for byte in bytes {
                last = last.wrapping_mul(141).wrapping_add(87);
                *byte = last;
            }
        };
        let mut made = |secret: Secret| secret.make(&mut random);
        let plain = |text: &str| text.bytes().all(|b| b.is_ascii_alphanumeric());
        let hex = |text: &str| text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let password = made(Secret::Password(32));
        assert!(password.len() == 32 && plain(&password), "{password}");
        assert_ne!(password, made(Secret::Password(32)));
        let signed = made(Secret::WithSign(20));
        assert!(signed.len() == 20 && signed.matches('-').count() == 1, "{signed}");
        let key = made(Secret::Hex(64));
        assert!(key.len() == 64 && hex(&key), "{key}");
        let id = made(Secret::Uuid);
        let parts: Vec<&str> = id.split('-').collect();
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), [8, 4, 4, 4, 12], "{id}");
        assert!(parts[2].starts_with('4') && parts[3].starts_with(['8', '9', 'a', 'b']), "{id}");
        let name = made(Secret::Username);
        assert!(name.len() == 10 && name.starts_with("user") && hex(&name[4..]), "{name}");
        let login = made(Secret::Login { small: true });
        assert!(login.len() == 16 && login.starts_with(|c: char| c.is_ascii_lowercase()), "{login}");
        assert!(login.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()), "{login}");
        assert_eq!(made(Secret::Base64(32)).len(), 44);
    }

    #[test]
    fn every_sign_can_come_up() {
        for of in [&SIGNS[..], HEX] {
            let mut at = 0_u64;
            let mut random = |bytes: &mut [u8]| {
                for four in bytes.as_chunks_mut().0 {
                    // The middle of each share.
                    let number = ((at << 32) + (1 << 31)) / of.len() as u64;
                    *four = (number as u32).to_be_bytes();
                    at += 1;
                }
            };
            assert_eq!(signs(of.len() as u16, of, &mut random).as_bytes(), of);
        }
    }

    #[test]
    fn as_base64_is_written() {
        for (bytes, wanted) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff], "+/8="),
        ] {
            assert_eq!(base64(bytes), wanted);
        }
    }
}
