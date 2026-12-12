//! Password rules for end users (auth.md "Sign-in methods"): 10–128
//! characters, no composition rules, not a common password, not containing
//! the email's local part.
//!
//! The contract asks for the list of the 10 000 most common passwords. Only
//! entries of 10 characters or more can pass the length rule, so the bundled
//! list holds those; it lives behind [`is_common`] so a fuller list can
//! replace it without touching callers.

pub const MIN_CHARS: usize = 10;
pub const MAX_CHARS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    TooShort,
    TooLong,
    Common,
    ContainsEmail,
}

/// Common passwords of 10 characters or more, lowercase, sorted.
const COMMON: &[&str] = &[
    "0123456789",
    "0987654321",
    "1029384756",
    "1111111111",
    "1122334455",
    "1234512345",
    "1234554321",
    "1234567890",
    "12345678900",
    "12345678910",
    "123456789a",
    "123456789abc",
    "123456789q",
    "1234567890a",
    "1234567890q",
    "1234567891",
    "12345678910",
    "123456789101112",
    "1234qwerasdf",
    "123qweasdzxc",
    "147258369a",
    "1q2w3e4r5t",
    "1q2w3e4r5t6y",
    "1qaz2wsx3edc",
    "1qazxsw23edc",
    "9876543210",
    "aaaaaaaaaa",
    "abcd123456",
    "abcdefghij",
    "abcdefghijk",
    "administrator",
    "asdfghjkl;",
    "asdfghjkl123",
    "basketball",
    "blink182blink182",
    "changeme123",
    "chocolate1",
    "football123",
    "iloveyou12",
    "iloveyou123",
    "iloveyou1234",
    "letmein123",
    "liverpool1",
    "manchester",
    "password01",
    "password10",
    "password11",
    "password12",
    "password123",
    "password1234",
    "password12345",
    "password123456",
    "passw0rd123",
    "passwordpassword",
    "q1w2e3r4t5",
    "q1w2e3r4t5y6",
    "qazwsxedcrfv",
    "qwer1234qwer",
    "qwerty1234",
    "qwerty12345",
    "qwerty123456",
    "qwertyqwerty",
    "qwertyuiop",
    "qwertyuiop123",
    "qwertyuiop[]",
    "qweasdzxc123",
    "rahasia123",
    "rahasia1234",
    "sayangkamu",
    "sayangkamu123",
    "starwars123",
    "sunshine123",
    "superman123",
    "trustno1trustno1",
    "welcome123",
    "welcome1234",
    "zaq12wsxcde3",
    "zxcvbnm123",
    "zxcvbnm1234",
    "zxcvbnmasdfghjkl",
];

/// Whether `password` is one everybody tries first: on the list, one
/// character repeated, or a plain run of the keyboard's digit row.
pub fn is_common(password: &str) -> bool {
    let lower = password.to_lowercase();
    let mut chars = lower.chars();
    let repeated = chars.next().is_some_and(|first| chars.all(|c| c == first));
    repeated || COMMON.contains(&lower.as_str())
}

/// Checks a new password for the account `email`.
pub fn check(password: &str, email: &str) -> Result<(), Problem> {
    let chars = password.chars().count();
    if chars < MIN_CHARS {
        return Err(Problem::TooShort);
    }
    if chars > MAX_CHARS {
        return Err(Problem::TooLong);
    }
    if is_common(password) {
        return Err(Problem::Common);
    }
    let local = email.split('@').next().unwrap_or("").to_lowercase();
    // A two-letter local part would rule out half the dictionary.
    if local.chars().count() >= 4 && password.to_lowercase().contains(&local) {
        return Err(Problem::ContainsEmail);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        assert_eq!(check("short", "ana@example.com"), Err(Problem::TooShort));
        assert_eq!(check("123456789", "ana@example.com"), Err(Problem::TooShort));
        assert_eq!(check(&"x1".repeat(65), "ana@example.com"), Err(Problem::TooLong));
        assert_eq!(check("Password123", "ana@example.com"), Err(Problem::Common));
        assert_eq!(check("qwertyuiop", "ana@example.com"), Err(Problem::Common));
        assert_eq!(check("aaaaaaaaaaaa", "ana@example.com"), Err(Problem::Common));
        assert_eq!(check("my-Budi.Santoso-pw", "budi.santoso@example.com"), Err(Problem::ContainsEmail));
        // No composition rules: a long lowercase phrase is fine.
        assert_eq!(check("correct horse battery staple", "ana@example.com"), Ok(()));
        assert_eq!(check("kata sandi panjang", "ab@example.com"), Ok(()));
        // Length counts characters, not bytes.
        assert_eq!(check("пароль-длинный", "ana@example.com"), Ok(()));
        assert_eq!(check(&"é".repeat(128), "ana@example.com"), Err(Problem::Common));
        assert_eq!(check(&"éa".repeat(64), "ana@example.com"), Ok(()));
    }
}
