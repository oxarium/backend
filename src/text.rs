//! Texts that people judge by, in an approval or in the audit log.

use std::borrow::Cow;

/// `text` in at most `max` characters. Of a longer one it is the beginning, and that is the first thing it says: nobody
/// shall take a part for the whole, and a note at its end could be out of sight.
pub fn beginning(text: &str, max: usize) -> Cow<'_, str> {
    let all = text.chars().count();
    if all <= max {
        return Cow::Borrowed(text);
    }
    let shown = max.saturating_sub(60);
    let part: String = text.chars().take(shown).collect();
    Cow::Owned(format!("[the first {shown} of {all} characters] {part}"))
}

/// A command in one line. It is plain where each word ends, and what cannot be seen of one is written out.
pub fn command_line(words: &[String]) -> String {
    let plain =
        |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b"%+,-./:=@_".contains(&b));
    let shown = words.iter().map(|word| if plain(word) { word.clone() } else { format!("{word:?}") });
    shown.collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_is_never_shown_as_the_whole() {
        assert_eq!(beginning("restart api", 300), "restart api");
        assert_eq!(beginning(&"é".repeat(300), 300), "é".repeat(300));
        let long = beginning(&"é".repeat(102_400), 300).into_owned();
        assert!(long.starts_with("[the first 240 of 102400 characters] éé"), "{long}");
        assert!(long.chars().count() <= 300);
    }

    #[test]
    fn a_command_is_one_line() {
        let line = |words: &[&str]| command_line(&words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>());
        assert_eq!(line(&["php", "artisan", "migrate", "--env=a_b"]), "php artisan migrate --env=a_b");
        assert_eq!(line(&["sh", "-c", "a \"b\"\nc", ""]), r#"sh -c "a \"b\"\nc" """#);
        assert_eq!(line(&["rm", "\u{202e}txt.x"]), r#"rm "\u{202e}txt.x""#);
    }
}
