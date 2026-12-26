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
}
