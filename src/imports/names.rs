//! Names in the SQL that a source answers.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};

/// Those of `known` that a function's text names as `schema.name`, outside of comments. A name inside a string counts:
/// it may be a statement that the function runs.
pub fn named_in(text: &str, known: &HashSet<(&str, &str)>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    each_name(text, |schema, name| {
        if known.contains(&(schema, name)) {
            names.insert(format!("{schema}.{name}"));
        }
    });
    names
}

/// Tells `found` of each `schema.name` in `text`, outside of comments. A text is read once, whatever is in it.
fn each_name(text: &str, mut found: impl FnMut(&str, &str)) {
    let mut first = Cow::Borrowed("");
    // How many words the name has so far, and whether a dot follows the last of them.
    let (mut words, mut dot) = (0, false);
    let mut in_string = false;
    let mut at = 0;
    while let Some(c) = text[at..].chars().next() {
        let rest = &text[at..];
        if !in_string && rest.starts_with("--") {
            at += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        if !in_string && rest.starts_with("/*") {
            at = text.len() - after_comment(rest).len();
            continue;
        }
        let Some((word, after)) = word(rest, in_string) else {
            at += c.len_utf8();
            in_string ^= c == '\'';
            if c == '.' && words > 0 && !dot {
                dot = true;
            } else if !c.is_whitespace() {
                (words, dot) = (0, false);
            }
            continue;
        };
        at = text.len() - after.len();
        (words, dot) = (if dot { words + 1 } else { 1 }, false);
        match words {
            1 => first = word,
            2 => found(&first, &word),
            // A column of that table, or a field of it.
            _ => {}
        }
    }
}

/// The word at the start of `text` as Postgres reads it, and the text after it.
fn word(text: &str, in_string: bool) -> Option<(Cow<'_, str>, &str)> {
    let c = text.chars().next()?;
    if c == '"' {
        // One that does not end within its string is no name.
        let (name, after) = quoted(text).filter(|(name, _)| !(in_string && name.contains('\'')))?;
        return Some((Cow::Owned(name), after));
    }
    if !in_name(c) || c.is_ascii_digit() || c == '$' {
        return None;
    }
    let (word, after) = text.split_at(text.find(|c: char| !in_name(c)).unwrap_or(text.len()));
    let folded = word.bytes().any(|b| b.is_ascii_uppercase());
    Some((if folded { Cow::Owned(word.to_ascii_lowercase()) } else { Cow::Borrowed(word) }, after))
}

fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$') || !c.is_ascii()
}

/// What stands in double quotes at the start of `text`, and the text after it; `None` when they do not close.
fn quoted(text: &str) -> Option<(String, &str)> {
    let mut word = String::new();
    let mut rest = &text[1..];
    loop {
        let end = rest.find('"')?;
        word.push_str(&rest[..end]);
        rest = &rest[end + 1..];
        let Some(more) = rest.strip_prefix('"') else { return Some((word, rest)) };
        word.push('"');
        rest = more;
    }
}

/// The text after the comment at its start; one may stand in another.
fn after_comment(text: &str) -> &str {
    let (mut depth, mut rest) = (0, text);
    loop {
        if let Some(more) = rest.strip_prefix("/*") {
            (depth, rest) = (depth + 1, more);
        } else if let Some(more) = rest.strip_prefix("*/") {
            (depth, rest) = (depth - 1, more);
            if depth == 0 {
                return rest;
            }
        } else {
            let Some(c) = rest.chars().next() else { return "" };
            rest = &rest[c.len_utf8()..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_names_what_is_not_here() {
        let known =
            HashSet::from([("auth", "users"), ("storage", "objects"), ("net", "http_post"), ("auth", "Odd \"x\"")]);
        let names = |text: &str| named_in(text, &known).into_iter().collect::<Vec<_>>();
        assert_eq!(
            names("SELECT email FROM auth.users u JOIN Storage . Objects o ON true"),
            ["auth.users", "storage.objects"]
        );
        assert_eq!(names("EXECUTE 'DELETE FROM auth.users WHERE id = $1'"), ["auth.users"]);
        assert_eq!(names("SELECT \"auth\".\"users\".id, \"auth\".\"Odd \"\"x\"\"\""), ["auth.Odd \"x\"", "auth.users"]);
        assert_eq!(names("PERFORM net.http_post(url := 'x')"), ["net.http_post"]);
        // In a string these begin neither a comment nor a name.
        for text in ["'*/*'", "'--'", "'it''s /* open'", "'5\" wide'"] {
            assert_eq!(names(&format!("SELECT {text}, id FROM auth.users")), ["auth.users"], "{text}");
        }
        assert_eq!(
            names("SELECT 1 -- don't\n FROM auth.users /* isn't */, storage.objects"),
            ["auth.users", "storage.objects"]
        );
        for none in [
            "-- auth.users\nSELECT 1",
            "/* auth.users /* storage.objects */ net.http_post */ SELECT 1",
            "SELECT auth.uid()",
            "SELECT auth, users FROM t",
            "SELECT \"AUTH\".users",
            "SELECT auth.users_old, my_auth.users",
            "SELECT 'auth' || '.' || 'users'",
            "/* never closed auth.users",
            "\"never closed",
        ] {
            assert_eq!(names(none), Vec::<String>::new(), "{none}");
        }
    }

    /// Whatever a source answers, reading it takes no longer than its length asks for: this would not end if a text were
    /// read again for each of its characters.
    #[test]
    fn a_text_is_read_once() {
        for piece in ["'", "\"", "'\"x'", "$", "$a$ ", "$1", "/*", "-", "a.", "''\"a\"\"b"] {
            let text = piece.repeat((1 << 18) / piece.len());
            each_name(&text, |_, _| {});
        }
    }
}
