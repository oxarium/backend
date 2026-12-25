//! What comes and does not work here without a change, although no statement fails for it (migration.md): a trigger on
//! the source's `auth.users`, which nothing would call, and a function whose text names something of the source's
//! platform that is not here. Names that a function puts together itself are not seen.

use std::collections::{BTreeSet, HashSet};

use super::JobError;
use super::access;
use super::catalog::{Catalog, platform_question};
use super::report::{NAMES_MAX, Unmet, push};
use super::restore::Restorer;
use super::source::Stream;

impl<S: Stream, T: Stream> Restorer<'_, S, T> {
    /// After the functions came.
    pub async fn unmet(&mut self, cat: &Catalog) -> Result<(), JobError> {
        for t in &cat.auth_triggers {
            let item = Unmet {
                kind: "auth_trigger".to_owned(),
                name: t.name.clone(),
                calls: Some(t.calls.clone()),
                names: vec!["auth.users".to_owned()],
            };
            push(&mut self.report.unmet, &mut self.report.truncated, item);
        }
        let here: Vec<(String, String)> = access::ask(self.dst, &platform_question()).await?;
        let here: HashSet<(String, String)> = here.into_iter().collect();
        let missing: HashSet<(&str, &str)> = cat
            .platform
            .iter()
            .filter(|named| !here.contains(named))
            .map(|(schema, name)| (schema.as_str(), name.as_str()))
            .collect();
        for f in cat.functions.iter().filter(|f| self.functions.contains(&f.oid)) {
            let names = named_in(f.def.as_deref().unwrap_or_default(), &missing);
            if names.is_empty() {
                continue;
            }
            self.report.truncated |= names.len() > NAMES_MAX;
            let signature = cat.access.routines.iter().find(|r| r.oid == f.oid).map_or("", |r| r.signature.as_str());
            let item = Unmet {
                kind: "function".to_owned(),
                name: format!("{}.{}({signature})", f.schema, f.name),
                calls: None,
                names: names.into_iter().take(NAMES_MAX).collect(),
            };
            push(&mut self.report.unmet, &mut self.report.truncated, item);
        }
        Ok(())
    }
}

/// Those of `known` that a function's text names as `schema.name`, outside of comments. A name inside a string counts:
/// it may be a statement that the function runs.
fn named_in(text: &str, known: &HashSet<(&str, &str)>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let (mut before, mut dot): (Option<String>, bool) = (None, false);
    let mut in_string = false;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if !in_string && rest.starts_with("--") {
            rest = rest.find('\n').map_or("", |end| &rest[end..]);
            continue;
        }
        if !in_string && rest.starts_with("/*") {
            rest = after_comment(rest);
            continue;
        }
        let name = if c == '"' {
            // One that does not end within its string is no name.
            quoted(rest).filter(|(word, _)| !(in_string && word.contains('\'')))
        } else if c.is_alphabetic() || c == '_' {
            let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$')).unwrap_or(rest.len());
            Some((rest[..end].to_lowercase(), &rest[end..]))
        } else {
            None
        };
        let Some((word, after)) = name else {
            rest = &rest[c.len_utf8()..];
            in_string ^= c == '\'';
            if c == '.' && !dot && before.is_some() {
                dot = true;
            } else if !c.is_whitespace() {
                (before, dot) = (None, false);
            }
            continue;
        };
        rest = after;
        if let Some(schema) = before.as_deref().filter(|_| dot)
            && known.contains(&(schema, word.as_str()))
        {
            found.insert(format!("{schema}.{word}"));
        }
        (before, dot) = (Some(word), false);
    }
    found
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
}
