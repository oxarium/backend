//! Names in the SQL that a source answers. Its extensions may be in a schema that is restored, `public` most of all: a
//! definition then says `public.citext`, and here the type is where this database has the extension.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;

use serde::Deserialize;

use super::catalog::{ident, literal};

/// A name in a restored schema of the source that belongs to extensions alone.
#[derive(Debug, Deserialize)]
pub struct Member {
    pub schema: String,
    pub name: String,
    pub extensions: Vec<String>,
}

/// What of the source's extensions is not where it was.
#[derive(Debug, Default)]
pub struct Moved {
    /// By schema and name at the source: the schema here, as SQL writes it; `None` where no extension of the name is here,
    /// or two are and in different schemas.
    names: HashMap<String, HashMap<String, Option<String>>>,
    /// By schema at the source: the schemas here.
    schemas: HashMap<String, BTreeSet<String>>,
}

impl Moved {
    /// `here`: the schema of each extension that the target has.
    pub fn new(members: &[Member], here: &HashMap<String, String>) -> Self {
        let mut moved = Self::default();
        for m in members {
            // One that is not here has no say, because nothing of it comes: `=` is a name of `citext` and of `hstore`. Two
            // that are apart here leave it open whose name it is.
            let places: BTreeSet<&String> = m.extensions.iter().filter_map(|name| here.get(name)).collect();
            let place = places.first().copied().filter(|_| places.len() == 1);
            if place == Some(&m.schema) {
                continue;
            }
            moved.names.entry(m.schema.clone()).or_default().insert(m.name.clone(), place.map(|p| ident(p)));
            if let Some(place) = place {
                moved.schemas.entry(m.schema.clone()).or_default().insert(place.clone());
            }
        }
        moved
    }

    /// Each of them by its schema and name at the source.
    pub fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.names.iter().flat_map(|(schema, names)| names.keys().map(|name| (schema.as_str(), name.as_str())))
    }

    /// `sql` with the schema of here for each of them. What stands in a string or in the quoted body of a function stays.
    pub fn written<'t>(&self, sql: &'t str) -> Cow<'t, str> {
        if self.names.is_empty() {
            return Cow::Borrowed(sql);
        }
        let (mut here, mut copied) = (String::new(), 0);
        each_name(sql, false, |schema, name, place| {
            if let Some(Some(to)) = self.names.get(schema).and_then(|names| names.get(name)) {
                here.push_str(&sql[copied..place.start]);
                here.push_str(to);
                copied = place.end;
            }
        });
        if copied == 0 {
            return Cow::Borrowed(sql);
        }
        here.push_str(&sql[copied..]);
        Cow::Owned(here)
    }

    /// The `search_path` that a function brings along, with the schemas of here behind the one that they left: else `=`
    /// would compare two `citext` as `text`. `None`: it stays as it is.
    pub fn path(&self, path: &str) -> Option<String> {
        let there = listed(path);
        let mut here: Vec<&String> = Vec::new();
        for name in &there {
            here.push(name);
            for place in self.schemas.get(name).into_iter().flatten() {
                if !there.contains(place) && !here.contains(&place) {
                    here.push(place);
                }
            }
        }
        (here.len() > there.len()).then(|| here.into_iter().map(|name| literal(name)).collect::<Vec<_>>().join(", "))
    }
}

/// Those of `known` that a function's text names as `schema.name`, outside of comments. A name inside a string counts:
/// it may be a statement that the function runs.
pub fn named_in(text: &str, known: &HashSet<(&str, &str)>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    each_name(text, true, |schema, name, _| {
        if known.contains(&(schema, name)) {
            names.insert(format!("{schema}.{name}"));
        }
    });
    names
}

/// Tells `found` of each `schema.name` in `text`, outside of comments, and where its schema stands. `inside`: also of
/// those in strings and in the quoted body of a function. A text is read once, whatever is in it.
fn each_name(text: &str, inside: bool, mut found: impl FnMut(&str, &str, Range<usize>)) {
    let mut first = (Cow::Borrowed(""), 0..0);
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
        if !inside && let Some(after) = after_string(rest) {
            at = text.len() - after.len();
            (words, dot) = (0, false);
            continue;
        }
        let Some((word, after)) = word(rest, dot && words == 1, in_string) else {
            at += c.len_utf8();
            in_string ^= c == '\'';
            if c == '.' && words > 0 && !dot {
                dot = true;
            } else if !c.is_whitespace() {
                (words, dot) = (0, false);
            }
            continue;
        };
        let place = at..text.len() - after.len();
        at = place.end;
        (words, dot) = (if dot { words + 1 } else { 1 }, false);
        match words {
            1 => first = (word, place),
            2 => found(&first.0, &word, first.1.clone()),
            // A column of that table, or a field of it.
            _ => {}
        }
    }
}

/// The word at the start of `text` as Postgres reads it, and the text after it: a name, or an `operator` of a schema.
fn word(text: &str, operator: bool, in_string: bool) -> Option<(Cow<'_, str>, &str)> {
    let c = text.chars().next()?;
    if c == '"' {
        // One that does not end within its string is no name.
        let (name, after) = quoted(text).filter(|(name, _)| !(in_string && name.contains('\'')))?;
        return Some((Cow::Owned(name), after));
    }
    let ends: fn(char) -> bool = if in_name(c) && !c.is_ascii_digit() && c != '$' {
        |c| !in_name(c)
    } else if operator && in_operator(c) {
        |c| !in_operator(c)
    } else {
        return None;
    };
    let (word, after) = text.split_at(text.find(ends).unwrap_or(text.len()));
    let folded = word.bytes().any(|b| b.is_ascii_uppercase());
    Some((if folded { Cow::Owned(word.to_ascii_lowercase()) } else { Cow::Borrowed(word) }, after))
}

fn in_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$') || !c.is_ascii()
}

fn in_operator(c: char) -> bool {
    "+-*/<>=~!@#%^&|`?".contains(c)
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

/// The text after the string at its start, `'…'` or `$tag$…$tag$`; one that does not close goes to the end. `''` ends a
/// string and begins the next one.
fn after_string(text: &str) -> Option<&str> {
    if let Some(rest) = text.strip_prefix('\'') {
        return Some(rest.split_once('\'').map_or("", |(_, after)| after));
    }
    let rest = text.strip_prefix('$')?;
    let end = rest.find(|c: char| c == '$' || !in_name(c)).filter(|end| rest[*end..].starts_with('$'))?;
    if rest.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let (tag, body) = text.split_at(end + 2);
    Some(body.split_once(tag).map_or("", |(_, after)| after))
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

/// The names of a list as Postgres keeps it: `"$user", public`.
fn listed(list: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = list.trim_start();
    while !rest.is_empty() {
        let (name, after) = if rest.starts_with('"')
            && let Some(found) = quoted(rest)
        {
            found
        } else {
            let (name, after) = rest.split_at(rest.find(',').unwrap_or(rest.len()));
            (name.trim_end().to_ascii_lowercase(), after)
        };
        names.push(name);
        rest = after.trim_start().strip_prefix(',').unwrap_or_default().trim_start();
    }
    names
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

    /// Four extensions of `public`, one of them in `public` here too and one not here, and one of a schema that has to be
    /// quoted.
    fn moved() -> Moved {
        let members = [
            ("public", "citext", "citext"),
            ("public", "similarity", "pg_trgm"),
            ("public", "%", "pg_trgm"),
            ("public", "gin_trgm_ops", "pg_trgm"),
            ("public", "digest", "pgcrypto"),
            ("public", "uuid_generate_v4", "uuid-ossp"),
            ("My ext", "vector", "vector"),
        ];
        let members = members.map(|(schema, name, extension)| Member {
            schema: schema.to_owned(),
            name: name.to_owned(),
            extensions: vec![extension.to_owned()],
        });
        let here =
            [("citext", "extensions"), ("pg_trgm", "extensions"), ("vector", "extensions"), ("pgcrypto", "public")];
        Moved::new(&members, &here.map(|(name, schema)| (name.to_owned(), schema.to_owned())).into())
    }

    #[test]
    fn a_definition_names_an_extension_where_it_is() {
        let moved = moved();
        for (there, here) in [
            (
                "CREATE TABLE \"public\".\"t\" (\"a\" public.citext, \"b\" public.citext[] NOT NULL)",
                "CREATE TABLE \"public\".\"t\" (\"a\" \"extensions\".citext, \"b\" \"extensions\".citext[] NOT NULL)",
            ),
            (
                "CHECK ((name OPERATOR(public.%) 'public.citext'::text))",
                "CHECK ((name OPERATOR(\"extensions\".%) 'public.citext'::text))",
            ),
            (
                "CREATE INDEX i ON public.t USING gin (((name)::text) public.gin_trgm_ops)",
                "CREATE INDEX i ON public.t USING gin (((name)::text) \"extensions\".gin_trgm_ops)",
            ),
            ("ADD COLUMN v \"My ext\".vector(3)", "ADD COLUMN v \"extensions\".vector(3)"),
            (
                "f(a public.citext DEFAULT 'it''s'::public.citext)\nAS $function$ SELECT $1::public.citext $function$",
                "f(a \"extensions\".citext DEFAULT 'it''s'::\"extensions\".citext)\nAS $function$ SELECT $1::public.citext $function$",
            ),
            (
                "BEGIN ATOMIC SELECT public.similarity(a, $1); END",
                "BEGIN ATOMIC SELECT \"extensions\".similarity(a, $1); END",
            ),
            (
                "$x$ $function$ public.citext $x$, public.citext",
                "$x$ $function$ public.citext $x$, \"extensions\".citext",
            ),
        ] {
            assert_eq!(moved.written(there), here);
        }
        for same in [
            "SELECT public.digest(x), public.uuid_generate_v4(), public.casefold(x)",
            "SELECT public.people.citext, db.public.citext, public.\"Citext\", publications.citext",
            "'public.citext' 'it''s public.citext'",
            "$$ public.citext $$ $_$ public.citext $_$ /* public.citext */ -- public.citext",
            "$never$ closed public.citext",
        ] {
            assert!(matches!(moved.written(same), Cow::Borrowed(text) if text == same), "{same}");
        }
        assert!(matches!(Moved::default().written("public.citext"), Cow::Borrowed(_)));
        let mut names: Vec<_> = moved.names().map(|(_, name)| name).collect();
        names.sort_unstable();
        assert_eq!(names, ["%", "citext", "gin_trgm_ops", "similarity", "uuid_generate_v4", "vector"]);
    }

    #[test]
    fn a_fixed_path_finds_what_left_its_schema() {
        let moved = moved();
        for (there, here) in [
            ("public", Some("'public', 'extensions'")),
            ("\"$user\", public, private", Some("'$user', 'public', 'extensions', 'private'")),
            ("\"My ext\", public", Some("'My ext', 'extensions', 'public'")),
            ("public, extensions", None),
            ("pg_catalog, pg_temp", None),
            ("\"\"", None),
            ("", None),
        ] {
            assert_eq!(moved.path(there).as_deref(), here, "{there}");
        }
    }

    /// A name that two extensions share is written where both of them are.
    #[test]
    fn a_name_of_two_extensions_has_one_place_or_none() {
        let both = ["a", "b"].map(str::to_owned).to_vec();
        let both = [Member { schema: "public".to_owned(), name: "f".to_owned(), extensions: both }];
        for (here, written, names) in [
            (vec![("a", "one"), ("b", "one")], "\"one\".f()", 1),
            (vec![("a", "one"), ("b", "two")], "public.f()", 1),
            (vec![("a", "one")], "\"one\".f()", 1),
            (vec![], "public.f()", 1),
            (vec![("a", "public")], "public.f()", 0),
            (vec![("a", "public"), ("b", "public")], "public.f()", 0),
        ] {
            let here = here.into_iter().map(|(name, schema)| (name.to_owned(), schema.to_owned())).collect();
            let moved = Moved::new(&both, &here);
            assert_eq!((&*moved.written("public.f()"), moved.names().count()), (written, names));
        }
    }

    /// Whatever a source answers, reading it takes no longer than its length asks for: this would not end if a text were
    /// read again for each of its characters.
    #[test]
    fn a_text_is_read_once() {
        for piece in ["'", "\"", "'\"x'", "$", "$a$ ", "$1", "/*", "-", "a.", "''\"a\"\"b"] {
            let text = piece.repeat((1 << 18) / piece.len());
            for inside in [true, false] {
                each_name(&text, inside, |_, _, _| {});
            }
        }
    }
}
