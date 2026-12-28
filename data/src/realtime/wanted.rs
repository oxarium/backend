//! What a client wants to hear of (`postgres_changes` in its join): an event, a table, filters and columns.
//!
//! They are read as Supabase's server reads them and refused in its words, which people look for.

use serde::Deserialize;
use serde_json::Value;

/// The most values of one `in`, and the most filters of one parameter.
const IN_MAX: usize = 100;
const FILTERS_MAX: usize = 20;
/// The longest text of a client's own that is said back to it.
const SAID_MAX: usize = 400;

const NO_LIST: &str = "Error parsing `select` params: expected a list of column name strings, \
                       e.g. select: [\"col1\", \"col2\"]";
const NOTHING: &str =
    "No subscription params provided. Please provide at least a `schema` or `table` to subscribe to: ";
const NO_COLUMNS: &str = "Column selection is not supported for wildcard subscriptions. \
                          Provide an explicit schema and table name.";

/// How a row changes. The database notes it by its first letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
pub enum Event {
    #[serde(rename = "I")]
    Insert,
    #[serde(rename = "U")]
    Update,
    #[serde(rename = "D")]
    Delete,
}

impl Event {
    pub fn name(self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

/// How a column is compared with a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Test {
    /// An operator between two values of the column's type.
    Op(&'static str),
    /// One with a pattern on its right, which is a text.
    Pattern(&'static str),
    Distinct,
    /// `IS`, and one of its words instead of a value.
    Is(&'static str),
}

const TESTS: [(&str, Test); 13] = [
    ("eq", Test::Op("=")),
    ("neq", Test::Op("<>")),
    ("lt", Test::Op("<")),
    ("lte", Test::Op("<=")),
    ("gt", Test::Op(">")),
    ("gte", Test::Op(">=")),
    ("in", Test::Op("=")),
    ("like", Test::Pattern("~~")),
    ("ilike", Test::Pattern("~~*")),
    ("match", Test::Pattern("~")),
    ("imatch", Test::Pattern("~*")),
    ("isdistinct", Test::Distinct),
    ("is", Test::Is("NULL")),
];

/// One of its parameters: these events of these tables.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Wanted {
    /// `None`: all.
    pub event: Option<Event>,
    /// `*`: all, of the schema and of the table.
    pub schema: String,
    pub table: String,
    /// All of them have to hold.
    pub filters: Vec<Filter>,
    /// The columns it wants, beside the key.
    pub select: Option<Vec<String>>,
}

/// A filter as it was written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Filter {
    pub column: String,
    op: &'static str,
    test: Test,
    /// Of `in` it is a list as Postgres writes one.
    value: String,
    not: bool,
}

/// What a filter means: the test holds for one of the values, or for all of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub op: &'static str,
    pub test: Test,
    pub not: bool,
    pub values: Vec<String>,
    pub any: bool,
}

/// The number that a client knows one of its parameters by. The same words have the same number.
pub fn number(raw: &str) -> u32 {
    let hash = ring::digest::digest(&ring::digest::SHA256, raw.as_bytes());
    let mut first = [0; 4];
    first.copy_from_slice(&hash.as_ref()[..4]);
    (u32::from_be_bytes(first) >> 1).max(1)
}

/// One of a client's parameters with its number, as the join answers it.
pub fn numbered(raw: &str) -> String {
    let Some(fields) = raw.trim_end().strip_suffix('}').filter(|raw| raw.starts_with('{')) else {
        return raw.to_owned();
    };
    let comma = if fields[1..].trim().is_empty() { "" } else { "," };
    format!("{fields}{comma}\"id\":{}}}", number(raw))
}

/// The beginning of a client's own words.
fn cut(said: &str) -> &str {
    let mut end = said.len().min(SAID_MAX);
    while !said.is_char_boundary(end) {
        end -= 1;
    }
    &said[..end]
}

impl Wanted {
    /// Reads one parameter, a JSON object; or says why it is none.
    pub fn read(raw: &str) -> Result<Self, String> {
        let nothing = || Err(format!("{NOTHING}{}", cut(raw)));
        let Ok(Value::Object(said)) = serde_json::from_str(raw) else { return nothing() };
        let select = match said.get("select") {
            Some(Value::Array(names)) => Some(names.iter().filter_map(Value::as_str).map(str::to_owned).collect()),
            Some(Value::String(_)) => return Err(NO_LIST.to_owned()),
            _ => None,
        };
        let event = match said.get("event").and_then(Value::as_str).map(str::to_ascii_uppercase).as_deref() {
            Some("INSERT") => Some(Event::Insert),
            Some("UPDATE") => Some(Event::Update),
            Some("DELETE") => Some(Event::Delete),
            _ => None,
        };
        let [schema, table, filter] = ["schema", "table", "filter"].map(|name| said.get(name).filter(|v| !v.is_null()));
        let (schema, table, filters) = match (schema, table, filter) {
            (Some(Value::String(schema)), Some(Value::String(table)), Some(Value::String(filter))) => {
                let filters = filters(filter).map_err(|why| format!("Error parsing `filter` params: {why}"))?;
                (&**schema, &**table, filters)
            }
            (Some(Value::String(schema)), Some(Value::String(table)), None) => (&**schema, &**table, Vec::new()),
            (Some(Value::String(schema)), None, None) => (&**schema, "*", Vec::new()),
            (None, Some(Value::String(table)), None) => ("public", &**table, Vec::new()),
            _ if said.contains_key("user_token") || said.contains_key("auth_token") => {
                return Err(format!("{NOTHING}<redacted>"));
            }
            _ => return nothing(),
        };
        if select.is_some() && (schema == "*" || table == "*") {
            return Err(NO_COLUMNS.to_owned());
        }
        Ok(Self { event, schema: schema.to_owned(), table: table.to_owned(), filters, select })
    }

    /// Whether it means this table.
    pub fn means(&self, schema: &str, table: &str) -> bool {
        (self.schema == "*" || self.schema == schema) && (self.table == "*" || self.table == table)
    }

    fn params(&self) -> String {
        let filters: Vec<String> =
            self.filters.iter().map(|f| format!("{{{:?}, {:?}, {:?}, {}}}", f.column, f.op, f.value, f.not)).collect();
        let select = self.select.as_ref().map_or_else(|| "nil".to_owned(), |names| format!("{names:?}"));
        let (event, filters) = (self.event.map_or("*", Event::name), filters.join(", "));
        let params = format!(
            "event: {event}, schema: {}, table: {}, filters: [{filters}], select: {select}",
            self.schema, self.table
        );
        format!("[{}]", cut(&params))
    }

    /// There is no such table.
    pub fn unknown(&self) -> String {
        format!(
            "Unable to subscribe to changes with given parameters. \
             Please check Realtime is enabled for the given connect parameters: {}",
            self.params()
        )
    }

    /// The table is there, and something else is wrong.
    pub fn wrong(&self, why: &str) -> String {
        format!(
            "Unable to subscribe to changes with given parameters. \
             An exception happened so please check your connect parameters: {}. Exception: {why}",
            self.params()
        )
    }

    /// About what it takes to keep.
    pub fn weight(&self) -> usize {
        let filters = self.filters.iter().map(|f| 2 * size_of::<Filter>() + f.column.len() + 2 * f.value.len());
        let select = self.select.iter().flatten().map(|name| size_of::<String>() + name.len());
        size_of::<Self>() + self.schema.len() + self.table.len() + filters.chain(select).sum::<usize>()
    }
}

fn filters(filter: &str) -> Result<Vec<Filter>, String> {
    let filter = filter.trim();
    if filter.is_empty() {
        return Ok(Vec::new());
    }
    let parts = parts(filter);
    if parts.len() > FILTERS_MAX {
        return Err(format!("too many filters. Maximum {FILTERS_MAX}"));
    }
    parts.into_iter().map(|part| Filter::read(part.trim())).collect()
}

/// A filter's parts: a comma ends one, but not in parentheses or quotes.
fn parts(filter: &str) -> Vec<&str> {
    let (mut parts, mut from) = (Vec::new(), 0);
    let (mut depth, mut quoted, mut before) = (0_usize, false, '\0');
    let mut chars = filter.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' if quoted => {
                before = chars.next().map_or(c, |(_, next)| next);
                continue;
            }
            '"' if quoted => quoted = false,
            '"' if matches!(before, '.' | '(' | ',') => quoted = true,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.saturating_sub(1),
            ',' if !quoted && depth == 0 => {
                parts.push(&filter[from..at]);
                (from, before) = (at + 1, '\0');
                continue;
            }
            _ => {}
        }
        before = c;
    }
    parts.push(&filter[from..]);
    parts
}

impl Filter {
    fn read(part: &str) -> Result<Self, String> {
        if part.is_empty() {
            return Err("filter must not contain empty segments (check for extra commas)".to_owned());
        }
        let Some((column, rest)) = part.split_once('=') else { return Err(format!("{:?}", [cut(part)])) };
        let (not, test) = rest.strip_prefix("not.").map_or((false, rest), |rest| (true, rest));
        let Some((name, value)) = test.split_once('.') else { return Err(format!("{:?}", [cut(test)])) };
        let Some((op, test)) = TESTS.iter().find(|(op, _)| *op == name) else {
            return Err(format!("{:?}", [cut(name), cut(value)]));
        };
        let value = if *op == "in" {
            let list = value.strip_prefix('(').and_then(|value| value.strip_suffix(')'));
            format!("{{{}}}", list.ok_or("`in` filter value must be wrapped by parentheses")?)
        } else {
            unquoted(value).unwrap_or_else(|| value.to_owned())
        };
        Ok(Self { column: column.to_owned(), op, test: *test, value, not })
    }

    /// What it means; or why it means nothing, whatever the column is.
    pub fn condition(&self) -> Result<Condition, String> {
        let (test, not, one) = (self.test, self.not, vec![self.value.clone()]);
        let (test, values, any) = match (self.op, test) {
            ("in", _) => {
                let list =
                    list(&self.value).ok_or_else(|| format!("malformed array literal: {:?}", cut(&self.value)))?;
                if list.len() > IN_MAX {
                    return Err(format!("too many values for `in` filter. Maximum {IN_MAX}"));
                }
                let known: Vec<String> = list.iter().flatten().cloned().collect();
                // `NOT IN` with a null among the values is never true.
                if not && known.len() < list.len() { (test, Vec::new(), true) } else { (test, known, !not) }
            }
            (_, Test::Is(_)) => {
                let word = match &*self.value {
                    "null" => "NULL",
                    "true" => "TRUE",
                    "false" => "FALSE",
                    "unknown" => "UNKNOWN",
                    _ => return Err("invalid value for is filter: must be null, true, false, or unknown".to_owned()),
                };
                (Test::Is(word), vec![String::new()], true)
            }
            ("like" | "ilike", _) if self.value.bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1 => {
                return Err("LIKE pattern must not end with escape character".to_owned());
            }
            _ => (test, one, true),
        };
        Ok(Condition { op: self.op, test, not, values, any })
    }
}

/// What stands in the quotes of a value that has them.
fn unquoted(value: &str) -> Option<String> {
    let mut rest = value.strip_prefix('"')?.chars();
    let mut text = String::new();
    loop {
        match rest.next()? {
            '"' => return rest.next().is_none().then_some(text),
            '\\' => text.push(rest.next()?),
            c => text.push(c),
        }
    }
}

/// The values of a list as Postgres reads one (`{a, "b, c", NULL}`), if it is one.
fn list(literal: &str) -> Option<Vec<Option<String>>> {
    let inner = literal.strip_prefix('{')?.strip_suffix('}')?;
    let mut values = Vec::new();
    if inner.trim_ascii().is_empty() {
        return Some(values);
    }
    let mut chars = inner.chars().peekable();
    loop {
        while chars.next_if(char::is_ascii_whitespace).is_some() {}
        let mut value = String::new();
        if chars.next_if_eq(&'"').is_some() {
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => value.push(chars.next()?),
                    c => value.push(c),
                }
            }
            while chars.next_if(char::is_ascii_whitespace).is_some() {}
            values.push(Some(value));
        } else {
            let mut end = 0;
            while let Some(c) = chars.next_if(|c| *c != ',') {
                match c {
                    '"' | '{' | '}' => return None,
                    '\\' => value.push(chars.next()?),
                    c => value.push(c),
                }
                if c == '\\' || !c.is_ascii_whitespace() {
                    end = value.len();
                }
            }
            value.truncate(end);
            if value.is_empty() {
                return None;
            }
            values.push((!value.eq_ignore_ascii_case("null")).then_some(value));
        }
        match chars.next() {
            None => return Some(values),
            Some(',') => {}
            Some(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    fn read(params: &Value) -> Result<Wanted, String> {
        Wanted::read(&params.to_string())
    }

    fn filtered(filter: &str) -> Result<Vec<Filter>, String> {
        read(&json!({ "schema": "public", "table": "t", "filter": filter })).map(|wanted| wanted.filters)
    }

    /// The conditions of a filter: their columns, whether they are turned around, their tests and values.
    fn means(filter: &str) -> Vec<(String, bool, Test, Vec<String>, bool)> {
        let one = |f: Filter| {
            let c = f.condition().unwrap();
            (f.column, c.not, c.test, c.values, c.any)
        };
        filtered(filter).unwrap().into_iter().map(one).collect()
    }

    fn wrong(filter: &str) -> String {
        filtered(filter).and_then(|f| f[0].condition()).unwrap_err()
    }

    #[test]
    fn a_table_is_named_as_at_supabase() {
        let all = read(&json!({ "event": "*", "schema": "public" })).unwrap();
        assert_eq!((all.event, &*all.schema, &*all.table), (None, "public", "*"));
        assert!(all.means("public", "notes") && !all.means("private", "notes"));
        let one = read(&json!({ "event": "insert", "table": "notes", "filter": null })).unwrap();
        assert_eq!((one.event, &*one.schema, &*one.table), (Some(Event::Insert), "public", "notes"));
        assert!(one.means("public", "notes") && !one.means("public", "note"));
        let odd = read(&json!({ "event": "TRUNCATE", "schema": "*", "table": "*" })).unwrap();
        assert_eq!((odd.event, odd.means("a", "b")), (None, true));
        let some = read(&json!({ "schema": "public", "table": "notes", "select": ["id", 7, "title"] })).unwrap();
        assert_eq!(some.select, Some(vec!["id".to_owned(), "title".to_owned()]));

        for (params, why) in [
            (json!({}), format!("{NOTHING}{{}}")),
            (json!([]), format!("{NOTHING}[]")),
            (json!({ "event": "*" }), format!("{NOTHING}{{\"event\":\"*\"}}")),
            (json!({ "schema": "public", "filter": "id=eq.1", "auth_token": "x" }), format!("{NOTHING}<redacted>")),
            (json!({ "schema": 1, "table": "t" }), format!("{NOTHING}{{\"schema\":1,\"table\":\"t\"}}")),
            (json!({ "schema": "public", "table": "t", "select": "id" }), NO_LIST.to_owned()),
            (json!({ "schema": "public", "select": [] }), NO_COLUMNS.to_owned()),
        ] {
            assert_eq!(read(&params).unwrap_err(), why);
        }
        assert!(read(&json!({ "event": "é".repeat(5000) })).unwrap_err().len() < 600);
    }

    #[test]
    fn a_parameter_keeps_its_words_and_has_a_number() {
        for raw in [r#"{"event":"*","schema":"public"}"#, "{ }", r#"{"id":5} "#] {
            let answer: Value = serde_json::from_str(&numbered(raw)).unwrap();
            assert_eq!(answer["id"], json!(number(raw)), "{answer}");
            assert!(number(raw) > 0);
        }
        assert_eq!(serde_json::from_str::<Value>(&numbered(r#"{"table":"a}"}"#)).unwrap()["table"], "a}");
        assert_eq!(numbered("[]"), "[]");
        assert_ne!(number(r#"{"table":"a"}"#), number(r#"{"table":"b"}"#));
    }

    #[test]
    fn a_filter_is_read_as_at_supabase() {
        let op = |column: &str, not, test, values: &[&str], any| {
            vec![(column.to_owned(), not, test, values.iter().map(|&v| v.to_owned()).collect::<Vec<_>>(), any)]
        };
        assert_eq!(means(" "), []);
        for (filter, meaning) in [
            ("id=eq.1", op("id", false, Test::Op("="), &["1"], true)),
            (" id=not.gte.1.5 ", op("id", true, Test::Op(">="), &["1.5"], true)),
            ("title=eq.\"a, \\\"b\\\"\"", op("title", false, Test::Op("="), &["a, \"b\""], true)),
            ("title=eq.\"a\"b", op("title", false, Test::Op("="), &["\"a\"b"], true)),
            ("title=neq.(a,b)", op("title", false, Test::Op("<>"), &["(a,b)"], true)),
            ("title=ilike.%a=b.c%", op("title", false, Test::Pattern("~~*"), &["%a=b.c%"], true)),
            ("title=isdistinct.", op("title", false, Test::Distinct, &[""], true)),
            ("open=is.true", op("open", false, Test::Is("TRUE"), &[""], true)),
            ("open=not.is.null", op("open", true, Test::Is("NULL"), &[""], true)),
            ("id=in.(1, 2 ,\"3,\\\"4\")", op("id", false, Test::Op("="), &["1", "2", "3,\"4"], true)),
            ("id=not.in.(1,2)", op("id", true, Test::Op("="), &["1", "2"], false)),
            // It is one of none, and none of none. With a null in it nobody can say that it is none of them.
            ("id=in.()", op("id", false, Test::Op("="), &[], true)),
            ("id=not.in.()", op("id", true, Test::Op("="), &[], false)),
            ("id=in.(1,NULL)", op("id", false, Test::Op("="), &["1"], true)),
            ("id=not.in.(1,null)", op("id", true, Test::Op("="), &[], true)),
            ("id=in.(\"null\")", op("id", false, Test::Op("="), &["null"], true)),
        ] {
            assert_eq!(means(filter), meaning, "{filter}");
        }
        let two: Vec<_> = means("a=eq.x\"y,b=in.(1,2)").into_iter().map(|one| (one.0, one.3)).collect();
        assert_eq!(json!(two), json!([["a", ["x\"y"]], ["b", ["1", "2"]]]));

        let many: Vec<String> = (0..101).map(|n| n.to_string()).collect();
        let list = |n: usize| format!("id=in.({})", many[..n].join(","));
        assert_eq!(means(&list(100))[0].3.len(), 100);
        for (filter, why) in [
            ("undefined", "Error parsing `filter` params: [\"undefined\"]"),
            ("id=eq", "Error parsing `filter` params: [\"eq\"]"),
            ("id=foo.hey", "Error parsing `filter` params: [\"foo\", \"hey\"]"),
            (
                "id=eq.1,",
                "Error parsing `filter` params: filter must not contain empty segments (check for extra commas)",
            ),
            ("id=in.1", "Error parsing `filter` params: `in` filter value must be wrapped by parentheses"),
            ("id=in.({1},2)", "malformed array literal: \"{{1},2}\""),
            ("id=in.(1,,2)", "malformed array literal: \"{1,,2}\""),
            ("id=is.maybe", "invalid value for is filter: must be null, true, false, or unknown"),
            ("title=like.a\\\\\\", "LIKE pattern must not end with escape character"),
            (&list(101), "too many values for `in` filter. Maximum 100"),
        ] {
            assert_eq!(wrong(filter), why, "{filter}");
        }
    }

    #[test]
    fn what_is_wrong_is_said_as_at_supabase() {
        let wanted = read(&json!({ "event": "INSERT", "schema": "public", "table": "t", "filter": "id=eq.1",
            "select": ["id"] }))
        .unwrap();
        let params = "[event: INSERT, schema: public, table: t, filters: [{\"id\", \"eq\", \"1\", false}], \
                      select: [\"id\"]]";
        assert!(wanted.unknown().ends_with(&format!("for the given connect parameters: {params}")));
        assert!(
            wanted.wrong("invalid column for filter id").ends_with(&format!(
                "check your connect parameters: {params}. Exception: invalid column for filter id"
            ))
        );
        let plain = read(&json!({ "schema": "public" })).unwrap();
        assert!(plain.unknown().ends_with(": [event: *, schema: public, table: *, filters: [], select: nil]"));
    }
}
