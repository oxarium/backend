//! The query string of a read: `select`, filters, `and` / `or` / `not`, `order`, `limit` and
//! `offset`, also for embedded resources (`posts.order=id.desc`).
//!
//! The grammar is PostgREST's (`QueryParams.hs` of v14), spaces around tokens included. Names are
//! kept as text: the planner looks them up in the schema cache and never copies them into SQL.
//! Values are kept as text: the planner sends them as parameters. The limits are checked while
//! parsing, before anything grows with the input.

use std::fmt;

/// What one request may contain (settings; these are the defaults).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Filters, logic nodes and the patterns of quantified operators together. The elements of an
    /// `in` list do not count: a hundred ids in one list are common, and the list is one value.
    pub max_filters: usize,
    /// Nesting of `and` / `or`.
    pub max_logic_depth: usize,
    /// Nesting of embedded resources, in `select` and in the path of a parameter's key.
    pub max_embed_depth: usize,
    /// Items in all `select` lists together.
    pub max_select_items: usize,
    /// Terms of all `order` parameters together.
    pub max_order_terms: usize,
    /// Steps of one JSON path (`data->a->>b` has two).
    pub max_json_steps: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_filters: 100,
            max_logic_depth: 8,
            max_embed_depth: 5,
            max_select_items: 1000,
            max_order_terms: 32,
            max_json_steps: 16,
        }
    }
}

/// A parse error, as PostgREST answers it (`PGRST100`, or `PGRST123` for an aggregate; 400).
///
/// `message` and `details` repeat the request's values, which are user data: send them to the
/// client, and never log them. Log `code` only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub code: &'static str,
    pub message: String,
    pub details: Option<String>,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)?;
        if let Some(details) = &self.details {
            write!(f, " ({details})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ParseError {}

const PARSE: &str = "PGRST100";
const AGGREGATE: &str = "PGRST123";

/// `what` as PostgREST names it: `select parameter`, `filter`, `tree path`, `order`, `logic tree`.
fn failed(what: &str, text: &str, column: usize, details: impl Into<String>) -> ParseError {
    ParseError {
        code: PARSE,
        message: format!("\"failed to parse {what} ({text})\" (line 1, column {column})"),
        details: Some(details.into()),
    }
}

fn too_many(what: &str, limit: usize) -> ParseError {
    ParseError { code: PARSE, message: format!("too many {what}: at most {limit}"), details: None }
}

/// `count()` and `amount.sum()`: aggregates are off, as in PostgREST by default.
fn aggregate() -> ParseError {
    ParseError { code: AGGREGATE, message: "Use of aggregate functions is not allowed".to_owned(), details: None }
}

/// The parsed query of a read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// `select`: `[Star]` when it is not given; empty for `select=` (PostgREST parses it so).
    pub select: Vec<SelectItem>,
    /// Filters and logic trees, each on its embed path (empty: the top level), in request order.
    pub conditions: Vec<Scoped<Condition>>,
    pub order: Vec<Scoped<Vec<OrderTerm>>>,
    pub limit: Vec<Scoped<u64>>,
    pub offset: Vec<Scoped<u64>>,
    /// `columns` of a write: the keys of the body that are written (the others are not read).
    pub columns: Option<Vec<String>>,
    /// `on_conflict` of an upsert: the columns of the unique key it merges on.
    pub on_conflict: Option<Vec<String>>,
}

/// A value that applies to an embedded resource (`path` of aliases or names; empty: the top level).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scoped<T> {
    pub path: Vec<String>,
    pub value: T,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectItem {
    /// `*`
    Star,
    /// `alias:name->json->>path::cast`. Inside an embed, a column named `count` (`posts(count)`)
    /// is the number of related rows for the planner, as in PostgREST. `cast` is a type name
    /// as written (letters, digits, `_`, `$` and inner spaces: `double precision`); the planner
    /// resolves it and never pastes it into SQL.
    Column { field: Field, alias: Option<String>, cast: Option<String> },
    /// `alias:relation!hint!inner(...)`, or `...relation(...)` (spread).
    Embed {
        relation: String,
        alias: Option<String>,
        hint: Option<String>,
        join: Option<Join>,
        spread: bool,
        select: Vec<SelectItem>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Join {
    Inner,
    Left,
}

/// A column with an optional JSON path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub json: Vec<JsonStep>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonStep {
    /// `->>` (text) rather than `->` (json).
    pub text: bool,
    pub key: JsonKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonKey {
    /// A key; a quoted `"0"` is a key too.
    Name(String),
    /// `->0`, `->-1`
    Index(i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    Filter { field: Field, negate: bool, op: Op, operand: Operand },
    Logic { negate: bool, all: bool, items: Vec<Condition> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Like,
    Ilike,
    Match,
    Imatch,
    In,
    Is,
    IsDistinct,
    Fts,
    Plfts,
    Phfts,
    Wfts,
    Cs,
    Cd,
    Ov,
    Sl,
    Sr,
    Nxr,
    Nxl,
    Adj,
}

impl Op {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "eq" => Self::Eq,
            "neq" => Self::Neq,
            "gt" => Self::Gt,
            "gte" => Self::Gte,
            "lt" => Self::Lt,
            "lte" => Self::Lte,
            "like" => Self::Like,
            "ilike" => Self::Ilike,
            "match" => Self::Match,
            "imatch" => Self::Imatch,
            "in" => Self::In,
            "is" => Self::Is,
            "isdistinct" => Self::IsDistinct,
            "fts" => Self::Fts,
            "plfts" => Self::Plfts,
            "phfts" => Self::Phfts,
            "wfts" => Self::Wfts,
            "cs" => Self::Cs,
            "cd" => Self::Cd,
            "ov" => Self::Ov,
            "sl" => Self::Sl,
            "sr" => Self::Sr,
            "nxr" => Self::Nxr,
            "nxl" => Self::Nxl,
            "adj" => Self::Adj,
            _ => return None,
        })
    }

    /// Takes `(any)` / `(all)` (PostgREST's `quantOperator`; `neq` is not one).
    fn quantifiable(self) -> bool {
        matches!(
            self,
            Self::Eq
                | Self::Gt
                | Self::Gte
                | Self::Lt
                | Self::Lte
                | Self::Like
                | Self::Ilike
                | Self::Match
                | Self::Imatch
        )
    }

    /// Takes a text search configuration: `fts(english)`.
    fn full_text(self) -> bool {
        matches!(self, Self::Fts | Self::Plfts | Self::Phfts | Self::Wfts)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A value, sent as a parameter.
    Value(String),
    /// `in.(a,b)`; `in.()` is an empty list.
    List(Vec<String>),
    /// `is.null` and the others.
    Is(IsValue),
    /// `fts(english).text`
    Search { config: Option<String>, text: String },
    /// `like(any).{a*,b*}`: the array literal as sent. Postgres reads it (`LIKE ANY ($1)`), so
    /// spaces, escapes and `NULL` mean what they mean there.
    Quantified { all: bool, text: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsValue {
    Null,
    NotNull,
    True,
    False,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderTerm {
    /// `rel(col)`: a column of an embedded to-one resource.
    pub relation: Option<String>,
    pub field: Field,
    pub descending: bool,
    /// `None`: Postgres's default for the direction.
    pub nulls_first: Option<bool>,
}

/// Parses a query string (without the `?`). Keys and values are percent-decoded, and `+` is a
/// space (`URLSearchParams` writes a space as `+`, a plus as `%2B`). A key without `=` is ignored;
/// the first `select` wins.
/// `a,b,"c d"`: names, each plain or in double quotes (`""` inside is one quote); at most `max`.
fn column_list(value: &str, max: usize) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut rest = value;
    loop {
        rest = rest.trim_start();
        let name = if let Some(quoted) = rest.strip_prefix('"') {
            let mut name = String::new();
            let mut chars = quoted.char_indices();
            let end = loop {
                match chars.next()? {
                    (i, '"') if quoted[i + 1..].starts_with('"') => {
                        name.push('"');
                        chars.next();
                    }
                    (i, '"') => break i + 1,
                    (_, c) => name.push(c),
                }
            };
            rest = &quoted[end..];
            name
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            let name = rest[..end].trim();
            rest = &rest[end..];
            name.to_owned()
        };
        if name.is_empty() || names.len() == max {
            return None;
        }
        names.push(name);
        rest = rest.trim_start();
        match rest.strip_prefix(',') {
            Some(more) => rest = more,
            None if rest.is_empty() => return Some(names),
            None => return None,
        }
    }
}

pub fn parse_query(query: &str, limits: &Limits) -> Result<Query, ParseError> {
    let mut q = Query::default();
    let mut budget = Budget { limits, filters: 0, select_items: 0, order_terms: 0 };
    let mut select: Option<Option<String>> = None;
    for pair in query.split('&') {
        let Some((raw_key, raw_value)) = pair.split_once('=') else {
            if select.is_none() && !pair.is_empty() && decode(pair)? == "select" {
                select = Some(None);
            }
            continue;
        };
        let key = decode(raw_key)?;
        let value = decode(raw_value)?;
        if key == "select" {
            if select.is_none() {
                select = Some(Some(value));
            }
            continue;
        }
        if matches!(key.as_str(), "columns" | "on_conflict") {
            // Parameters of writes; a read ignores them.
            let names = column_list(&value, limits.max_select_items).ok_or_else(|| ParseError {
                code: "PGRST100",
                message: format!("\"failed to parse {key} parameter ({value})\""),
                details: Some("expecting a list of column names".to_owned()),
            })?;
            if key == "columns" {
                q.columns = Some(names)
            } else {
                q.on_conflict = Some(names)
            }
            continue;
        }
        // As in PostgREST, the text after the key's last `.` says what the parameter is.
        let last = key.rsplit('.').next().unwrap_or_default();
        match last {
            "order" => {
                let (path, _) = tree_path(&key, limits)?;
                let terms = parse_order(&value, &mut budget)?;
                q.order.push(Scoped { path, value: terms });
            }
            "limit" | "offset" => {
                let (path, _) = tree_path(&key, limits)?;
                let Some(n) = parse_count(last, &value)? else { continue };
                let list = if last == "limit" { &mut q.limit } else { &mut q.offset };
                list.push(Scoped { path, value: n });
            }
            "or" | "and" => {
                let (path, negate) = logic_path(&key, limits)?;
                let condition = parse_logic_param(last, negate, &value, &mut budget)?;
                q.conditions.push(Scoped { path, value: condition });
            }
            _ => {
                let (path, field) = tree_path(&key, limits)?;
                let mut c = Cursor::new(&value);
                let (negate, op, operand) =
                    filter(&mut c, false, &mut budget).map_err(|e| failed("filter", &value, e.column, e.details))?;
                c.ws();
                if !c.done() {
                    return Err(failed("filter", &value, c.column(), "unexpected text after the value"));
                }
                budget.filter(1)?;
                q.conditions.push(Scoped { path, value: Condition::Filter { field, negate, op, operand } });
            }
        }
    }
    q.select = match select {
        None | Some(None) => vec![SelectItem::Star],
        Some(Some(text)) => parse_select(&text, &mut budget)?,
    };
    Ok(q)
}

/// Counts what the limits bound.
struct Budget<'a> {
    limits: &'a Limits,
    filters: usize,
    select_items: usize,
    order_terms: usize,
}

impl Budget<'_> {
    fn filter(&mut self, n: usize) -> Result<(), ParseError> {
        self.filters = self.filters.saturating_add(n);
        if self.filters > self.limits.max_filters {
            return Err(too_many("filters", self.limits.max_filters));
        }
        Ok(())
    }
}

/// A position-carrying error inside one parameter.
struct At {
    column: usize,
    details: String,
}

/// Where parsing stopped: at a position, or at a limit (answered as it is).
enum Stop {
    At(At),
    Limit(ParseError),
}

impl From<At> for Stop {
    fn from(at: At) -> Self {
        Self::At(at)
    }
}

impl Stop {
    fn into_error(self, what: &str, text: &str) -> ParseError {
        match self {
            Self::At(at) => failed(what, text, at.column, at.details),
            Self::Limit(e) => e,
        }
    }
}

/// Percent-decoding, with `+` as a space (`parseQueryReplacePlus True`). A `%` that does not
/// start a valid escape stays as it is.
pub fn decode(text: &str) -> Result<String, ParseError> {
    if !text.bytes().any(|b| b == b'%' || b == b'+') {
        return Ok(text.to_owned());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (bytes.get(i + 1).and_then(hex), bytes.get(i + 2).and_then(hex))
        {
            out.push((h << 4) | l);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ParseError {
        code: PARSE,
        message: "the query string is not valid UTF-8 after percent-decoding".to_owned(),
        details: None,
    })
}

fn hex(b: &u8) -> Option<u8> {
    match *b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `limit` and `offset` as PostgREST reads them (`readMaybe`): a value that is not an integer is no
/// limit at all; a negative limit is a range that cannot be given (`PGRST103`, 416); a negative
/// offset is none. A number past `u64` is the largest.
fn parse_count(param: &str, value: &str) -> Result<Option<u64>, ParseError> {
    let (negative, digits) = value.strip_prefix('-').map_or((false, value), |d| (true, d));
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let zero = digits.bytes().all(|b| b == b'0');
    if negative && !zero {
        if param == "limit" {
            return Err(ParseError {
                code: "PGRST103",
                message: "Requested range not satisfiable".to_owned(),
                details: Some("Limit should be greater than or equal to zero.".to_owned()),
            });
        }
        return Ok(Some(0));
    }
    Ok(Some(digits.parse().unwrap_or(u64::MAX)))
}

struct Cursor<'a> {
    text: &'a str,
    pos: usize,
}

/// PostgREST's `ws`: spaces and tabs around tokens.
fn is_ws(c: char) -> bool {
    c == ' ' || c == '\t'
}

impl<'a> Cursor<'a> {
    fn new(text: &'a str) -> Self {
        Self { text, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn peek2(&self) -> Option<char> {
        self.rest().chars().nth(1)
    }

    /// The next character after spaces, without moving.
    fn peek_after_ws(&self) -> Option<char> {
        self.rest().trim_start_matches(is_ws).chars().next()
    }

    fn done(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn ws(&mut self) {
        while self.peek().is_some_and(is_ws) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.rest().starts_with(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    /// 1-based, in characters, as PostgREST counts.
    fn column(&self) -> usize {
        self.text[..self.pos].chars().count() + 1
    }

    fn error(&self, details: impl Into<String>) -> At {
        At { column: self.column(), details: details.into() }
    }

    fn expect(&mut self, s: &str) -> Result<(), At> {
        if self.eat(s) {
            Ok(())
        } else {
            let found = match self.peek() {
                Some(c) => format!("unexpected {c:?}"),
                None => "unexpected end of input".to_owned(),
            };
            Err(self.error(format!("{found} expecting {s:?}")))
        }
    }
}

/// `pIdentifierChar`: letters of any script, digits, `_`, ` ` and `$`.
fn identifier_char(c: char) -> bool {
    c.is_alphabetic() || c.is_ascii_digit() || matches!(c, '_' | ' ' | '$')
}

/// `pIdentifier`: identifier characters, without the spaces at both ends.
fn identifier(c: &mut Cursor<'_>) -> Result<String, At> {
    let start = c.pos;
    while c.peek().is_some_and(identifier_char) {
        c.bump();
    }
    if c.pos == start {
        let found = c.peek().map_or("end of input".to_owned(), |ch| format!("{ch:?}"));
        return Err(c.error(format!("unexpected {found} expecting a field name")));
    }
    Ok(c.text[start..c.pos].trim_matches(' ').to_owned())
}

/// `pJsonKeyIdentifier`: anything but `(-:.,>)`, trimmed.
fn json_key_part(c: &mut Cursor<'_>) -> Result<String, At> {
    let start = c.pos;
    while c.peek().is_some_and(|ch| !matches!(ch, '(' | '-' | ':' | '.' | ',' | '>' | ')')) {
        c.bump();
    }
    if c.pos == start {
        return Err(c.error("expecting a JSON key"));
    }
    Ok(c.text[start..c.pos].trim().to_owned())
}

/// `sepByDash`: parts joined by single `-` (not `->`).
fn dashed(c: &mut Cursor<'_>, json: bool) -> Result<String, At> {
    let mut out = dash_part(c, json)?;
    while c.peek() == Some('-') && c.peek2() != Some('>') {
        c.bump();
        out.push('-');
        out.push_str(&dash_part(c, json)?);
    }
    Ok(out)
}

fn dash_part(c: &mut Cursor<'_>, json: bool) -> Result<String, At> {
    if json { json_key_part(c) } else { identifier(c) }
}

/// A field name: `"quoted"` (with `\` escapes; it may hold `.`), or identifiers joined by `-`.
fn name(c: &mut Cursor<'_>) -> Result<String, At> {
    let n = if c.peek() == Some('"') { quoted(c)? } else { dashed(c, false)? };
    if n.is_empty() {
        return Err(c.error("expecting a field name"));
    }
    Ok(n)
}

/// `"…"`, where `\x` is `x`.
fn quoted(c: &mut Cursor<'_>) -> Result<String, At> {
    c.expect("\"")?;
    let mut out = String::new();
    loop {
        match c.bump() {
            Some('"') => return Ok(out),
            Some('\\') => match c.bump() {
                Some(ch) => out.push(ch),
                None => return Err(c.error("unexpected end of input in a quoted value")),
            },
            Some(ch) => out.push(ch),
            None => return Err(c.error("unexpected end of input expecting '\"'")),
        }
    }
}

fn field(c: &mut Cursor<'_>, limits: &Limits) -> Result<Field, At> {
    let name = name(c)?;
    Ok(Field { name, json: json_path(c, limits)? })
}

/// `->key`, `->>key`, `->0`, `->-1` after a column's name.
fn json_path(c: &mut Cursor<'_>, limits: &Limits) -> Result<Vec<JsonStep>, At> {
    let mut json = Vec::new();
    loop {
        let text = if c.eat("->>") {
            true
        } else if c.eat("->") {
            false
        } else {
            return Ok(json);
        };
        if json.len() >= limits.max_json_steps {
            return Err(c.error(format!("a JSON path has at most {} steps", limits.max_json_steps)));
        }
        let key = match json_index(c)? {
            Some(i) => JsonKey::Index(i),
            None if c.peek() == Some('"') => JsonKey::Name(quoted(c)?),
            None => JsonKey::Name(dashed(c, true)?),
        };
        json.push(JsonStep { text, key });
    }
}

/// `pJIdx`: an optional `-` and digits, followed by `->`, `::`, `.`, `,` or the end. Otherwise
/// the cursor is left where it was (it is a key).
fn json_index(c: &mut Cursor<'_>) -> Result<Option<i64>, At> {
    let start = c.pos;
    let negative = c.eat("-");
    let digits = c.pos;
    while c.peek().is_some_and(|ch| ch.is_ascii_digit()) {
        c.bump();
    }
    let ends = c.done() || ["->", "::", ".", ","].iter().any(|s| c.rest().starts_with(*s));
    if c.pos == digits || !ends {
        c.pos = start;
        return Ok(None);
    }
    let n: i64 = c.text[digits..c.pos].parse().map_err(|_| c.error("the JSON index is too large"))?;
    Ok(Some(if negative { -n } else { n }))
}

/// `::type`
fn cast(c: &mut Cursor<'_>) -> Result<Option<String>, At> {
    if !c.eat("::") {
        return Ok(None);
    }
    Ok(Some(identifier(c)?))
}

/// `pTreePath` of a key: names separated by `.`, a JSON path after the last one. Answers the
/// embed path and the field.
fn tree_path(key: &str, limits: &Limits) -> Result<(Vec<String>, Field), ParseError> {
    let mut c = Cursor::new(key);
    let (path, field) = tree_path_at(&mut c, limits).map_err(|e| failed("tree path", key, e.column, e.details))?;
    if !c.done() {
        return Err(failed("tree path", key, c.column(), "unexpected text after the field"));
    }
    if path.len() > limits.max_embed_depth {
        return Err(too_many("levels of embedding", limits.max_embed_depth));
    }
    Ok((path, field))
}

fn tree_path_at(c: &mut Cursor<'_>, limits: &Limits) -> Result<(Vec<String>, Field), At> {
    let mut names = vec![name(c)?];
    while c.eat(".") {
        names.push(name(c)?);
    }
    let json = json_path(c, limits)?;
    let Some(name) = names.pop() else { return Err(c.error("expecting a field name")) };
    Ok((names, Field { name, json }))
}

/// `pLogicPath` of an `or` / `and` key: the embed path, and whether a `not` is in it.
fn logic_path(key: &str, limits: &Limits) -> Result<(Vec<String>, bool), ParseError> {
    let mut c = Cursor::new(key);
    let mut names = Vec::new();
    loop {
        names.push(name(&mut c).map_err(|e| failed("logic path", key, e.column, e.details))?);
        if !c.eat(".") {
            break;
        }
    }
    if !c.done() {
        return Err(failed("logic path", key, c.column(), "unexpected text after the operator"));
    }
    names.pop();
    let negate = names.iter().any(|n| n == "not");
    names.retain(|n| n != "not");
    if names.len() > limits.max_embed_depth {
        return Err(too_many("levels of embedding", limits.max_embed_depth));
    }
    Ok((names, negate))
}

fn parse_select(text: &str, budget: &mut Budget<'_>) -> Result<Vec<SelectItem>, ParseError> {
    let mut c = Cursor::new(text);
    let items = select_list(&mut c, 0, budget).map_err(|e| e.into_error("select parameter", text))?;
    c.ws();
    if !c.done() {
        return Err(failed("select parameter", text, c.column(), "unexpected text after the select list"));
    }
    Ok(items)
}

/// Items separated by `,` (spaces around them skipped); none before the end or a `)`.
fn select_list(c: &mut Cursor<'_>, depth: usize, budget: &mut Budget<'_>) -> Result<Vec<SelectItem>, Stop> {
    let mut items = Vec::new();
    c.ws();
    if c.done() || c.peek() == Some(')') {
        return Ok(items);
    }
    loop {
        budget.select_items += 1;
        if budget.select_items > budget.limits.max_select_items {
            return Err(Stop::Limit(too_many("selected items", budget.limits.max_select_items)));
        }
        items.push(select_item(c, depth, budget)?);
        c.ws();
        if !c.eat(",") {
            return Ok(items);
        }
        c.ws();
    }
}

fn select_item(c: &mut Cursor<'_>, depth: usize, budget: &mut Budget<'_>) -> Result<SelectItem, Stop> {
    if c.eat("...") {
        let relation = name(c)?;
        let (hint, join) = embed_params(c)?;
        let select = embedded(c, depth, budget)?;
        return Ok(SelectItem::Embed { relation, alias: None, hint, join, spread: true, select });
    }
    if c.eat("*") {
        return Ok(SelectItem::Star);
    }
    let alias = alias(c);
    if c.rest().starts_with("count()") {
        return Err(Stop::Limit(aggregate()));
    }
    let name = name(c)?;
    if name != "count" && (c.peek() == Some('!') || c.peek_after_ws() == Some('(')) {
        let (hint, join) = embed_params(c)?;
        let select = embedded(c, depth, budget)?;
        return Ok(SelectItem::Embed { relation: name, alias, hint, join, spread: false, select });
    }
    let json = json_path(c, budget.limits)?;
    c.ws();
    let cast = cast(c)?;
    if is_aggregate(c.rest()) {
        return Err(Stop::Limit(aggregate()));
    }
    Ok(SelectItem::Column { field: Field { name, json }, alias, cast })
}

/// `alias:` (one `:`, not `::`), or nothing with the cursor unmoved.
fn alias(c: &mut Cursor<'_>) -> Option<String> {
    let start = c.pos;
    if let Ok(n) = name(c)
        && c.peek() == Some(':')
        && c.peek2() != Some(':')
    {
        c.bump();
        return Some(n);
    }
    c.pos = start;
    None
}

/// `.sum()`, `.avg()`, `.count()`, `.max()`, `.min()` after a column.
fn is_aggregate(rest: &str) -> bool {
    rest.strip_prefix('.').is_some_and(|r| {
        ["sum", "avg", "count", "max", "min"].iter().any(|f| r.strip_prefix(*f).is_some_and(|r| r.starts_with("()")))
    })
}

/// `pEmbedParams`: up to two of `!hint`, `!inner`, `!left`.
fn embed_params(c: &mut Cursor<'_>) -> Result<(Option<String>, Option<Join>), At> {
    let mut hint = None;
    let mut join = None;
    for _ in 0..2 {
        if !c.eat("!") {
            break;
        }
        let word = name(c)?;
        match word.as_str() {
            "inner" => join = join.or(Some(Join::Inner)),
            "left" => join = join.or(Some(Join::Left)),
            _ => hint = hint.or(Some(word)),
        }
    }
    if c.peek() == Some('!') {
        return Err(c.error("at most one hint and one join type"));
    }
    Ok((hint, join))
}

/// `(…)` of an embedded resource, refused past the embed depth before recursing.
fn embedded(c: &mut Cursor<'_>, depth: usize, budget: &mut Budget<'_>) -> Result<Vec<SelectItem>, Stop> {
    if depth + 1 > budget.limits.max_embed_depth {
        return Err(Stop::Limit(too_many("levels of embedding", budget.limits.max_embed_depth)));
    }
    c.ws();
    c.expect("(")?;
    let select = select_list(c, depth + 1, budget)?;
    c.ws();
    c.expect(")")?;
    Ok(select)
}

/// `[not.]op[(any|all)|(config)].value`. Inside a logic tree the value ends at `,` or `)` (see
/// [`tree_value`]); at the top level it is the rest of the text.
fn filter(c: &mut Cursor<'_>, in_tree: bool, budget: &mut Budget<'_>) -> Result<(bool, Op, Operand), At> {
    let negate = c.eat("not.");
    let start = c.pos;
    let column = c.column();
    while c.peek().is_some_and(|ch| ch.is_ascii_lowercase()) {
        c.bump();
    }
    let op_name = &c.text[start..c.pos];
    let Some(op) = Op::from_name(op_name) else {
        return Err(At { column, details: format!("unknown operator {op_name:?}") });
    };
    let mut quantifier = None;
    let mut config = None;
    if op.quantifiable() {
        if c.eat("(any)") {
            quantifier = Some(false);
        } else if c.eat("(all)") {
            quantifier = Some(true);
        }
    } else if op.full_text() && c.eat("(") {
        config = Some(identifier(c)?);
        c.expect(")")?;
    }
    c.expect(".")?;
    let operand = match (op, quantifier) {
        (_, Some(all)) => {
            let text = single_value(c, in_tree);
            // Each pattern counts as a filter, counted by its commas.
            let patterns = text.matches(',').count() + 1;
            budget.filter(patterns).map_err(|e| At { column: c.column(), details: e.message })?;
            Operand::Quantified { all, text }
        }
        (Op::In, None) => Operand::List(list_value(c)?),
        (Op::Is, None) => {
            let start = c.pos;
            let column = c.column();
            while c.peek().is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_') {
                c.bump();
            }
            let word = c.text[start..c.pos].to_ascii_lowercase();
            Operand::Is(match word.as_str() {
                "null" => IsValue::Null,
                "not_null" => IsValue::NotNull,
                "true" => IsValue::True,
                "false" => IsValue::False,
                "unknown" => IsValue::Unknown,
                _ => return Err(At { column, details: "expecting null, not_null, true, false or unknown".into() }),
            })
        }
        _ => {
            let text = single_value(c, in_tree);
            if op.full_text() { Operand::Search { config, text } } else { Operand::Value(text) }
        }
    };
    Ok((negate, op, operand))
}

fn single_value(c: &mut Cursor<'_>, in_tree: bool) -> String {
    if in_tree {
        tree_value(c)
    } else {
        let text = c.rest().to_owned();
        c.pos = c.text.len();
        text
    }
}

/// `pLogicSingleVal`: a quoted value when `,`, `)` or the end follows it; a `{…}` array without
/// inner braces; otherwise the raw text up to `,` or `)`. Spaces are kept.
fn tree_value(c: &mut Cursor<'_>) -> String {
    let start = c.pos;
    if c.peek() == Some('"') {
        if let Ok(v) = quoted(c)
            && matches!(c.peek(), None | Some(',' | ')'))
        {
            return v;
        }
        c.pos = start;
    }
    if c.eat("{") {
        while c.peek().is_some_and(|ch| ch != '{' && ch != '}') {
            c.bump();
        }
        if c.eat("}") {
            return c.text[start..c.pos].to_owned();
        }
        c.pos = start;
    }
    raw_until_comma_or_paren(c, start)
}

fn raw_until_comma_or_paren(c: &mut Cursor<'_>, start: usize) -> String {
    while c.peek().is_some_and(|ch| ch != ',' && ch != ')') {
        c.bump();
    }
    c.text[start..c.pos].to_owned()
}

/// `pListVal`: `(a,"b,c")`. Elements are quoted when `,` or `)` follows the quote, otherwise
/// raw (spaces kept). They do not count as filters.
fn list_value(c: &mut Cursor<'_>) -> Result<Vec<String>, At> {
    c.ws();
    c.expect("(")?;
    c.ws();
    let mut items = Vec::new();
    if c.eat(")") {
        return Ok(items);
    }
    loop {
        let start = c.pos;
        let mut item = None;
        if c.peek() == Some('"') {
            if let Ok(v) = quoted(c)
                && matches!(c.peek(), None | Some(',' | ')'))
            {
                item = Some(v);
            } else {
                c.pos = start;
            }
        }
        items.push(item.unwrap_or_else(|| raw_until_comma_or_paren(c, start)));
        if !c.eat(",") {
            break;
        }
    }
    c.expect(")")?;
    Ok(items)
}

fn parse_logic_param(op: &str, negate: bool, value: &str, budget: &mut Budget<'_>) -> Result<Condition, ParseError> {
    // As PostgREST: the operator is put before the value, `or=(…)` is read as `or(…)`, and
    // columns count in that text.
    // The message repeats the value only.
    let text = format!("{}{op}{value}", if negate { "not." } else { "" });
    let mut c = Cursor::new(&text);
    let tree = logic_root(&mut c, budget).map_err(|e| failed("logic tree", value, e.column, e.details))?;
    c.ws();
    if !c.done() {
        return Err(failed("logic tree", value, c.column(), "unexpected text after the closing ')'"));
    }
    Ok(tree)
}

fn logic_root(c: &mut Cursor<'_>, budget: &mut Budget<'_>) -> Result<Condition, At> {
    let Some((negate, all)) = logic_head(c) else { return Err(c.error("expecting '('")) };
    budget.filter(1).map_err(|e| At { column: c.column(), details: e.message })?;
    Ok(Condition::Logic { negate, all, items: logic_items(c, 1, budget)? })
}

/// `[not.]and(` / `[not.]or(` (spaces before the `(` allowed), consumed; otherwise nothing moves.
fn logic_head(c: &mut Cursor<'_>) -> Option<(bool, bool)> {
    let start = c.pos;
    let negate = c.eat("not.");
    let all = if c.eat("and") {
        true
    } else if c.eat("or") {
        false
    } else {
        c.pos = start;
        return None;
    };
    c.ws();
    if c.eat("(") {
        Some((negate, all))
    } else {
        c.pos = start;
        None
    }
}

/// The items of a logic tree after its `(`, up to its `)` (consumed).
fn logic_items(c: &mut Cursor<'_>, depth: usize, budget: &mut Budget<'_>) -> Result<Vec<Condition>, At> {
    if depth > budget.limits.max_logic_depth {
        return Err(c.error(format!("logic trees nest at most {} levels", budget.limits.max_logic_depth)));
    }
    let mut items = Vec::new();
    loop {
        c.ws();
        let item = match logic_head(c) {
            Some((negate, all)) => {
                budget.filter(1).map_err(|e| At { column: c.column(), details: e.message })?;
                Condition::Logic { negate, all, items: logic_items(c, depth + 1, budget)? }
            }
            None => {
                let field = field(c, budget.limits)?;
                c.ws();
                c.expect(".")?;
                let (negate, op, operand) = filter(c, true, budget)?;
                budget.filter(1).map_err(|e| At { column: c.column(), details: e.message })?;
                Condition::Filter { field, negate, op, operand }
            }
        };
        items.push(item);
        c.ws();
        match c.bump() {
            Some(',') => {}
            Some(')') => return Ok(items),
            _ => return Err(c.error("expecting ',' or ')'")),
        }
    }
}

fn parse_order(value: &str, budget: &mut Budget<'_>) -> Result<Vec<OrderTerm>, ParseError> {
    let mut c = Cursor::new(value);
    let terms = order_terms(&mut c, budget).map_err(|e| e.into_error("order", value))?;
    c.ws();
    if !c.done() {
        return Err(failed("order", value, c.column(), "unexpected text after the order"));
    }
    Ok(terms)
}

fn order_terms(c: &mut Cursor<'_>, budget: &mut Budget<'_>) -> Result<Vec<OrderTerm>, Stop> {
    let mut terms = Vec::new();
    loop {
        budget.order_terms += 1;
        if budget.order_terms > budget.limits.max_order_terms {
            return Err(Stop::Limit(too_many("order terms", budget.limits.max_order_terms)));
        }
        c.ws();
        let first = name(c)?;
        let (relation, term_field) = if c.peek_after_ws() == Some('(') {
            c.ws();
            c.bump();
            c.ws();
            let inner = field(c, budget.limits)?;
            c.ws();
            c.expect(")")?;
            (Some(first), inner)
        } else {
            (None, Field { name: first, json: json_path(c, budget.limits)? })
        };
        c.ws();
        let (direction, descending) = if c.eat(".asc") {
            (true, false)
        } else if c.eat(".desc") {
            (true, true)
        } else {
            (false, false)
        };
        let nulls_first = if c.eat(".nullsfirst") {
            Some(true)
        } else if c.eat(".nullslast") {
            Some(false)
        } else {
            None
        };
        if nulls_first.is_none() && c.peek() == Some('.') {
            // A word after the dot that is none of them: where PostgREST's parser stops.
            c.bump();
            let expected = if direction {
                "\"nullsfirst\" or \"nullslast\""
            } else {
                "\"asc\", \"desc\", \"nullsfirst\" or \"nullslast\""
            };
            let found = c.peek().map_or_else(|| "end of input".to_owned(), |ch| format!("\"{ch}\""));
            return Err(c.error(format!("unexpected {found} expecting {expected}")).into());
        }
        terms.push(OrderTerm { relation, field: term_field, descending, nulls_first });
        c.ws();
        if !c.eat(",") {
            return Ok(terms);
        }
    }
}

#[cfg(test)]
mod tests;
