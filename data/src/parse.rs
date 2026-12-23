//! The query string of a read: `select`, filters, `and` / `or` / `not`, `order`, `limit` and
//! `offset`, also for embedded resources (`posts.order=id.desc`).
//!
//! The grammar is PostgREST's (`QueryParams.hs`). Names are kept as text: the planner looks them up
//! in the schema cache and never copies them into SQL. Values are kept as text: the planner sends
//! them as parameters. The limits are checked while parsing, before anything grows with the
//! input.

use std::fmt;

/// What one request may contain (settings; these are the defaults).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Filters, logic nodes and list elements together.
    pub max_filters: usize,
    /// Nesting of `and` / `or`.
    pub max_logic_depth: usize,
    /// Nesting of embedded resources.
    pub max_embed_depth: usize,
    /// Items in all `select` lists together.
    pub max_select_items: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_filters: 100, max_logic_depth: 8, max_embed_depth: 5, max_select_items: 1000 }
    }
}

/// A parse error, as PostgREST answers it (`PGRST100`, 400).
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

fn failed(param: &str, value: &str, column: usize, details: impl Into<String>) -> ParseError {
    ParseError {
        code: PARSE,
        message: format!("\"failed to parse {param} parameter ({value})\" (line 1, column {column})"),
        details: Some(details.into()),
    }
}

fn too_many(what: &str, limit: usize) -> ParseError {
    ParseError { code: PARSE, message: format!("too many {what}: at most {limit}"), details: None }
}

/// The parsed query of a read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// `select`; `[Star]` when it is not given.
    pub select: Vec<SelectItem>,
    /// Filters and logic trees, each on its embed path (empty: the top level), in request order.
    pub conditions: Vec<Scoped<Condition>>,
    pub order: Vec<Scoped<Vec<OrderTerm>>>,
    pub limit: Vec<Scoped<u64>>,
    pub offset: Vec<Scoped<u64>>,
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
    /// `alias:name->json->>path::cast`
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
    Name(String),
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

    /// Takes `(any)` / `(all)` and a `{…}` list.
    fn quantifiable(self) -> bool {
        matches!(
            self,
            Self::Eq
                | Self::Neq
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
    /// `in.(a,b)`
    List(Vec<String>),
    /// `is.null` and the others.
    Is(IsValue),
    /// `fts(english).text`
    Search { config: Option<String>, text: String },
    /// `eq(any).{a,b}`
    Quantified { all: bool, values: Vec<String> },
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

/// Parses a query string (without the `?`). Keys and values are percent-decoded; `+` stays `+`.
pub fn parse_query(query: &str, limits: &Limits) -> Result<Query, ParseError> {
    let mut q = Query::default();
    let mut budget = Budget { limits, filters: 0, select_items: 0 };
    let mut select = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode(raw_key)?;
        let value = decode(raw_value)?;
        let segments: Vec<&str> = key.split('.').collect();
        let (last, path) = match segments.split_last() {
            Some((last, path)) => (*last, path),
            None => continue,
        };
        // `not.or` / `rel.not.and`: the `not` is the segment before the last.
        let (negated_logic, path) = match path.split_last() {
            Some((&"not", rest)) if matches!(last, "or" | "and") => (true, rest),
            _ => (false, path),
        };
        let path: Vec<String> = path.iter().map(|s| (*s).to_owned()).collect();
        match last {
            "select" if path.is_empty() => select = Some(value),
            "order" => q.order.push(Scoped { path, value: parse_order(&value)? }),
            "limit" => q.limit.push(Scoped { path, value: parse_count("limit", &value)? }),
            "offset" => q.offset.push(Scoped { path, value: parse_count("offset", &value)? }),
            "or" | "and" => {
                let condition = parse_logic_param(last == "and", negated_logic, &value, &mut budget)?;
                q.conditions.push(Scoped { path, value: condition });
            }
            // Parameters of writes; the planner of a read refuses nothing for them.
            "columns" | "on_conflict" if path.is_empty() => {}
            _ => {
                let mut name = Cursor::new(last);
                let field = field(&mut name).map_err(|e| failed("filter", last, e.column, e.details))?;
                if !name.done() {
                    return Err(failed("filter", last, name.column(), "unexpected text after the column"));
                }
                let mut c = Cursor::new(&value);
                let (negate, op, operand) =
                    filter(&mut c, false, &mut budget).map_err(|e| failed("filter", &value, e.column, e.details))?;
                if !c.done() {
                    return Err(failed("filter", &value, c.column(), "unexpected text after the value"));
                }
                budget.filter(1)?;
                q.conditions.push(Scoped { path, value: Condition::Filter { field, negate, op, operand } });
            }
        }
    }
    q.select = match select {
        None => vec![SelectItem::Star],
        Some(text) => parse_select(&text, &mut budget)?,
    };
    Ok(q)
}

/// Counts what the limits bound.
struct Budget<'a> {
    limits: &'a Limits,
    filters: usize,
    select_items: usize,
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

/// Percent-decoding. A `%` that does not start a valid escape stays as it is.
fn decode(text: &str) -> Result<String, ParseError> {
    if !text.contains('%') {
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

fn parse_count(param: &str, value: &str) -> Result<u64, ParseError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(failed(param, value, 1, "expecting a non-negative integer"));
    }
    value.parse().map_err(|_| failed(param, value, 1, "the number is too large"))
}

struct Cursor<'a> {
    text: &'a str,
    pos: usize,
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

    fn done(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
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

fn name_char(c: char) -> bool {
    c.is_alphabetic() || c.is_ascii_digit() || matches!(c, '_' | ' ' | '$')
}

/// A field name: `"quoted"` (with `\` escapes), or letters, digits, `_`, ` ` and `$`, with single
/// `-` between them (not `->`).
fn name(c: &mut Cursor<'_>) -> Result<String, At> {
    if c.peek() == Some('"') {
        return quoted(c);
    }
    let start = c.pos;
    loop {
        match c.peek() {
            Some(ch) if name_char(ch) => {
                c.bump();
            }
            Some('-') if c.pos > start && c.peek2().is_some_and(name_char) => {
                c.bump();
            }
            _ => break,
        }
    }
    if c.pos == start {
        let found = c.peek().map_or("end of input".to_owned(), |ch| format!("{ch:?}"));
        return Err(c.error(format!("unexpected {found} expecting a field name")));
    }
    Ok(c.text[start..c.pos].to_owned())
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

fn field(c: &mut Cursor<'_>) -> Result<Field, At> {
    let name = name(c)?;
    Ok(Field { name, json: json_path(c)? })
}

/// `->key`, `->>key`, `->0`, … after a column's name.
fn json_path(c: &mut Cursor<'_>) -> Result<Vec<JsonStep>, At> {
    let mut json = Vec::new();
    loop {
        let text = if c.eat("->>") {
            true
        } else if c.eat("->") {
            false
        } else {
            return Ok(json);
        };
        let key = name(c)?;
        let index = key.strip_prefix('-').unwrap_or(&key);
        let key = if !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()) {
            match key.parse() {
                Ok(i) => JsonKey::Index(i),
                Err(_) => return Err(c.error("the JSON index is too large")),
            }
        } else {
            JsonKey::Name(key)
        };
        json.push(JsonStep { text, key });
    }
}

/// `::type`
fn cast(c: &mut Cursor<'_>) -> Result<Option<String>, At> {
    if !c.eat("::") {
        return Ok(None);
    }
    let start = c.pos;
    while c.peek().is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        c.bump();
    }
    if c.pos == start {
        return Err(c.error("expecting a type name after \"::\""));
    }
    Ok(Some(c.text[start..c.pos].to_owned()))
}

fn parse_select(text: &str, budget: &mut Budget<'_>) -> Result<Vec<SelectItem>, ParseError> {
    if text.is_empty() {
        return Ok(vec![SelectItem::Star]);
    }
    let mut c = Cursor::new(text);
    let items = select_list(&mut c, 0, budget).map_err(|e| match e {
        SelectError::At(at) => failed("select", text, at.column, at.details),
        SelectError::Limit(e) => e,
    })?;
    if !c.done() {
        return Err(failed("select", text, c.column(), "unexpected text after the select list"));
    }
    Ok(items)
}

enum SelectError {
    At(At),
    Limit(ParseError),
}

impl From<At> for SelectError {
    fn from(at: At) -> Self {
        Self::At(at)
    }
}

fn select_list(c: &mut Cursor<'_>, depth: usize, budget: &mut Budget<'_>) -> Result<Vec<SelectItem>, SelectError> {
    let mut items = Vec::new();
    loop {
        budget.select_items += 1;
        if budget.select_items > budget.limits.max_select_items {
            return Err(SelectError::Limit(too_many("selected items", budget.limits.max_select_items)));
        }
        items.push(select_item(c, depth, budget)?);
        if !c.eat(",") {
            return Ok(items);
        }
    }
}

fn select_item(c: &mut Cursor<'_>, depth: usize, budget: &mut Budget<'_>) -> Result<SelectItem, SelectError> {
    if c.eat("*") {
        return Ok(SelectItem::Star);
    }
    let spread = c.eat("...");
    let first = name(c)?;
    let (alias, relation) = if c.peek() == Some(':') && c.peek2() != Some(':') {
        c.bump();
        (Some(first), name(c)?)
    } else {
        (None, first)
    };
    if matches!(c.peek(), Some('!' | '(')) {
        let mut hint = None;
        let mut join = None;
        while c.eat("!") {
            let word = name(c)?;
            match word.as_str() {
                "inner" if join.is_none() => join = Some(Join::Inner),
                "left" if join.is_none() => join = Some(Join::Left),
                _ if hint.is_none() => hint = Some(word),
                _ => return Err(c.error("at most one hint and one join type").into()),
            }
        }
        if depth + 1 > budget.limits.max_embed_depth {
            return Err(SelectError::Limit(too_many("levels of embedding", budget.limits.max_embed_depth)));
        }
        c.expect("(")?;
        let select = if c.peek() == Some(')') { Vec::new() } else { select_list(c, depth + 1, budget)? };
        c.expect(")")?;
        return Ok(SelectItem::Embed { relation, alias, hint, join, spread, select });
    }
    if spread {
        return Err(c.error("a spread (\"...\") needs an embedded resource").into());
    }
    let json = json_path(c)?;
    let cast = cast(c)?;
    Ok(SelectItem::Column { field: Field { name: relation, json }, alias, cast })
}

/// `[not.]op[(any|all)|(config)].value`. Inside a logic tree the value ends at `,` or `)` unless
/// it is quoted or a `{…}` array; at the top level it is the rest of the text.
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
        let start = c.pos;
        while c.peek().is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
            c.bump();
        }
        config = Some(c.text[start..c.pos].to_owned());
        c.expect(")")?;
    }
    c.expect(".")?;
    let operand = match (op, quantifier) {
        (_, Some(all)) => {
            c.expect("{")?;
            let values = list_items(c, '}', budget)?;
            Operand::Quantified { all, values }
        }
        (Op::In, None) => {
            c.expect("(")?;
            Operand::List(list_items(c, ')', budget)?)
        }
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
            let text = if in_tree { tree_value(c)? } else { rest(c) };
            if op.full_text() { Operand::Search { config, text } } else { Operand::Value(text) }
        }
    };
    Ok((negate, op, operand))
}

fn rest(c: &mut Cursor<'_>) -> String {
    let text = c.rest().to_owned();
    c.pos = c.text.len();
    text
}

/// A value inside a logic tree: quoted, a `{…}` array, or up to `,` / `)`.
fn tree_value(c: &mut Cursor<'_>) -> Result<String, At> {
    match c.peek() {
        Some('"') => quoted(c),
        Some('{') => {
            let start = c.pos;
            let mut depth = 0usize;
            loop {
                match c.bump() {
                    Some('{') => depth += 1,
                    Some('}') => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(c.text[start..c.pos].to_owned());
                        }
                    }
                    Some('"') => {
                        // Skip a quoted element of the array, escapes included.
                        while let Some(ch) = c.bump() {
                            match ch {
                                '\\' => {
                                    c.bump();
                                }
                                '"' => break,
                                _ => {}
                            }
                        }
                    }
                    Some(_) => {}
                    None => return Err(c.error("unexpected end of input expecting '}'")),
                }
            }
        }
        _ => {
            let start = c.pos;
            while c.peek().is_some_and(|ch| ch != ',' && ch != ')') {
                c.bump();
            }
            Ok(c.text[start..c.pos].to_owned())
        }
    }
}

/// The elements of `(a,"b,c")` or `{a,b}` up to `close` (consumed). Each counts as a filter.
fn list_items(c: &mut Cursor<'_>, close: char, budget: &mut Budget<'_>) -> Result<Vec<String>, At> {
    let mut items = Vec::new();
    if c.eat(&close.to_string()) {
        return Ok(items);
    }
    loop {
        let item = if c.peek() == Some('"') {
            quoted(c)?
        } else {
            let start = c.pos;
            while c.peek().is_some_and(|ch| ch != ',' && ch != close) {
                c.bump();
            }
            c.text[start..c.pos].to_owned()
        };
        budget.filter(1).map_err(|e| At { column: c.column(), details: e.message })?;
        items.push(item);
        match c.bump() {
            Some(',') => {}
            Some(ch) if ch == close => return Ok(items),
            _ => return Err(c.error(format!("expecting ',' or {close:?}"))),
        }
    }
}

fn parse_logic_param(all: bool, negate: bool, value: &str, budget: &mut Budget<'_>) -> Result<Condition, ParseError> {
    let param = if all { "and" } else { "or" };
    let mut c = Cursor::new(value);
    let items = logic_tree(&mut c, budget).map_err(|e| failed(param, value, e.column, e.details))?;
    if !c.done() {
        return Err(failed(param, value, c.column(), "unexpected text after the closing ')'"));
    }
    budget.filter(1)?;
    Ok(Condition::Logic { negate, all, items })
}

fn logic_tree(c: &mut Cursor<'_>, budget: &mut Budget<'_>) -> Result<Vec<Condition>, At> {
    c.expect("(")?;
    logic_items(c, 1, budget)
}

/// The items of a logic tree after its `(`, up to its `)` (consumed).
fn logic_items(c: &mut Cursor<'_>, depth: usize, budget: &mut Budget<'_>) -> Result<Vec<Condition>, At> {
    if depth > budget.limits.max_logic_depth {
        return Err(c.error(format!("logic trees nest at most {} levels", budget.limits.max_logic_depth)));
    }
    let mut items = Vec::new();
    loop {
        let negate_logic = c.rest().starts_with("not.and(") || c.rest().starts_with("not.or(");
        let start = c.pos;
        if negate_logic {
            c.eat("not.");
        }
        let all = if c.eat("and(") {
            Some(true)
        } else if c.eat("or(") {
            Some(false)
        } else {
            None
        };
        let item = match all {
            Some(all) => {
                budget.filter(1).map_err(|e| At { column: c.column(), details: e.message })?;
                Condition::Logic { negate: negate_logic, all, items: logic_items(c, depth + 1, budget)? }
            }
            None => {
                c.pos = start;
                let field = field(c)?;
                c.expect(".")?;
                let (negate, op, operand) = filter(c, true, budget)?;
                budget.filter(1).map_err(|e| At { column: c.column(), details: e.message })?;
                Condition::Filter { field, negate, op, operand }
            }
        };
        items.push(item);
        match c.bump() {
            Some(',') => {}
            Some(')') => return Ok(items),
            _ => return Err(c.error("expecting ',' or ')'")),
        }
    }
}

fn parse_order(value: &str) -> Result<Vec<OrderTerm>, ParseError> {
    let mut c = Cursor::new(value);
    let terms = order_terms(&mut c).map_err(|e| failed("order", value, e.column, e.details))?;
    if !c.done() {
        return Err(failed("order", value, c.column(), "unexpected text after the order"));
    }
    Ok(terms)
}

fn order_terms(c: &mut Cursor<'_>) -> Result<Vec<OrderTerm>, At> {
    let mut terms = Vec::new();
    loop {
        let first = field(c)?;
        let (relation, field) = if c.eat("(") {
            if !first.json.is_empty() {
                return Err(c.error("a related order names the resource, then the column"));
            }
            let inner = self::field(c)?;
            c.expect(")")?;
            (Some(first.name), inner)
        } else {
            (None, first)
        };
        let mut descending = false;
        let mut nulls_first = None;
        if !c.eat(".asc") && c.eat(".desc") {
            descending = true;
        }
        if c.eat(".nullsfirst") {
            nulls_first = Some(true);
        } else if c.eat(".nullslast") {
            nulls_first = Some(false);
        }
        terms.push(OrderTerm { relation, field, descending, nulls_first });
        if !c.eat(",") {
            return Ok(terms);
        }
    }
}

#[cfg(test)]
mod tests;
