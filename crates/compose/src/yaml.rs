//! The YAML document as a tree that knows where everything stands.
//!
//! The document that Docker Compose sees (its reader is go-yaml v4): the same types for plain values,
//! the same merge keys, the same refusal of keys that stand there twice.
//!
//! One thing is different on purpose. An alias leads to the node that is there already, and nothing
//! is copied; how large the document would be with every alias written out is counted while it is
//! read. A file of one kilobyte can stand for gigabytes: here it ends at [`NODES_MAX`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use saphyr_parser::{Event, Marker, Parser, ScalarStyle, Tag};

use crate::finding::{Finding, Place, shown};

/// The text of a file.
pub const TEXT_MAX: usize = 256 * 1024;
/// Keys and values of the document with every alias written out.
pub const NODES_MAX: usize = 20_000;
/// Lists and maps inside each other, with every alias written out.
pub const DEPTH_MAX: usize = 64;
/// What is read again, all in all, because a line inside of brackets needs more blanks.
const AGAIN_MAX: usize = 4 * 1024 * 1024;

/// A node of the [`Tree`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Id(u32);

impl Id {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

pub(crate) enum Value {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    /// A date without quotes, as Go prints it.
    Date(Arc<str>),
    Text(Arc<str>),
    List(Vec<Id>),
    Map(Vec<Entry>),
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub key: Arc<str>,
    /// Where the key stands.
    pub place: Place,
    pub value: Id,
}

struct Node {
    place: Place,
    value: Value,
}

/// A document. It has no `Debug`: there are passwords in it.
pub(crate) struct Tree {
    nodes: Vec<Node>,
    root: Id,
}

impl Tree {
    /// What stands inside of `[ ]` and `{ }` may begin at nearly any column for go-yaml, and people
    /// close a bracket right below its key. The parser wants it further in, as YAML does. Blanks at the
    /// beginning of such a line mean nothing, so it gets some, and the text is read again.
    pub fn read(text: &str) -> Result<Self, Finding> {
        if text.len() > TEXT_MAX {
            return Err(Finding::invalid(Place { line: 1, column: 1 }, "The file is larger than 256 KiB"));
        }
        let mut text = Cow::Borrowed(text.strip_prefix('\u{feff}').unwrap_or(text));
        let mut moved = Moved::new();
        let mut left = AGAIN_MAX;
        loop {
            let (at, info) = match Self::once(&text, &moved)? {
                Ok(tree) => return Ok(tree),
                Err(stop) => stop,
            };
            let inside = matches!(info, "invalid indentation" | "invalid indentation in flow construct");
            let more = left.checked_sub(text.len()).filter(|_| inside && !moved.contains_key(&at.line));
            let Some(more) = more else { return Err(unreadable(at, info)) };
            left = more;
            let (before, blanks) = further_in(&text, at.line);
            text.to_mut().insert_str(before, &" ".repeat(blanks));
            moved.insert(at.line, blanks);
        }
    }

    /// The inner error is the parser's own, with its words.
    fn once(text: &str, moved: &Moved) -> Result<Result<Self, (Place, &'static str)>, Finding> {
        let mut reader = Reader::default();
        for event in Parser::new_from_str(text) {
            match event {
                Ok((event, span)) => reader.take(event, place(&span.start, moved))?,
                Err(e) if e.info().starts_with("invalid indentation in flow") => {
                    return Ok(Err((place(e.marker(), moved), "invalid indentation in flow construct")));
                }
                Err(e) if e.info() == "invalid indentation" => {
                    return Ok(Err((place(e.marker(), moved), "invalid indentation")));
                }
                Err(e) => return Err(unreadable(place(e.marker(), moved), e.info())),
            }
        }
        match reader.root {
            Some(root) => Ok(Ok(Self { nodes: reader.nodes, root })),
            None => Err(Finding::invalid(Place { line: 1, column: 1 }, "The file is empty")),
        }
    }

    pub fn root(&self) -> Id {
        self.root
    }

    pub fn ids(&self) -> impl Iterator<Item = Id> + use<> {
        (0..u32::try_from(self.nodes.len()).unwrap_or(u32::MAX)).map(Id)
    }

    pub fn value(&self, id: Id) -> &Value {
        &self.nodes[id.index()].value
    }

    pub fn place(&self, id: Id) -> Place {
        self.nodes[id.index()].place
    }
}

/// The lines that got blanks at their beginning, and how many.
type Moved = HashMap<u32, usize>;

/// Where something stands in the text as it was given.
fn place(marker: &Marker, moved: &Moved) -> Place {
    let number = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let line = number(marker.line());
    let blanks = moved.get(&line).copied().unwrap_or_default();
    Place { line, column: number(marker.col().saturating_sub(blanks).saturating_add(1)) }
}

/// Where a line begins, and how many blanks bring it further in than everything that has begun
/// before it.
fn further_in(text: &str, line: u32) -> (usize, usize) {
    let (mut at, mut furthest) = (0, 0);
    for before in text.split_inclusive('\n').take(line.saturating_sub(1) as usize) {
        let begins = before.len() - before.trim_start_matches([' ', '-', '?']).len();
        (at, furthest) = (at + before.len(), furthest.max(begins));
    }
    (at, furthest + 1)
}

/// The parser's own words never quote the file (but for one sign, such as a backtick).
fn unreadable(place: Place, info: &str) -> Finding {
    let more = if info == "recursion limit exceeded" {
        return too_deep(place);
    } else if info.split(' ').any(|word| word == "tab" || word == "tabs") {
        ". Indent with spaces"
    } else if info.starts_with("mapping values are not allowed") {
        ". A text with `: ` in it needs quotes"
    } else {
        ""
    };
    Finding::invalid(place, format!("This is not valid YAML: {info}{more}"))
}

/// What an anchor names.
#[derive(Clone, Copy)]
struct Anchor {
    id: Id,
    /// Keys and values with every alias written out, the node itself included.
    size: usize,
    /// 0 for a value, 1 for a list or a map of values.
    height: usize,
}

/// A list or a map whose end has not come yet.
struct Open {
    place: Place,
    anchor: usize,
    parts: Parts,
    size: usize,
    height: usize,
    /// `!reset`: Compose leaves it out.
    reset: bool,
}

enum Parts {
    List(Vec<Id>),
    Map(Map),
}

#[derive(Default)]
struct Map {
    entries: Vec<Entry>,
    known: HashSet<Arc<str>>,
    /// The key whose value comes next.
    key: Option<Key>,
    /// The value of `<<`.
    merged: Option<(Place, Id)>,
}

enum Key {
    Named(Arc<str>, Place),
    Merge(Place),
}

#[derive(Default)]
struct Reader {
    nodes: Vec<Node>,
    open: Vec<Open>,
    anchors: HashMap<usize, Anchor>,
    root: Option<Id>,
    counted: usize,
}

impl Reader {
    fn take(&mut self, event: Event<'_>, place: Place) -> Result<(), Finding> {
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) | Event::DocumentEnd => {
                Ok(())
            }
            Event::Alias(anchor) => {
                let Some(&Anchor { id, size, height }) = self.anchors.get(&anchor) else {
                    return Err(Finding::invalid(place, "This alias stands inside the part that it names"));
                };
                self.count(size, place)?;
                if self.open.len() + height > DEPTH_MAX {
                    return Err(too_deep(place));
                }
                if !self.wants_key() {
                    return self.put(id, size, height, false, place);
                }
                match &self.nodes[id.index()].value {
                    Value::Text(key) => {
                        let key = key.clone();
                        self.key(key, place)
                    }
                    _ => Err(no_key(place)),
                }
            }
            Event::Scalar(text, style, anchor, tag) => {
                self.count(1, place)?;
                let tag = tag.as_deref();
                let is_key = self.wants_key();
                if is_key && text == "<<" && style == ScalarStyle::Plain && tag.is_none_or(|t| core(t) == Some("merge"))
                {
                    return self.merge_key(place);
                }
                let value = scalar(&text, style, tag, place)?;
                let key = match &value {
                    Value::Text(key) if is_key => Some(key.clone()),
                    _ if is_key => return Err(no_key(place)),
                    _ => None,
                };
                if key.is_none() || anchor != 0 {
                    let id = self.keep(place, value);
                    if anchor != 0 {
                        self.anchors.insert(anchor, Anchor { id, size: 1, height: 0 });
                    }
                    if key.is_none() {
                        return self.put(id, 1, 0, is_reset(tag), place);
                    }
                }
                key.map_or(Ok(()), |key| self.key(key, place))
            }
            Event::SequenceStart(anchor, tag) => self.start(Parts::List(Vec::new()), anchor, tag.as_deref(), place),
            Event::MappingStart(anchor, tag) => self.start(Parts::Map(Map::default()), anchor, tag.as_deref(), place),
            Event::SequenceEnd | Event::MappingEnd => self.end(),
        }
    }

    /// Counts what an alias stands for before anything is made of it.
    fn count(&mut self, more: usize, place: Place) -> Result<(), Finding> {
        self.counted = self.counted.saturating_add(more);
        if self.counted > NODES_MAX {
            let message = "The file has more than 20,000 keys and values once its aliases are written out";
            return Err(Finding::invalid(place, message));
        }
        Ok(())
    }

    fn keep(&mut self, place: Place, value: Value) -> Id {
        // NODES_MAX is far below the end of u32.
        let id = Id(u32::try_from(self.nodes.len()).unwrap_or(u32::MAX));
        self.nodes.push(Node { place, value });
        id
    }

    /// Whether what comes next is a key of a map.
    fn wants_key(&self) -> bool {
        matches!(self.open.last(), Some(Open { parts: Parts::Map(Map { key: None, .. }), .. }))
    }

    fn key(&mut self, key: Arc<str>, place: Place) -> Result<(), Finding> {
        if let Some(Open { parts: Parts::Map(map), size, .. }) = self.open.last_mut() {
            if !map.known.insert(key.clone()) {
                return Err(twice(&key, place));
            }
            map.key = Some(Key::Named(key, place));
            *size += 1;
        }
        Ok(())
    }

    fn merge_key(&mut self, place: Place) -> Result<(), Finding> {
        if let Some(Open { parts: Parts::Map(map), size, .. }) = self.open.last_mut() {
            if map.merged.is_some() {
                return Err(twice("<<", place));
            }
            map.key = Some(Key::Merge(place));
            *size += 1;
        }
        Ok(())
    }

    fn start(&mut self, parts: Parts, anchor: usize, tag: Option<&Tag>, place: Place) -> Result<(), Finding> {
        self.count(1, place)?;
        if self.wants_key() {
            return Err(no_key(place));
        }
        if self.open.len() >= DEPTH_MAX {
            return Err(too_deep(place));
        }
        self.open.push(Open { place, anchor, parts, size: 1, height: 1, reset: is_reset(tag) });
        Ok(())
    }

    fn end(&mut self) -> Result<(), Finding> {
        let Some(Open { place, anchor, parts, size, height, reset }) = self.open.pop() else { return Ok(()) };
        let value = match parts {
            Parts::List(list) => Value::List(list),
            Parts::Map(Map { mut entries, mut known, merged, .. }) => {
                if let Some((place, from)) = merged {
                    self.merge(from, place, &mut entries, &mut known)?;
                }
                Value::Map(entries)
            }
        };
        let id = self.keep(place, value);
        if anchor != 0 {
            self.anchors.insert(anchor, Anchor { id, size, height });
        }
        self.put(id, size, height, reset, place)
    }

    /// `<<`: a map's own keys win, then the maps in the order they stand there. What is copied here
    /// was counted with its alias.
    fn merge(
        &self,
        from: Id,
        place: Place,
        entries: &mut Vec<Entry>,
        known: &mut HashSet<Arc<str>>,
    ) -> Result<(), Finding> {
        let one = [from];
        let maps: &[Id] = match &self.nodes[from.index()].value {
            Value::List(maps) => maps,
            _ => &one,
        };
        for map in maps {
            let Value::Map(more) = &self.nodes[map.index()].value else {
                return Err(Finding::invalid(place, "`<<` takes a map, or a list of maps"));
            };
            for entry in more {
                if known.insert(entry.key.clone()) {
                    entries.push(entry.clone());
                }
            }
        }
        Ok(())
    }

    /// Puts a finished node where it belongs.
    fn put(&mut self, id: Id, size: usize, height: usize, reset: bool, place: Place) -> Result<(), Finding> {
        let Some(open) = self.open.last_mut() else {
            if self.root.is_none() {
                self.root = Some(id);
            } else if !matches!(self.nodes[id.index()].value, Value::Null) {
                return Err(Finding::invalid(place, "`---` begins a second file here: only one is read"));
            }
            return Ok(());
        };
        open.size += size;
        open.height = open.height.max(height + 1);
        match &mut open.parts {
            Parts::List(list) if !reset => list.push(id),
            Parts::List(_) => {}
            Parts::Map(map) => match map.key.take() {
                Some(Key::Named(key, place)) if !reset => map.entries.push(Entry { key, place, value: id }),
                Some(Key::Merge(place)) => map.merged = Some((place, id)),
                Some(Key::Named(..)) | None => {}
            },
        }
        Ok(())
    }
}

fn too_deep(place: Place) -> Finding {
    Finding::invalid(place, "Lists and maps stand more than 64 deep inside each other")
}

fn no_key(place: Place) -> Finding {
    Finding::invalid(place, "A key has to be a text. Put quotes around it")
}

fn twice(key: &str, place: Place) -> Finding {
    Finding::invalid(place, format!("`{}` stands here twice", shown(key)))
}

const CORE: &str = "tag:yaml.org,2002:";

/// The name of one of YAML's own tags (`int` for `!!int`).
fn core(tag: &Tag) -> Option<&str> {
    if tag.handle == CORE { Some(&tag.suffix) } else { tag.suffix.strip_prefix(CORE).filter(|_| tag.handle.is_empty()) }
}

fn is_reset(tag: Option<&Tag>) -> bool {
    tag.is_some_and(|t| t.handle == "!" && t.suffix == "reset")
}

fn scalar(text: &str, style: ScalarStyle, tag: Option<&Tag>, place: Place) -> Result<Value, Finding> {
    // Compose's own two tags say what a second file does with the key; the value is as without them.
    let tag = tag.filter(|t| !(t.handle == "!" && (t.suffix == "reset" || t.suffix == "override")));
    let plain = || match plain(text) {
        Value::Float(number) if !number.is_finite() => {
            Err(Finding::invalid(place, "Docker Compose takes no number without an end. Put quotes around the text"))
        }
        value => Ok(value),
    };
    let Some(tag) = tag else {
        return if style == ScalarStyle::Plain { plain() } else { Ok(Value::Text(text.into())) };
    };
    let kind = core(tag);
    let value = match kind {
        Some("int" | "float" | "bool" | "null" | "timestamp") => plain()?,
        Some("binary") => return Err(Finding::invalid(place, "`!!binary` is not read here")),
        _ => return Ok(Value::Text(text.into())),
    };
    match (kind, value) {
        (Some("float"), Value::Int(n)) => Ok(Value::Float(n as f64)),
        (Some("int"), value @ Value::Int(_))
        | (Some("float"), value @ Value::Float(_))
        | (Some("bool"), value @ Value::Bool(_))
        | (Some("null"), value @ Value::Null)
        | (Some("timestamp"), value @ Value::Date(_)) => Ok(value),
        _ => Err(Finding::invalid(place, format!("The value does not fit its tag `!!{}`", kind.unwrap_or_default()))),
    }
}

/// The type of a value without quotes, as go-yaml v4 sees it. `yes`, `no`, `on` and `off` are texts.
fn plain(text: &str) -> Value {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        ".nan" | ".NaN" | ".NAN" => return Value::Float(f64::NAN),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => return Value::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => return Value::Float(f64::NEG_INFINITY),
        "-0" | "-0.0" => return Value::Float(-0.0),
        _ => {}
    }
    let number = match text.as_bytes().first() {
        Some(b'.') => decimal(text).map(Value::Float),
        Some(b'0'..=b'9' | b'+' | b'-') => {
            let digits = text.replace('_', "");
            let number = integer(&digits).map(Value::Int).or_else(|| decimal(&digits).map(Value::Float));
            number.or_else(|| date(text).map(|date| Value::Date(date.into())))
        }
        _ => None,
    };
    number.unwrap_or_else(|| Value::Text(text.into()))
}

/// As Go reads a number with base 0: `0x`, `0o` and `0b`, and a leading 0 is octal.
fn integer(text: &str) -> Option<i128> {
    let (negative, text) = match text.as_bytes().first()? {
        b'-' => (true, &text[1..]),
        b'+' => (false, &text[1..]),
        _ => (false, text),
    };
    let (radix, digits) = match text.as_bytes() {
        [b'0', b'b' | b'B', _, ..] => (2, &text[2..]),
        [b'0', b'o' | b'O', _, ..] => (8, &text[2..]),
        [b'0', b'x' | b'X', _, ..] => (16, &text[2..]),
        [b'0', _, ..] => (8, &text[1..]),
        _ => (10, text),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let number = i128::from(u64::from_str_radix(digits, radix).ok()?);
    if !negative { Some(number) } else { (number <= 1 << 63).then_some(-number) }
}

/// A date, or a date and a time, as Go prints it: `2026-12-26` is `2026-12-26 00:00:00 +0000 UTC`. This
/// is what Docker Compose puts into the environment for one without quotes.
fn date(text: &str) -> Option<String> {
    /// One or two digits.
    fn number(rest: &mut &str, most: u32) -> Option<u32> {
        let digits = rest.bytes().take(2).take_while(u8::is_ascii_digit).count();
        let number = rest[..digits].parse().ok().filter(|n| *n <= most);
        *rest = &rest[digits..];
        number
    }
    fn sign(rest: &mut &str, sign: char) -> Option<()> {
        *rest = rest.strip_prefix(sign)?;
        Some(())
    }
    let (year, mut rest) = text.split_at_checked(4)?;
    let year = year.parse::<u32>().ok().filter(|_| year.bytes().all(|b| b.is_ascii_digit()))?;
    sign(&mut rest, '-')?;
    let month = number(&mut rest, 12)?;
    sign(&mut rest, '-')?;
    let day = number(&mut rest, 31)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if month == 0 || day == 0 || day > days {
        return None;
    }
    let (mut time, mut zone) = ("00:00:00".to_owned(), "+0000 UTC".to_owned());
    if !rest.is_empty() {
        let with_zone = rest.starts_with(['T', 't']);
        rest = if with_zone { &rest[1..] } else { rest.strip_prefix(' ')?.trim_start_matches(' ') };
        let hour = number(&mut rest, 23)?;
        sign(&mut rest, ':')?;
        let minute = number(&mut rest, 59)?;
        sign(&mut rest, ':')?;
        time = format!("{hour:02}:{minute:02}:{:02}", number(&mut rest, 59)?);
        if let Some(part) = rest.strip_prefix(['.', ',']) {
            let digits = part.bytes().take_while(u8::is_ascii_digit).count();
            let digits_shown = part[..digits.min(9)].trim_end_matches('0');
            if digits == 0 {
                return None;
            }
            if !digits_shown.is_empty() {
                time = format!("{time}.{digits_shown}");
            }
            rest = &part[digits..];
        }
        if with_zone && rest != "Z" {
            let west = rest.starts_with('-');
            rest = rest.strip_prefix(['+', '-'])?;
            let hours = number(&mut rest, 24).filter(|_| rest.starts_with(':'))?;
            sign(&mut rest, ':')?;
            let minutes = number(&mut rest, 60)?;
            if hours + minutes > 0 {
                let offset = format!("{}{hours:02}{minutes:02}", if west { '-' } else { '+' });
                zone = format!("{offset} {offset}");
            }
        } else if with_zone {
            rest = "";
        }
    }
    rest.is_empty().then(|| format!("{year:04}-{month:02}-{day:02} {time} {zone}"))
}

/// `^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`
fn decimal(text: &str) -> Option<f64> {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    let (amount, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((amount, exponent)) => (amount, Some(exponent.strip_prefix(['-', '+']).unwrap_or(exponent))),
        None => (unsigned, None),
    };
    let (whole, part) = amount.split_once('.').unwrap_or((amount, ""));
    let fits = digits(whole)
        && digits(part)
        && !(whole.is_empty() && part.is_empty())
        && exponent.is_none_or(|e| !e.is_empty() && digits(e));
    text.parse().ok().filter(|n: &f64| fits && n.is_finite())
}

/// A number as Go prints it: the text that Compose makes of `1.50` under `environment`.
pub(crate) fn float_text(number: f64) -> String {
    if number.is_nan() {
        return "NaN".into();
    }
    if number.is_infinite() {
        return if number > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    let short = format!("{number:e}");
    let (digits, exponent) = short.split_once('e').unwrap_or((&short, "0"));
    match exponent.parse::<i32>() {
        Ok(n) if !(-4..6).contains(&n) => format!("{digits}e{}{:02}", if n < 0 { '-' } else { '+' }, n.abs()),
        _ => number.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The document on one line; numbers with a point as Go prints them, with an `f`.
    fn show(tree: &Tree, id: Id) -> String {
        match tree.value(id) {
            Value::Null => "null".into(),
            Value::Bool(yes) => yes.to_string(),
            Value::Int(number) => number.to_string(),
            Value::Float(number) => format!("{}f", float_text(*number)),
            Value::Date(text) => text.to_string(),
            Value::Text(text) => format!("{text:?}"),
            Value::List(list) => {
                let all: Vec<String> = list.iter().map(|id| show(tree, *id)).collect();
                format!("[{}]", all.join(", "))
            }
            Value::Map(map) => {
                let all: Vec<String> = map.iter().map(|e| format!("{}: {}", e.key, show(tree, e.value))).collect();
                format!("{{{}}}", all.join(", "))
            }
        }
    }

    fn read(text: &str) -> String {
        Tree::read(text).map_or_else(|e| e.to_string(), |tree| show(&tree, tree.root()))
    }

    #[test]
    fn plain_values_have_their_types() {
        for (text, wanted) in [
            ("", "null"),
            ("~", "null"),
            ("Null", "null"),
            ("nULL", "\"nULL\""),
            ("true", "true"),
            ("FALSE", "false"),
            ("yes", "\"yes\""),
            ("off", "\"off\""),
            ("8080", "8080"),
            ("+1", "1"),
            ("-12", "-12"),
            ("1_000", "1000"),
            ("0777", "511"),
            ("0o17", "15"),
            ("0x1F", "31"),
            ("0b101", "5"),
            ("0888", "888f"),
            ("18446744073709551615", "18446744073709551615"),
            ("18446744073709551616", "1.8446744073709552e+19f"),
            ("1.50", "1.5f"),
            (".5", "0.5f"),
            ("1.", "1f"),
            ("1e3", "1000f"),
            ("1000000.0", "1e+06f"),
            ("0.00001", "1e-05f"),
            ("-0", "-0f"),
            ("1.2.3", "\"1.2.3\""),
            ("1e", "\"1e\""),
            ("-", "[null]"),
            ("--", "\"--\""),
            ("12:30", "\"12:30\""),
            ("2026-12-26", "2026-12-26 00:00:00 +0000 UTC"),
            ("2026-1-2T3:04:05Z", "2026-01-02 03:04:05 +0000 UTC"),
            ("2026-12-26t10:00:00.120+02:00", "2026-12-26 10:00:00.12 +0200 +0200"),
            ("2026-12-26 10:00:00", "2026-12-26 10:00:00 +0000 UTC"),
            ("2024-02-29", "2024-02-29 00:00:00 +0000 UTC"),
            ("2026-02-29", "\"2026-02-29\""),
            ("2026-12-26T10:00", "\"2026-12-26T10:00\""),
            ("2026-12-26-preview", "\"2026-12-26-preview\""),
            ("'2026-12-26'", "\"2026-12-26\""),
            ("'1'", "\"1\""),
            ("\"true\"", "\"true\""),
            ("!!str 1", "\"1\""),
            ("!!int \"1\"", "1"),
            ("!!float 1", "1f"),
            ("|-\n  a\n  b", "\"a\\nb\""),
            (">-\n  a\n  b", "\"a b\""),
        ] {
            let text = if text == "-" { "\n  -".into() } else { format!(" {text}") };
            assert_eq!(read(&format!("a:{text}\n")), format!("{{a: {wanted}}}"), "{text}");
        }
    }

    #[test]
    fn merge_keys() {
        let base = "a: &a {x: 1, y: 2}\nb: &b {y: 3, z: 4}\n";
        for (text, wanted) in [
            // The map's own keys win, wherever `<<` stands.
            ("c: {<<: *a, x: 5}", "{x: 5, y: 2}"),
            ("c: {x: 5, <<: *a}", "{x: 5, y: 2}"),
            // Then the first one of the list.
            ("c: {<<: [*a, *b]}", "{x: 1, y: 2, z: 4}"),
            ("c: {<<: {w: 0}}", "{w: 0}"),
            // In quotes it is an ordinary key.
            ("c: {'<<': 1}", "{<<: 1}"),
            // What `*a` got by a merge of its own comes along.
            ("d: &d {<<: *a, v: 6}\nc: {<<: *d}", "{v: 6, x: 1, y: 2}"),
        ] {
            let all = read(&format!("{base}{text}\n"));
            let c = all.rsplit_once(", c: ").map(|(_, c)| c.trim_end_matches('}'));
            assert_eq!(c, Some(wanted.trim_end_matches('}')), "{text}: {all}");
        }
    }

    #[test]
    fn anchors_and_tags_of_compose() {
        assert_eq!(read("a: &x [1, 2]\nb: *x\nc: [*x, 3]\n"), "{a: [1, 2], b: [1, 2], c: [[1, 2], 3]}");
        assert_eq!(read("&k a: 1\nb: *k\n*k : 2\n"), "line 3, column 1: `a` stands here twice");
        assert_eq!(read("a: 1\nb: !reset null\nc: !override [1]\nd: !mine 1\n"), "{a: 1, c: [1], d: \"1\"}");
        assert_eq!(read("---\na: 1\n---\n"), "{a: 1}");
        assert_eq!(read("\u{feff}a: 1\n"), "{a: 1}");
    }

    #[test]
    fn a_bracket_may_close_below_its_key() {
        assert_eq!(read("a: [\n  1,\n]\nb: {\nc: 1,\n\n  d: 2\n}\n"), "{a: [1], b: {c: 1, d: 2}}");
        assert_eq!(read("a:\n  - b: [\n    x, y\n  ]\n    c: 1\n"), "{a: [{b: [\"x\", \"y\"], c: 1}]}");
        // Places are those of the text as it was given.
        assert_eq!(read("a:\n  b: {\n  c: 1,\n  c: 2\n  }\n"), "line 4, column 3: `c` stands here twice");
        // What nobody can read stays as it is, and many such lines come to an end.
        assert_eq!(read("a: [\n]]\n").split(": ").next(), Some("line 2, column 2"));
        assert!(read(&format!("a: [\n{}]\n", "1,\n".repeat(19_000))).starts_with("line "));
        assert!(read(&format!("a: [\n{}]\n", "1,\n".repeat(200))).starts_with("{a: [1, 1"));
    }

    #[test]
    fn refusals_say_where() {
        for (text, wanted) in [
            ("", "line 1, column 1: The file is empty"),
            ("a: 1\nb:\n  c: 2\n  c: 3\n", "line 4, column 3: `c` stands here twice"),
            ("a: {<<: {}, <<: {}}\n", "line 1, column 13: `<<` stands here twice"),
            ("a: {<<: 1}\n", "line 1, column 5: `<<` takes a map, or a list of maps"),
            ("1: a\n", "line 1, column 1: A key has to be a text. Put quotes around it"),
            ("? [a]\n: b\n", "line 1, column 3: A key has to be a text. Put quotes around it"),
            ("a: 1\n---\nb: 1\n", "line 3, column 1: `---` begins a second file here: only one is read"),
            ("a: &a [*a]\n", "line 1, column 8: This alias stands inside the part that it names"),
            ("a: !!int x\n", "line 1, column 4: The value does not fit its tag `!!int`"),
            (
                "a:\n  - -.inf\n",
                "line 2, column 5: Docker Compose takes no number without an end. Put quotes around the text",
            ),
            ("a: !!binary eA==\n", "line 1, column 4: `!!binary` is not read here"),
        ] {
            assert_eq!(read(text), wanted, "{text}");
        }
        for text in ["a: b: c\n", "a:\n\t- b\n", "a: [1\n", "a: *b\n", "a: 'x\n", "a: @x\n"] {
            let said = read(text);
            assert!(said.contains(": This is not valid YAML: ") && said.starts_with("line "), "{text}: {said}");
        }
    }

    #[test]
    fn small_files_that_grow() {
        let too_many = "The file has more than 20,000 keys and values once its aliases are written out";
        // Nine lines that stand for a billion values.
        let mut bomb = String::from("l0: &l0 [x, x, x, x, x, x, x, x, x, x]\n");
        for level in 1..9 {
            let all = vec![format!("*l{}", level - 1); 10].join(", ");
            bomb.push_str(&format!("l{level}: &l{level} [{all}]\n"));
        }
        assert!(read(&bomb).ends_with(too_many), "{}", read(&bomb));
        // The same with merge keys, where most of it is dropped again.
        let mut merges = String::from("m0: &m0 {a: 1, b: 2, c: 3}\n");
        for level in 1..20 {
            merges.push_str(&format!("m{level}: &m{level} {{<<: [*m{0}, *m{0}, *m{0}]}}\n", level - 1));
        }
        assert!(read(&merges).ends_with(too_many), "{}", read(&merges));
        assert!(read(&format!("a: [{}]\n", "x, ".repeat(20_000))).ends_with(too_many));
        assert!(read(&format!("a: [{}]\n", "x, ".repeat(19_000))).ends_with("]}"));
        // And one that is large from the beginning.
        assert_eq!(read(&"x".repeat(TEXT_MAX)).len(), TEXT_MAX + 2);
        assert!(read(&"x".repeat(TEXT_MAX + 1)).ends_with("The file is larger than 256 KiB"));
    }

    #[test]
    fn depth() {
        let deep = "stand more than 64 deep inside each other";
        let nested = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        assert_eq!(read(&nested(64)), nested(64));
        assert!(read(&nested(65)).ends_with(deep));
        // What an alias stands for counts as well.
        let twice = |n: usize| read(&format!("- &a {}\n- {}*a{}\n", nested(40), "[".repeat(n), "]".repeat(n)));
        assert!(!twice(23).contains(deep), "{}", twice(23));
        assert!(twice(24).ends_with(deep), "{}", twice(24));
        assert!(read(&"[".repeat(200_000)).ends_with(deep));
    }
}
