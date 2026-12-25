//! A request's JSON body, read once and as a stream.
//!
//! A tree of a body takes many times the body's own bytes, so none is built. Of all its objects only the
//! names of the first one's keys are kept; every value stays where it is, a piece of the body as it was
//! written, and goes to Postgres like that: `1.10` stays `1.10`, and a number longer than a float keeps
//! its digits.

use std::collections::HashMap;

use bytes::Bytes;
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

/// The most keys of an object that can all be columns: Postgres has no row of more (`MaxTupleAttributeNumber`).
pub const KEYS_MAX: usize = 1664;

/// How deep a body's values may be nested, as the parser of a tree allows it: a function that goes through
/// its argument level by level has an end.
const DEPTH_MAX: usize = 128;

/// The most sets of keys that the objects of one body may have ([`by_keys`]): six optional keys in every
/// combination. Each set is a statement of its own within the request's, so a body whose objects are all
/// different would be a plan of thousands of them.
pub const SETS_MAX: usize = 64;

/// Why a body is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not JSON, or nested too deep.
    Invalid,
    /// The items of a list are not all objects with the keys of its first one.
    Uneven,
    /// An object with more than [`KEYS_MAX`] keys.
    TooManyKeys,
    /// More than [`SETS_MAX`] sets of keys.
    TooManySets,
}

/// The text of a parameter: made for it, or a piece of the request's body, where it is.
#[derive(Clone)]
pub enum Text {
    Own(String),
    Body(Bytes),
}

impl Text {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Own(s) => s.as_bytes(),
            Self::Body(b) => b,
        }
    }

    /// The bytes that are there for it alone.
    pub fn own(&self) -> usize {
        match self {
            Self::Own(s) => s.capacity(),
            Self::Body(_) => 0,
        }
    }
}

impl From<String> for Text {
    fn from(s: String) -> Self {
        Self::Own(s)
    }
}

impl From<&str> for Text {
    fn from(s: &str) -> Self {
        Self::Own(s.to_owned())
    }
}

/// The same text, wherever it is.
impl PartialEq for Text {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Text {}

impl PartialEq<&str> for Text {
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", String::from_utf8_lossy(self.as_bytes()))
    }
}

/// Names, each once, in the order they came. A name is looked for first where the object before had it:
/// objects of one list have their keys in the same order.
#[derive(Default)]
struct Names {
    list: Vec<String>,
    /// Places in `list`, in the order of the names.
    sorted: Vec<u16>,
}

impl Names {
    /// Where `name` is, or where it belongs in `sorted`.
    fn find(&self, name: &str, guess: usize) -> Result<usize, usize> {
        if self.list.get(guess).is_some_and(|n| n == name) {
            return Ok(guess);
        }
        let at = self.sorted.binary_search_by(|&i| self.list[usize::from(i)].as_str().cmp(name))?;
        Ok(usize::from(self.sorted[at]))
    }

    /// The place of `name`, added when it is new; `None` when there are [`KEYS_MAX`] others.
    fn add(&mut self, name: &str) -> Option<usize> {
        match self.find(name, usize::MAX) {
            Ok(place) => Some(place),
            Err(_) if self.list.len() >= KEYS_MAX => None,
            Err(at) => {
                let place = self.list.len();
                self.sorted.insert(at, u16::try_from(place).ok()?);
                self.list.push(name.to_owned());
                Some(place)
            }
        }
    }
}

/// What reads an object: each key, then its value as it was written.
trait Keys<'de> {
    fn key(&mut self, name: &str) -> Option<usize>;
    fn value(&mut self, _key: Option<usize>, _json: &'de str) {}
}

/// Reads one object with a [`Keys`].
struct Object<'k, K>(&'k mut K);

impl<'de, K: Keys<'de>> DeserializeSeed<'de> for Object<'_, K> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de, K: Keys<'de>> Visitor<'de> for Object<'_, K> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key_seed(Name(&mut *self.0))? {
            let value: &'de RawValue = map.next_value()?;
            self.0.value(key, value.get());
        }
        Ok(())
    }
}

/// One key: given on as it is read, never kept here.
struct Name<'k, K>(&'k mut K);

impl<'de, K: Keys<'de>> DeserializeSeed<'de> for Name<'_, K> {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Option<usize>, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de, K: Keys<'de>> Visitor<'de> for Name<'_, K> {
    type Value = Option<usize>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a key")
    }

    fn visit_str<E>(self, name: &str) -> Result<Option<usize>, E> {
        Ok(self.0.key(name))
    }
}

/// The first object of a body: its names, and the value of each.
#[derive(Default)]
struct First<'de> {
    names: Names,
    values: Vec<&'de str>,
    /// It has more than [`KEYS_MAX`].
    over: bool,
}

impl<'de> Keys<'de> for First<'de> {
    fn key(&mut self, name: &str) -> Option<usize> {
        let place = if self.over { None } else { self.names.add(name) };
        self.over |= place.is_none();
        place
    }

    /// A key written twice has its last value, as Postgres reads it.
    fn value(&mut self, key: Option<usize>, json: &'de str) {
        let Some(place) = key else { return };
        match self.values.get_mut(place) {
            Some(v) => *v = json,
            None => self.values.push(json),
        }
    }
}

/// Whether the next objects have the first one's keys, with one mark for each key.
struct Compared<'n> {
    names: &'n Names,
    /// The last object that had it, by the place of its name.
    marks: Vec<u32>,
    object: u32,
    /// Keys read of the object under way, and how many different ones of them are the first one's.
    read: usize,
    had: usize,
    uneven: bool,
}

impl<'de> Keys<'de> for Compared<'_> {
    fn key(&mut self, name: &str) -> Option<usize> {
        match self.names.find(name, self.read) {
            Ok(place) => {
                if self.marks[place] != self.object {
                    self.marks[place] = self.object;
                    self.had += 1;
                }
            }
            Err(_) => self.uneven = true,
        }
        self.read += 1;
        None
    }
}

/// What a body holds.
struct Read<'de> {
    first: First<'de>,
    /// Its objects: of a list, or the one.
    objects: usize,
    array: bool,
    uneven: bool,
}

/// A list of objects, or one. `compare`: the others must have the first one's keys.
struct List<'r, 'de> {
    read: &'r mut Read<'de>,
    compare: bool,
}

impl<'de> Visitor<'de> for List<'_, 'de> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let read = self.read;
        if seq.next_element_seed(Object(&mut read.first))?.is_none() {
            return Ok(());
        }
        read.objects = 1;
        let names = &read.first.names;
        let marks = vec![0; if self.compare { names.list.len() } else { 0 }];
        let mut others = Compared { names, marks, object: 0, read: 0, had: 0, uneven: false };
        loop {
            let more = if self.compare {
                (others.object, others.read, others.had) = (others.object.wrapping_add(1), 0, 0);
                seq.next_element_seed(Object(&mut others))?.is_some()
            } else {
                seq.next_element_seed(Object(&mut Any))?.is_some()
            };
            if !more {
                break;
            }
            read.objects += 1;
            others.uneven |= self.compare && others.had != names.list.len();
        }
        read.uneven = others.uneven;
        Ok(())
    }
}

/// An object whatever its keys are.
struct Any;

impl<'de> Keys<'de> for Any {
    fn key(&mut self, _name: &str) -> Option<usize> {
        None
    }
}

/// Whether something in `json` is nested deeper than [`DEPTH_MAX`].
fn too_deep(json: &str) -> bool {
    let (mut depth, mut in_text, mut escaped) = (0usize, false, false);
    json.bytes().any(|b| {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = in_text,
            b'"' => in_text = !in_text,
            b'[' | b'{' if !in_text => depth += 1,
            b']' | b'}' if !in_text => depth = depth.saturating_sub(1),
            _ => {}
        }
        depth > DEPTH_MAX
    })
}

/// Reads a body to its end. `None` when it is neither an object nor a list.
fn read(text: &str, compare: bool) -> Result<Option<Read<'_>>, Refused> {
    if too_deep(text) {
        return Err(Refused::Invalid);
    }
    // Read as an object, an item that is none is an error of the data and not of the text.
    read_text(text, compare).map_err(|e| if e.is_data() { Refused::Uneven } else { Refused::Invalid })
}

fn read_text(text: &str, compare: bool) -> Result<Option<Read<'_>>, serde_json::Error> {
    let mut d = serde_json::Deserializer::from_str(text);
    let mut read = Read { first: First::default(), objects: 0, array: false, uneven: false };
    let whole = match text.bytes().find(|b| !b.is_ascii_whitespace()) {
        Some(b'{') => {
            d.deserialize_map(Object(&mut read.first))?;
            read.objects = 1;
            true
        }
        Some(b'[') => {
            read.array = true;
            d.deserialize_seq(List { read: &mut read, compare })?;
            true
        }
        _ => {
            IgnoredAny::deserialize(&mut d)?;
            false
        }
    };
    d.end()?;
    Ok(whole.then_some(read))
}

/// The objects of a body for a table: the names of their keys, sorted, and whether they are a list.
/// `named`: the request says which columns are written (`columns`), so their keys are not compared.
pub fn objects(text: &str, named: bool) -> Result<(Vec<String>, bool), Refused> {
    let read = read(text, !named)?.ok_or(Refused::Invalid)?;
    if named {
        return Ok((Vec::new(), read.array));
    }
    if read.first.over {
        return Err(Refused::TooManyKeys);
    }
    if read.uneven {
        return Err(Refused::Uneven);
    }
    let mut names = read.first.names.list;
    names.sort_unstable();
    Ok((names, read.array))
}

/// A function's named arguments: those of the body's object, or of the first of a list, each as it was
/// written; and how many objects there are. A body that is neither has none.
///
/// Past [`KEYS_MAX`] keys of the one object the rest is left out: no function has as many arguments, and
/// one that takes the body whole does not need their names.
pub fn arguments(body: &Bytes) -> Result<(Vec<(String, Bytes)>, usize), Refused> {
    let text = std::str::from_utf8(body).map_err(|_| Refused::Invalid)?;
    let Some(read) = read(text, true)? else { return Ok((Vec::new(), 0)) };
    if read.uneven {
        return Err(Refused::Uneven);
    }
    if read.array && read.first.over {
        return Err(Refused::TooManyKeys);
    }
    let values = read.first.values.iter().map(|json| body.slice_ref(json.as_bytes()));
    Ok((read.first.names.list.into_iter().zip(values).collect(), read.objects))
}

/// Which of the columns an object has: a bit for each.
struct Bits<'n> {
    names: &'n Names,
    bits: Vec<u64>,
    /// The place after the last key's: the next key's, when the object has them in the columns' order.
    next: usize,
}

impl<'de> Keys<'de> for Bits<'_> {
    fn key(&mut self, name: &str) -> Option<usize> {
        if let Ok(place) = self.names.find(name, self.next) {
            self.bits[place / 64] |= 1 << (place % 64);
            self.next = place + 1;
        }
        None
    }
}

/// The objects of a list that have the same ones of the columns, as a list of their own.
#[derive(Debug, PartialEq, Eq)]
pub struct Group {
    /// Places in the list of columns.
    pub columns: Vec<usize>,
    pub json: Text,
    pub array: bool,
}

/// Splits a body of objects ([`objects`]) by the keys, of `columns` (each once), that each has: one group
/// for each set of them, in the order of their first object, every object as it was written.
pub fn by_keys(body: &Bytes, columns: &[String]) -> Result<Vec<Group>, Refused> {
    let text = std::str::from_utf8(body).map_err(|_| Refused::Invalid)?;
    let mut names = Names::default();
    for c in columns {
        names.add(c).ok_or(Refused::TooManyKeys)?;
    }
    let mut split = Split { names: &names, sets: HashMap::new(), groups: Vec::new(), over: false };
    let array = text.bytes().find(|b| !b.is_ascii_whitespace()) == Some(b'[');
    let mut d = serde_json::Deserializer::from_str(text);
    let read = if array { d.deserialize_seq(&mut split) } else { split.object(text) };
    if split.over {
        return Err(Refused::TooManySets);
    }
    read.map_err(|_| Refused::Invalid)?;
    let present = |bits: &[u64]| (0..names.list.len()).filter(|i| (bits[i / 64] >> (i % 64)) & 1 == 1).collect();
    let one = split.groups.len() == 1;
    let mut groups: Vec<Group> = split
        .groups
        .into_iter()
        .map(|(bits, mut rows)| {
            // One set of keys, the usual case: the body as it is.
            let json = if one {
                Text::Body(body.clone())
            } else {
                rows.push(']');
                rows.shrink_to_fit();
                Text::Own(rows)
            };
            Group { columns: present(&bits), json, array }
        })
        .collect();
    if groups.is_empty() {
        groups.push(Group { columns: (0..names.list.len()).collect(), json: Text::Body(body.clone()), array });
    }
    Ok(groups)
}

struct Split<'n> {
    names: &'n Names,
    /// The group of each set of keys.
    sets: HashMap<Vec<u64>, usize>,
    /// Its keys and its objects, `[{…},{…}` so far.
    groups: Vec<(Vec<u64>, String)>,
    /// There are more than [`SETS_MAX`].
    over: bool,
}

impl Split<'_> {
    /// Puts one object to its group.
    fn object(&mut self, json: &str) -> Result<(), serde_json::Error> {
        let mut keys = Bits { names: self.names, bits: vec![0; self.names.list.len().div_ceil(64)], next: 0 };
        serde_json::Deserializer::from_str(json).deserialize_map(Object(&mut keys))?;
        let group = match self.sets.get(&keys.bits) {
            Some(&group) => group,
            None if self.groups.len() >= SETS_MAX => {
                self.over = true;
                return Err(serde::de::Error::custom("too many sets of keys"));
            }
            None => {
                self.sets.insert(keys.bits.clone(), self.groups.len());
                self.groups.push((keys.bits, String::new()));
                self.groups.len() - 1
            }
        };
        let rows = &mut self.groups[group].1;
        rows.push(if rows.is_empty() { '[' } else { ',' });
        rows.push_str(json);
        Ok(())
    }
}

impl<'de> Visitor<'de> for &mut Split<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(object) = seq.next_element::<&'de RawValue>()? {
            self.object(object.get()).map_err(serde::de::Error::custom)?;
        }
        Ok(())
    }
}

/// The most dimensions of an array in Postgres (`MAXDIM`).
const DIMENSIONS: usize = 6;

/// A JSON string as its text: a piece of `json` when nothing in it is escaped.
pub fn string(json: &Bytes) -> Result<Text, Refused> {
    if !json.contains(&b'\\') && json.len() >= 2 {
        return Ok(Text::Body(json.slice(1..json.len() - 1)));
    }
    serde_json::from_slice(json).map(Text::Own).map_err(|_| Refused::Invalid)
}

/// A JSON array as Postgres reads an array: `{1,"a b",NULL,{2,3}}`, numbers as they were written.
/// `of_json`: its elements are JSON themselves (`json[]`), so a string keeps its quotes.
pub fn array_literal(json: &str, of_json: bool) -> Result<String, Refused> {
    let mut out = String::with_capacity(json.len());
    items(&mut out, json, of_json, 1).map_err(|_| Refused::Invalid)?;
    Ok(out)
}

fn items(out: &mut String, json: &str, of_json: bool, depth: usize) -> Result<(), serde_json::Error> {
    serde_json::Deserializer::from_str(json).deserialize_seq(Items { out, of_json, depth })
}

struct Items<'o> {
    out: &'o mut String,
    of_json: bool,
    depth: usize,
}

impl<'de> Visitor<'de> for Items<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        use serde::de::Error;
        let Self { out, of_json, depth } = self;
        out.push('{');
        let mut first = true;
        while let Some(item) = seq.next_element::<&'de RawValue>()? {
            if !std::mem::replace(&mut first, false) {
                out.push(',');
            }
            let json = item.get();
            match json.as_bytes().first() {
                Some(b'n') => out.push_str("NULL"),
                // Each level is read once more for the next: only as deep as an array of Postgres can be.
                Some(b'[') if depth < DIMENSIONS => items(out, json, of_json, depth + 1).map_err(A::Error::custom)?,
                Some(b'[') => return Err(A::Error::custom("too many dimensions")),
                Some(b'"') if of_json => quote(out, json),
                // Without an escape a JSON string is an element of an array as it stands.
                Some(b'"') if !json.contains('\\') => out.push_str(json),
                Some(b'"') => quote(out, &serde_json::from_str::<String>(json).map_err(A::Error::custom)?),
                Some(b'{') => quote(out, json),
                _ => out.push_str(json),
            }
        }
        out.push('}');
        Ok(())
    }
}

/// An element in quotes, so that Postgres reads nothing in it as syntax or as null.
fn quote(out: &mut String, element: &str) {
    out.push('"');
    for c in element.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn keys(text: &str) -> Result<(Vec<String>, bool), Refused> {
        objects(text, false)
    }

    #[test]
    fn the_keys_of_the_objects_are_read_once() {
        assert_eq!(keys(r#"{"b":1,"a":{"c":[1,2]}}"#).unwrap(), (vec!["a".to_owned(), "b".to_owned()], false));
        assert_eq!(keys(r#" [ {"b":1,"a":2} , {"a":3,"b":4} ] "#).unwrap().0, ["a", "b"], "in any order");
        assert_eq!(keys(r#"[{"a":1,"a":2},{"a":3},{"a":4,"a":5}]"#).unwrap().0, ["a"], "written twice counts once");
        assert_eq!(keys(r#"[{"\u0061":1},{"a":2}]"#).unwrap().0, ["a"], "however it is written");
        assert_eq!(keys("[]").unwrap(), (Vec::new(), true));
        for uneven in [r#"[{"a":1},{}]"#, r#"[{},{"a":1}]"#, r#"[{"a":1},{"b":1}]"#, r#"[{"a":1,"b":1},{"a":1,"a":1}]"#]
        {
            assert_eq!(keys(uneven), Err(Refused::Uneven), "{uneven}");
            assert!(objects(uneven, true).unwrap().0.is_empty(), "with `columns` nobody compares them");
        }
        for no_object in ["[1]", r#"[{"a":1},2]"#, "[[]]"] {
            assert_eq!(keys(no_object), Err(Refused::Uneven), "{no_object}");
            assert_eq!(objects(no_object, true), Err(Refused::Uneven), "{no_object}");
        }
        for bad in ["", "nope", "1", "\"x\"", r#"{"a":1"#, r#"{"a":1} x"#, r#"[{"a":1},{"b":}]"#, "[1"] {
            assert_eq!(keys(bad), Err(Refused::Invalid), "{bad}");
        }
        let nested = |n: usize| format!(r#"[{{"a":{}1{}}}]"#, "[".repeat(n), "]".repeat(n));
        assert!(keys(&nested(DEPTH_MAX - 2)).is_ok());
        assert_eq!(keys(&nested(DEPTH_MAX - 1)), Err(Refused::Invalid), "deeper than a function should go");
        assert!(keys(r#"{"a":"\\\"[[[","b":"[\\"}"#).is_ok());
        assert!(keys(&format!(r#"{{"a":"{}\""}}"#, "[".repeat(1000))).is_ok(), "text is not nested");
    }

    #[test]
    fn an_object_has_at_most_as_many_keys_as_a_row() {
        let object = |n: usize| {
            let keys: Vec<String> = (0..n).map(|i| format!(r#""k{i}":{i}"#)).collect();
            format!("{{{}}}", keys.join(","))
        };
        assert_eq!(keys(&object(KEYS_MAX)).unwrap().0.len(), KEYS_MAX);
        assert_eq!(keys(&object(KEYS_MAX + 1)), Err(Refused::TooManyKeys));
        // One that is given whole to a function may have any number; a list of them is compared by names.
        let (named, count) = arguments(&Bytes::from(object(5000))).unwrap();
        assert_eq!((named.len(), count), (KEYS_MAX, 1));
        let two = Bytes::from(format!("[{0},{0}]", object(KEYS_MAX + 1)));
        assert_eq!(arguments(&two), Err(Refused::TooManyKeys));
    }

    #[test]
    fn arguments_are_pieces_of_the_body() {
        let body = Bytes::from_static(br#"{"n": 1.10, "s": "x y", "a": [1, {"k":"v"}], "n": 12345678901234567890.12}"#);
        let (named, count) = arguments(&body).unwrap();
        assert_eq!(count, 1);
        let value = |k: &str| named.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(value("n"), "12345678901234567890.12", "the last one, with all its digits");
        assert_eq!(value("a"), r#"[1, {"k":"v"}]"#);
        assert_eq!(string(&value("s")).unwrap(), "x y".into());
        assert!(matches!(string(&value("s")).unwrap(), Text::Body(_)), "no copy");
        assert_eq!(string(&Bytes::from_static(br#""a\"\u00e9\n""#)).unwrap(), "a\"\u{e9}\n".into());
        assert_eq!(string(&Bytes::from_static(br#""\ud800""#)), Err(Refused::Invalid), "half a character");
        assert_eq!(arguments(&Bytes::from_static(b"5")).unwrap(), (Vec::new(), 0));
        assert_eq!(arguments(&Bytes::from_static(b"[]")).unwrap(), (Vec::new(), 0));
        assert_eq!(arguments(&Bytes::from_static(b"[1]")), Err(Refused::Uneven));
        assert_eq!(arguments(&Bytes::from_static(br#"[{"a":1},{"b":1}]"#)), Err(Refused::Uneven));
        assert_eq!(arguments(&Bytes::from_static(b"[{}")), Err(Refused::Invalid));
        assert_eq!(arguments(&Bytes::from_static(b"\"\xff\"")), Err(Refused::Invalid), "not UTF-8");
    }

    #[test]
    fn objects_go_to_the_group_of_their_keys_as_they_were_written() {
        let columns = ["a".to_owned(), "b".to_owned()];
        let split = |text: &'static str| by_keys(&Bytes::from_static(text.as_bytes()), &columns).unwrap();
        let group =
            |columns: &[usize], json: &str, array| Group { columns: columns.to_vec(), json: json.into(), array };
        let groups = split(r#"[{"b":1.10, "a":2},{"a" : 3},{"a":4,"b":5,"c":6}, {"c":7}]"#);
        assert_eq!(
            groups,
            [
                group(&[0, 1], r#"[{"b":1.10, "a":2},{"a":4,"b":5,"c":6}]"#, true),
                group(&[0], r#"[{"a" : 3}]"#, true),
                group(&[], r#"[{"c":7}]"#, true),
            ]
        );
        let one = split(r#"[{"a":1},{"a":2,"c":3}]"#);
        assert_eq!(one, [group(&[0], r#"[{"a":1},{"a":2,"c":3}]"#, true)]);
        assert!(matches!(one[0].json, Text::Body(_)), "one set of keys: the body itself");
        assert_eq!(split(r#"{"b":1}"#), [group(&[1], r#"{"b":1}"#, false)]);
        assert_eq!(split("[]"), [group(&[0, 1], "[]", true)]);
    }

    #[test]
    fn there_are_few_sets_of_keys() {
        let columns: Vec<String> = (0..70).map(|i| format!("k{i}")).collect();
        let list = |n: usize| {
            let objects: Vec<String> = (0..n).map(|i| format!(r#"{{"k{i}":1}}"#)).collect();
            Bytes::from(format!("[{}]", objects.join(",")))
        };
        let groups = by_keys(&list(SETS_MAX), &columns).unwrap();
        assert_eq!((groups.len(), groups[63].columns.as_slice()), (SETS_MAX, &[63][..]));
        assert_eq!(by_keys(&list(SETS_MAX + 1), &columns).unwrap_err(), Refused::TooManySets);
    }

    #[test]
    fn a_list_is_written_as_an_array() {
        let literal = |json: &str| array_literal(json, false);
        assert_eq!(
            literal(r#"[1.10, null,true,false,"a b","a\"b\\c",[2, [3]], {"k":"v"}]"#).unwrap(),
            r#"{1.10,NULL,true,false,"a b","a\"b\\c",{2,{3}},"{\"k\":\"v\"}"}"#
        );
        assert_eq!(literal("[]").unwrap(), "{}");
        assert_eq!(literal(r#"["","NULL"]"#).unwrap(), r#"{"","NULL"}"#, "text is never null");
        assert_eq!(literal("[[[[[[1]]]]]]").unwrap(), "{{{{{{1}}}}}}");
        assert_eq!(literal("[[[[[[[1]]]]]]]"), Err(Refused::Invalid), "Postgres has six dimensions");
        let json = array_literal(r#"["a",{"k":1.10},[true,null]]"#, true).unwrap();
        assert_eq!(json, r#"{"\"a\"","{\"k\":1.10}",{true,NULL}}"#, "elements that are JSON stay JSON");
    }
}
