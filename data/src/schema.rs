//! The schema cache the planner reads: the relations a caller may reach, their columns, unique
//! keys and foreign keys. The service fills it from the catalogue, one per project and role (a
//! closed object is not in it); the tests build it in code. Views carry no foreign keys yet
//! (relationships of views are a known difference).
//!
//! It stays in memory for as long as its project is served. So it is one text of all names and a few
//! long lists, and what the planner reads are views of them: together they take less than the
//! catalogue's answer they were read from, whatever is in it.

/// Type oids the planner names (`pg_type.oid`; fixed for built-in types).
pub mod oid {
    pub const BYTEA: u32 = 17;
    pub const INT8: u32 = 20;
    pub const INT4: u32 = 23;
    pub const TEXT: u32 = 25;
    pub const JSON: u32 = 114;
    pub const JSON_ARRAY: u32 = 199;
    pub const TEXT_ARRAY: u32 = 1009;
    pub const BPCHAR: u32 = 1042;
    pub const VARCHAR: u32 = 1043;
    pub const TSVECTOR: u32 = 3614;
    pub const REGCONFIG: u32 = 3734;
    pub const JSONB: u32 = 3802;
    pub const JSONB_ARRAY: u32 = 3807;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Column<'a> {
    pub name: &'a str,
    pub type_oid: u32,
    /// The oid of its array type (`pg_type.typarray`); 0 when it has none (Postgres infers it).
    pub array_oid: u32,
    /// `pg_type.typlen = -1`: a value may be large (text, arrays, JSON, `citext`, `xml`, …).
    pub variable_length: bool,
}

/// An argument of a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arg<'a> {
    /// An unnamed one has `""`.
    pub name: &'a str,
    pub type_oid: u32,
    /// Its type is an array (or a domain over one).
    pub array: bool,
}

/// A column or an argument, without its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    /// Where its name ends in the names of its list: the next one begins there. And [`FLAG`].
    end: u32,
    type_oid: u32,
    array_oid: u32,
}

/// The top bit of [`Entry::end`]: a column's `variable_length`, an argument's `array`.
const FLAG: u32 = 1 << 31;

/// A length or a place in the lists, all of which are far shorter than 2 GiB: a catalogue's answer has a limit.
fn at(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX) & !FLAG
}

/// The columns of a relation, in the table's order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Columns<'a> {
    names: &'a str,
    of: &'a [Entry],
}

impl<'a> Columns<'a> {
    pub fn len(self) -> usize {
        self.of.len()
    }

    pub fn is_empty(self) -> bool {
        self.of.is_empty()
    }

    pub fn iter(self) -> impl Iterator<Item = Column<'a>> {
        let mut from = 0;
        self.of.iter().map(move |e| {
            let to = (e.end & !FLAG) as usize;
            let name = &self.names[from..to];
            from = to;
            Column { name, type_oid: e.type_oid, array_oid: e.array_oid, variable_length: e.end & FLAG != 0 }
        })
    }

    pub fn first(self) -> Option<Column<'a>> {
        self.iter().next()
    }

    pub fn find(self, name: &str) -> Option<Column<'a>> {
        self.iter().find(|c| c.name == name)
    }
}

/// The arguments of a function, in order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Args<'a>(Columns<'a>);

impl<'a> Args<'a> {
    pub fn len(self) -> usize {
        self.0.len()
    }

    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(self) -> impl Iterator<Item = Arg<'a>> {
        self.0.iter().map(|c| Arg { name: c.name, type_oid: c.type_oid, array: c.variable_length })
    }

    pub fn first(self) -> Option<Arg<'a>> {
        self.iter().next()
    }
}

/// Columns or arguments on their way into a [`Schema`].
#[derive(Clone, Debug, Default)]
pub struct Listed {
    names: String,
    of: Vec<Entry>,
}

impl Listed {
    fn push(&mut self, name: &str, type_oid: u32, array_oid: u32, flag: bool) {
        self.names.push_str(name);
        let end = at(self.names.len()) | if flag { FLAG } else { 0 };
        self.of.push(Entry { end, type_oid, array_oid });
    }

    pub fn columns(&self) -> Columns<'_> {
        Columns { names: &self.names, of: &self.of }
    }

    pub fn args(&self) -> Args<'_> {
        Args(self.columns())
    }
}

impl<'a> FromIterator<Column<'a>> for Listed {
    fn from_iter<I: IntoIterator<Item = Column<'a>>>(columns: I) -> Self {
        let mut listed = Self::default();
        for c in columns {
            listed.push(c.name, c.type_oid, c.array_oid, c.variable_length);
        }
        listed
    }
}

impl<'a> FromIterator<Arg<'a>> for Listed {
    fn from_iter<I: IntoIterator<Item = Arg<'a>>>(args: I) -> Self {
        let mut listed = Self::default();
        for a in args {
            listed.push(a.name, a.type_oid, 0, a.array);
        }
        listed
    }
}

/// Names of columns in one text, with a zero byte between them, which no name in Postgres has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Names<'a>(&'a str);

impl<'a> Names<'a> {
    /// Of a text that [`Names::text`] made, or of one name.
    pub fn of(text: &'a str) -> Self {
        Self(text)
    }

    pub fn text(names: &[String]) -> String {
        names.join("\0")
    }

    pub fn iter(self) -> impl Iterator<Item = &'a str> {
        self.0.split_terminator('\0')
    }

    /// Whether `name` is the only one.
    pub fn is(self, name: &str) -> bool {
        self.0 == name && !name.contains('\0')
    }

    pub fn has(self, name: &str) -> bool {
        self.iter().any(|n| n == name)
    }
}

/// Unique keys: the primary key first, then the unique constraints and indexes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keys<'a>(&'a str);

impl<'a> Keys<'a> {
    /// Of a text that [`Keys::text`] made.
    pub fn of(text: &'a str) -> Self {
        Self(text)
    }

    /// Each key ends with two zero bytes. One without a column says nothing and is left out.
    pub fn text<'k>(keys: impl IntoIterator<Item = &'k Vec<String>>) -> String {
        keys.into_iter().filter(|k| !k.is_empty()).map(|k| Names::text(k) + "\0\0").collect()
    }

    pub fn iter(self) -> impl Iterator<Item = Names<'a>> {
        self.0.split_terminator("\0\0").map(Names)
    }
}

/// A relation: to be added, or as the cache has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relation<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    /// Only those the caller may read.
    pub columns: Columns<'a>,
    pub unique: Keys<'a>,
}

impl<'a> Relation<'a> {
    pub fn column(&self, name: &str) -> Option<Column<'a>> {
        self.columns.find(name)
    }

    /// Whether rows with equal `columns` are unique (they hold a whole unique key).
    pub fn is_unique(&self, columns: Names<'_>) -> bool {
        self.unique.iter().any(|key| key.iter().all(|c| columns.has(c)))
    }

    /// Whether the columns of both lists all belong to one unique key (a junction's foreign keys do).
    pub fn in_one_unique_key(&self, one: Names<'_>, other: Names<'_>) -> bool {
        self.unique.iter().any(|key| one.iter().chain(other.iter()).all(|c| key.has(c)))
    }
}

/// A relation of one [`Schema`]; made only by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelationId(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForeignKey<'a> {
    /// The constraint's name (a hint may name it).
    pub name: &'a str,
    pub from: RelationId,
    pub from_columns: Names<'a>,
    pub to: RelationId,
    pub to_columns: Names<'a>,
}

/// A function the role may call by `rpc` (switched on for it: an `EXECUTE` grant of its own).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    /// Its input arguments in order (`IN`, `INOUT`, `VARIADIC`).
    pub args: Args<'a>,
    /// How many of the last arguments have defaults.
    pub defaults: usize,
    /// `VOLATILE`: it may write, so it runs in a transaction that may (`POST` only).
    pub volatile: bool,
    /// `RETURNS SETOF` / `TABLE`.
    pub set: bool,
    pub returns: Returns,
    /// The `statement_timeout` that it sets for itself, in milliseconds (0: none).
    pub timeout_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returns {
    Void,
    /// One value (or a set of them) of this type.
    Scalar {
        type_oid: u32,
    },
    /// Rows: of a relation the caller reads (its foreign keys embed), or of a shape of their own
    /// (`RETURNS TABLE`, `OUT` arguments, a composite type), which no name finds.
    Rows {
        relation: RelationId,
    },
}

/// A part of the schema's text.
#[derive(Clone, Copy, Debug, Default)]
struct Span {
    from: u32,
    to: u32,
}

/// Some of the schema's entries, and their names.
#[derive(Clone, Copy, Debug)]
struct List {
    names: Span,
    from: u32,
    to: u32,
}

#[derive(Clone, Debug)]
struct StoredRelation {
    schema: Span,
    name: Span,
    columns: List,
    unique: Span,
}

#[derive(Clone, Debug)]
struct StoredKey {
    name: Span,
    from: RelationId,
    from_columns: Span,
    to: RelationId,
    to_columns: Span,
}

#[derive(Clone, Debug)]
struct StoredFunction {
    schema: Span,
    name: Span,
    args: List,
    defaults: u32,
    volatile: bool,
    set: bool,
    returns: Returns,
    /// The longest that fits in is far beyond what any statement gets.
    timeout_ms: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct Schema {
    /// All names.
    text: String,
    /// All columns and arguments.
    entries: Vec<Entry>,
    relations: Vec<StoredRelation>,
    /// The relations that a name finds, by schema and name.
    named: Vec<RelationId>,
    foreign_keys: Vec<StoredKey>,
    functions: Vec<StoredFunction>,
    /// The most columns that one of the relations has.
    widest: usize,
    /// The name of a schema that was written last: the relations and functions of one follow each other.
    last: Span,
}

impl Schema {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a relation. A second one with the same schema and name is refused (`None`).
    pub fn add_relation(&mut self, relation: &Relation<'_>) -> Option<RelationId> {
        let place = self.place(relation.schema, relation.name).err()?;
        let id = self.add_shape(relation);
        self.named.insert(place, id);
        Some(id)
    }

    /// The rows of a function that are no relation of the schema: a relation that no name finds.
    pub fn add_shape(&mut self, relation: &Relation<'_>) -> RelationId {
        let id = RelationId(at(self.relations.len()));
        self.widest = self.widest.max(relation.columns.len());
        let stored = StoredRelation {
            schema: self.write_schema(relation.schema),
            name: self.write(relation.name),
            columns: self.write_list(relation.columns),
            unique: self.write(relation.unique.0),
        };
        self.relations.push(stored);
        id
    }

    /// Adds a foreign key between relations of this schema. Refused (`false`) when a relation or
    /// a column is unknown (a column the caller may not read, for one), or the lists differ.
    pub fn add_foreign_key(&mut self, fk: &ForeignKey<'_>) -> bool {
        let known = |id: RelationId, columns: Names<'_>| {
            (id.0 as usize) < self.relations.len() && columns.iter().all(|c| self.relation(id).column(c).is_some())
        };
        let columns = fk.from_columns.iter().count();
        if columns == 0
            || columns != fk.to_columns.iter().count()
            || !known(fk.from, fk.from_columns)
            || !known(fk.to, fk.to_columns)
        {
            return false;
        }
        let stored = StoredKey {
            name: self.write(fk.name),
            from: fk.from,
            from_columns: self.write(fk.from_columns.0),
            to: fk.to,
            to_columns: self.write(fk.to_columns.0),
        };
        self.foreign_keys.push(stored);
        true
    }

    pub fn add_function(&mut self, f: &Function<'_>) {
        let stored = StoredFunction {
            schema: self.write_schema(f.schema),
            name: self.write(f.name),
            args: self.write_list(f.args.0),
            defaults: at(f.defaults),
            volatile: f.volatile,
            set: f.set,
            returns: f.returns,
            timeout_ms: f.timeout_ms.map(|ms| u32::try_from(ms).unwrap_or(u32::MAX)),
        };
        self.functions.push(stored);
    }

    /// All is added: gives back what the lists have room for beyond it.
    pub fn done(&mut self) {
        self.text.shrink_to_fit();
        self.entries.shrink_to_fit();
        self.relations.shrink_to_fit();
        self.named.shrink_to_fit();
        self.foreign_keys.shrink_to_fit();
        self.functions.shrink_to_fit();
    }

    /// What it holds in memory.
    pub fn bytes(&self) -> usize {
        self.text.capacity()
            + self.entries.capacity() * size_of::<Entry>()
            + self.relations.capacity() * size_of::<StoredRelation>()
            + self.named.capacity() * size_of::<RelationId>()
            + self.foreign_keys.capacity() * size_of::<StoredKey>()
            + self.functions.capacity() * size_of::<StoredFunction>()
    }

    pub fn find(&self, schema: &str, name: &str) -> Option<RelationId> {
        self.place(schema, name).ok().map(|i| self.named[i])
    }

    /// The relation of an id this schema made. An id of another schema may panic.
    pub fn relation(&self, id: RelationId) -> Relation<'_> {
        let r = &self.relations[id.0 as usize];
        Relation {
            schema: self.part(r.schema),
            name: self.part(r.name),
            columns: self.list(r.columns),
            unique: Keys(self.part(r.unique)),
        }
    }

    pub fn widest(&self) -> usize {
        self.widest
    }

    pub fn foreign_keys(&self) -> impl ExactSizeIterator<Item = ForeignKey<'_>> {
        self.foreign_keys.iter().map(move |k| ForeignKey {
            name: self.part(k.name),
            from: k.from,
            from_columns: Names(self.part(k.from_columns)),
            to: k.to,
            to_columns: Names(self.part(k.to_columns)),
        })
    }

    /// The functions of a schema with a name (overloads).
    pub fn functions<'s>(&'s self, schema: &str, name: &str) -> impl Iterator<Item = Function<'s>> {
        let named = self.functions.iter().filter(move |f| self.part(f.name) == name && self.part(f.schema) == schema);
        named.map(move |f| Function {
            schema: self.part(f.schema),
            name: self.part(f.name),
            args: Args(self.list(f.args)),
            defaults: f.defaults as usize,
            volatile: f.volatile,
            set: f.set,
            returns: f.returns,
            timeout_ms: f.timeout_ms.map(u64::from),
        })
    }

    fn part(&self, part: Span) -> &str {
        &self.text[part.from as usize..part.to as usize]
    }

    fn list(&self, list: List) -> Columns<'_> {
        Columns { names: self.part(list.names), of: &self.entries[list.from as usize..list.to as usize] }
    }

    /// Where a relation of this name is among the named, or would be.
    fn place(&self, schema: &str, name: &str) -> Result<usize, usize> {
        self.named.binary_search_by(|id| {
            let r = &self.relations[id.0 as usize];
            (self.part(r.schema), self.part(r.name)).cmp(&(schema, name))
        })
    }

    fn write(&mut self, part: &str) -> Span {
        let from = at(self.text.len());
        self.text.push_str(part);
        Span { from, to: at(self.text.len()) }
    }

    fn write_schema(&mut self, name: &str) -> Span {
        if self.part(self.last) != name {
            self.last = self.write(name);
        }
        self.last
    }

    fn write_list(&mut self, list: Columns<'_>) -> List {
        let (names, from) = (self.write(list.names), at(self.entries.len()));
        self.entries.extend_from_slice(list.of);
        List { names, from, to: at(self.entries.len()) }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn text(name: &str) -> Column<'_> {
        Column { name, type_oid: oid::TEXT, array_oid: oid::TEXT_ARRAY, variable_length: true }
    }

    fn int(name: &str) -> Column<'_> {
        Column { name, type_oid: oid::INT4, array_oid: 1007, variable_length: false }
    }

    /// Adds `public.name` with the columns and the keys.
    fn add(s: &mut Schema, name: &str, columns: &[Column<'_>], keys: &[&[&str]]) -> Option<RelationId> {
        let columns: Listed = columns.iter().copied().collect();
        let keys: Vec<Vec<String>> = keys.iter().map(|k| k.iter().map(|c| (*c).to_owned()).collect()).collect();
        let unique = Keys::text(&keys);
        s.add_relation(&Relation { schema: "public", name, columns: columns.columns(), unique: Keys::of(&unique) })
    }

    #[test]
    fn a_relation_is_as_it_was_added() {
        let mut s = Schema::new();
        let tags = add(&mut s, "tags", &[int("id"), text("Ein \"Name\""), text("größe")], &[&["id"]]).unwrap();
        let none = add(&mut s, "none", &[], &[]).unwrap();
        let both = add(&mut s, "both", &[int("a_id"), int("b_id"), text("a")], &[&["a_id", "b_id"], &["a"]]).unwrap();
        assert!(add(&mut s, "tags", &[int("other")], &[]).is_none(), "a second one of the same name");
        s.done();

        let r = s.relation(tags);
        assert_eq!((r.schema, r.name, r.columns.len()), ("public", "tags", 3));
        assert_eq!(r.columns.iter().collect::<Vec<_>>(), [int("id"), text("Ein \"Name\""), text("größe")]);
        assert_eq!((r.column("größe"), r.column("größ"), r.column("")), (Some(text("größe")), None, None));
        assert_eq!(r.columns.first(), Some(int("id")));
        let r = s.relation(none);
        assert!(r.columns.is_empty() && r.columns.first().is_none() && r.unique.iter().next().is_none());
        assert_eq!(s.widest(), 3);
        for (name, id) in [("tags", tags), ("none", none), ("both", both)] {
            assert_eq!(s.find("public", name), Some(id));
        }
        assert!(s.find("public", "tag").is_none() && s.find("api", "tags").is_none() && s.find("", "").is_none());
    }

    #[test]
    fn keys_tell_what_is_unique() {
        let mut s = Schema::new();
        let columns = [int("a_id"), int("b_id"), int("ab"), text("a")];
        let both = add(&mut s, "both", &columns, &[&["a_id", "b_id"], &["a"]]).unwrap();
        let r = s.relation(both);
        assert_eq!(
            r.unique.iter().map(|k| k.iter().collect()).collect::<Vec<Vec<_>>>(),
            [vec!["a_id", "b_id"], vec!["a"]]
        );
        let names = |names: &[&str]| Names::text(&names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>());
        let cases: [(&[&str], bool); 6] = [
            (&["a"], true),
            (&["a_id"], false),
            (&["b_id", "a_id"], true),
            (&["b_id", "ab"], false),
            (&["a_id", "ab", "b_id"], true),
            (&[], false),
        ];
        for (columns, unique) in cases {
            assert_eq!(r.is_unique(Names::of(&names(columns))), unique, "{columns:?}");
        }
        assert!(r.in_one_unique_key(Names::of("b_id"), Names::of("a_id")));
        assert!(!r.in_one_unique_key(Names::of("a_id"), Names::of("a")), "two keys");
        assert!(Names::of("a").is("a") && !Names::of("a").is("a_id") && !Names::of("a\0b").is("a\0b"));
    }

    #[test]
    fn foreign_keys_are_between_known_columns() {
        let mut s = Schema::new();
        let authors = add(&mut s, "authors", &[int("id")], &[&["id"]]).unwrap();
        let posts = add(&mut s, "posts", &[int("id"), int("author_id")], &[&["id"]]).unwrap();
        let key = |from_columns, to_columns| ForeignKey {
            name: "posts_author_id_fkey",
            from: posts,
            from_columns: Names::of(from_columns),
            to: authors,
            to_columns: Names::of(to_columns),
        };
        for (from, to) in
            [("", ""), ("secret", "id"), ("author_id", "secret"), ("author_id", "id\0id"), ("id\0author_id", "id")]
        {
            assert!(!s.add_foreign_key(&key(from, to)), "{from:?} {to:?}");
        }
        assert!(!s.add_foreign_key(&ForeignKey { to: RelationId(2), ..key("author_id", "id") }), "no such relation");
        assert!(s.add_foreign_key(&key("author_id", "id")));
        assert_eq!(s.foreign_keys().len(), 1);
        assert_eq!(s.foreign_keys().next(), Some(key("author_id", "id")));
    }

    #[test]
    fn functions_are_found_by_schema_and_name() {
        let mut s = Schema::new();
        let arg = |name, type_oid, array| Arg { name, type_oid, array };
        let one: Listed = [arg("x", oid::INT4, false)].into_iter().collect();
        let two: Listed = [arg("", oid::JSONB, false), arg("list", oid::TEXT_ARRAY, true)].into_iter().collect();
        let f = |schema, args| Function {
            schema,
            name: "twice",
            args,
            defaults: 1,
            volatile: true,
            set: false,
            returns: Returns::Scalar { type_oid: oid::INT4 },
            timeout_ms: Some(20_000),
        };
        s.add_function(&f("api", one.args()));
        s.add_function(&f("api", two.args()));
        s.add_function(&f("other", Args::default()));
        let found: Vec<Function<'_>> = s.functions("api", "twice").collect();
        assert_eq!(found, [f("api", one.args()), f("api", two.args())]);
        assert_eq!(found[1].args.iter().map(|a| (a.name, a.array)).collect::<Vec<_>>(), [("", false), ("list", true)]);
        assert!(s.functions("other", "twice").all(|f| f.args.is_empty()));
        assert_eq!(s.functions("api", "twic").count(), 0);
    }
}
