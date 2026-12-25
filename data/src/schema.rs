//! The schema cache the planner reads: the relations a caller may reach, their columns, unique
//! keys and foreign keys. The service fills it from the catalogue, one per project and role (a
//! closed object is not in it); the tests build it in code. Views carry no foreign keys yet
//! (relationships of views are a known difference).

use std::collections::HashMap;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub type_oid: u32,
    /// The oid of its array type (`pg_type.typarray`); 0 when it has none (Postgres infers it).
    pub array_oid: u32,
    /// `pg_type.typlen = -1`: a value may be large (text, arrays, JSON, `citext`, `xml`, …).
    pub variable_length: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relation {
    pub schema: String,
    pub name: String,
    /// In the table's order; only those the caller may read.
    pub columns: Vec<Column>,
    /// Column sets that are unique: the primary key and unique constraints.
    pub unique: Vec<Vec<String>>,
}

impl Relation {
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == name)
    }

    /// Whether rows with equal `columns` are unique (they hold a whole unique key).
    pub fn is_unique(&self, columns: &[String]) -> bool {
        self.unique.iter().any(|u| !u.is_empty() && u.iter().all(|c| columns.contains(c)))
    }

    /// Whether `columns` all belong to one unique key (a junction's foreign keys do).
    pub fn in_one_unique_key(&self, columns: &[String]) -> bool {
        self.unique.iter().any(|u| columns.iter().all(|c| u.contains(c)))
    }
}

/// A relation of one [`Schema`]; made only by [`Schema::add_relation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelationId(usize);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignKey {
    /// The constraint's name (a hint may name it).
    pub name: String,
    pub from: RelationId,
    pub from_columns: Vec<String>,
    pub to: RelationId,
    pub to_columns: Vec<String>,
}

/// A function the role may call by `rpc` (switched on for it: an `EXECUTE` grant of its own).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub schema: String,
    pub name: String,
    /// Its input arguments in order (`IN`, `INOUT`, `VARIADIC`); an unnamed one has `""`.
    pub args: Vec<Arg>,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arg {
    pub name: String,
    pub type_oid: u32,
    /// Its type is an array (or a domain over one).
    pub array: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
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

#[derive(Clone, Debug, Default)]
pub struct Schema {
    relations: Vec<Relation>,
    foreign_keys: Vec<ForeignKey>,
    by_name: HashMap<(String, String), RelationId>,
    functions: Vec<Function>,
    /// The most columns that one of the relations has.
    widest: usize,
}

impl Schema {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a relation. A second one with the same schema and name is refused (`None`).
    pub fn add_relation(&mut self, relation: Relation) -> Option<RelationId> {
        let key = (relation.schema.clone(), relation.name.clone());
        if self.by_name.contains_key(&key) {
            return None;
        }
        let id = self.add_shape(relation);
        self.by_name.insert(key, id);
        Some(id)
    }

    /// Adds a foreign key between relations of this schema. Refused (`false`) when a relation or
    /// a column is unknown (a column the caller may not read, for one), or the lists differ.
    pub fn add_foreign_key(&mut self, fk: ForeignKey) -> bool {
        let known = |id: RelationId, columns: &[String]| {
            self.relations.get(id.0).is_some_and(|r| columns.iter().all(|c| r.column(c).is_some()))
        };
        if fk.from_columns.is_empty()
            || fk.from_columns.len() != fk.to_columns.len()
            || !known(fk.from, &fk.from_columns)
            || !known(fk.to, &fk.to_columns)
        {
            return false;
        }
        self.foreign_keys.push(fk);
        true
    }

    pub fn find(&self, schema: &str, name: &str) -> Option<RelationId> {
        self.by_name.get(&(schema.to_owned(), name.to_owned())).copied()
    }

    /// The relation of an id this schema made. An id of another schema may panic.
    pub fn relation(&self, id: RelationId) -> &Relation {
        &self.relations[id.0]
    }

    pub fn widest(&self) -> usize {
        self.widest
    }

    pub fn foreign_keys(&self) -> &[ForeignKey] {
        &self.foreign_keys
    }

    /// The rows of a function that are no relation of the schema: a relation that no name finds.
    pub fn add_shape(&mut self, relation: Relation) -> RelationId {
        let id = RelationId(self.relations.len());
        self.widest = self.widest.max(relation.columns.len());
        self.relations.push(relation);
        id
    }

    pub fn add_function(&mut self, function: Function) {
        self.functions.push(function);
    }

    /// The functions of a schema with a name (overloads).
    pub fn functions(&self, schema: &str, name: &str) -> impl Iterator<Item = &Function> {
        self.functions.iter().filter(move |f| f.schema == schema && f.name == name)
    }
}
