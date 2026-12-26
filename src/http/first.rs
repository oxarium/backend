//! Lists of a request of which only the first entries are kept.
//!
//! A value takes many times what it takes in a body: `{},` is three bytes there and a file of a migration 48. A list
//! that is longer than it may be is refused in any case, and one entry too many says so as well as a million: the rest
//! is read past. So a body is about as long once it is parsed as it was, which is what it counts for
//! ([`crate::http::uploads`]).

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// A list, or `null`: its first `most` entries and one more, if there are as many.
pub fn list<'de, D, T>(from: D, most: usize) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    from.deserialize_option(List { most, entries: PhantomData })
}

/// The same of an object with a value for each name.
pub fn by_name<'de, D, T>(from: D, most: usize) -> Result<Option<BTreeMap<String, T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    from.deserialize_option(ByName { most, values: PhantomData })
}

struct List<T> {
    most: usize,
    entries: PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for List<T> {
    type Value = Option<Vec<T>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list")
    }

    fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, list: D) -> Result<Self::Value, D::Error> {
        list.deserialize_seq(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self::Value, A::Error> {
        let mut first = Vec::new();
        while let Some(entry) = list.next_element()? {
            first.push(entry);
            if first.len() > self.most {
                while list.next_element::<IgnoredAny>()?.is_some() {}
                break;
            }
        }
        Ok(Some(first))
    }
}

struct ByName<T> {
    most: usize,
    values: PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for ByName<T> {
    type Value = Option<BTreeMap<String, T>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object with a value for each name")
    }

    fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, values: D) -> Result<Self::Value, D::Error> {
        values.deserialize_map(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        let mut first = BTreeMap::new();
        while let Some((name, value)) = values.next_entry()? {
            first.insert(name, value);
            if first.len() > self.most {
                while values.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                break;
            }
        }
        Ok(Some(first))
    }
}

#[cfg(test)]
mod tests {
    use crate::compute::model::{CreateDeploymentRequest, MAX_IMAGES};
    use crate::db::model::MigrationFilesRequest;
    use crate::db::user_migrations::MAX_FILES;
    use crate::error::AppResult;
    use crate::http::extract::parse_json;

    fn deployment(source: &str) -> AppResult<CreateDeploymentRequest> {
        parse_json(format!(r#"{{"source":{{{source}}},"git":{{"branch":"after it"}}}}"#).as_bytes())
    }

    #[test]
    fn one_too_many_is_kept_and_no_more() {
        for entries in [1, MAX_FILES, MAX_FILES + 1, 100_000] {
            let kept = entries.min(MAX_FILES + 1);
            let files = vec![r#"{"name":"a.sql"}"#; entries].join(",");
            let Ok(request) = deployment(&format!(r#""migrations":[{files}]"#)) else { panic!("{entries} files") };
            let source = request.source.unwrap();
            assert_eq!(source.migrations.map(|files| files.len()), Some(kept));
            // What stands behind the list is read.
            assert_eq!(request.git.unwrap().branch.as_deref(), Some("after it"));
            let Ok(request) = parse_json::<MigrationFilesRequest>(format!(r#"{{"files":[{files}]}}"#).as_bytes())
            else {
                panic!("{entries} files")
            };
            assert_eq!(request.files.map(|files| files.len()), Some(kept));
        }
        for entries in [1, MAX_IMAGES, MAX_IMAGES + 1, 100_000] {
            let images: Vec<_> = (0..entries).map(|n| format!(r#""{n:06}":"image {n}""#)).collect();
            let Ok(request) = deployment(&format!(r#""images":{{{}}}"#, images.join(","))) else {
                panic!("{entries} images")
            };
            let images = request.source.unwrap().images.unwrap();
            assert_eq!((images.len(), images["000000"].as_str()), (entries.min(MAX_IMAGES + 1), "image 0"));
        }
    }

    #[test]
    fn what_is_no_list_is_as_it_was() {
        for (source, given) in
            [("", false), (r#""migrations":null,"images":null"#, false), (r#""migrations":[],"images":{}"#, true)]
        {
            let Ok(request) = deployment(source) else { panic!("{source}") };
            let source = request.source.unwrap();
            assert_eq!((source.migrations.is_some(), source.images.is_some()), (given, given));
        }
        for source in [r#""migrations":{}"#, r#""migrations":[5]"#, r#""images":[]"#, r#""images":{"web":5}"#] {
            assert_eq!(deployment(source).err().map(|err| err.status().as_u16()), Some(422), "{source}");
        }
        assert_eq!(deployment(r#""migrations":[{}"#).err().map(|err| err.status().as_u16()), Some(400));
    }
}
