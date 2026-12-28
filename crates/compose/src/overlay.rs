//! Settings that somebody gives for a compose file which has an `oxarium.json` beside it.

use std::fmt;

use serde::de::{Deserialize, Deserializer, Error, MapAccess, Visitor};
use serde_json::value::RawValue;

/// The keys of an object with their texts, in their order.
struct Keys(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Keys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Object)
    }
}

struct Object;

impl<'de> Visitor<'de> for Object {
    type Value = Keys;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Keys, A::Error> {
        let mut keys: Vec<(String, Box<RawValue>)> = Vec::new();
        while let Some((key, value)) = map.next_entry::<String, Box<RawValue>>()? {
            if keys.iter().any(|(known, _)| *known == key) {
                return Err(A::Error::custom("a key stands there twice"));
            }
            keys.push((key, value));
        }
        Ok(Keys(keys))
    }
}

/// `own` with `given` over it: a key of `given` counts in place of all that `own` has under the same one. A text that is
/// no object comes back as it is, and whoever reads it says what is wrong with it.
pub fn overlay(own: &str, given: &str) -> String {
    let Ok(Keys(below)) = serde_json::from_str(own) else { return own.to_owned() };
    let Ok(Keys(above)) = serde_json::from_str(given) else { return given.to_owned() };
    let stays = below.iter().filter(|(key, _)| above.iter().all(|(other, _)| other != key));
    let mut text = String::from("{");
    for (key, value) in stays.chain(&above) {
        if text.len() > 1 {
            text.push(',');
        }
        text.push_str(&serde_json::to_string(key).unwrap_or_default());
        text.push(':');
        text.push_str(value.get());
    }
    text.push('}');
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Settings;

    #[test]
    fn a_key_counts_in_place_of_the_same_one() {
        let own = r#"{ "name": "Shop", "variables": { "B": {}, "A": { "ask": "The \"A\"" } }, "web": "front" }"#;
        for (given, wanted) in [
            ("{}", r#"{"name":"Shop","variables":{ "B": {}, "A": { "ask": "The \"A\"" } },"web":"front"}"#),
            (
                r#"{ "web": "admin:8080" }"#,
                r#"{"name":"Shop","variables":{ "B": {}, "A": { "ask": "The \"A\"" } },"web":"admin:8080"}"#,
            ),
            (r#"{ "variables": {}, "memory": "1g" }"#, r#"{"name":"Shop","web":"front","variables":{},"memory":"1g"}"#),
        ] {
            assert_eq!(overlay(own, given), wanted);
        }
        assert_eq!(overlay("{}", r#"{"a\"b":1}"#), r#"{"a\"b":1}"#);
        assert_eq!(overlay("{}", " { } "), "{}");
    }

    #[test]
    fn what_cannot_be_read_comes_back() {
        let good = r#"{ "name": "Shop" }"#;
        for bad in ["", "[]", "{", r#"{ "name": "A", "name": "B" }"#, "null"] {
            assert_eq!(overlay(bad, good), bad);
            assert_eq!(overlay(good, bad), bad);
        }
        assert_eq!(Settings::read(&overlay(good, "{}")).ok().and_then(|read| read.name).as_deref(), Some("Shop"));
    }
}
