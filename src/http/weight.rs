//! What the values of a request's JSON take of memory (contract README "Load shedding").
//!
//! A body is short, what it is parsed into need not be: `{"":0},` is seven bytes of it, and an object with a name in it
//! takes 640. So the values count, before they are made, where the bytes of the body do: a stranger's with the bodies
//! that arrive ([`crate::http::bodies`]), those of somebody who is signed in with the long ones
//! ([`crate::http::uploads`]).

/// An object: room for eleven names with their values. Its memory comes in blocks, which hold a little more.
const OBJECT: usize = 704;
/// A list: room for four values.
const LIST: usize = 160;
/// One more of either, and its text's block. A list is copied into one twice as long when it is full, an object keeps
/// five of eleven places at the least.
const ENTRY: usize = 160;
/// JSON takes no more than this for each of its bytes: at the worst, objects of one name in each other.
const BYTE: usize = 160;

/// What a body takes at the most once it is parsed, as [`serde_json::Value`] or as a type of ours. Nothing when it is
/// one value alone, no longer than the body.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Weight {
    /// Its objects and lists, with the places in them.
    pub values: usize,
    /// These, the body itself, and its texts once more.
    pub all: usize,
}

impl Weight {
    fn of(json: &[u8], [objects, lists, entries]: [usize; 3]) -> Self {
        if objects + lists == 0 {
            return Self::default();
        }
        let values = objects * OBJECT + lists * LIST + entries * ENTRY;
        // The texts are in blocks that are up to a quarter longer.
        let texts = json.len() * 9 / 4;
        let most = json.len() * BYTE;
        Self { values: values.min(most), all: (values + texts).min(most) }
    }
}

/// What `json` takes, where that is `much`: too much may be counted, too little never. At first whatever looks like an
/// object, a list or an entry is one, in a text too. That costs next to nothing, and is all that most requests need.
/// What is much then is looked at once more without its texts: SQL is full of such signs, and one value.
pub fn parsed(json: &[u8], much: impl Fn(&Weight) -> bool) -> Option<Weight> {
    if !much(&Weight::of(json, opened(json))) {
        return None;
    }
    Some(Weight::of(json, opened_outside_texts(json))).filter(much)
}

/// How many `{`, `[` and `,` stand outside of texts, which is where they mean something. In a body that is not JSON
/// that holds up to where it stops to be: nothing is made of the rest.
pub fn opened_outside_texts(json: &[u8]) -> [usize; 3] {
    let [mut objects, mut lists, mut entries] = [0; 3];
    let mut bytes = json.iter();
    while let Some(byte) = bytes.next() {
        match byte {
            b'{' => objects += 1,
            b'[' => lists += 1,
            b',' => entries += 1,
            b'"' => bytes = after_text(bytes.as_slice()).iter(),
            _ => {}
        }
    }
    [objects, lists, entries]
}

/// So many signs of a text are looked at one by one, and most texts have no more. What is longer goes in steps.
const FIRST: usize = 16;
/// So many signs in one step.
const STEP: usize = 32;

/// What follows the text that `json` begins in. Sign by sign a long one would take as long as a short request does in
/// all.
fn after_text(json: &[u8]) -> &[u8] {
    let mut rest = json;
    loop {
        let mut signs = rest.iter();
        for _ in 0..FIRST {
            match signs.next() {
                None | Some(b'"') => return signs.as_slice(),
                // What it stands before belongs to the text.
                Some(b'\\') => _ = signs.next(),
                Some(_) => {}
            }
        }
        let mut at = json.len() - signs.as_slice().len();
        while let Some(piece) = json.get(at - 2..).and_then(<[u8]>::first_chunk)
            && goes_on(piece)
        {
            at += STEP;
        }
        rest = &json[at..];
    }
}

/// Whether the text surely goes on after `piece`, a step and the two signs before it: each quote in the step stands
/// after one `\` alone, so it belongs to the text, and the last sign is no `\`. Where that is not so, it may go on.
fn goes_on(piece: &[u8; STEP + 2]) -> bool {
    // No way out of the loop, and nothing wider than a byte: so sixteen signs are looked at at once.
    let mut may_end = u8::from(piece[STEP + 1] == b'\\');
    for at in 0..STEP {
        let quote = piece[at + 2] == b'"';
        may_end |= u8::from(quote & ((piece[at + 1] != b'\\') | (piece[at] == b'\\')));
    }
    may_end == 0
}

/// How many `{`, `[` and `,` there are.
fn opened(json: &[u8]) -> [usize; 3] {
    let mut all = [0; 3];
    // In numbers of eight bits, which a piece cannot fill: so sixteen bytes and more are looked at in one step.
    for piece in json.chunks(240) {
        let (mut objects, mut lists, mut entries) = (0_u8, 0_u8, 0_u8);
        for byte in piece {
            objects = objects.wrapping_add(u8::from(*byte == b'{'));
            lists = lists.wrapping_add(u8::from(*byte == b'['));
            entries = entries.wrapping_add(u8::from(*byte == b','));
        }
        for (all, found) in all.iter_mut().zip([objects, lists, entries]) {
            *all += usize::from(found);
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::http::bodies::UNCOUNTED_MAX;

    fn all(json: &[u8]) -> usize {
        parsed(json, |_| true).unwrap().all
    }

    #[test]
    fn everything_that_opens_or_follows_is_counted() {
        assert_eq!(opened(b""), [0, 0, 0]);
        assert_eq!(opened(br#"{"a":[1,2,{"b":"{,["}]}"#), [3, 2, 3]);
        // More in a row than a piece has, and more than eight bits hold.
        for length in [239, 240, 241, 1_000, 65_536] {
            assert_eq!(opened(&b"{".repeat(length)), [length, 0, 0]);
            assert_eq!(opened(&b"[,".repeat(length)), [0, length, length]);
        }
    }

    /// The objects, the lists and the further entries of a value.
    fn made(value: &Value) -> [usize; 3] {
        let (own, parts): (_, Vec<_>) = match value {
            Value::Object(map) => ([1, 0, map.len().saturating_sub(1)], map.values().collect()),
            Value::Array(list) => ([0, 1, list.len().saturating_sub(1)], list.iter().collect()),
            _ => return [0; 3],
        };
        parts.into_iter().map(made).fold(own, |all, more| std::array::from_fn(|n| all[n] + more[n]))
    }

    #[test]
    fn what_stands_in_a_text_is_no_value() {
        let texts = ["", "{[,", "\"", "\\", "\\\"", "\"{\"", "\\\\\"[,", "a\n\u{1}b", "\u{fc}{", "\\u0022,"];
        for one in texts {
            for other in texts {
                let value = json!({ one: other, "a": [one, { other: [other, {}, 1.5], "b": one }], "c,": [] });
                for json in [value.to_string(), serde_json::to_string_pretty(&value).unwrap()] {
                    assert_eq!(opened_outside_texts(json.as_bytes()), made(&value), "{json}");
                }
            }
        }
        // Up to where it is JSON.
        assert_eq!(opened_outside_texts(br#"[{"a":1},"b,{"#), [1, 1, 1]);
        assert_eq!(opened_outside_texts(br#"["\"#), [0, 1, 0]);
    }

    #[test]
    fn only_what_is_much_at_first_sight_is_looked_at_again() {
        let sql = json!({ "sql": "(1,'{}'),".repeat(5_000) }).to_string();
        let much = |weight: &Weight| weight.values > UNCOUNTED_MAX;
        assert!(much(&Weight::of(sql.as_bytes(), opened(sql.as_bytes()))));
        assert_eq!(parsed(sql.as_bytes(), much), None);
        assert_eq!(parsed(sql.as_bytes(), |_| true).map(|weight| weight.values), Some(OBJECT));
        // Nothing but a text, whatever stands in it.
        assert_eq!(parsed(br#""{[,""#, |_| true), Some(Weight::default()));
    }

    #[test]
    fn an_ordinary_request_is_not_counted() {
        let sign_up =
            br#"{"email":"ana@example.com","password":"a long and unusual one","data":{"name":"Ana","age":31},
            "gotrue_meta_security":{},"code_challenge":null,"code_challenge_method":null}"#;
        assert!(all(sign_up) < UNCOUNTED_MAX / 3, "{}", all(sign_up));
        // A form, or a text alone: no longer than it was.
        assert_eq!(all(&b"a=b&".repeat(4_000)), 0);
        assert_eq!(all(&b"a,b".repeat(4_000)), 0);
    }

    #[test]
    fn a_short_body_may_take_much() {
        for (piece, least) in [(r#"{"":0},"#, 640 + 32), ("[0],", 128 + 32), ("0,", 64), ("{},", 32)] {
            let json = format!("[{}0]", piece.repeat(3_000));
            assert!(all(json.as_bytes()) >= 3_000 * least, "{piece}: {}", all(json.as_bytes()));
        }
        // The longest short body fits into what one person may have.
        assert!(all(&b"{".repeat(crate::http::BODY_LIMIT)) <= crate::http::answers::PERSON_MAX * 2 / 3);
    }
}
