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

/// What `json` and its values take at the most, as [`serde_json::Value`] or as a type of ours; nothing when it is one
/// value alone, no longer than the body. Whatever looks like an object, a list or an entry is one here, in a text too:
/// too much may be counted, too little never.
pub fn parsed(json: &[u8]) -> usize {
    let [objects, lists, entries] = opened(json);
    if objects + lists == 0 {
        return 0;
    }
    // The body itself, and its texts once more, in blocks that are up to a quarter longer.
    let texts = json.len() * 9 / 4;
    (objects * OBJECT + lists * LIST + entries * ENTRY + texts).min(json.len() * BYTE)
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
    use super::*;
    use crate::http::bodies::UNCOUNTED_MAX;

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

    #[test]
    fn an_ordinary_request_is_not_counted() {
        let sign_up =
            br#"{"email":"ana@example.com","password":"a long and unusual one","data":{"name":"Ana","age":31},
            "gotrue_meta_security":{},"code_challenge":null,"code_challenge_method":null}"#;
        assert!(parsed(sign_up) < UNCOUNTED_MAX / 3, "{}", parsed(sign_up));
        // A form, or a text alone: no longer than it was.
        assert_eq!(parsed(&b"a=b&".repeat(4_000)), 0);
        assert_eq!(parsed(&b"a,b".repeat(4_000)), 0);
    }

    #[test]
    fn a_short_body_may_take_much() {
        for (piece, least) in [(r#"{"":0},"#, 640 + 32), ("[0],", 128 + 32), ("0,", 64), ("{},", 32)] {
            let json = format!("[{}0]", piece.repeat(3_000));
            assert!(parsed(json.as_bytes()) >= 3_000 * least, "{piece}: {}", parsed(json.as_bytes()));
        }
        // The longest short body fits into what one person may have.
        assert!(parsed(&b"{".repeat(crate::http::BODY_LIMIT)) <= crate::http::answers::PERSON_MAX * 2 / 3);
    }
}
