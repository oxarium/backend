//! What it takes to count the values of a body outside of its texts, one function alone: byte by byte as it is, and
//! with the texts passed over in larger steps. Every way has to come to the same (not for main).

use std::hint::black_box;
use std::io::BufRead;
use std::time::{Duration, Instant};

#[allow(dead_code)]
#[path = "../../../../src/http/weight.rs"]
mod after;
#[allow(dead_code)]
mod before;

type Count = fn(&[u8]) -> [usize; 3];

/// As it is.
fn bytewise(json: &[u8]) -> [usize; 3] {
    let [mut objects, mut lists, mut entries] = [0; 3];
    let mut bytes = json.iter();
    while let Some(byte) = bytes.next() {
        match byte {
            b'{' => objects += 1,
            b'[' => lists += 1,
            b',' => entries += 1,
            b'"' => {
                while let Some(byte) = bytes.next() {
                    match byte {
                        b'"' => break,
                        b'\\' => _ = bytes.next(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    [objects, lists, entries]
}

#[inline(always)]
fn outside(json: &[u8], after_text: impl Fn(&[u8]) -> &[u8]) -> [usize; 3] {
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

#[allow(dead_code)]
/// From quote to quote with the standard library.
fn skipped(json: &[u8]) -> [usize; 3] {
    outside(json, |json| {
        let mut rest = json;
        while rest.skip_until(b'"').is_ok_and(|read| read > 0) {
            let text = json[..json.len() - rest.len()].strip_suffix(b"\"").unwrap_or_default();
            if text.iter().rev().take_while(|byte| **byte == b'\\').count() % 2 == 0 {
                break;
            }
        }
        rest
    })
}

#[allow(dead_code)]
/// From sign to sign with `memchr`.
fn searched(json: &[u8]) -> [usize; 3] {
    outside(json, |json| {
        let mut rest = json;
        while let Some(at) = memchr::memchr2(b'"', b'\\', rest) {
            if rest[at] == b'"' {
                return &rest[at + 1..];
            }
            rest = rest.get(at + 2..).unwrap_or_default();
        }
        &[]
    })
}

#[allow(dead_code)]
/// Eight bytes in one step.
fn by_words(json: &[u8]) -> [usize; 3] {
    outside(json, |json| {
        const ONES: u64 = 0x0101_0101_0101_0101;
        const HIGH: u64 = ONES << 7;
        // The lowest bit of it that is set belongs to the first byte that is `sign`.
        let same = |word: u64, sign: u8| {
            let zero = word ^ (ONES * u64::from(sign));
            zero.wrapping_sub(ONES) & !zero & HIGH
        };
        let mut rest = json;
        while let Some(word) = rest.first_chunk::<8>() {
            let word = u64::from_le_bytes(*word);
            let (quotes, escapes) = (same(word, b'"'), same(word, b'\\'));
            let found = quotes | escapes;
            if found == 0 {
                rest = &rest[8..];
                continue;
            }
            let at = found.trailing_zeros() as usize / 8;
            if rest[at] == b'"' {
                return &rest[at + 1..];
            }
            rest = rest.get(at + 2..).unwrap_or_default();
        }
        let mut bytes = rest.iter();
        while let Some(byte) = bytes.next() {
            match byte {
                b'"' => break,
                b'\\' => _ = bytes.next(),
                _ => {}
            }
        }
        bytes.as_slice()
    })
}

/// Sign by sign at first, and what is longer in steps in which every quote has one `\\` before it, or there is none.
fn by_steps<const FIRST: usize, const STEP: usize, const PIECE: usize>(json: &[u8]) -> [usize; 3] {
    const { assert!(PIECE == STEP + 2 && FIRST >= 2) };
    outside(json, |json| {
        let mut rest = json;
        loop {
            let mut bytes = rest.iter();
            for _ in 0..FIRST {
                match bytes.next() {
                    None | Some(b'"') => return bytes.as_slice(),
                    Some(b'\\') => _ = bytes.next(),
                    Some(_) => {}
                }
            }
            let mut at = json.len() - bytes.as_slice().len();
            while let Some(piece) = json.get(at - 2..).and_then(|rest| rest.first_chunk::<PIECE>()) {
                let mut ends = u8::from(piece[PIECE - 1] == b'\\');
                for n in 0..STEP {
                    let quote = piece[n + 2] == b'"';
                    ends |= u8::from(quote & ((piece[n + 1] != b'\\') | (piece[n] == b'\\')));
                }
                if ends != 0 {
                    break;
                }
                at += STEP;
            }
            rest = &json[at..];
        }
    })
}

/// The whole look at a body, as a request does it: what stands in its texts is left out only where it seems to be much.
fn whole(json: &[u8], after: bool) -> [usize; 3] {
    let found = if after {
        after::parsed(json, |weight| weight.values > 16 << 10).map(|weight| weight.all)
    } else {
        before::parsed(json, |weight| weight.values > 16 << 10).map(|weight| weight.all)
    };
    [found.unwrap_or(0), 0, 0]
}

const WAYS: [(&str, Count); 3] = [
    ("byte by byte (before)", bytewise),
    ("the file as it is", after::opened_outside_texts),
    ("16, then 32", by_steps::<16, 32, 34>),
];

/// Every text of up to seven of the signs that matter, and long ones by chance.
fn all_the_same() {
    const SIGNS: [u8; 7] = *b"\"\\{[,ax";
    let mut tried = 0_u64;
    for length in 0..=7_u32 {
        for n in 0..SIGNS.len().pow(length) {
            let text: Vec<u8> = (0..length).map(|at| SIGNS[n / SIGNS.len().pow(at) % SIGNS.len()]).collect();
            for (name, way) in &WAYS[1..] {
                assert_eq!(way(&text), bytewise(&text), "{name}: {:?}", String::from_utf8_lossy(&text));
            }
            tried += 1;
        }
    }
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut chance = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2_000_000 {
        let length = chance() % if chance() % 4 == 0 { 400 } else { 90 };
        // Mostly letters, so that runs of every length come.
        let rare = chance() % if chance() % 3 == 0 { 120 } else { 12 } + 1;
        let text: Vec<u8> = (0..length)
            .map(|_| {
                if chance() % rare == 0 {
                    SIGNS[(chance() % 7) as usize]
                } else {
                    [b'x', 0xe9][usize::from(chance() % 9 == 0)]
                }
            })
            .collect();
        for (name, way) in &WAYS[1..] {
            assert_eq!(way(&text), bytewise(&text), "{name}: {:?}", String::from_utf8_lossy(&text));
        }
        tried += 1;
    }
    println!("{tried} texts: every way comes to the same");
}

/// Microseconds for one call: the middle of nine turns.
fn took(way: Count, json: &[u8]) -> f64 {
    let mut turns: Vec<f64> = (0..9)
        .map(|_| {
            let (begun, mut calls) = (Instant::now(), 0_u32);
            while begun.elapsed() < Duration::from_millis(40) {
                for _ in 0..16 {
                    black_box(way(black_box(json)));
                }
                calls += 16;
            }
            begun.elapsed().as_secs_f64() * 1e6 / f64::from(calls)
        })
        .collect();
    turns.sort_by(f64::total_cmp);
    turns[4]
}

fn main() {
    all_the_same();
    let text = |piece: &str| format!(r#"{{"name":"{}"}}"#, piece.repeat(61_000 / piece.len()));
    let list = |piece: &str| format!("[{}0]", piece.repeat(61_000 / piece.len()));
    let bodies = [
        ("plain text", text("x")),
        ("SQL with JSON in it (the bench's)", text(r#"(1, 'one', '{\"a\": [1, 2]}', now()), "#)),
        ("SQL without quotes", text("(1, 'one', 25000, now()), ")),
        ("SQL of many lines", text(r"INSERT INTO products (name, price) VALUES ('kopi', 25000);\n")),
        ("nothing but escapes", text(r"\\")),
        ("a list of small objects", list(r#"{"name":"Kopi susu","price":25000,"active":true},"#)),
        ("a list of short texts", list(r#""a","#)),
        ("a list of texts of 20", list(r#""twenty letters or so","#)),
        ("a list of texts of 60", list(r#""sixty letters or so, which is about what a title may well be","#)),
        ("the worst there is", list(r#"{"":0},"#)),
    ];
    print!("| 60 KiB of |");
    WAYS.iter().for_each(|(name, _)| print!(" {name}, us |"));
    println!("\n|{}", " --- |".repeat(WAYS.len() + 1));
    for (what, body) in &bodies {
        print!("| {what} |");
        WAYS.iter().for_each(|(_, way)| print!(" {:.1} |", took(*way, body.as_bytes())));
        println!();
    }
    println!("\n| the whole look at | before, us | after, us | the same |\n| --- | --- | --- | --- |");
    for (what, body) in &bodies {
        for part in [body.len(), 12_000] {
            let body = &body.as_bytes()[..part];
            let same = whole(body, false) == whole(body, true);
            let [before, after] = [took(|json| whole(json, false), body), took(|json| whole(json, true), body)];
            println!("| {} KiB of {what} | {before:.1} | {after:.1} | {same} |", part >> 10);
            assert!(same, "{what}");
        }
    }
}
