//! The two XML bodies a client sends: never a panic, and what is read stays within its limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxarium_backend::objects::xml;

fuzz_target!(|data: &[u8]| {
    if let Ok(delete) = xml::parse_delete(data) {
        assert!(!delete.keys.is_empty() && delete.keys.len() <= 1000);
    }
    if let Ok(parts) = xml::parse_complete(data) {
        assert!(parts.windows(2).all(|w| w[0].number < w[1].number));
    }
});
