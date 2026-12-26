//! A catalogue of apps, packed as its makers pack it.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub const LOGO: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="8" height="8"/></svg>"#;

pub fn made(at: OffsetDateTime, apps: &[Value]) -> Value {
    json!({ "format": 1, "generated_at": at.format(&Rfc3339).unwrap(), "apps": apps })
}

/// One entry of a tar, as it says itself, and what stands behind it.
pub fn entry(name: &str, kind: u8, size: &str, content: &[u8]) -> Vec<u8> {
    let mut entry = vec![0; 512];
    entry[..name.len()].copy_from_slice(name.as_bytes());
    entry[100..108].copy_from_slice(b"0000644\0");
    entry[124..124 + size.len()].copy_from_slice(size.as_bytes());
    entry[148..156].fill(b' ');
    entry[156] = kind;
    entry[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u32 = entry.iter().map(|b| u32::from(*b)).sum();
    entry[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    entry.extend_from_slice(content);
    entry.resize(entry.len().next_multiple_of(512), 0);
    entry
}

pub fn file(name: &str, content: &[u8]) -> Vec<u8> {
    entry(name, b'0', &format!("{:011o}", content.len()), content)
}

pub fn packed(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut packing = GzEncoder::new(Vec::new(), Compression::fast());
    packing.write_all(&entries.concat()).unwrap();
    packing.write_all(&[0; 1024]).unwrap();
    packing.finish().unwrap()
}

/// `catalogue` as its makers pack it, with a logo for each of its apps.
pub fn archive(catalogue: &Value) -> Vec<u8> {
    let mut entries = vec![file("catalog.json", catalogue.to_string().as_bytes())];
    let logos = catalogue["apps"].as_array().unwrap().iter().filter_map(|app| app["logo"].as_str());
    entries.extend(logos.map(|name| file(name, LOGO.as_bytes())));
    packed(&entries)
}
