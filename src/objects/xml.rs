//! The two XML bodies a client sends (`Delete`, `CompleteMultipartUpload`), read by a small parser
//! that knows elements, text and the five entities with character references, and refuses the rest
//! (`<!DOCTYPE`, `<![CDATA[`, other entities): there is nothing to expand, so nothing to blow up.

use super::error::{Code, S3Error};
use super::request::{PAGE_MAX, PARTS_MAX};

/// The deepest an element may be nested, and the most elements a body may hold.
const DEPTH_MAX: usize = 8;
const ELEMENTS_MAX: usize = 4 * PARTS_MAX as usize + 16;

fn malformed(message: &'static str) -> S3Error {
    S3Error::new(Code::MalformedXML, message)
}

/// An element: its local name (without a namespace prefix), its children, its text.
#[derive(Debug, Default, PartialEq, Eq)]
struct Element {
    name: String,
    children: Vec<Element>,
    text: String,
}

impl Element {
    fn child_text(&self, name: &str) -> Option<&str> {
        self.children.iter().find(|c| c.name == name).map(|c| c.text.as_str())
    }
}

/// Parses a whole document into its root element.
fn parse(body: &[u8]) -> Result<Element, S3Error> {
    let text = std::str::from_utf8(body).map_err(|_| malformed("the body is UTF-8"))?;
    let mut rest = text.trim_start_matches('\u{feff}');
    let mut stack: Vec<Element> = Vec::new();
    let mut root = None;
    let mut elements = 0usize;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() && stack.is_empty());
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix("<?") {
            if !stack.is_empty() || root.is_some() {
                return Err(malformed("a declaration comes first"));
            }
            let end = after.find("?>").ok_or_else(|| malformed("an unclosed declaration"))?;
            rest = after.get(end + 2..).unwrap_or_default();
        } else if rest.starts_with("<!") {
            return Err(malformed("no DOCTYPE, CDATA or comments"));
        } else if let Some(after) = rest.strip_prefix("</") {
            let end = after.find('>').ok_or_else(|| malformed("an unclosed end tag"))?;
            let name = local(after.get(..end).unwrap_or_default().trim_end());
            let element = stack.pop().ok_or_else(|| malformed("an end tag without a start"))?;
            if element.name != name {
                return Err(malformed("end tags match their start"));
            }
            rest = after.get(end + 1..).unwrap_or_default();
            finish(&mut stack, &mut root, element)?;
        } else if let Some(after) = rest.strip_prefix('<') {
            let end = tag_end(after).ok_or_else(|| malformed("an unclosed tag"))?;
            let tag = after.get(..end).unwrap_or_default();
            rest = after.get(end + 1..).unwrap_or_default();
            let (tag, empty) = match tag.strip_suffix('/') {
                Some(t) => (t, true),
                None => (tag, false),
            };
            let name = tag.split(|c: char| c.is_ascii_whitespace()).next().unwrap_or_default();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.'))
            {
                return Err(malformed("an element's name"));
            }
            if root.is_some() {
                return Err(malformed("one root element"));
            }
            elements += 1;
            if elements > ELEMENTS_MAX || stack.len() >= DEPTH_MAX {
                return Err(malformed("too many elements, or too deep"));
            }
            let element = Element { name: local(name).to_owned(), ..Element::default() };
            if empty {
                finish(&mut stack, &mut root, element)?;
            } else {
                stack.push(element);
            }
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            let (raw, after) = rest.split_at(end);
            let open = stack.last_mut().ok_or_else(|| malformed("text outside the root"))?;
            decode_into(&mut open.text, raw)?;
            rest = after;
        }
    }
    if !stack.is_empty() {
        return Err(malformed("an element is not closed"));
    }
    root.ok_or_else(|| malformed("no root element"))
}

/// The end of a start tag, past attribute values in quotes.
fn tag_end(text: &str) -> Option<usize> {
    let mut quote = None;
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (None, '>') => return Some(i),
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (_, '<') => return None,
            _ => {}
        }
    }
    None
}

fn local(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, l)| l)
}

fn finish(stack: &mut Vec<Element>, root: &mut Option<Element>, element: Element) -> Result<(), S3Error> {
    match stack.last_mut() {
        Some(parent) => parent.children.push(element),
        None if root.is_none() => *root = Some(element),
        None => return Err(malformed("one root element")),
    }
    Ok(())
}

/// Text with `&lt; &gt; &amp; &quot; &apos;` and `&#N;` / `&#xH;` decoded.
fn decode_into(out: &mut String, raw: &str) -> Result<(), S3Error> {
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(rest.get(..at).unwrap_or_default());
        let after = rest.get(at + 1..).unwrap_or_default();
        let end = after.find(';').filter(|&e| e <= 10).ok_or_else(|| malformed("an unclosed entity"))?;
        let entity = after.get(..end).unwrap_or_default();
        let c = match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = match entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok(),
                    None => entity.strip_prefix('#').and_then(|d| d.parse::<u32>().ok()),
                };
                number.and_then(char::from_u32).filter(|&c| c != '\0').ok_or_else(|| malformed("an unknown entity"))?
            }
        };
        out.push(c);
        rest = after.get(end + 1..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(())
}

/// A DeleteObjects body.
#[derive(Debug, PartialEq, Eq)]
pub struct DeleteRequest {
    pub keys: Vec<String>,
    pub quiet: bool,
}

/// Reads `<Delete><Object><Key>…</Key></Object>…<Quiet>true</Quiet></Delete>`: 1 to 1 000 keys,
/// no versions.
pub fn parse_delete(body: &[u8]) -> Result<DeleteRequest, S3Error> {
    let root = parse(body)?;
    if root.name != "Delete" {
        return Err(malformed("the root is Delete"));
    }
    let mut request = DeleteRequest { keys: Vec::new(), quiet: false };
    for child in &root.children {
        match child.name.as_str() {
            "Object" => {
                if child.child_text("VersionId").is_some() {
                    return Err(S3Error::new(Code::NotImplemented, "there are no versions"));
                }
                let key = child.child_text("Key").ok_or_else(|| malformed("an Object has its Key"))?;
                request.keys.push(key.to_owned());
            }
            "Quiet" => {
                request.quiet = match child.text.trim() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(malformed("Quiet is true or false")),
                }
            }
            _ => return Err(malformed("a Delete holds Objects and Quiet")),
        }
    }
    if request.keys.is_empty() || request.keys.len() > usize::from(PAGE_MAX) {
        return Err(malformed("a Delete names 1 to 1000 keys"));
    }
    Ok(request)
}

/// One part of a CompleteMultipartUpload body.
#[derive(Debug, PartialEq, Eq)]
pub struct CompletePart {
    pub number: u16,
    /// Without its quotes.
    pub etag: String,
}

/// Reads `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"…"</ETag></Part>…`: 1 to
/// 10 000 parts in ascending order. Checksums of parts may come and are not needed: each part's was
/// checked when it came.
pub fn parse_complete(body: &[u8]) -> Result<Vec<CompletePart>, S3Error> {
    let root = parse(body)?;
    if root.name != "CompleteMultipartUpload" {
        return Err(malformed("the root is CompleteMultipartUpload"));
    }
    let mut parts: Vec<CompletePart> = Vec::new();
    for child in &root.children {
        if child.name != "Part" {
            return Err(malformed("a CompleteMultipartUpload holds Parts"));
        }
        let number = child
            .child_text("PartNumber")
            .map(str::trim)
            .filter(|n| !n.is_empty() && n.len() <= 5 && n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<u16>().ok())
            .filter(|n| (1..=PARTS_MAX).contains(n))
            .ok_or_else(|| S3Error::new(Code::InvalidPart, "a part's number is 1 to 10000"))?;
        let etag = child.child_text("ETag").ok_or_else(|| malformed("a Part has its ETag"))?.trim();
        let etag = etag.strip_prefix('"').and_then(|e| e.strip_suffix('"')).unwrap_or(etag).to_owned();
        if parts.last().is_some_and(|last| last.number >= number) {
            return Err(S3Error::new(Code::InvalidPartOrder, "parts come in ascending order"));
        }
        parts.push(CompletePart { number, etag });
    }
    if parts.is_empty() {
        return Err(malformed("a CompleteMultipartUpload names its parts"));
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walg_bodies() {
        let complete = br#"<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Part><ETag>&#34;fd1b467bedec007f09f0acf3e6236dfa&#34;</ETag><PartNumber>1</PartNumber></Part><Part><ETag>&#34;5ab157df4160f20610c91af641e676c8&#34;</ETag><PartNumber>2</PartNumber></Part></CompleteMultipartUpload>"#;
        assert_eq!(
            parse_complete(complete).unwrap(),
            vec![
                CompletePart { number: 1, etag: "fd1b467bedec007f09f0acf3e6236dfa".to_owned() },
                CompletePart { number: 2, etag: "5ab157df4160f20610c91af641e676c8".to_owned() },
            ]
        );
        let delete = br#"<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Object><Key>databases/x/wal_005/000000010000000000000003.lz4</Key></Object></Delete>"#;
        assert_eq!(
            parse_delete(delete).unwrap(),
            DeleteRequest { keys: vec!["databases/x/wal_005/000000010000000000000003.lz4".to_owned()], quiet: false }
        );
    }

    #[test]
    fn the_backends_delete_with_a_declaration_and_quiet() {
        let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Delete>\n  <Quiet>true</Quiet>\n  <Object><Key>a&amp;b</Key></Object>\n  <Object><Key>c&#x2F;d</Key></Object>\n</Delete>\n";
        assert_eq!(
            parse_delete(body).unwrap(),
            DeleteRequest { keys: vec!["a&b".to_owned(), "c/d".to_owned()], quiet: true }
        );
    }

    #[test]
    fn what_is_refused() {
        let code = |body: &[u8]| parse_delete(body).unwrap_err().code;
        for body in [
            &b""[..],
            b"<Delete/>",
            b"<Delete><Object><Key>a</Key></Object>",
            b"<Delete><Object><Key>a</Key></Object></Delete><Delete/>",
            b"<!DOCTYPE d [<!ENTITY x \"y\">]><Delete><Object><Key>&x;</Key></Object></Delete>",
            b"<Delete><Object><Key><![CDATA[a]]></Key></Object></Delete>",
            b"<Delete><Object><Key>a&bogus;</Key></Object></Delete>",
            b"<Delete><Object><Key>a&#0;</Key></Object></Delete>",
            b"<Delete><Object><Key>a</Kex></Object></Delete>",
            b"<Delete><Quiet>yes</Quiet><Object><Key>a</Key></Object></Delete>",
            b"<Delete><Object><Key>a</Key></Object><Other/></Delete>",
            b"<Nope><Object><Key>a</Key></Object></Nope>",
            b"text<Delete/>",
            b"<Delete><Object><Key>\xff</Key></Object></Delete>",
        ] {
            assert_eq!(code(body), Code::MalformedXML, "{}", String::from_utf8_lossy(body));
        }
        let versioned = b"<Delete><Object><Key>a</Key><VersionId>1</VersionId></Object></Delete>";
        assert_eq!(code(versioned), Code::NotImplemented);
        let many: String = (0..1001).map(|i| format!("<Object><Key>k{i}</Key></Object>")).collect();
        assert_eq!(code(format!("<Delete>{many}</Delete>").as_bytes()), Code::MalformedXML);
        let deep = "<a>".repeat(DEPTH_MAX + 1) + &"</a>".repeat(DEPTH_MAX + 1);
        assert_eq!(code(deep.as_bytes()), Code::MalformedXML);
        let order = b"<CompleteMultipartUpload><Part><ETag>a</ETag><PartNumber>2</PartNumber></Part><Part><ETag>b</ETag><PartNumber>2</PartNumber></Part></CompleteMultipartUpload>";
        assert_eq!(parse_complete(order).unwrap_err().code, Code::InvalidPartOrder);
        let zero =
            b"<CompleteMultipartUpload><Part><ETag>a</ETag><PartNumber>0</PartNumber></Part></CompleteMultipartUpload>";
        assert_eq!(parse_complete(zero).unwrap_err().code, Code::InvalidPart);
        assert_eq!(parse_complete(b"<CompleteMultipartUpload/>").unwrap_err().code, Code::MalformedXML);
    }

    #[test]
    fn attributes_with_a_bracket_in_quotes() {
        let body = br#"<Delete a="x>y" b='<'><Object><Key>k</Key></Object></Delete>"#;
        // A `<` inside a value is not XML, so it is refused; a `>` is taken.
        assert!(parse_delete(body).is_err());
        let body = br#"<Delete a="x>y"><Object><Key>k</Key></Object></Delete>"#;
        assert_eq!(parse_delete(body).unwrap().keys, vec!["k".to_owned()]);
    }
}
