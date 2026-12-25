//! What the storage answers besides errors: the XML bodies of a list, a multipart upload's start and
//! end, a DeleteObjects and the bucket's versioning, and the dates in them and in headers.

use super::error::{S3Error, escape_into};
use super::request::ListQuery;
use super::store::{ListPage, Meta};

const XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

fn element(out: &mut String, name: &str, text: &str) {
    out.push('<');
    out.push_str(name);
    out.push('>');
    escape_into(out, text);
    out.push_str("</");
    out.push_str(name);
    out.push('>');
}

/// A key or prefix as the list asked for it. Keys hold only `A-Z a-z 0-9 . _ -` and `/`
/// (`keys::check_key`), which URL encoding leaves as they are, so `encoding-type=url` changes
/// nothing but the `EncodingType` element.
fn key_text(text: &str) -> &str {
    text
}

/// `ListBucketResult` of ListObjectsV2.
pub fn list(bucket: &str, query: &ListQuery, page: &ListPage) -> String {
    let mut out = String::with_capacity(256 + page.contents.len() * 220 + page.prefixes.len() * 60);
    out.push_str(HEAD);
    out.push_str("<ListBucketResult xmlns=\"");
    out.push_str(XMLNS);
    out.push_str("\">");
    element(&mut out, "Name", bucket);
    element(&mut out, "Prefix", key_text(&query.prefix));
    if !query.delimiter.is_empty() {
        element(&mut out, "Delimiter", &query.delimiter);
    }
    if !query.start_after.is_empty() {
        element(&mut out, "StartAfter", key_text(&query.start_after));
    }
    if let Some(token) = &query.continuation_token {
        element(&mut out, "ContinuationToken", token);
    }
    if let Some(token) = &page.next_token {
        element(&mut out, "NextContinuationToken", token);
    }
    element(&mut out, "KeyCount", &(page.contents.len() + page.prefixes.len()).to_string());
    element(&mut out, "MaxKeys", &query.max_keys.to_string());
    if query.url_encoding {
        element(&mut out, "EncodingType", "url");
    }
    element(&mut out, "IsTruncated", if page.truncated { "true" } else { "false" });
    for listed in &page.contents {
        out.push_str("<Contents>");
        element(&mut out, "Key", key_text(&listed.key));
        element(&mut out, "LastModified", &iso_time(listed.meta.modified));
        element(&mut out, "ETag", &listed.meta.etag());
        element(&mut out, "Size", &listed.meta.len.to_string());
        element(&mut out, "StorageClass", "STANDARD");
        out.push_str("</Contents>");
    }
    for prefix in &page.prefixes {
        out.push_str("<CommonPrefixes>");
        element(&mut out, "Prefix", key_text(prefix));
        out.push_str("</CommonPrefixes>");
    }
    out.push_str("</ListBucketResult>");
    out
}

/// `InitiateMultipartUploadResult`.
pub fn initiated(bucket: &str, key: &str, upload_id: &str) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(HEAD);
    out.push_str("<InitiateMultipartUploadResult xmlns=\"");
    out.push_str(XMLNS);
    out.push_str("\">");
    element(&mut out, "Bucket", bucket);
    element(&mut out, "Key", key);
    element(&mut out, "UploadId", upload_id);
    out.push_str("</InitiateMultipartUploadResult>");
    out
}

/// `CompleteMultipartUploadResult`.
pub fn completed(bucket: &str, key: &str, meta: &Meta) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(HEAD);
    out.push_str("<CompleteMultipartUploadResult xmlns=\"");
    out.push_str(XMLNS);
    out.push_str("\">");
    element(&mut out, "Location", &format!("/{bucket}/{key}"));
    element(&mut out, "Bucket", bucket);
    element(&mut out, "Key", key);
    element(&mut out, "ETag", &meta.etag());
    out.push_str("</CompleteMultipartUploadResult>");
    out
}

/// `DeleteResult`: each key deleted (unless `quiet`) and each refused, in the order asked.
pub fn deleted(answers: &[(String, Result<(), S3Error>)], quiet: bool) -> String {
    let mut out = String::with_capacity(128 + answers.len() * 64);
    out.push_str(HEAD);
    out.push_str("<DeleteResult xmlns=\"");
    out.push_str(XMLNS);
    out.push_str("\">");
    for (key, answer) in answers {
        match answer {
            Ok(()) if quiet => {}
            Ok(()) => {
                out.push_str("<Deleted>");
                element(&mut out, "Key", key);
                out.push_str("</Deleted>");
            }
            Err(e) => {
                out.push_str("<Error>");
                element(&mut out, "Key", key);
                element(&mut out, "Code", e.code.as_str());
                element(&mut out, "Message", e.message);
                out.push_str("</Error>");
            }
        }
    }
    out.push_str("</DeleteResult>");
    out
}

/// GetBucketVersioning: never enabled (WAL-G lists versions when it is).
pub fn versioning() -> String {
    format!("{HEAD}<VersioningConfiguration xmlns=\"{XMLNS}\"/>")
}

fn utc(seconds: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(seconds).unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

/// `2026-12-24T22:00:00.000Z`, as S3 writes times in XML.
pub fn iso_time(seconds: i64) -> String {
    let t = utc(seconds);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// `Thu, 24 Dec 2026 22:00:00 GMT`, as HTTP writes dates (`Last-Modified`).
pub fn http_date(seconds: i64) -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let t = utc(seconds);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[usize::from(t.weekday().number_days_from_monday())],
        t.day(),
        MONTHS[usize::from(u8::from(t.month()) - 1)],
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

#[cfg(test)]
mod tests {
    use super::super::error::Code;
    use super::super::store::Listed;
    use super::*;

    fn meta(len: u64) -> Meta {
        Meta {
            len,
            sha256: [7; 32],
            parts: 0,
            upload: None,
            checksum: None,
            content_type: "binary/octet-stream".to_owned(),
            modified: 1_766_613_600,
        }
    }

    #[test]
    fn dates() {
        assert_eq!(iso_time(1_766_613_600), "2025-12-24T22:00:00.000Z");
        assert_eq!(http_date(1_766_613_600), "Wed, 24 Dec 2025 22:00:00 GMT");
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    }

    #[test]
    fn a_list_as_the_sdks_read_it() {
        let query = ListQuery {
            prefix: "databases/x/".to_owned(),
            delimiter: "/".to_owned(),
            max_keys: 2,
            url_encoding: true,
            ..ListQuery::default()
        };
        let page = ListPage {
            contents: vec![Listed { key: "databases/x/a&b".to_owned(), meta: meta(5) }],
            prefixes: vec!["databases/x/wal_005/".to_owned()],
            truncated: true,
            next_token: Some("abc".to_owned()),
        };
        let xml = list("oxarium-backups", &query, &page);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns="));
        for part in [
            "<Name>oxarium-backups</Name><Prefix>databases/x/</Prefix><Delimiter>/</Delimiter>",
            "<NextContinuationToken>abc</NextContinuationToken><KeyCount>2</KeyCount><MaxKeys>2</MaxKeys>",
            "<EncodingType>url</EncodingType><IsTruncated>true</IsTruncated>",
            "<Contents><Key>databases/x/a&amp;b</Key><LastModified>2025-12-24T22:00:00.000Z</LastModified>",
            "<Size>5</Size><StorageClass>STANDARD</StorageClass></Contents>",
            "<CommonPrefixes><Prefix>databases/x/wal_005/</Prefix></CommonPrefixes></ListBucketResult>",
        ] {
            assert!(xml.contains(part), "{part} in {xml}");
        }
    }

    #[test]
    fn deletes_and_uploads() {
        let answers = vec![
            ("a".to_owned(), Ok(())),
            ("b".to_owned(), Err(S3Error::new(Code::AccessDenied, "this key id does not reach there"))),
        ];
        let loud = deleted(&answers, false);
        assert!(loud.contains("<Deleted><Key>a</Key></Deleted><Error><Key>b</Key><Code>AccessDenied</Code>"));
        let quiet = deleted(&answers, true);
        assert!(!quiet.contains("<Deleted>") && quiet.contains("<Error><Key>b</Key>"));
        let started = initiated("oxarium-backups", "k", "0123");
        assert!(started.contains("<Bucket>oxarium-backups</Bucket><Key>k</Key><UploadId>0123</UploadId>"));
        let done = completed("oxarium-backups", "k", &meta(1));
        assert!(done.contains(&format!("<ETag>{}</ETag>", meta(1).etag().replace('"', "&quot;"))));
        assert!(versioning().ends_with("<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>"));
    }
}
