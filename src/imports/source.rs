//! The Supabase source: its connection string (validated, never printed)
//! and the connection to it (migration.md "MG-02"): the outbound address
//! rule, TLS that verifies the chain and the host name, SCRAM-SHA-256 only
//! (the wire client refuses md5 and cleartext), and the session settings
//! `pg_dump` uses so text `COPY` output parses the same on the target.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Sleep;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};

use super::JobError;
use crate::db::pgwire::{PgConn, PgError};
use crate::db::scram::ClientSecret;
use crate::outbound;
use crate::state::AppState;

pub const URL_MAX: usize = 2_000;
pub const CA_MAX: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// A source that says nothing for this long while the import waits for it is given up: other imports wait for the
/// worker. The second is for a statement that reads a whole table before it says anything ([`Patient::wait_for`]).
pub const SILENCE_MAX: Duration = Duration::from_secs(60);
pub const TABLE_MAX: Duration = Duration::from_secs(600);
/// SSLRequest: length 8, code 80877103.
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// Session settings for both ends of a text `COPY` (what `pg_dump` sets).
pub const SESSION_SETTINGS: &str = "SET client_encoding = 'UTF8'; SET standard_conforming_strings = on; \
     SET DateStyle = ISO, YMD; SET IntervalStyle = postgres; SET extra_float_digits = 3; \
     SET bytea_output = hex; SET statement_timeout = 0; SET lock_timeout = 0; \
     SET idle_in_transaction_session_timeout = 0";

/// Any byte stream the wire client can use.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub type SourceConn = PgConn<Patient<Box<dyn Stream>>>;

/// A stream that fails (`TimedOut`) once the other end has kept a read or a write waiting for `most`. While nobody
/// reads or writes no time counts: the import may be busy with its target.
pub struct Patient<S> {
    stream: S,
    most: Duration,
    /// Runs while somebody waits.
    limit: Option<Pin<Box<Sleep>>>,
}

impl<S> Patient<S> {
    pub fn new(stream: S, most: Duration) -> Self {
        Self { stream, most, limit: None }
    }

    /// Waits for at most `most` from now on.
    pub fn wait_for(&mut self, most: Duration) {
        self.most = most;
    }

    fn within<T>(&mut self, cx: &mut Context<'_>, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            self.limit = None;
            return polled;
        }
        let most = self.most;
        let limit = self.limit.get_or_insert_with(|| Box::pin(tokio::time::sleep(most)));
        limit.as_mut().poll(cx).map(|()| {
            self.limit = None;
            Err(io::ErrorKind::TimedOut.into())
        })
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Patient<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.within(cx, polled)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Patient<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.within(cx, polled)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.stream).poll_flush(cx);
        self.within(cx, polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.within(cx, polled)
    }
}

/// What is sealed on the import: the request's strings as given.
#[derive(Serialize, Deserialize)]
pub struct Sealed {
    pub database_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certificate: Option<String>,
    /// Biome: the Aplikasi's prefix and the ledger (not secret; kept with
    /// the source because the cutover needs them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biome_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biome_ledger: Option<String>,
}

/// A parsed connection string. Deliberately no `Debug`: the password must
/// never be formatted.
pub struct Source {
    pub host: String,
    pub port: u16,
    pub user: String,
    password: String,
    pub database: String,
    /// `sslmode=disable` (only for hosts the operator exempted).
    pub plain: bool,
    ca: Vec<CertificateDer<'static>>,
}

impl Source {
    /// Field error codes are the only thing a failure says (never the URL).
    pub fn parse(url: &str, ca_pem: Option<&str>) -> Result<Self, (&'static str, &'static str)> {
        const FIELD: &str = "supabase.database_url";
        if url.len() > URL_MAX {
            return Err((FIELD, "too_long"));
        }
        let parsed = url::Url::parse(url).map_err(|_| (FIELD, "invalid_format"))?;
        if !matches!(parsed.scheme(), "postgres" | "postgresql") {
            return Err((FIELD, "invalid_format"));
        }
        let decode = |s: &str| percent_decode(s).ok_or((FIELD, "invalid_format"));
        let user = decode(parsed.username())?;
        let password = decode(parsed.password().unwrap_or_default())?;
        if user.is_empty() || password.is_empty() || user.len() > 128 || password.len() > 1_024 {
            return Err((FIELD, "invalid_format"));
        }
        let host = parsed.host_str().filter(|h| !h.is_empty()).ok_or((FIELD, "invalid_format"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
        let port = parsed.port().unwrap_or(5432);
        let database = match parsed.path().trim_start_matches('/') {
            "" => "postgres".to_owned(),
            db => decode(db)?,
        };
        if database.len() > 63 || database.contains('\0') || database.contains('/') {
            return Err((FIELD, "invalid_format"));
        }
        let mut plain = false;
        for (key, value) in parsed.query_pairs() {
            if key == "sslmode" {
                plain = match value.as_ref() {
                    "require" | "verify-ca" | "verify-full" => false,
                    "disable" => true,
                    _ => return Err((FIELD, "invalid_value")),
                };
            }
        }
        let ca = match ca_pem {
            None => Vec::new(),
            Some(pem) if pem.len() > CA_MAX => return Err(("supabase.ca_certificate", "too_long")),
            Some(pem) => parse_pem(pem).ok_or(("supabase.ca_certificate", "invalid_format"))?,
        };
        Ok(Self { host, port, user, password, database, plain, ca })
    }

    /// The ref of the Supabase project that answers here: it stands in the direct host `db.<ref>.supabase.co`, and at
    /// their pooler in the user `<role>.<ref>`. These hosts are Supabase's own, so whoever is let in there has the
    /// project's password. Without TLS a host is nobody's.
    pub fn project_ref(&self) -> Option<String> {
        let host = self.host.to_ascii_lowercase();
        let host = host.strip_suffix('.').unwrap_or(&host);
        let found = if host.ends_with(".pooler.supabase.com") {
            self.user.rsplit_once('.')?.1
        } else {
            host.strip_prefix("db.")?.strip_suffix(".supabase.co")?
        };
        let whole = found.len() == 20 && found.bytes().all(|b| b.is_ascii_lowercase());
        (whole && !self.plain).then(|| found.to_owned())
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok().filter(|s| !s.contains('\0'))
}

/// DER certificates of a PEM bundle (at least one).
fn parse_pem(pem: &str) -> Option<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let body_start = start + "-----BEGIN CERTIFICATE-----".len();
        let end = rest[body_start..].find("-----END CERTIFICATE-----")? + body_start;
        let b64: String = rest[body_start..end].chars().filter(|c| !c.is_whitespace()).collect();
        let der = data_encoding::BASE64.decode(b64.as_bytes()).ok()?;
        out.push(CertificateDer::from(der));
        rest = &rest[end + "-----END CERTIFICATE-----".len()..];
        if out.len() > 8 {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn unreachable(message: &str) -> JobError {
    JobError::new("source_unreachable", message)
}

/// Opens the source and applies [`SESSION_SETTINGS`].
pub async fn connect(state: &AppState, source: &Source) -> Result<SourceConn, JobError> {
    tokio::time::timeout(CONNECT_TIMEOUT, open(state, source))
        .await
        .map_err(|_| unreachable("The source did not answer within 20 s."))?
}

async fn open(state: &AppState, source: &Source) -> Result<SourceConn, JobError> {
    let (mut tcp, exempt) = outbound::connect(state, &source.host, source.port).await.map_err(|e| match e {
        outbound::FetchError::Blocked => unreachable("The source's host resolves to a non-public address."),
        outbound::FetchError::Timeout => unreachable("The source did not accept a connection."),
        _ => unreachable("The source did not accept a connection."),
    })?;
    let stream: Box<dyn Stream> = if source.plain {
        if !exempt {
            return Err(JobError::new("source_tls_failed", "sslmode=disable is not allowed for this host."));
        }
        Box::new(tcp)
    } else {
        tcp.write_all(&SSL_REQUEST).await.map_err(|_| unreachable("The source closed the connection."))?;
        let mut answer = [0u8; 1];
        tcp.read_exact(&mut answer).await.map_err(|_| unreachable("The source closed the connection."))?;
        if answer[0] != b'S' {
            return Err(JobError::new("source_tls_failed", "The source does not offer TLS."));
        }
        let connector = outbound::tls_with_roots(source.ca.clone())
            .map_err(|_| JobError::new("source_tls_failed", "The CA certificate is not usable."))?;
        let name = ServerName::try_from(source.host.clone())
            .map_err(|_| JobError::new("source_tls_failed", "The source's host name is not valid for TLS."))?;
        let tls = connector.connect(name, tcp).await.map_err(|e| {
            tracing::info!(error = %e, "import source TLS handshake failed");
            JobError::new(
                "source_tls_failed",
                "The source's certificate did not verify (pass the provider's CA as ca_certificate).",
            )
        })?;
        Box::new(tls)
    };
    let mut conn = PgConn::new(Patient::new(stream, SILENCE_MAX));
    let params = [
        ("user", source.user.as_str()),
        ("database", source.database.as_str()),
        ("application_name", "oxarium-import"),
    ];
    conn.startup(&params, Some(ClientSecret::Password(&source.password))).await.map_err(startup_error)?;
    conn.simple(SESSION_SETTINGS).await.map_err(|e| query_error(&e))?;
    Ok(conn)
}

/// Opens the one snapshot that is read, and nothing can be written in it. A row that a policy hides from the source's
/// role is an error there, as for `pg_dump`: else a table would come with the rows that are left, and a user without
/// the second step that nobody saw.
pub async fn snapshot(conn: &mut SourceConn) -> Result<(), PgError> {
    conn.simple("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL row_security = off").await
}

/// Opens a transaction in which every statement sees what is there when it begins: for what changes all the time and
/// is wanted as it is now. As in a [`snapshot`] nothing is written, and hidden rows are an error.
pub async fn newest(conn: &mut SourceConn) -> Result<(), PgError> {
    conn.simple("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY; SET LOCAL row_security = off").await
}

fn startup_error(err: PgError) -> JobError {
    match err {
        PgError::Server(e) if e.code.starts_with("28") => {
            JobError::new("source_auth_failed", "The source refused the user or password.")
        }
        PgError::Server(e) if e.code == "3D000" => JobError::new("source_invalid", "The source has no such database."),
        PgError::Protocol(p) if p.contains("SCRAM") || p.contains("authentication") => {
            JobError::new("source_auth_failed", "The source must use SCRAM-SHA-256 password authentication.")
        }
        PgError::Server(e) => {
            JobError::new("source_unreachable", &format!("The source refused the session ({}).", e.code))
        }
        _ => unreachable("The source closed the connection during sign-in."),
    }
}

/// A failed query against the source (catalog, COPY).
pub fn query_error(err: &PgError) -> JobError {
    match err {
        PgError::Server(e) => JobError::new("source_invalid", &format!("The source answered: {}", e.message)),
        other => lost(other),
    }
}

/// The connection to the source ended.
pub fn lost(err: &PgError) -> JobError {
    match err {
        PgError::Io(e) if e.kind() == io::ErrorKind::TimedOut => {
            unreachable("The source kept the import waiting for more than 60 s.")
        }
        _ => unreachable("The connection to the source was lost."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_strings_are_checked_without_echo() {
        let ok =
            Source::parse("postgresql://postgres.ref:p%40ss@db.abcd.supabase.co:6543/postgres?sslmode=require", None);
        let Ok(src) = ok else { panic!("valid url refused") };
        assert_eq!((src.host.as_str(), src.port, src.user.as_str()), ("db.abcd.supabase.co", 6543, "postgres.ref"));
        assert_eq!(src.password, "p@ss");
        assert!(!src.plain);
        let default = Source::parse("postgres://u:p@h", None).ok().map(|s| (s.port, s.database));
        assert_eq!(default, Some((5432, "postgres".to_owned())));
        assert!(Source::parse("postgres://u:p@127.0.0.1:5432/x?sslmode=disable", None).is_ok_and(|s| s.plain));
        for bad in [
            "mysql://u:p@h/db",
            "postgres://u@h/db",
            "postgres://:p@h/db",
            "postgres://u:p@h/db?sslmode=prefer",
            "not a url",
            "postgres://u:p@h/a%00b",
        ] {
            assert_eq!(Source::parse(bad, None).err().map(|e| e.0), Some("supabase.database_url"), "{bad}");
        }
        let long = format!("postgres://u:p@h/{}", "x".repeat(URL_MAX));
        assert_eq!(Source::parse(&long, None).err(), Some(("supabase.database_url", "too_long")));
        let bad_ca = Source::parse("postgres://u:p@h/db", Some("not pem")).err();
        assert_eq!(bad_ca, Some(("supabase.ca_certificate", "invalid_format")));
    }

    #[test]
    fn the_ref_of_a_project_comes_from_the_host_that_let_us_in() {
        let found = |url: &str| Source::parse(url, None).ok().and_then(|source| source.project_ref());
        let is = Some("abcdefghijklmnopqrst".to_owned());
        assert_eq!(found("postgresql://postgres:p@db.abcdefghijklmnopqrst.supabase.co:5432/postgres"), is);
        assert_eq!(found("postgresql://postgres:p@DB.ABCDEFGHIJKLMNOPQRST.Supabase.co./postgres"), is);
        let pooler = "aws-0-eu-central-1.pooler.supabase.com:6543/postgres";
        assert_eq!(found(&format!("postgresql://postgres.abcdefghijklmnopqrst:p@{pooler}")), is);
        assert_eq!(found(&format!("postgresql://import.er.abcdefghijklmnopqrst:p@{pooler}")), is);
        for none in [
            "postgresql://postgres:p@db.abcdefghijklmnopqrst.supabase.co/postgres?sslmode=disable",
            "postgresql://postgres.abcdefghijklmnopqrst:p@db.example.com/postgres",
            "postgresql://postgres:p@db.abcdefghijklmnopqrst.supabase.co.example.com/postgres",
            "postgresql://postgres:p@abcdefghijklmnopqrst.supabase.co/postgres",
            "postgresql://postgres:p@db.x.abcdefghijklmnopqrst.supabase.co/postgres",
            "postgresql://postgres:p@db.abcdefghijklmnopqrs1.supabase.co/postgres",
            "postgresql://postgres:p@aws-0-eu-central-1.pooler.supabase.com/postgres",
            "postgresql://postgres.abcdefghijklmnopqrst:p@pooler.supabase.com.example.com/postgres",
        ] {
            assert_eq!(found(none), None, "{none}");
        }
    }

    #[tokio::test]
    async fn a_source_that_keeps_an_import_waiting_is_given_up() {
        let (near, mut far) = tokio::io::duplex(16);
        let mut near = Patient::new(near, TABLE_MAX);
        near.wait_for(Duration::from_secs(1));
        let mut byte = [0u8; 1];
        // An answer that takes a moment is none, nor is a pause of the import itself.
        for _ in 0..2 {
            let late = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                far.write_all(b"x").await
            };
            let (read, said) = tokio::join!(near.read_exact(&mut byte), late);
            assert!(read.is_ok() && said.is_ok());
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let silent = near.read_exact(&mut byte).await.unwrap_err();
        assert_eq!(silent.kind(), io::ErrorKind::TimedOut);
        assert!(query_error(&silent.into()).message.contains("waiting for more than 60 s"));
        // Nor does it read what is sent to it.
        let full = near.write_all(&[0; 17]).await.unwrap_err();
        assert_eq!(full.kind(), io::ErrorKind::TimedOut);
        drop(far);
        let gone = near.read_exact(&mut byte).await.unwrap_err();
        assert_eq!(lost(&gone.into()), unreachable("The connection to the source was lost."));
    }
}
