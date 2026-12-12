//! A small SMTP submission client (auth.md "Email", `[D 7]`: SMTP only):
//! implicit TLS or mandatory STARTTLS, `AUTH PLAIN`, one message per
//! connection. Written here instead of pulled in: the mailer needs exactly
//! this, and a general mail library would be the largest dependency of the
//! control plane.

use std::net::SocketAddr;
use std::time::Duration;

use data_encoding::BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::config::{SmtpSettings, SmtpTls};
use crate::enduser::mail::{MailError, Message};

const STEP_TIMEOUT: Duration = Duration::from_secs(15);
const REPLY_MAX: usize = 16 * 1024;
/// What we call ourselves in EHLO and in `Message-ID`.
const HELO: &str = "oxarium.invalid";

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

fn fail(what: impl Into<String>) -> MailError {
    MailError::Transport(what.into())
}

struct Session<'a> {
    stream: Box<dyn Io + 'a>,
}

impl Session<'_> {
    /// Reads one reply (all its lines); returns the code and the text.
    async fn reply(&mut self) -> Result<(u16, String), MailError> {
        let read = async {
            let mut text = Vec::new();
            loop {
                let line_start = text.len();
                loop {
                    let byte = self.stream.read_u8().await.map_err(|e| fail(format!("read: {e}")))?;
                    text.push(byte);
                    if byte == b'\n' {
                        break;
                    }
                    if text.len() > REPLY_MAX {
                        return Err(fail("reply too long"));
                    }
                }
                let line = &text[line_start..];
                if line.len() < 4 || !line[..3].iter().all(u8::is_ascii_digit) {
                    return Err(fail("malformed reply"));
                }
                if line[3] != b'-' {
                    let code = std::str::from_utf8(&line[..3]).ok().and_then(|c| c.parse().ok()).unwrap_or(0);
                    return Ok((code, String::from_utf8_lossy(&text).into_owned()));
                }
            }
        };
        tokio::time::timeout(STEP_TIMEOUT, read).await.map_err(|_| fail("timed out"))?
    }

    async fn expect(&mut self, codes: &[u16], step: &str) -> Result<String, MailError> {
        let (code, text) = self.reply().await?;
        if codes.contains(&code) {
            Ok(text)
        } else {
            // The server's text can echo an address; the code is enough.
            Err(MailError::Rejected(format!("{step}: {code}")))
        }
    }

    async fn command(&mut self, line: &str, codes: &[u16], step: &str) -> Result<String, MailError> {
        let write = async {
            self.stream.write_all(line.as_bytes()).await?;
            self.stream.write_all(b"\r\n").await?;
            self.stream.flush().await
        };
        tokio::time::timeout(STEP_TIMEOUT, write)
            .await
            .map_err(|_| fail("timed out"))?
            .map_err(|e| fail(format!("write: {e}")))?;
        self.expect(codes, step).await
    }
}

fn has_capability(ehlo: &str, name: &str) -> bool {
    ehlo.lines().skip(1).any(|line| {
        line.get(4..).is_some_and(|rest| rest.split_whitespace().next().is_some_and(|c| c.eq_ignore_ascii_case(name)))
    })
}

async fn tls(stream: TcpStream, host: &str) -> Result<Box<dyn Io + 'static>, MailError> {
    let connector = crate::outbound::tls().map_err(|_| fail("tls setup"))?;
    let name = ServerName::try_from(host.to_owned()).map_err(|_| fail("server name"))?;
    let stream = tokio::time::timeout(STEP_TIMEOUT, connector.connect(name, stream))
        .await
        .map_err(|_| fail("tls handshake timed out"))?
        .map_err(|e| fail(format!("tls: {e}")))?;
    Ok(Box::new(stream))
}

/// The address between `<` and `>`, or the whole value.
pub fn address_of(mailbox: &str) -> &str {
    match mailbox.rsplit_once('<') {
        Some((_, rest)) => rest.trim_end_matches('>'),
        None => mailbox,
    }
}

fn clean(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

/// RFC 2047 for header text outside printable ASCII.
fn header_text(value: &str) -> String {
    if value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return value.to_owned();
    }
    // 45 bytes per word keep every encoded word under 75 characters; cut at
    // character boundaries.
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in value.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

fn mailbox_header(mailbox: &str) -> String {
    match mailbox.rsplit_once('<') {
        Some((name, _)) if !name.trim().is_empty() => {
            let name = name.trim();
            let shown = if name.bytes().all(|b| b.is_ascii_alphanumeric() || b" .-_".contains(&b)) {
                name.to_owned()
            } else {
                header_text(name)
            };
            format!("{shown} <{}>", address_of(mailbox))
        }
        _ => format!("<{}>", address_of(mailbox)),
    }
}

fn base64_body(text: &str) -> String {
    let encoded = BASE64.encode(text.as_bytes());
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2 + 2);
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

/// The message as sent after `DATA` (headers, MIME parts, CRLF lines). Every
/// body part is base64, so no line starts with a dot and none is too long.
pub fn render(message: &Message, boundary: &str, message_id: &str, date: &str) -> Result<String, MailError> {
    if !clean(&message.from) || !clean(&message.to) || !clean(&message.subject) {
        return Err(MailError::Rejected("control character in a header".into()));
    }
    let mut out = String::with_capacity(message.text.len() * 3 + 1024);
    out.push_str(&format!("From: {}\r\n", mailbox_header(&message.from)));
    out.push_str(&format!("To: <{}>\r\n", message.to));
    out.push_str(&format!("Subject: {}\r\n", header_text(&message.subject)));
    out.push_str(&format!("Date: {date}\r\n"));
    out.push_str(&format!("Message-ID: <{message_id}@{HELO}>\r\n"));
    out.push_str("MIME-Version: 1.0\r\n");
    // No tracking, no automatic answers to a one-time code.
    out.push_str("Auto-Submitted: auto-generated\r\n");
    match &message.html {
        Some(html) => {
            out.push_str(&format!("Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n"));
            for (kind, body) in [("text/plain", message.text.as_str()), ("text/html", html.as_str())] {
                out.push_str(&format!("--{boundary}\r\n"));
                out.push_str(&format!("Content-Type: {kind}; charset=utf-8\r\n"));
                out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
                out.push_str(&base64_body(body));
            }
            out.push_str(&format!("--{boundary}--\r\n"));
        }
        None => {
            out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
            out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            out.push_str(&base64_body(&message.text));
        }
    }
    Ok(out)
}

/// Sends one message. `public_only`: the host was chosen by a workspace, so
/// every address it resolves to must be public (no SSRF into the fleet).
pub async fn send(settings: &SmtpSettings, public_only: bool, message: &Message) -> Result<(), MailError> {
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(STEP_TIMEOUT, tokio::net::lookup_host((settings.host.as_str(), settings.port)))
            .await
            .map_err(|_| fail("resolve timed out"))?
            .map_err(|e| fail(format!("resolve: {e}")))?
            .collect();
    if public_only && !addrs.iter().all(|a| crate::outbound::is_public(a.ip())) {
        return Err(MailError::Rejected("the SMTP host resolves to a private address".into()));
    }
    let addr = addrs.into_iter().next().ok_or_else(|| fail("the SMTP host has no address"))?;
    let tcp = tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| fail("connect timed out"))?
        .map_err(|e| fail(format!("connect: {e}")))?;
    match settings.tls {
        SmtpTls::Implicit => {
            let mut session = Session { stream: tls(tcp, &settings.host).await? };
            session.expect(&[220], "greeting").await?;
            let ehlo = session.command(&format!("EHLO {HELO}"), &[250], "EHLO").await?;
            finish(session, &ehlo, settings, message, true).await
        }
        SmtpTls::StartTls => starttls(tcp, settings, message).await,
        SmtpTls::None => {
            let mut session = Session { stream: Box::new(tcp) };
            session.expect(&[220], "greeting").await?;
            let ehlo = session.command(&format!("EHLO {HELO}"), &[250], "EHLO").await?;
            finish(session, &ehlo, settings, message, false).await
        }
    }
}

/// Greets in plain, upgrades, and trusts nothing read before the handshake.
async fn starttls(mut tcp: TcpStream, settings: &SmtpSettings, message: &Message) -> Result<(), MailError> {
    {
        let mut plain = Session { stream: Box::new(&mut tcp) };
        plain.expect(&[220], "greeting").await?;
        let ehlo = plain.command(&format!("EHLO {HELO}"), &[250], "EHLO").await?;
        if !has_capability(&ehlo, "STARTTLS") {
            return Err(MailError::Rejected("the server does not offer STARTTLS".into()));
        }
        plain.command("STARTTLS", &[220], "STARTTLS").await?;
    }
    let mut session = Session { stream: tls(tcp, &settings.host).await? };
    let ehlo = session.command(&format!("EHLO {HELO}"), &[250], "EHLO").await?;
    finish(session, &ehlo, settings, message, true).await
}

async fn finish(
    mut session: Session<'_>,
    ehlo: &str,
    settings: &SmtpSettings,
    message: &Message,
    encrypted: bool,
) -> Result<(), MailError> {
    if let (Some(user), Some(password)) = (settings.username.as_deref(), settings.password.as_deref()) {
        if !encrypted {
            return Err(MailError::Rejected("credentials are not sent without TLS".into()));
        }
        if !has_capability(ehlo, "AUTH") {
            return Err(MailError::Rejected("the server does not offer AUTH".into()));
        }
        let token = BASE64.encode(format!("\0{user}\0{password}").as_bytes());
        session.command(&format!("AUTH PLAIN {token}"), &[235], "AUTH").await?;
    }
    let (from, to) = (address_of(&message.from), message.to.as_str());
    if !clean(from) || !clean(to) || from.contains(['<', '>', ' ']) || to.contains(['<', '>', ' ']) {
        return Err(MailError::Rejected("malformed address".into()));
    }
    let boundary = format!("=_{}", uuid::Uuid::now_v7().simple());
    let date = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc2822)
        .map_err(|e| fail(format!("date: {e}")))?;
    let data = render(message, &boundary, &uuid::Uuid::now_v7().simple().to_string(), &date)?;
    session.command(&format!("MAIL FROM:<{from}>"), &[250], "MAIL FROM").await?;
    session.command(&format!("RCPT TO:<{to}>"), &[250, 251], "RCPT TO").await?;
    session.command("DATA", &[354], "DATA").await?;
    // `data` ends in CRLF and has no line that starts with a dot.
    let write = async {
        session.stream.write_all(data.as_bytes()).await?;
        session.stream.write_all(b".\r\n").await?;
        session.stream.flush().await
    };
    tokio::time::timeout(STEP_TIMEOUT, write)
        .await
        .map_err(|_| fail("timed out"))?
        .map_err(|e| fail(format!("write: {e}")))?;
    session.expect(&[250], "end of data").await?;
    // The message is accepted; a failing QUIT changes nothing.
    let _ = session.command("QUIT", &[221], "QUIT").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> Message {
        Message {
            from: "Biomé <login@biome.example>".into(),
            to: "ana@example.com".into(),
            subject: "Kode masuk Anda: 123456".into(),
            text: "Kode: 123456\n.\n.hidden".into(),
            html: Some("<p>123456</p>".into()),
            smtp: None,
        }
    }

    #[test]
    fn rendered_messages_are_base64_parts_with_encoded_headers() {
        let Ok(data) = render(&message(), "b0", "id1", "Sat, 12 Dec 2026 10:00:00 +0000") else { panic!("render") };
        assert!(data.contains("From: =?UTF-8?B?"), "{data}");
        assert!(data.contains("<login@biome.example>\r\n"));
        assert!(data.contains("To: <ana@example.com>\r\n"));
        assert!(data.contains("Subject: Kode masuk Anda: 123456\r\n"));
        assert!(data.contains("Content-Type: multipart/alternative; boundary=\"b0\""));
        assert!(data.ends_with("--b0--\r\n"));
        // No bare LF, no line starting with a dot (the body is base64).
        assert!(!data.replace("\r\n", "").contains('\n'));
        assert!(data.split("\r\n").all(|line| !line.starts_with('.') && line.len() <= 998));
        assert!(data.contains(&BASE64.encode(b"Kode: 123456\n.\n.hidden")));
    }

    #[test]
    fn headers_cannot_be_injected() {
        let mut bad = message();
        bad.subject = "x\r\nBcc: evil@example.com".into();
        assert!(render(&bad, "b", "i", "d").is_err());
        let mut bad = message();
        bad.to = "a@example.com\nRCPT TO:<b@example.com>".into();
        assert!(render(&bad, "b", "i", "d").is_err());
    }

    #[test]
    fn capabilities_and_addresses() {
        let ehlo = "250-mail.example\r\n250-SIZE 1000\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n";
        assert!(has_capability(ehlo, "starttls"));
        assert!(has_capability(ehlo, "AUTH"));
        assert!(!has_capability(ehlo, "PIPELINING"));
        assert!(!has_capability("250 STARTTLS.example\r\n", "STARTTLS"), "the greeting line is not a capability");
        assert_eq!(address_of("Biome <login@biome.id>"), "login@biome.id");
        assert_eq!(address_of("login@biome.id"), "login@biome.id");
    }
}
