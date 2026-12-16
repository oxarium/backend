//! A minimal SMTP client (RFC 5321) for the mailer: one message per
//! connection, STARTTLS or implicit TLS (auth.md "Email", `[D 7]`),
//! `AUTH PLAIN` only over TLS, bounded reads and timeouts on every step.
//! No dependency beyond the rustls stack the binary already has.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use data_encoding::BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::config::{SmtpSettings, SmtpTls};

/// Connect, and each command's answer.
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
/// A reply line longer than this is a broken server.
const LINE_MAX: usize = 1_000;
/// All lines of one reply.
const REPLY_MAX: usize = 16 * 1024;

#[derive(Debug)]
pub enum SmtpError {
    /// Connecting, TLS or the stream failed; worth a retry.
    Io(String),
    /// The server answered with a temporary failure (4xx); worth a retry.
    Transient(String),
    /// The server refused for good (5xx), or a rule of ours did.
    Permanent(String),
}

impl SmtpError {
    pub fn retryable(&self) -> bool {
        !matches!(self, Self::Permanent(_))
    }
}

impl std::fmt::Display for SmtpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "smtp: {e}"),
            Self::Transient(e) => write!(f, "smtp temporary failure: {e}"),
            Self::Permanent(e) => write!(f, "smtp refused: {e}"),
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

fn tls() -> Result<TlsConnector, SmtpError> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(TlsConnector::from(config.clone()));
    }
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = ClientConfig::builder_with_provider(crate::fleet::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| SmtpError::Io(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(CONFIG.get_or_init(|| Arc::new(config)).clone()))
}

struct Session {
    io: Box<dyn Io>,
    buf: Vec<u8>,
}

/// A reply: the code and the text of its last line.
struct Reply {
    code: u16,
    text: String,
}

impl Session {
    async fn step<T>(fut: impl Future<Output = std::io::Result<T>>) -> Result<T, SmtpError> {
        match tokio::time::timeout(STEP_TIMEOUT, fut).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(SmtpError::Io(err.to_string())),
            Err(_) => Err(SmtpError::Io("timed out".into())),
        }
    }

    async fn line(&mut self) -> Result<String, SmtpError> {
        loop {
            if let Some(end) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..end + 2).take(end).collect();
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buf.len() > LINE_MAX {
                return Err(SmtpError::Io("reply line too long".into()));
            }
            let mut chunk = [0u8; 512];
            let n = Self::step(self.io.read(&mut chunk)).await?;
            if n == 0 {
                return Err(SmtpError::Io("connection closed".into()));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn reply(&mut self) -> Result<Reply, SmtpError> {
        let mut total = 0;
        loop {
            let line = self.line().await?;
            total += line.len();
            if total > REPLY_MAX || line.len() < 3 {
                return Err(SmtpError::Io("malformed reply".into()));
            }
            let code: u16 = line[..3].parse().map_err(|_| SmtpError::Io("malformed reply".into()))?;
            match line.as_bytes().get(3) {
                Some(b'-') => continue,
                None | Some(b' ') => return Ok(Reply { code, text: line.get(4..).unwrap_or("").to_owned() }),
                Some(_) => return Err(SmtpError::Io("malformed reply".into())),
            }
        }
    }

    /// Fails unless the reply's code is `want`.
    async fn expect(&mut self, want: u16, what: &str) -> Result<Reply, SmtpError> {
        let reply = self.reply().await?;
        if reply.code == want {
            return Ok(reply);
        }
        let detail = format!("{what}: {} {}", reply.code, reply.text.chars().take(200).collect::<String>());
        Err(if (400..500).contains(&reply.code) { SmtpError::Transient(detail) } else { SmtpError::Permanent(detail) })
    }

    async fn send(&mut self, data: &[u8]) -> Result<(), SmtpError> {
        Self::step(self.io.write_all(data)).await?;
        Self::step(self.io.flush()).await
    }

    async fn command(&mut self, line: &str, want: u16, what: &str) -> Result<Reply, SmtpError> {
        self.send(format!("{line}\r\n").as_bytes()).await?;
        self.expect(want, what).await
    }

    /// `EHLO`; answers whether the server offers `STARTTLS`.
    async fn ehlo(&mut self) -> Result<bool, SmtpError> {
        self.send(b"EHLO oxarium\r\n").await?;
        let mut starttls = false;
        let mut total = 0;
        loop {
            let line = self.line().await?;
            total += line.len();
            if total > REPLY_MAX || line.len() < 3 {
                return Err(SmtpError::Io("malformed EHLO reply".into()));
            }
            if !line.starts_with("250") {
                return Err(SmtpError::Permanent(format!("EHLO: {}", line.chars().take(200).collect::<String>())));
            }
            starttls |= line.get(4..).is_some_and(|k| k.eq_ignore_ascii_case("STARTTLS"));
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok(starttls);
            }
        }
    }
}

async fn wrap(io: Box<dyn Io>, host: &str) -> Result<Box<dyn Io>, SmtpError> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| SmtpError::Permanent("invalid host name".into()))?;
    let stream = Session::step(tls()?.connect(name, io)).await?;
    Ok(Box::new(stream))
}

/// Address part of `Name <address>` or a bare address.
pub fn address_of(mailbox: &str) -> &str {
    match mailbox.rsplit_once('<') {
        Some((_, rest)) => rest.trim_end_matches('>'),
        None => mailbox.trim(),
    }
}

fn safe_address(address: &str) -> bool {
    !address.is_empty()
        && address.len() <= 254
        && address.contains('@')
        && !address.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'<' || b == b'>')
}

/// Escapes leading dots and normalises line ends (RFC 5321 4.5.2).
fn dot_stuff(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 64);
    let mut at_line_start = true;
    for &b in message {
        if b == b'\n' {
            if out.last() != Some(&b'\r') {
                out.push(b'\r');
            }
            out.push(b'\n');
            at_line_start = true;
            continue;
        }
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = false;
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Delivers `message` (headers and body, CRLF lines) to `to` through the
/// server of `settings`.
pub async fn send(settings: &SmtpSettings, from: &str, to: &str, message: &[u8]) -> Result<(), SmtpError> {
    if !safe_address(from) || !safe_address(to) {
        return Err(SmtpError::Permanent("invalid address".into()));
    }
    let tcp = if settings.public_only {
        // Connect to the address that was checked, so a second lookup
        // cannot swap in a private one.
        let addr = match crate::outbound::resolve_public(&settings.host, settings.port).await {
            Ok(addr) => addr,
            Err(crate::outbound::FetchError::Blocked) => {
                return Err(SmtpError::Permanent("the SMTP host resolves to a non-public address".into()));
            }
            Err(err) => return Err(SmtpError::Io(err.to_string())),
        };
        Session::step(TcpStream::connect(addr)).await?
    } else {
        Session::step(TcpStream::connect((settings.host.as_str(), settings.port))).await?
    };
    tcp.set_nodelay(true).ok();
    let io: Box<dyn Io> = Box::new(tcp);
    let io = if settings.tls == SmtpTls::Implicit { wrap(io, &settings.host).await? } else { io };
    let mut session = Session { io, buf: Vec::new() };
    session.expect(220, "greeting").await?;
    let offers_starttls = session.ehlo().await?;
    let mut secure = settings.tls == SmtpTls::Implicit;
    if settings.tls == SmtpTls::StartTls {
        if !offers_starttls {
            return Err(SmtpError::Permanent("server does not offer STARTTLS".into()));
        }
        session.command("STARTTLS", 220, "STARTTLS").await?;
        if !session.buf.is_empty() {
            // Bytes after the 220 would be injected into the TLS session.
            return Err(SmtpError::Permanent("data after STARTTLS".into()));
        }
        let Session { io, .. } = session;
        session = Session { io: wrap(io, &settings.host).await?, buf: Vec::new() };
        session.ehlo().await?;
        secure = true;
    }
    if let (Some(user), Some(password)) = (&settings.username, &settings.password) {
        if !secure {
            return Err(SmtpError::Permanent("credentials are only sent over TLS".into()));
        }
        let token = BASE64.encode(format!("\0{user}\0{password}").as_bytes());
        session.command(&format!("AUTH PLAIN {token}"), 235, "AUTH").await?;
    }
    session.command(&format!("MAIL FROM:<{from}>"), 250, "MAIL FROM").await?;
    session.command(&format!("RCPT TO:<{to}>"), 250, "RCPT TO").await?;
    session.command("DATA", 354, "DATA").await?;
    session.send(&dot_stuff(message)).await?;
    session.expect(250, "message").await?;
    // The message is accepted; a failed QUIT changes nothing.
    let _ = session.command("QUIT", 221, "QUIT").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dots_are_stuffed_and_lines_end_in_crlf() {
        assert_eq!(dot_stuff(b"a\n.b\r\n..c"), b"a\r\n..b\r\n...c\r\n.\r\n");
        assert_eq!(dot_stuff(b".\r\n"), b"..\r\n.\r\n");
    }

    /// A plain SMTP server that records one message (no TLS: `tls=none`).
    async fn fake_server(listener: tokio::net::TcpListener, greeting: &'static str) -> String {
        let Ok((mut stream, _)) = listener.accept().await else { return String::new() };
        let mut buf = Vec::new();
        let mut data = String::new();
        let mut in_data = false;
        stream.write_all(greeting.as_bytes()).await.ok();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stream.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            while let Some(end) = buf.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = buf.drain(..end + 2).take(end).collect();
                let line = String::from_utf8_lossy(&line).into_owned();
                if in_data {
                    if line == "." {
                        in_data = false;
                        stream.write_all(b"250 queued\r\n").await.ok();
                    } else {
                        data.push_str(&line);
                        data.push('\n');
                    }
                    continue;
                }
                let reply: &[u8] = match line.split(' ').next().unwrap_or("") {
                    "EHLO" => b"250-fake\r\n250 8BITMIME\r\n",
                    "MAIL" | "RCPT" => b"250 ok\r\n",
                    "DATA" => {
                        in_data = true;
                        b"354 go\r\n"
                    }
                    "QUIT" => {
                        stream.write_all(b"221 bye\r\n").await.ok();
                        return data;
                    }
                    _ => b"502 no\r\n",
                };
                stream.write_all(reply).await.ok();
            }
        }
        data
    }

    fn local(port: u16, tls: SmtpTls) -> SmtpSettings {
        SmtpSettings { host: "127.0.0.1".into(), port, tls, username: None, password: None, public_only: false }
    }

    #[tokio::test]
    async fn a_workspace_server_on_a_private_address_is_refused() {
        // A server is listening, but a workspace's host must be public:
        // `localhost` resolves to loopback, so nothing is connected.
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else { panic!("bind") };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let settings = SmtpSettings { host: "localhost".into(), public_only: true, ..local(port, SmtpTls::None) };
        let sent = send(&settings, "a@example.test", "b@example.test", b"Subject: x\r\n\r\nx\r\n").await;
        assert!(matches!(&sent, Err(SmtpError::Permanent(m)) if m.contains("non-public")), "{sent:?}");
        let accepted = tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "no connection was made");
    }

    #[tokio::test]
    async fn sends_a_message_to_a_plain_server() {
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else { panic!("bind") };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let server = tokio::spawn(fake_server(listener, "220 fake ESMTP\r\n"));
        let message = b"Subject: hi\r\n\r\nline\r\n.dot\r\n";
        let sent = send(&local(port, SmtpTls::None), "a@example.test", "b@example.test", message).await;
        assert!(sent.is_ok(), "{sent:?}");
        let data = server.await.unwrap_or_default();
        assert!(data.contains("Subject: hi"), "{data}");
        assert!(data.contains("..dot"), "dot-stuffed on the wire: {data}");
    }

    #[tokio::test]
    async fn refuses_what_it_must_not_do() {
        // STARTTLS required but not offered.
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else { panic!("bind") };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        tokio::spawn(fake_server(listener, "220 fake ESMTP\r\n"));
        let r = send(&local(port, SmtpTls::StartTls), "a@example.test", "b@example.test", b"x").await;
        assert!(matches!(r, Err(SmtpError::Permanent(_))), "{r:?}");
        // Credentials never go out without TLS.
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else { panic!("bind") };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        tokio::spawn(fake_server(listener, "220 fake ESMTP\r\n"));
        let mut settings = local(port, SmtpTls::None);
        settings.username = Some("u".into());
        settings.password = Some("p".into());
        let r = send(&settings, "a@example.test", "b@example.test", b"x").await;
        assert!(matches!(r, Err(SmtpError::Permanent(_))), "{r:?}");
        // A temporary refusal is retryable.
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else { panic!("bind") };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        tokio::spawn(fake_server(listener, "421 busy\r\n"));
        let r = send(&local(port, SmtpTls::None), "a@example.test", "b@example.test", b"x").await;
        assert!(r.as_ref().err().is_some_and(SmtpError::retryable), "{r:?}");
    }

    #[test]
    fn addresses() {
        assert_eq!(address_of("Kopi <login@kopi.example>"), "login@kopi.example");
        assert_eq!(address_of("login@kopi.example"), "login@kopi.example");
        assert!(safe_address("ana@example.test"));
        for bad in ["", "ana", "ana@x>\r\nRCPT TO:<b@c", "a b@c", "a<b@c"] {
            assert!(!safe_address(bad), "{bad:?}");
        }
    }
}
