//! The control plane's mailer (auth.md "Email"): messages leave the request
//! path through a bounded in-memory queue (1 000 messages, sign-in codes
//! first) and are sent over SMTP by one worker per replica with a few
//! connections at a time. A failed send is retried twice within a code's
//! lifetime; a full queue refuses at once, so a page can say so instead of
//! waiting.
//!
//! `MAIL_CAPTURE=on` (development and tests) records messages in memory
//! instead of sending them: [`Mailer::captured`] reads them back.

pub mod smtp;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use data_encoding::BASE64;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use tokio::sync::{Semaphore, mpsc};
use uuid::Uuid;

use crate::config::SmtpSettings;
use crate::state::AppState;

/// Messages waiting per replica (both lanes together stay below this).
pub const QUEUE: usize = 1_000;
/// Sends in flight per replica.
const CONCURRENCY: usize = 4;
/// Retries after the first attempt, and the wait before each.
const RETRIES: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];
/// Captured messages kept (development and tests).
const CAPTURED: usize = 200;
/// Largest rendered message.
const MESSAGE_MAX: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    /// Sign-in codes and links: someone is waiting for them.
    Code,
    /// Notices.
    Notice,
}

/// One message to one recipient.
#[derive(Clone, Debug)]
pub struct Mail {
    pub smtp: SmtpSettings,
    /// `Name <address>`.
    pub from: String,
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// A recorded message (`MAIL_CAPTURE=on`).
#[derive(Clone, Debug)]
pub struct Captured {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum QueueError {
    /// The queue is full; nothing was queued.
    Full,
}

type Lanes = (mpsc::Receiver<Mail>, mpsc::Receiver<Mail>);

pub struct Mailer {
    codes: mpsc::Sender<Mail>,
    notices: mpsc::Sender<Mail>,
    lanes: Mutex<Option<Lanes>>,
    capture: bool,
    captured: Mutex<VecDeque<Captured>>,
}

impl Mailer {
    pub fn new(capture: bool) -> Self {
        // Codes get most of the room; notices never crowd them out.
        let (codes, codes_rx) = mpsc::channel(QUEUE * 4 / 5);
        let (notices, notices_rx) = mpsc::channel(QUEUE / 5);
        Self {
            codes,
            notices,
            lanes: Mutex::new(Some((codes_rx, notices_rx))),
            capture,
            captured: Mutex::new(VecDeque::new()),
        }
    }

    /// Queues `mail`; never waits.
    pub fn send(&self, mail: Mail, priority: Priority) -> Result<(), QueueError> {
        if self.capture {
            let mut captured = self.captured.lock().unwrap_or_else(PoisonError::into_inner);
            if captured.len() >= CAPTURED {
                captured.pop_front();
            }
            captured.push_back(Captured {
                from: mail.from,
                to: mail.to,
                subject: mail.subject,
                text: mail.text,
                html: mail.html,
            });
            return Ok(());
        }
        let lane = match priority {
            Priority::Code => &self.codes,
            Priority::Notice => &self.notices,
        };
        lane.try_send(mail).map_err(|_| QueueError::Full)
    }

    /// Messages recorded so far, oldest first (`MAIL_CAPTURE=on`).
    pub fn captured(&self) -> Vec<Captured> {
        self.captured.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect()
    }
}

/// Starts the worker of this replica (once; later calls do nothing). Queued
/// messages are lost on shutdown: a code can be asked for again.
pub fn spawn_worker(state: &AppState) -> Option<tokio::task::JoinHandle<()>> {
    let (mut codes, mut notices) = state.mailer.lanes.lock().unwrap_or_else(PoisonError::into_inner).take()?;
    Some(tokio::spawn(async move {
        let permits = Arc::new(Semaphore::new(CONCURRENCY));
        loop {
            let mail = tokio::select! {
                biased;
                Some(mail) = codes.recv() => mail,
                Some(mail) = notices.recv() => mail,
                else => return,
            };
            let Ok(permit) = permits.clone().acquire_owned().await else { return };
            tokio::spawn(async move {
                let _permit = permit;
                deliver(&mail).await;
            });
        }
    }))
}

async fn deliver(mail: &Mail) {
    let message = match render(mail) {
        Some(message) => message,
        None => {
            tracing::warn!("mail not sent: the message is too large");
            return;
        }
    };
    let from = smtp::address_of(&mail.from).to_owned();
    let mut waits = RETRIES.iter();
    loop {
        match smtp::send(&mail.smtp, &from, &mail.to, &message).await {
            Ok(()) => return,
            Err(err) if err.retryable() && waits.len() > 0 => {
                tracing::debug!(error = %err, "mail send failed; retrying");
                if let Some(wait) = waits.next() {
                    tokio::time::sleep(*wait).await;
                }
            }
            Err(err) => {
                // Never the recipient: an address is personal data.
                tracing::warn!(error = %err, host = %mail.smtp.host, "mail not sent");
                return;
            }
        }
    }
}

/// `=?UTF-8?B?…?=` unless the text is plain printable ASCII.
fn header_text(value: &str) -> String {
    let clean: String = value.chars().filter(|c| !c.is_control()).collect();
    if clean.bytes().all(|b| (0x20..0x7f).contains(&b)) && !clean.contains("=?") {
        clean
    } else {
        format!("=?UTF-8?B?{}?=", BASE64.encode(clean.as_bytes()))
    }
}

fn base64_lines(body: &str, out: &mut String) {
    let encoded = BASE64.encode(body.as_bytes());
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push_str("\r\n");
    }
}

/// The message as sent: headers, a text and an HTML part.
pub fn render(mail: &Mail) -> Option<Vec<u8>> {
    let from_address = smtp::address_of(&mail.from);
    let domain = from_address.rsplit_once('@').map_or("oxarium.invalid", |(_, d)| d);
    let display = match mail.from.rsplit_once('<') {
        Some((name, _)) if !name.trim().is_empty() => format!("{} <{from_address}>", header_text(name.trim())),
        _ => from_address.to_owned(),
    };
    let boundary = format!("oxa-{}", Uuid::now_v7().simple());
    let date = OffsetDateTime::now_utc().format(&Rfc2822).unwrap_or_default();
    let mut out = String::with_capacity(mail.text.len() * 2 + mail.html.len() * 2 + 1024);
    for (name, value) in [
        ("From", display),
        ("To", mail.to.clone()),
        ("Subject", header_text(&mail.subject)),
        ("Date", date),
        ("Message-ID", format!("<{}@{domain}>", Uuid::now_v7().simple())),
        ("MIME-Version", "1.0".to_owned()),
        ("Auto-Submitted", "auto-generated".to_owned()),
        ("Content-Type", format!("multipart/alternative; boundary=\"{boundary}\"")),
    ] {
        if value.contains(['\r', '\n']) {
            return None;
        }
        out.push_str(name);
        out.push_str(": ");
        out.push_str(&value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    for (kind, body) in [("text/plain", &mail.text), ("text/html", &mail.html)] {
        out.push_str(&format!(
            "--{boundary}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        ));
        base64_lines(body, &mut out);
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    (out.len() <= MESSAGE_MAX).then(|| out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SmtpTls;

    fn mail() -> Mail {
        Mail {
            smtp: SmtpSettings {
                host: "mail.example.test".into(),
                port: 1025,
                tls: SmtpTls::None,
                username: None,
                password: None,
                public_only: false,
            },
            from: "Biome Masuk <login@biome.test>".into(),
            to: "ana@example.test".into(),
            subject: "Kode masuk: 123456".into(),
            text: "Kode Anda 123456".into(),
            html: "<p>Kode Anda <b>123456</b></p>".into(),
        }
    }

    #[test]
    fn messages_have_both_parts_and_safe_headers() {
        let Some(message) = render(&mail()) else { panic!("render") };
        let text = String::from_utf8(message).unwrap_or_default();
        assert!(text.contains("From: Biome Masuk <login@biome.test>\r\n"), "{text}");
        assert!(text.contains("Subject: Kode masuk: 123456\r\n"));
        assert!(text.contains("Content-Type: text/plain; charset=utf-8"));
        assert!(text.contains("Content-Type: text/html; charset=utf-8"));
        assert!(text.contains(&BASE64.encode(b"Kode Anda 123456")));
        let mut evil = mail();
        evil.subject = "x\r\nBcc: victim@example.test".into();
        let Some(message) = render(&evil) else { panic!("render") };
        let text = String::from_utf8(message).unwrap_or_default();
        assert!(!text.contains("\r\nBcc:"), "control characters never reach a header");
        let mut evil = mail();
        evil.to = "a@b\r\nBcc: c@d".into();
        assert!(render(&evil).is_none());
        assert_eq!(
            header_text("Masuk ke Biomé"),
            format!("=?UTF-8?B?{}?=", BASE64.encode("Masuk ke Biomé".as_bytes()))
        );
    }

    #[tokio::test]
    async fn capture_records_and_the_queue_is_bounded() {
        let mailer = Mailer::new(true);
        assert_eq!(mailer.send(mail(), Priority::Code), Ok(()));
        assert_eq!(mailer.captured().len(), 1);
        let mailer = Mailer::new(false);
        let mut queued = 0;
        while mailer.send(mail(), Priority::Notice).is_ok() {
            queued += 1;
        }
        assert_eq!(queued, QUEUE / 5, "notices have their own share");
        assert_eq!(mailer.send(mail(), Priority::Code), Ok(()), "codes are not crowded out");
    }
}
