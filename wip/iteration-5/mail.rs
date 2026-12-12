//! The mailer (auth.md "Email"): a [`Mailer`] trait with an SMTP
//! implementation behind configuration and an in-memory one for tests, a
//! bounded in-memory queue (1 000 messages, sign-in codes first), two
//! retries, and the built-in templates in Indonesian and English.
//!
//! No tracking pixels, no link rewriting. Nothing leaves the process unless
//! `MAIL_SMTP_URL` or a workspace's own sender names an SMTP server.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::config::{AuthConfig, MailTransport, SmtpSettings, SmtpTls};
use crate::crypto::Aad;
use crate::enduser::Tenant;
use crate::enduser::pages::{Lang, escape};
use crate::state::AppState;

pub const QUEUE_MAX: usize = 1000;
/// A failed send is retried twice, within a code's lifetime.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(45)];
const WORKERS: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// `Name <address>` or an address.
    pub from: String,
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: Option<String>,
    /// The workspace's own sender; `None`: the instance's.
    pub smtp: Option<SmtpSettings>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MailError {
    /// The server or our own checks refused the message.
    Rejected(String),
    /// Network trouble: worth another try.
    Transport(String),
}

impl std::fmt::Display for MailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(what) => write!(f, "rejected: {what}"),
            Self::Transport(what) => write!(f, "transport: {what}"),
        }
    }
}

pub type SendFuture<'a> = Pin<Box<dyn Future<Output = Result<(), MailError>> + Send + 'a>>;

/// Delivers one message.
pub trait Mailer: Send + Sync {
    fn send<'a>(&'a self, message: &'a Message) -> SendFuture<'a>;
}

/// SMTP: the instance's server, or the one the message names.
pub struct SmtpMailer {
    default: Option<SmtpSettings>,
}

impl Mailer for SmtpMailer {
    fn send<'a>(&'a self, message: &'a Message) -> SendFuture<'a> {
        Box::pin(async move {
            match (&message.smtp, &self.default) {
                // A workspace chose this host: public addresses only.
                (Some(own), _) => super::smtp::send(own, true, message).await,
                (None, Some(default)) => super::smtp::send(default, false, message).await,
                (None, None) => Err(MailError::Rejected("no sender is configured".into())),
            }
        })
    }
}

/// Keeps the last messages in memory (tests, local development).
#[derive(Default)]
pub struct MemoryMailer {
    sent: Mutex<VecDeque<Message>>,
}

impl MemoryMailer {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Message>> {
        self.sent.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn keep(&self, message: Message) {
        let mut sent = self.lock();
        if sent.len() >= QUEUE_MAX {
            sent.pop_front();
        }
        sent.push_back(message);
    }

    /// Takes every message kept so far.
    pub fn take(&self) -> Vec<Message> {
        self.lock().drain(..).collect()
    }
}

impl Mailer for MemoryMailer {
    fn send<'a>(&'a self, message: &'a Message) -> SendFuture<'a> {
        self.keep(message.clone());
        Box::pin(async { Ok(()) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    /// Sign-in codes: somebody is waiting on the page.
    Code,
    Notice,
}

#[derive(Default)]
struct Queue {
    codes: VecDeque<Message>,
    notices: VecDeque<Message>,
}

/// The mail queue and its transport.
pub struct Outbox {
    queue: Mutex<Queue>,
    wake: Notify,
    mailer: Arc<dyn Mailer>,
    memory: Option<Arc<MemoryMailer>>,
    /// The instance has a sender of its own.
    pub has_default: bool,
    default_from: Option<String>,
}

impl Outbox {
    pub fn new(config: &AuthConfig) -> Self {
        let (mailer, memory): (Arc<dyn Mailer>, _) = match &config.mail {
            Some(MailTransport::Memory) => {
                let memory = Arc::new(MemoryMailer::default());
                (memory.clone(), Some(memory))
            }
            Some(MailTransport::Smtp(settings)) => (Arc::new(SmtpMailer { default: Some(settings.clone()) }), None),
            None => (Arc::new(SmtpMailer { default: None }), None),
        };
        Self {
            queue: Mutex::new(Queue::default()),
            wake: Notify::new(),
            mailer,
            memory,
            has_default: config.mail.is_some(),
            default_from: config.mail_from.clone(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The in-memory transport's messages (`MAIL_SMTP_URL=memory://`).
    pub fn memory(&self) -> Option<&MemoryMailer> {
        self.memory.as_deref()
    }

    pub fn is_full(&self) -> bool {
        let queue = self.lock();
        queue.codes.len() + queue.notices.len() >= QUEUE_MAX
    }

    /// Queues a message; `false` when the queue is full (the page then says
    /// the email could not be sent instead of waiting).
    pub fn enqueue(&self, message: Message, priority: Priority) -> bool {
        if let Some(memory) = &self.memory {
            // Kept at once: tests read what a request sent right after it.
            memory.keep(message);
            return true;
        }
        {
            let mut queue = self.lock();
            if queue.codes.len() + queue.notices.len() >= QUEUE_MAX {
                return false;
            }
            match priority {
                Priority::Code => queue.codes.push_back(message),
                Priority::Notice => queue.notices.push_back(message),
            }
        }
        self.wake.notify_one();
        true
    }

    fn next(&self) -> Option<Message> {
        let mut queue = self.lock();
        queue.codes.pop_front().or_else(|| queue.notices.pop_front())
    }
}

async fn deliver(state: &AppState, message: Message) {
    for attempt in 0..=RETRY_DELAYS.len() {
        match tokio::time::timeout(Duration::from_secs(60), state.enduser.mail.mailer.send(&message)).await {
            Ok(Ok(())) => return,
            // The reason names no recipient.
            Ok(Err(MailError::Rejected(reason))) => {
                tracing::warn!(reason = %reason, "email rejected");
                return;
            }
            Ok(Err(MailError::Transport(reason))) => tracing::warn!(reason = %reason, attempt, "email not sent"),
            Err(_) => tracing::warn!(attempt, "email send timed out"),
        }
        match RETRY_DELAYS.get(attempt) {
            Some(delay) => tokio::time::sleep(*delay).await,
            None => tracing::error!("email dropped after its retries"),
        }
    }
}

/// The queue's workers (event-driven: they sleep until something is queued).
pub fn spawn_worker(state: &AppState) -> Vec<JoinHandle<()>> {
    (0..WORKERS)
        .map(|_| {
            let state = state.clone();
            tokio::spawn(async move {
                loop {
                    match state.enduser.mail.next() {
                        Some(message) => deliver(&state, message).await,
                        None => state.enduser.mail.wake.notified().await,
                    }
                }
            })
        })
        .collect()
}

/// Who sends for a workspace: its own sender when it has one, else the
/// instance's. `None`: nobody can send.
pub struct Sender {
    pub from: String,
    pub smtp: Option<SmtpSettings>,
}

pub fn sender(state: &AppState, tenant: &Tenant) -> Option<Sender> {
    let s = &tenant.settings;
    if let (Some(host), Some(port), Some(from)) = (&s.smtp_host, s.smtp_port, &s.sender_from) {
        let password = match (&s.smtp_password_key_id, &s.smtp_password_sealed) {
            (Some(key_id), Some(blob)) => state
                .keyring
                .open(key_id, blob, Aad::AuthSecret { workspace_id: tenant.workspace_id, name: "smtp_password" })
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok()),
            _ => None,
        };
        let port = u16::try_from(port).ok()?;
        return Some(Sender {
            from: from.clone(),
            smtp: Some(SmtpSettings {
                host: host.clone(),
                port,
                tls: if port == 465 { SmtpTls::Implicit } else { SmtpTls::StartTls },
                username: s.smtp_username.clone(),
                password,
            }),
        });
    }
    let from = state.enduser.mail.default_from.clone()?;
    state.enduser.mail.has_default.then_some(Sender { from, smtp: None })
}

// ------------------------------------------------------------------ templates

fn html_page(lang: Lang, heading: &str, body_html: &str) -> String {
    format!(
        "<!doctype html><html lang=\"{}\"><body style=\"font-family:sans-serif;color:#111;max-width:480px\">\
         <h2 style=\"font-size:18px\">{}</h2>{}</body></html>",
        lang.code(),
        escape(heading),
        body_html
    )
}

/// The sign-in code and the magic link in one email.
pub fn code_email(sender: Sender, to: &str, lang: Lang, app: &str, workspace: &str, code: &str, link: &str) -> Message {
    let (subject, intro, or_link, expiry, ignore) = match lang {
        Lang::Id => (
            format!("{code} adalah kode masuk {app} Anda"),
            format!("Masukkan kode ini untuk masuk ke {app} dengan akun {workspace}:"),
            "Atau buka tautan ini di peramban tempat Anda memulai:",
            "Kode dan tautan berlaku 10 menit dan hanya bisa dipakai sekali.",
            "Jika Anda tidak memintanya, abaikan email ini.",
        ),
        Lang::En => (
            format!("{code} is your {app} sign-in code"),
            format!("Enter this code to sign in to {app} with your {workspace} account:"),
            "Or open this link in the browser where you started:",
            "The code and the link are valid for 10 minutes and work once.",
            "If you did not ask for this, ignore this email.",
        ),
    };
    let text = format!("{intro}\n\n    {code}\n\n{or_link}\n{link}\n\n{expiry}\n{ignore}\n");
    let html = html_page(
        lang,
        &subject,
        &format!(
            "<p>{}</p><p style=\"font-size:28px;letter-spacing:4px;font-weight:bold\">{}</p><p>{}<br>\
             <a href=\"{}\">{}</a></p><p style=\"color:#555\">{}<br>{}</p>",
            escape(&intro),
            escape(code),
            escape(or_link),
            escape(link),
            escape(link),
            escape(expiry),
            escape(ignore)
        ),
    );
    Message { from: sender.from, to: to.to_owned(), subject, text, html: Some(html), smtp: sender.smtp }
}

pub fn password_changed_email(sender: Sender, to: &str, lang: Lang, workspace: &str) -> Message {
    let (subject, body) = match lang {
        Lang::Id => (
            format!("Kata sandi akun {workspace} Anda diubah"),
            "Kata sandi Anda baru saja diubah dan sesi lain telah dikeluarkan. Jika bukan Anda yang melakukannya, \
             atur ulang kata sandi Anda dari halaman masuk.",
        ),
        Lang::En => (
            format!("Your {workspace} password was changed"),
            "Your password was just changed and other sessions were signed out. If this was not you, reset your \
             password from the sign-in page.",
        ),
    };
    let html = html_page(lang, &subject, &format!("<p>{}</p>", escape(body)));
    Message { from: sender.from, to: to.to_owned(), subject, text: format!("{body}\n"), html: Some(html), smtp: sender.smtp }
}

/// Sent once a day to an account locked after repeated wrong passwords.
pub fn lockout_email(sender: Sender, to: &str, lang: Lang, workspace: &str) -> Message {
    let (subject, body) = match lang {
        Lang::Id => (
            format!("Apakah ini Anda? Percobaan masuk ke akun {workspace}"),
            "Beberapa percobaan masuk dengan kata sandi yang salah baru saja dilakukan pada akun Anda, jadi masuk \
             dengan kata sandi dihentikan selama 15 menit. Jika itu Anda, coba lagi nanti atau masuk dengan kode \
             email. Jika bukan, Anda tidak perlu melakukan apa pun: kata sandi Anda tidak berubah.",
        ),
        Lang::En => (
            format!("Was this you? Sign-in attempts on your {workspace} account"),
            "Several sign-in attempts with a wrong password were just made on your account, so password sign-in is \
             paused for 15 minutes. If that was you, try again later or sign in with an email code. If not, there \
             is nothing you need to do: your password has not changed.",
        ),
    };
    let html = html_page(lang, &subject, &format!("<p>{}</p>", escape(body)));
    Message { from: sender.from, to: to.to_owned(), subject, text: format!("{body}\n"), html: Some(html), smtp: sender.smtp }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outbox(url: Option<&str>) -> Outbox {
        Outbox::new(&AuthConfig {
            domain: Some("auth.example.test".into()),
            bind_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            role: crate::config::ProcessRole::All,
            mail: url.and_then(crate::config::parse_mail_url),
            mail_from: Some("Oxarium <login@example.test>".into()),
            workspace_rate_per_second: 200,
            hash_concurrency: 2,
            limit_audit_threshold: 20,
        })
    }

    fn message(subject: &str) -> Message {
        Message {
            from: "a@example.test".into(),
            to: "b@example.test".into(),
            subject: subject.into(),
            text: "x".into(),
            html: None,
            smtp: None,
        }
    }

    #[test]
    fn the_queue_is_bounded_and_sends_codes_first() {
        let outbox = outbox(Some("smtp://mail.example.test"));
        assert!(outbox.has_default && outbox.memory().is_none());
        assert!(outbox.enqueue(message("notice"), Priority::Notice));
        assert!(outbox.enqueue(message("code"), Priority::Code));
        for _ in 2..QUEUE_MAX {
            assert!(outbox.enqueue(message("filler"), Priority::Notice));
        }
        assert!(outbox.is_full());
        assert!(!outbox.enqueue(message("one too many"), Priority::Code));
        assert_eq!(outbox.next().map(|m| m.subject).as_deref(), Some("code"));
        assert_eq!(outbox.next().map(|m| m.subject).as_deref(), Some("notice"));
    }

    #[test]
    fn the_memory_transport_keeps_messages_in_process() {
        let outbox = outbox(Some("memory://"));
        assert!(outbox.enqueue(message("hello"), Priority::Code));
        let sent = outbox.memory().map(MemoryMailer::take).unwrap_or_default();
        assert_eq!(sent.len(), 1);
        assert!(!outbox.is_full());
        assert!(!self::outbox(None).has_default);
    }

    #[test]
    fn code_emails_carry_the_code_and_the_link_and_nothing_to_track() {
        let sender = Sender { from: "Biome <login@biome.example>".into(), smtp: None };
        let link = "https://biome.auth.example.test/signin/link?c=1&t=abc";
        let m = code_email(sender, "ana@example.com", Lang::Id, "Re<b>Intrview", "Biome", "123456", link);
        assert!(m.subject.starts_with("123456 adalah kode masuk"));
        assert!(m.text.contains("123456") && m.text.contains(link));
        let html = m.html.unwrap_or_default();
        assert!(html.contains("123456") && html.contains("Re&lt;b&gt;Intrview"));
        assert!(!html.contains("<img") && !html.contains("<script"));
        assert_eq!(html.matches("href=").count(), 1);
    }
}
