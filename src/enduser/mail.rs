//! The sign-in emails (auth.md "Email"): built-in templates in English and
//! Bahasa Indonesia, plain text and simple HTML, sent from the workspace's
//! own sender when it has one, else from the instance's.

use crate::config::{SmtpSettings, SmtpTls};
use crate::crypto::Aad;
use crate::enduser::Tenant;
use crate::enduser::pages::{Lang, esc};
use crate::mailer::Mail;
use crate::state::AppState;

/// Which sender a workspace's mail leaves through.
pub struct Sender {
    pub smtp: SmtpSettings,
    pub from: String,
    /// The instance's sender: the daily and per-minute caps apply.
    pub instance: bool,
}

pub fn sender(state: &AppState, tenant: &Tenant) -> Option<Sender> {
    sender_for(state, tenant.workspace_id, Some(&tenant.settings))
}

/// The same, from the workspace's settings (`None`: it has none, so the
/// instance's sender), for mail sent outside a sign-in request.
pub fn sender_for(
    state: &AppState,
    workspace_id: uuid::Uuid,
    settings: Option<&crate::repo::enduser::WorkspaceAuthRow>,
) -> Option<Sender> {
    if let Some(s) = settings
        && let (Some(host), Some(from)) = (&s.smtp_host, &s.sender_from)
    {
        let password = match (&s.smtp_password_key_id, &s.smtp_password_sealed) {
            (Some(key_id), Some(sealed)) => {
                let aad = Aad::AuthSecret { workspace_id, name: "smtp_password" };
                match state.keyring.open(key_id, sealed, aad) {
                    Ok(bytes) => String::from_utf8(bytes).ok(),
                    Err(err) => {
                        tracing::warn!(error = %err, "workspace SMTP password does not open");
                        return None;
                    }
                }
            }
            _ => None,
        };
        let port = s.smtp_port.and_then(|p| u16::try_from(p).ok()).unwrap_or(587);
        let smtp = SmtpSettings {
            host: host.clone(),
            port,
            tls: if port == 465 { SmtpTls::Implicit } else { SmtpTls::StartTls },
            username: s.smtp_username.clone(),
            password,
            public_only: true,
        };
        return Some(Sender { smtp, from: from.clone(), instance: false });
    }
    let smtp = state.config.auth.mail.clone()?;
    let from = state.config.auth.mail_from.clone()?;
    Some(Sender { smtp, from, instance: true })
}

/// What the code is for, as the email says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    SignIn,
    SignUp,
    Reset,
    /// One half of an address change (`updateUser({ email })`).
    EmailChange,
    /// An invite of the project's key (`inviteUserByEmail`): its link lives
    /// seven days.
    Invite,
}

/// A paragraph a code mail opens with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// A sign-up for an address that has an account: the mail holds a
    /// sign-in instead, and the new password was not used (auth.md
    /// "Sign-up").
    PasswordNotUsed,
}

/// What a code email says.
pub struct CodeMail<'a> {
    pub to: &'a str,
    pub lang: Lang,
    pub purpose: Purpose,
    pub app: &'a str,
    pub workspace: &'a str,
    pub code: &'a str,
    pub link: &'a str,
    pub note: Option<Note>,
}

/// The email with a sign-in code and its magic link.
pub fn code_mail(sender: &Sender, m: &CodeMail<'_>) -> Mail {
    let CodeMail { to, lang, purpose, app, workspace, code, link, note } = *m;
    let note = note.map(|Note::PasswordNotUsed| match lang {
        Lang::En => format!(
            "Someone asked to sign up for {app} with this address, which already has an account there, so the new \
             password was not used. To sign in, use the code or the link below."
        ),
        Lang::Id => format!(
            "Ada yang meminta mendaftar ke {app} dengan alamat ini, padahal alamat ini sudah punya akun di sana, jadi \
             kata sandi baru tidak dipakai. Untuk masuk, gunakan kode atau tautan di bawah."
        ),
    });
    let (subject, intro, ignore) = match (lang, purpose) {
        (Lang::En, Purpose::SignIn) => (
            format!("Your sign-in code for {app}: {code}"),
            "Use this code to sign in to",
            "If you did not ask to sign in, you can ignore this email.",
        ),
        (Lang::En, Purpose::SignUp) => (
            format!("Confirm your email for {app}: {code}"),
            "Use this code to create your account for",
            "If you did not ask for an account, you can ignore this email.",
        ),
        (Lang::En, Purpose::Reset) => (
            format!("Reset your password for {app}: {code}"),
            "Use this code to choose a new password for",
            "If you did not ask for this, you can ignore this email; your password stays the same.",
        ),
        (Lang::Id, Purpose::SignIn) => (
            format!("Kode masuk {app} Anda: {code}"),
            "Gunakan kode ini untuk masuk ke",
            "Jika Anda tidak meminta untuk masuk, abaikan email ini.",
        ),
        (Lang::Id, Purpose::SignUp) => (
            format!("Konfirmasi email Anda untuk {app}: {code}"),
            "Gunakan kode ini untuk membuat akun Anda di",
            "Jika Anda tidak meminta akun, abaikan email ini.",
        ),
        (Lang::En, Purpose::EmailChange) => (
            format!("Confirm the change of your email for {app}: {code}"),
            "Use this code to confirm the change of your email address for",
            "If you did not ask for this, you can ignore this email; nothing changes until it is confirmed.",
        ),
        (Lang::Id, Purpose::EmailChange) => (
            format!("Konfirmasi perubahan email Anda untuk {app}: {code}"),
            "Gunakan kode ini untuk mengonfirmasi perubahan alamat email Anda di",
            "Jika Anda tidak memintanya, abaikan email ini; tidak ada yang berubah sebelum kedua alamat dikonfirmasi.",
        ),
        (Lang::Id, Purpose::Reset) => (
            format!("Atur ulang kata sandi {app}: {code}"),
            "Gunakan kode ini untuk memilih kata sandi baru di",
            "Jika Anda tidak memintanya, abaikan email ini; kata sandi Anda tidak berubah.",
        ),
        (Lang::En, Purpose::Invite) => (
            format!("You are invited to {app}"),
            "You were invited to an account. Use this code to sign in to",
            "If you do not want an account there, you can ignore this email.",
        ),
        (Lang::Id, Purpose::Invite) => (
            format!("Anda diundang ke {app}"),
            "Anda diundang ke sebuah akun. Gunakan kode ini untuk masuk ke",
            "Jika Anda tidak menginginkan akun di sana, abaikan email ini.",
        ),
    };
    let (or_link, valid) = match (lang, purpose) {
        (Lang::En, Purpose::Invite) => ("Or open this link:", "The code is valid for 10 minutes, the link for 7 days."),
        (Lang::Id, Purpose::Invite) => ("Atau buka tautan ini:", "Kode berlaku selama 10 menit, tautan selama 7 hari."),
        (Lang::En, _) => ("Or open this link in the same browser:", "The code and the link are valid for 10 minutes."),
        (Lang::Id, _) => ("Atau buka tautan ini di browser yang sama:", "Kode dan tautan berlaku selama 10 menit."),
    };
    let lead = note.as_deref().map(|n| format!("{n}\n\n")).unwrap_or_default();
    let text = format!("{lead}{intro} {app} ({workspace}):\n\n    {code}\n\n{or_link}\n{link}\n\n{valid}\n{ignore}\n");
    let lead_html = note.as_deref().map(|n| format!("<p>{}</p>", esc(n))).unwrap_or_default();
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;color:#16181d\">{}\
         <p>{} <strong>{}</strong> ({}):</p>\
         <p style=\"font-size:28px;letter-spacing:6px;font-weight:700\">{}</p>\
         <p>{}<br><a href=\"{}\">{}</a></p><p style=\"color:#555\">{}<br>{}</p></body></html>",
        lead_html,
        esc(intro),
        esc(app),
        esc(workspace),
        esc(code),
        esc(or_link),
        esc(link),
        esc(link),
        esc(valid),
        esc(ignore)
    );
    Mail { smtp: sender.smtp.clone(), from: sender.from.clone(), to: to.to_owned(), subject, text, html }
}

/// A plain message: a subject and paragraphs, with an optional code after the
/// first. Used for codes that are not a sign-in (no magic link).
pub fn plain_mail(sender: &Sender, to: &str, subject: String, paragraphs: &[&str], code: Option<&str>) -> Mail {
    let mut blocks: Vec<Block<'_>> = paragraphs.iter().map(|text| Block::Text(text)).collect();
    if let Some(code) = code {
        blocks.insert(blocks.len().min(1), Block::Code(code));
    }
    blocks_mail(sender, to, subject, &blocks)
}

/// A part of a plain message.
#[derive(Clone, Copy, Debug)]
pub enum Block<'a> {
    Text(&'a str),
    /// Shown large.
    Code(&'a str),
    /// Opens a page. The address stands beside it as text: some programs show
    /// no button, and who is careful looks where it goes.
    Button {
        text: &'a str,
        link: &'a str,
    },
}

/// A message of `blocks`, text and simple HTML, every value escaped.
pub fn blocks_mail(sender: &Sender, to: &str, subject: String, blocks: &[Block<'_>]) -> Mail {
    let mut text = String::new();
    let mut html = String::from("<!doctype html><html><body style=\"font-family:system-ui,sans-serif;color:#16181d\">");
    for block in blocks {
        match block {
            Block::Text(paragraph) => {
                text.push_str(&format!("{paragraph}\n\n"));
                html.push_str(&format!("<p>{}</p>", esc(paragraph)));
            }
            Block::Code(code) => {
                text.push_str(&format!("    {code}\n\n"));
                html.push_str(&format!(
                    "<p style=\"font-size:28px;letter-spacing:6px;font-weight:700\">{}</p>",
                    esc(code)
                ));
            }
            Block::Button { text: label, link } => {
                text.push_str(&format!("{label}:\n{link}\n\n"));
                html.push_str(&format!(
                    "<p><a href=\"{link}\" style=\"display:inline-block;padding:12px 18px;border-radius:8px;\
                     background:#16181d;color:#ffffff;font-weight:600;text-decoration:none\">{}</a></p>\
                     <p style=\"color:#555;font-size:13px;word-break:break-all\">{link}</p>",
                    esc(label),
                    link = esc(link),
                ));
            }
        }
    }
    html.push_str("</body></html>");
    Mail { smtp: sender.smtp.clone(), from: sender.from.clone(), to: to.to_owned(), subject, text, html }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_mails_carry_code_and_link_escaped() {
        let sender = Sender {
            smtp: SmtpSettings {
                host: "h".into(),
                port: 25,
                tls: SmtpTls::None,
                username: None,
                password: None,
                public_only: false,
            },
            from: "Kopi <login@kopi.test>".into(),
            instance: true,
        };
        let mail = code_mail(
            &sender,
            &CodeMail {
                to: "ana@example.test",
                lang: Lang::Id,
                purpose: Purpose::SignIn,
                app: "<App>",
                workspace: "Kopi",
                code: "123456",
                link: "https://kopi.auth.test/signin/link?token=a&b",
                note: None,
            },
        );
        assert!(mail.subject.contains("123456"));
        assert!(mail.text.contains("https://kopi.auth.test/signin/link?token=a&b"));
        assert!(mail.html.contains("&lt;App&gt;") && !mail.html.contains("<App>"));
        assert!(mail.html.contains("token=a&amp;b"));
        let button = Block::Button { text: "<Open>", link: "https://kopi.auth.test/x?t=a&b" };
        let mail = blocks_mail(&sender, "ana@example.test", "s".into(), &[Block::Text("a < b"), button]);
        assert_eq!(mail.text, "a < b\n\n<Open>:\nhttps://kopi.auth.test/x?t=a&b\n\n");
        assert!(mail.html.contains("<p>a &lt; b</p>") && mail.html.contains(">&lt;Open&gt;</a>"), "{}", mail.html);
        assert_eq!(mail.html.matches("https://kopi.auth.test/x?t=a&amp;b").count(), 2, "a button and its address");
    }

    #[test]
    fn a_code_stands_after_the_first_paragraph() {
        let sender = Sender {
            smtp: SmtpSettings {
                host: "h".into(),
                port: 25,
                tls: SmtpTls::None,
                username: None,
                password: None,
                public_only: false,
            },
            from: "Kopi <login@kopi.test>".into(),
            instance: true,
        };
        let mail = |paragraphs| plain_mail(&sender, "ana@example.test", "s".into(), paragraphs, Some("123456")).text;
        assert_eq!(mail(&["Your code:", "Ten minutes."]), "Your code:\n\n    123456\n\nTen minutes.\n\n");
        assert_eq!(mail(&["Your code:"]), "Your code:\n\n    123456\n\n");
    }
}
