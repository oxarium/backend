//! What a name says about its value, for a file that comes without `oxarium.json`. Everything here is a
//! proposal that a person sees and can change; without one the value would be empty, and the app
//! would not run.

use crate::secret::Secret;
use crate::settings::Kind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Guess {
    /// Nobody has to know it, so one is made.
    Secret(Secret),
    Default(&'static str),
    /// The address of the app, with its `https://` or without.
    Address {
        scheme: bool,
    },
}

/// Words that say that a secret comes from somebody else: a mail server, a cloud, a login of Google.
const OF_OTHERS: &str = "ACCESS ANTHROPIC API AWS AZURE BOT CAPTCHA CF CLIENT CLOUDFLARE DISCORD DOCKER EMAIL \
    GCS GEMINI GITHUB GITLAB GOOGLE HCAPTCHA LDAP LICENSE MAIL MAILER MAILGUN OAUTH OAUTH2 OIDC OPENAI PAYPAL \
    POSTMARK PRIVATE PUBLIC R2 RECAPTCHA REGISTRY RESEND S3 SENDGRID SENTRY SLACK SMTP STRIPE TELEGRAM TURNSTILE \
    TWILIO VAPID";
const DATABASES: &str = "DATABASE DB MARIADB MONGO MONGODB MYSQL PG POSTGRES SQL";
/// `SECRET_KEY`, `ENCRYPTION_KEY`: keys that belong to the app alone.
const KEYS: &str = "COOKIE CRYPTO ENCRYPTION HASH JWT MASTER SECRET SESSION SIGNING";
const URLS: &str = "APP_BASE_URL APP_ORIGIN APP_URL BASE_URL BETTER_AUTH_URL EXTERNAL_URL FRONTEND_URL MAIN_URL \
    NEXTAUTH_URL NEXT_PUBLIC_APP_URL NEXT_PUBLIC_BASE_URL NEXT_PUBLIC_SITE_URL NEXT_PUBLIC_URL \
    NEXT_PUBLIC_WEBAPP_URL ORIGIN PUBLIC_APP_URL PUBLIC_BASE_URL PUBLIC_ORIGIN PUBLIC_URL ROOT_URL SERVER_URL \
    SITE_URL WEBAPP_URL WEB_URL";
const HOSTS: &str = "APP_DOMAIN APP_HOSTNAME BASE_DOMAIN DOMAIN DOMAIN_NAME FQDN MAIN_DOMAIN PUBLIC_DOMAIN \
    PUBLIC_HOST SERVER_DOMAIN SITE_DOMAIN VIRTUAL_HOST";

/// Variables with which the image of a database gets the password of a user.
const PASSWORDS: &str = "MARIADB_PASSWORD MARIADB_ROOT_PASSWORD MONGO_INITDB_ROOT_PASSWORD MYSQL_PASSWORD \
    MYSQL_ROOT_PASSWORD POSTGRES_PASSWORD REDIS_PASSWORD";

/// Whether this variable sets the password of a database that begins empty: whatever stands in it,
/// nobody has to know it.
pub(crate) fn sets_a_password(variable: &str) -> bool {
    among(variable, PASSWORDS)
}

/// Whether a word of a name says that it is about a database.
pub(crate) fn is_database(word: &str) -> bool {
    among(word, DATABASES)
}

fn among(word: &str, words: &str) -> bool {
    words.split(' ').any(|w| w == word)
}

pub(crate) fn guess(name: &str) -> Option<Guess> {
    let name = name.to_ascii_uppercase();
    let words: Vec<&str> = name.split('_').filter(|w| !w.is_empty()).collect();
    let (last, before) = words.split_last()?;
    let last = *last;
    let ends = |endings: &[&str]| endings.iter().any(|e| last.ends_with(e));
    if among(&name, URLS) || among(&name, HOSTS) {
        return Some(Guess::Address { scheme: among(&name, URLS) });
    }
    match &*name {
        "TZ" | "TIMEZONE" | "TIME_ZONE" | "GENERIC_TIMEZONE" => return Some(Guess::Default("UTC")),
        "PUID" | "PGID" | "UID" | "GID" => return Some(Guess::Default("1000")),
        "PGUSER" | "PGDATABASE" => return Some(Guess::Default("app")),
        _ => {}
    }
    if words.iter().any(|w| among(w, OF_OTHERS)) {
        return None;
    }
    if ends(&["PASSWORD", "PASSWD", "PASSPHRASE"]) || matches!(last, "PASS" | "PWD") {
        return Some(Guess::Secret(Secret::Password(32)));
    }
    // `openssl rand -hex 32` is what most apps ask for.
    let key = last == "KEY" && before.last().is_some_and(|w| among(w, KEYS));
    if key || ends(&["SECRET"]) || matches!(last, "SALT" | "PEPPER") || name.ends_with("SECRET_KEY_BASE") {
        return Some(Guess::Secret(Secret::Hex(64)));
    }
    if matches!(last, "USER" | "USERNAME") && words.iter().any(|w| matches!(*w, "ADMIN" | "ROOT")) {
        return Some(Guess::Default("admin"));
    }
    let of_database = before.iter().any(|w| among(w, DATABASES));
    if of_database && matches!(last, "USER" | "USERNAME" | "NAME" | "DB" | "DATABASE") {
        return Some(Guess::Default("app"));
    }
    None
}

/// The kind of question that asks for a name.
pub(crate) fn kind(name: &str) -> Kind {
    let name = name.to_ascii_uppercase();
    let last = name.rsplit('_').next().unwrap_or_default();
    match last {
        "EMAIL" => Kind::Email,
        "URL" | "ORIGIN" => Kind::Url,
        "KEY" | "PASS" | "PASSWD" | "PASSWORD" | "PWD" | "SECRET" | "TOKEN" => Kind::Secret,
        _ => Kind::Text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_name_says() {
        let password = Some(Guess::Secret(Secret::Password(32)));
        let key = Some(Guess::Secret(Secret::Hex(64)));
        for (names, wanted) in [
            ("POSTGRES_PASSWORD db_password DB_PASS PGPASSWORD MYSQL_ROOT_PASSWORD PASSWORD", password),
            ("JWT_SECRET SECRET_KEY SECRET_KEY_BASE ENCRYPTION_KEY MEILI_MASTER_KEY NEXTAUTH_SECRET SALT", key),
            ("SMTP_PASSWORD OPENAI_API_KEY S3_SECRET_KEY GOOGLE_CLIENT_SECRET MAIL_PASS STRIPE_WEBHOOK_SECRET", None),
            ("ACCESS_KEY PRIVATE_KEY APP_KEY BOT_TOKEN ADMIN_TOKEN LICENSE_KEY KEY", None),
            ("DB_HOST DATABASE_URL REDIS_URL REDIS_DB NAME USER APP_NAME DB_PORT API_URL WEBHOOK_URL", None),
            ("POSTGRES_USER DB_NAME MYSQL_DATABASE POSTGRES_DB DB_USERNAME PGUSER", Some(Guess::Default("app"))),
            ("ADMIN_USERNAME MINIO_ROOT_USER ADMIN_USER", Some(Guess::Default("admin"))),
            ("TZ GENERIC_TIMEZONE", Some(Guess::Default("UTC"))),
            ("APP_URL PUBLIC_URL NEXTAUTH_URL", Some(Guess::Address { scheme: true })),
            ("DOMAIN main_domain APP_DOMAIN", Some(Guess::Address { scheme: false })),
        ] {
            for name in names.split(' ') {
                assert_eq!(guess(name), wanted, "{name}");
            }
        }
        assert_eq!(kind("ADMIN_EMAIL"), Kind::Email);
        assert_eq!(kind("openai_api_key"), Kind::Secret);
        assert_eq!(kind("S3_REGION"), Kind::Text);
    }
}
