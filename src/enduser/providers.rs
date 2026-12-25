//! Sign-in providers as records (auth.md "Sign-in providers", docs/auth-parity.md
//! section 5): one engine for OpenID Connect and one for plain OAuth 2, both
//! driven by a [`Record`]. Presets ship with the binary; a custom provider is
//! the same record from the workspace's settings, checked by [`Custom::record`].

use std::borrow::Cow;

/// How the provider says who signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Discovery under the issuer, an ID token.
    Oidc,
    /// Endpoints given, the user from `userinfo_endpoint`.
    OAuth2,
}

/// How the client proves itself at the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    /// `client_secret_basic`.
    Basic,
    /// `client_secret_post`.
    Post,
    /// Apple's: an ES256 client-secret JWT signed per request with the
    /// workspace's key (team id, key id, private key; 5 min), sent as a post.
    AppleJwt,
}

/// What the provider's word about an address is worth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EmailTrust {
    /// Never proof of the address.
    Never,
    /// Proof when the provider's own flag says verified.
    Verified,
    /// The provider owns the address (Google for `gmail.com` and its `hd`
    /// domain, Apple): its word joins an account to a person.
    Authoritative,
}

/// A preset's behaviour that a record cannot express.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quirk {
    /// Apple: `response_mode=form_post`; the name only at the first sign-in.
    AppleFormPost,
    /// Microsoft: the tenant goes into the issuer; the address counts only
    /// with `xms_edov`.
    MicrosoftTenant,
    /// GitHub: the addresses come from a list call; only the primary,
    /// verified one counts.
    GitHubEmails,
    /// Google: authoritative only for `gmail.com` and the `hd` domain.
    GoogleDomain,
}

/// Where the fields of a person are, as JSON pointers into the ID token's
/// claims or the user answer. `None`: the provider does not give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims<'a> {
    pub sub: Cow<'a, str>,
    pub email: Option<Cow<'a, str>>,
    pub email_verified: Option<Cow<'a, str>>,
    /// Tried in order: the first that is a non-empty string (GitHub's
    /// `name` and Discord's `global_name` may be null).
    pub name: Vec<Cow<'a, str>>,
    pub picture: Option<Cow<'a, str>>,
}

/// A provider: a preset, or a custom record of the workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub key: Cow<'a, str>,
    pub name: Cow<'a, str>,
    pub kind: Kind,
    /// Exact issuer for `oidc` (Microsoft's holds `{tenant}`).
    pub issuer: Option<Cow<'a, str>>,
    /// For `oauth2`: the three endpoints, https.
    pub authorization_endpoint: Option<Cow<'a, str>>,
    pub token_endpoint: Option<Cow<'a, str>>,
    pub userinfo_endpoint: Option<Cow<'a, str>>,
    pub scopes: Vec<Cow<'a, str>>,
    pub client_auth: ClientAuth,
    pub claims: Claims<'a>,
    pub trust: EmailTrust,
    pub quirk: Option<Quirk>,
}

/// The presets' keys, in the order the pages show them.
pub const PRESETS: [&str; 8] = ["google", "apple", "github", "microsoft", "facebook", "discord", "x", "linkedin"];

/// GoTrue's names of the presets (auth.md "Names"): an app knows those.
/// The first of each is the one shown in `app_metadata` and `identities`.
const GOTRUE_NAMES: [(&str, &[&str]); 8] = [
    ("google", &["google"]),
    ("apple", &["apple"]),
    ("github", &["github"]),
    ("microsoft", &["azure"]),
    ("facebook", &["facebook"]),
    ("discord", &["discord"]),
    ("x", &["x", "twitter"]),
    ("linkedin", &["linkedin_oidc", "linkedin"]),
];

/// The name GoTrue gives the provider `key` (`custom-acme` is
/// `custom:acme`).
pub fn gotrue_name(key: &str) -> Cow<'_, str> {
    if let Some(slug) = key.strip_prefix("custom-") {
        return Cow::Owned(format!("custom:{slug}"));
    }
    GOTRUE_NAMES.iter().find(|(k, _)| *k == key).map_or(Cow::Borrowed(key), |(_, names)| Cow::Borrowed(names[0]))
}

/// Every name GoTrue has for a preset.
pub fn gotrue_presets() -> impl Iterator<Item = &'static str> {
    GOTRUE_NAMES.iter().flat_map(|(_, names)| names.iter().copied())
}

/// Our key of a name an app sends; `None` for a name we do not know.
pub fn from_gotrue(name: &str) -> Option<String> {
    if let Some(slug) = name.strip_prefix("custom:") {
        let key = format!("custom-{slug}");
        return is_key(&key).then_some(key);
    }
    GOTRUE_NAMES.iter().find(|(_, names)| names.contains(&name)).map(|(key, _)| (*key).to_owned())
}

fn b(s: &'static str) -> Cow<'static, str> {
    Cow::Borrowed(s)
}

fn claims(
    sub: &'static str,
    email: Option<&'static str>,
    verified: Option<&'static str>,
    name: &[&'static str],
    picture: Option<&'static str>,
) -> Claims<'static> {
    Claims {
        sub: b(sub),
        email: email.map(b),
        email_verified: verified.map(b),
        name: name.iter().copied().map(b).collect(),
        picture: picture.map(b),
    }
}

/// A provider's key: a preset's, or `custom-<slug>` (`[a-z0-9-]{1,30}`).
pub fn is_key(key: &str) -> bool {
    PRESETS.contains(&key)
        || key.strip_prefix("custom-").is_some_and(|slug| {
            !slug.is_empty()
                && slug.len() <= 30
                && slug.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

/// The preset of `key`, or `None`.
pub fn preset(key: &str) -> Option<Record<'static>> {
    let oidc = |key: &'static str, name: &'static str, issuer: &'static str, scopes: &[&'static str]| Record {
        key: b(key),
        name: b(name),
        kind: Kind::Oidc,
        issuer: Some(b(issuer)),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        scopes: scopes.iter().copied().map(b).collect(),
        client_auth: ClientAuth::Post,
        claims: claims("/sub", Some("/email"), Some("/email_verified"), &["/name"], Some("/picture")),
        trust: EmailTrust::Verified,
        quirk: None,
    };
    let oauth2 =
        |key: &'static str, name: &'static str, endpoints: [&'static str; 3], scopes: &[&'static str]| Record {
            key: b(key),
            name: b(name),
            kind: Kind::OAuth2,
            issuer: None,
            authorization_endpoint: Some(b(endpoints[0])),
            token_endpoint: Some(b(endpoints[1])),
            userinfo_endpoint: Some(b(endpoints[2])),
            scopes: scopes.iter().copied().map(b).collect(),
            client_auth: ClientAuth::Post,
            claims: claims("/id", Some("/email"), None, &["/name"], None),
            trust: EmailTrust::Verified,
            quirk: None,
        };
    Some(match key {
        "google" => Record {
            trust: EmailTrust::Authoritative,
            quirk: Some(Quirk::GoogleDomain),
            ..oidc("google", "Google", "https://accounts.google.com", &["openid", "email", "profile"])
        },
        "apple" => Record {
            client_auth: ClientAuth::AppleJwt,
            claims: claims("/sub", Some("/email"), Some("/email_verified"), &[], None),
            trust: EmailTrust::Authoritative,
            quirk: Some(Quirk::AppleFormPost),
            ..oidc("apple", "Apple", "https://appleid.apple.com", &["openid", "name", "email"])
        },
        "microsoft" => Record {
            claims: claims("/sub", Some("/email"), None, &["/name"], None),
            quirk: Some(Quirk::MicrosoftTenant),
            ..oidc(
                "microsoft",
                "Microsoft",
                "https://login.microsoftonline.com/{tenant}/v2.0",
                &["openid", "email", "profile"],
            )
        },
        "linkedin" => oidc("linkedin", "LinkedIn", "https://www.linkedin.com/oauth", &["openid", "email", "profile"]),
        "github" => Record {
            claims: claims("/id", None, None, &["/name", "/login"], Some("/avatar_url")),
            quirk: Some(Quirk::GitHubEmails),
            ..oauth2(
                "github",
                "GitHub",
                [
                    "https://github.com/login/oauth/authorize",
                    "https://github.com/login/oauth/access_token",
                    "https://api.github.com/user",
                ],
                &["read:user", "user:email"],
            )
        },
        // Facebook gives an address only when it is verified.
        "facebook" => Record {
            claims: claims("/id", Some("/email"), None, &["/name"], Some("/picture/data/url")),
            ..oauth2(
                "facebook",
                "Facebook",
                [
                    // No version: the app's own default, as a version ends
                    // after about two years.
                    "https://www.facebook.com/dialog/oauth",
                    "https://graph.facebook.com/oauth/access_token",
                    "https://graph.facebook.com/me?fields=id,name,email,picture",
                ],
                &["email", "public_profile"],
            )
        },
        "discord" => Record {
            claims: claims("/id", Some("/email"), Some("/verified"), &["/global_name", "/username"], None),
            ..oauth2(
                "discord",
                "Discord",
                [
                    "https://discord.com/oauth2/authorize",
                    "https://discord.com/api/oauth2/token",
                    "https://discord.com/api/users/@me",
                ],
                &["identify", "email"],
            )
        },
        // X gives no address: never proof of one.
        "x" => Record {
            claims: claims("/data/id", None, None, &["/data/name"], Some("/data/profile_image_url")),
            client_auth: ClientAuth::Basic,
            trust: EmailTrust::Never,
            ..oauth2(
                "x",
                "X",
                [
                    "https://x.com/i/oauth2/authorize",
                    "https://api.x.com/2/oauth2/token",
                    "https://api.x.com/2/users/me?user.fields=profile_image_url",
                ],
                &["users.read", "tweet.read"],
            )
        },
        _ => return None,
    })
}

/// A custom provider as the settings send it.
#[derive(Clone, Debug, Default)]
pub struct Custom {
    /// `custom-<slug>`, `[a-z0-9-]{1,30}` after the prefix.
    pub key: String,
    pub name: String,
    /// `oidc` or `oauth2`.
    pub kind: String,
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub scopes: Vec<String>,
    /// JSON pointers: `sub` (required), `email`, `email_verified`, `name`, `picture`.
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: Option<String>,
    pub name_claim: Option<String>,
    pub picture: Option<String>,
    /// `verified` or `never`: a custom provider is never authoritative.
    pub email_trust: String,
}

/// Why a custom record is refused: the field, for `422 validation_failed`.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

/// An `https://` URL with a host and no credentials, fragment or spaces.
fn https(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?']).next().unwrap_or("");
    !host.is_empty()
        && !host.contains('@')
        && !url.contains('#')
        && url.len() <= 2048
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A JSON pointer (RFC 6901) of at most 200 bytes.
fn pointer(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 200 && !p.chars().any(char::is_control)
}

/// An optional https endpoint of a custom record, or `field` when it is wrong.
fn endpoint<'a>(value: Option<&'a String>, field: &'static str) -> Result<Option<Cow<'a, str>>, Invalid> {
    match value {
        Some(url) if https(url) => Ok(Some(Cow::Borrowed(url.as_str()))),
        Some(_) => Err(Invalid(field)),
        None => Ok(None),
    }
}

/// An optional JSON pointer of a custom record, or `field` when it is wrong.
fn optional<'a>(value: Option<&'a String>, field: &'static str) -> Result<Option<Cow<'a, str>>, Invalid> {
    match value {
        Some(p) if pointer(p) => Ok(Some(Cow::Borrowed(p.as_str()))),
        Some(_) => Err(Invalid(field)),
        None => Ok(None),
    }
}

impl Custom {
    /// The record, or the first field that is wrong.
    pub fn record(&self) -> Result<Record<'_>, Invalid> {
        let slug = self.key.strip_prefix("custom-").ok_or(Invalid("key"))?;
        if slug.is_empty()
            || slug.len() > 30
            || !slug.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(Invalid("key"));
        }
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
            return Err(Invalid("name"));
        }
        let kind = match self.kind.as_str() {
            "oidc" => Kind::Oidc,
            "oauth2" => Kind::OAuth2,
            _ => return Err(Invalid("kind")),
        };
        let issuer = endpoint(self.issuer.as_ref(), "issuer")?;
        let authorization = endpoint(self.authorization_endpoint.as_ref(), "authorization_endpoint")?;
        let token = endpoint(self.token_endpoint.as_ref(), "token_endpoint")?;
        let userinfo = endpoint(self.userinfo_endpoint.as_ref(), "userinfo_endpoint")?;
        match kind {
            Kind::Oidc if issuer.is_none() => return Err(Invalid("issuer")),
            Kind::OAuth2 if authorization.is_none() => return Err(Invalid("authorization_endpoint")),
            Kind::OAuth2 if token.is_none() => return Err(Invalid("token_endpoint")),
            Kind::OAuth2 if userinfo.is_none() => return Err(Invalid("userinfo_endpoint")),
            _ => {}
        }
        if self.scopes.len() > 20
            || self.scopes.iter().any(|s| s.is_empty() || s.len() > 100 || !s.bytes().all(|c| c.is_ascii_graphic()))
            || (kind == Kind::Oidc && !self.scopes.iter().any(|s| s == "openid"))
        {
            return Err(Invalid("scopes"));
        }
        if !pointer(&self.sub) {
            return Err(Invalid("claims.sub"));
        }
        let claims = Claims {
            sub: Cow::Borrowed(&self.sub),
            email: optional(self.email.as_ref(), "claims.email")?,
            email_verified: optional(self.email_verified.as_ref(), "claims.email_verified")?,
            name: optional(self.name_claim.as_ref(), "claims.name")?.into_iter().collect(),
            picture: optional(self.picture.as_ref(), "claims.picture")?,
        };
        // Capped at `verified`, and that needs a flag to read.
        let trust = match self.email_trust.as_str() {
            "verified" if claims.email.is_some() && claims.email_verified.is_some() => EmailTrust::Verified,
            "never" => EmailTrust::Never,
            _ => return Err(Invalid("email_trust")),
        };
        Ok(Record {
            key: Cow::Borrowed(&self.key),
            name: Cow::Borrowed(name),
            kind,
            issuer,
            authorization_endpoint: authorization,
            token_endpoint: token,
            userinfo_endpoint: userinfo,
            scopes: self.scopes.iter().map(|s| Cow::Borrowed(s.as_str())).collect(),
            client_auth: ClientAuth::Basic,
            claims,
            trust,
            quirk: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gotrue_names_go_both_ways() {
        for key in PRESETS {
            assert_eq!(from_gotrue(&gotrue_name(key)).as_deref(), Some(key), "{key}");
        }
        assert_eq!(gotrue_name("microsoft"), "azure");
        assert_eq!(gotrue_name("linkedin"), "linkedin_oidc");
        assert_eq!(gotrue_name("custom-acme"), "custom:acme");
        for (name, key) in [("twitter", "x"), ("linkedin", "linkedin"), ("custom:acme", "custom-acme")] {
            assert_eq!(from_gotrue(name).as_deref(), Some(key), "{name}");
        }
        for name in ["microsoft", "Google", "custom:", "custom:ACME", "custom-acme", "workos", ""] {
            assert_eq!(from_gotrue(name), None, "{name}");
        }
    }

    #[test]
    fn every_preset_is_whole_and_only_google_and_apple_are_authoritative() {
        for key in PRESETS {
            let Some(r) = preset(key) else { panic!("{key}") };
            assert_eq!(r.key, key);
            match r.kind {
                Kind::Oidc => {
                    assert!(r.issuer.as_deref().is_some_and(https), "{key}");
                    assert!(r.scopes.iter().any(|s| s == "openid"), "{key}");
                }
                Kind::OAuth2 => {
                    for e in [&r.authorization_endpoint, &r.token_endpoint, &r.userinfo_endpoint] {
                        assert!(e.as_deref().is_some_and(https), "{key}");
                    }
                }
            }
            assert_eq!(r.trust == EmailTrust::Authoritative, matches!(key, "google" | "apple"), "{key}");
        }
        assert_eq!(preset("x").map(|r| r.trust), Some(EmailTrust::Never));
        let names = |key: &str| preset(key).map(|r| r.claims.name.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        assert_eq!(names("github"), Some(vec!["/name".to_owned(), "/login".to_owned()]));
        assert_eq!(names("discord"), Some(vec!["/global_name".to_owned(), "/username".to_owned()]));
        let facebook = preset("facebook").map(|r| [r.authorization_endpoint, r.token_endpoint, r.userinfo_endpoint]);
        for endpoint in facebook.into_iter().flatten().flatten() {
            assert!(!endpoint.contains("/v1") && !endpoint.contains("/v2"), "no version: {endpoint}");
        }
        assert!(preset("custom-x").is_none());
    }

    fn custom() -> Custom {
        Custom {
            key: "custom-acme".into(),
            name: "Acme".into(),
            kind: "oidc".into(),
            issuer: Some("https://id.acme.example".into()),
            scopes: vec!["openid".into(), "email".into()],
            sub: "/sub".into(),
            email: Some("/email".into()),
            email_verified: Some("/email_verified".into()),
            email_trust: "verified".into(),
            ..Custom::default()
        }
    }

    #[test]
    fn a_custom_record_is_checked_field_by_field() {
        assert_eq!(custom().record().map(|r| r.trust), Ok(EmailTrust::Verified));
        type Case = (fn(&mut Custom), &'static str);
        let cases: [Case; 9] = [
            (|c| c.key = "google".into(), "key"),
            (|c| c.key = "custom-Acme".into(), "key"),
            (|c| c.issuer = Some("http://id.acme.example".into()), "issuer"),
            (|c| c.issuer = Some("https://user@id.acme.example".into()), "issuer"),
            (|c| c.scopes = vec!["email".into()], "scopes"),
            (|c| c.email_trust = "authoritative".into(), "email_trust"),
            (|c| c.email_verified = None, "email_trust"),
            (|c| c.sub = "sub".into(), "claims.sub"),
            (
                |c| {
                    c.kind = "oauth2".into();
                    c.authorization_endpoint = Some("https://id.acme.example/authorize".into());
                },
                "token_endpoint",
            ),
        ];
        for (change, field) in cases {
            let mut c = custom();
            change(&mut c);
            assert_eq!(c.record().err(), Some(Invalid(field)), "{field}");
        }
    }
}
