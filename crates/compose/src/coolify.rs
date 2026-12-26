//! The names that Coolify gives a value by itself (its `generateEnvValue` and `parseEnvVariable`), so
//! that its compose files work here as they are.

use crate::secret::Secret;

/// What a name that begins with `SERVICE_` stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Magic<'n> {
    Secret(Secret),
    /// `SERVICE_URL_APP_3000`: the address of the service that has this name in its `environment`,
    /// which also says that it gets one. `SERVICE_FQDN_APP`: without `https://`.
    Address {
        of: &'n str,
        port: Option<u16>,
        scheme: bool,
    },
    /// `SERVICE_NAME_APP`: the name that leads to a service.
    Name(&'n str),
}

/// The longer one of two first. `BASE64` is no base64 there, only `REALBASE64` is.
const SECRETS: [(&str, Secret); 17] = [
    ("PASSWORD_64_", Secret::Password(64)),
    ("PASSWORD_", Secret::Password(32)),
    ("PASSWORDWITHSYMBOLS_64_", Secret::WithSign(64)),
    ("PASSWORDWITHSYMBOLS_", Secret::WithSign(32)),
    ("BASE64_128_", Secret::Password(128)),
    ("BASE64_64_", Secret::Password(64)),
    ("BASE64_32_", Secret::Password(32)),
    ("BASE64_", Secret::Password(32)),
    ("REALBASE64_128_", Secret::Base64(128)),
    ("REALBASE64_64_", Secret::Base64(64)),
    ("REALBASE64_32_", Secret::Base64(32)),
    ("REALBASE64_", Secret::Base64(32)),
    ("HEX_128_", Secret::Hex(128)),
    ("HEX_64_", Secret::Hex(64)),
    ("HEX_32_", Secret::Hex(32)),
    ("USER_", Secret::Login { small: false }),
    ("LOWERCASEUSER_", Secret::Login { small: true }),
];

pub(crate) fn magic(name: &str) -> Option<Magic<'_>> {
    let rest = name.strip_prefix("SERVICE_")?;
    let of = |prefix: &str| rest.strip_prefix(prefix).filter(|of| !of.is_empty());
    if let Some((of, scheme)) = of("URL_").map(|of| (of, true)).or_else(|| of("FQDN_").map(|of| (of, false))) {
        let (of, port) = match of.rsplit_once('_') {
            Some((of, port)) if !of.is_empty() && port.parse::<u16>().is_ok() => (of, port.parse().ok()),
            _ => (of, None),
        };
        return Some(Magic::Address { of, port, scheme });
    }
    if let Some(of) = of("NAME_") {
        return Some(Magic::Name(of));
    }
    SECRETS.iter().find(|(kind, _)| of(kind).is_some()).map(|(_, secret)| Magic::Secret(*secret))
}

/// Whether `APPWRITE_CONSOLE` or `APPWRITECONSOLE` means the service `appwrite-console`.
pub(crate) fn means(name: &str, service: &str) -> bool {
    fn letters(text: &str) -> impl Iterator<Item = u8> + '_ {
        text.bytes().filter(u8::is_ascii_alphanumeric).map(|b| b.to_ascii_lowercase())
    }
    letters(name).eq(letters(service))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (name, wanted) in [
            ("SERVICE_PASSWORD_DB", Some(Magic::Secret(Secret::Password(32)))),
            ("SERVICE_PASSWORD_64_DB", Some(Magic::Secret(Secret::Password(64)))),
            ("SERVICE_PASSWORD_MY_DB", Some(Magic::Secret(Secret::Password(32)))),
            ("SERVICE_PASSWORDWITHSYMBOLS_DB", Some(Magic::Secret(Secret::WithSign(32)))),
            ("SERVICE_BASE64_64_KEY", Some(Magic::Secret(Secret::Password(64)))),
            ("SERVICE_REALBASE64_KEY", Some(Magic::Secret(Secret::Base64(32)))),
            ("SERVICE_HEX_32_KEY", Some(Magic::Secret(Secret::Hex(32)))),
            ("SERVICE_USER_DB", Some(Magic::Secret(Secret::Login { small: false }))),
            ("SERVICE_URL_APP", Some(Magic::Address { of: "APP", port: None, scheme: true })),
            ("SERVICE_URL_MY_APP_3000", Some(Magic::Address { of: "MY_APP", port: Some(3000), scheme: true })),
            ("SERVICE_FQDN_APP_80", Some(Magic::Address { of: "APP", port: Some(80), scheme: false })),
            ("SERVICE_NAME_APP", Some(Magic::Name("APP"))),
            ("SERVICE_PASSWORD_", None),
            ("SERVICE_PASSWORD", None),
            ("SERVICE_HEX_KEY", None),
            ("SERVICE_API_KEY", None),
            ("SERVICE_URL_", None),
            ("DB_PASSWORD", None),
        ] {
            assert_eq!(magic(name), wanted, "{name}");
        }
        assert!(means("APPWRITE_CONSOLE", "appwrite-console"));
        assert!(means("CODESERVER", "code-server"));
        assert!(!means("APP", "app2"));
    }
}
