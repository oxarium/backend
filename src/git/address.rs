//! The address of a repository. Somebody types it, and a build hands it to `git` and `ssh`: so it is written in one
//! way only, and nothing in it can be taken for something else.

use std::fmt;

use url::{Host, Url};

use crate::outbound;

pub const LENGTH_MAX: usize = 500;
const SSH_USER: &str = "git";
const SSH_USER_MAX: usize = 64;
const SSH_PORT: u16 = 22;
const REFUSED: &str = "invalid_format";

/// What opens a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// Nothing: it is public.
    None,
    /// A pair of keys, over SSH.
    Key,
    /// A user name and a password, over HTTPS.
    Token,
}

impl Auth {
    pub fn parse(text: &str) -> Option<Self> {
        [Self::None, Self::Key, Self::Token].into_iter().find(|auth| auth.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Key => "key",
            Self::Token => "token",
        }
    }
}

/// Shown as `https://host[:port]/path` or `ssh://user@host[:port]/path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// Over SSH, as this user.
    user: Option<String>,
    host: String,
    /// `None`: the usual one.
    port: Option<u16>,
    /// From its first `/` on.
    path: String,
}

impl Address {
    /// What somebody typed, or the `errors[].code` for it. Taken are also `git@host:path`, as `git clone` takes it, and
    /// an address without its `https://`.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("required");
        }
        if raw.len() > LENGTH_MAX {
            return Err("too_long");
        }
        if raw.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
            return Err(REFUSED);
        }
        let long = if raw.contains("://") {
            raw.to_owned()
        } else {
            match raw.split_once(':').filter(|(place, _)| place.contains('@') && !place.contains('/')) {
                Some((place, path)) => format!("ssh://{place}/{}", path.trim_start_matches('/')),
                None => format!("https://{raw}"),
            }
        };
        let url = Url::parse(&long).map_err(|_| REFUSED)?;
        let ssh = match url.scheme() {
            "https" => false,
            "ssh" => true,
            _ => return Err(REFUSED),
        };
        if url.password().is_some() || !(ssh || url.username().is_empty()) {
            return Err("credentials_in_url");
        }
        if url.query().is_some() || url.fragment().is_some() || url.port() == Some(0) {
            return Err(REFUSED);
        }
        let user = match url.username() {
            _ if !ssh => None,
            "" => Some(SSH_USER.to_owned()),
            user if is_user(user) => Some(user.to_owned()),
            _ => return Err(REFUSED),
        };
        let path = url.path().trim_end_matches('/');
        if path.is_empty() || !path.split('/').skip(1).all(is_part) {
            return Err(REFUSED);
        }
        let address = Self {
            user,
            host: host(url.host_str().unwrap_or_default())?,
            port: url.port().filter(|port| !(ssh && *port == SSH_PORT)),
            path: path.to_owned(),
        };
        if address.to_string().len() > LENGTH_MAX { Err("too_long") } else { Ok(address) }
    }

    pub fn is_ssh(&self) -> bool {
        self.user.is_some()
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// `acme/shop`, for a person to read.
    pub fn name(&self) -> &str {
        let path = self.path.trim_start_matches('/');
        path.strip_suffix(".git").filter(|name| !name.is_empty() && !name.ends_with('/')).unwrap_or(path)
    }

    /// Whether both lead to the same repository, however they get there.
    pub fn same_repository(&self, other: &Self) -> bool {
        self.host == other.host && self.name() == other.name()
    }

    /// Whether both are read from the same server, which then has the same key and may hear the same password.
    pub fn same_server(&self, other: &Self) -> bool {
        self.is_ssh() == other.is_ssh() && self.host == other.host && self.port == other.port
    }

    /// Its form for a pair of keys. Where a server has HTTPS on a port of its own, only its owner knows the one of SSH.
    pub fn over_ssh(self) -> Result<Self, &'static str> {
        match (&self.user, self.port) {
            (None, Some(_)) => Err("ssh_address_required"),
            (None, None) => Ok(Self { user: Some(SSH_USER.to_owned()), ..self }),
            (Some(_), _) => Ok(self),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.user {
            Some(user) => write!(f, "ssh://{user}@{}", self.host)?,
            None => write!(f, "https://{}", self.host)?,
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        f.write_str(&self.path)
    }
}

fn is_user(user: &str) -> bool {
    user.len() <= SSH_USER_MAX
        && !user.starts_with('-')
        && user.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

/// Between two `/` of a path. A `%` stands for a character that a person can type.
fn is_part(part: &str) -> bool {
    let digit = |at: usize| part.as_bytes().get(at).and_then(|b| char::from(*b).to_digit(16));
    !part.is_empty()
        && part.bytes().enumerate().all(|(at, b)| match b {
            b'%' => digit(at + 1).is_some_and(|high| high >= 2) && digit(at + 2).is_some(),
            _ => b.is_ascii_alphanumeric() || b"-._~+".contains(&b),
        })
}

/// A name with a dot in it, or an address on the internet: builds get no way to a private one.
fn host(raw: &str) -> Result<String, &'static str> {
    let is_label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    match Host::parse(raw).map_err(|_| REFUSED)? {
        Host::Domain(name) if name.contains('.') && name.split('.').all(is_label) => Ok(name),
        Host::Domain(_) => Err(REFUSED),
        Host::Ipv4(ip) if outbound::is_public(ip.into()) => Ok(ip.to_string()),
        Host::Ipv6(ip) if outbound::is_public(ip.into()) => Ok(format!("[{ip}]")),
        Host::Ipv4(_) | Host::Ipv6(_) => Err("private_address"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(raw: &str) -> Result<String, &'static str> {
        Address::parse(raw).map(|address| address.to_string())
    }

    #[test]
    fn an_address_has_one_form() {
        for (typed, kept) in [
            ("https://gitlab.com/acme/shop", "https://gitlab.com/acme/shop"),
            (" https://GitLab.com/acme/shop.git/ ", "https://gitlab.com/acme/shop.git"),
            ("https://git.example.com:3000/acme/shop", "https://git.example.com:3000/acme/shop"),
            ("https://gitlab.com:443/a/b/c/shop", "https://gitlab.com/a/b/c/shop"),
            ("gitlab.com/acme/shop", "https://gitlab.com/acme/shop"),
            ("git.example.com:3000/acme/shop", "https://git.example.com:3000/acme/shop"),
            ("git@gitlab.com:acme/shop.git", "ssh://git@gitlab.com/acme/shop.git"),
            ("git@gitlab.com:/acme/shop.git", "ssh://git@gitlab.com/acme/shop.git"),
            ("ssh://gitlab.com/acme/shop", "ssh://git@gitlab.com/acme/shop"),
            ("ssh://git@GitLab.com:22/acme/shop", "ssh://git@gitlab.com/acme/shop"),
            ("ssh://forgejo@git.example.com:2222/acme/shop.git", "ssh://forgejo@git.example.com:2222/acme/shop.git"),
            ("https://dev.azure.com/acme/My%20Shop/_git/web", "https://dev.azure.com/acme/My%20Shop/_git/web"),
            ("https://git.sr.ht/~acme/shop", "https://git.sr.ht/~acme/shop"),
            ("https://münchen.example/acme/shop", "https://xn--mnchen-3ya.example/acme/shop"),
            ("ssh://git@münchen.example/acme/shop", "ssh://git@xn--mnchen-3ya.example/acme/shop"),
            ("https://8.8.8.8/acme/shop", "https://8.8.8.8/acme/shop"),
            ("https://gitlab.com/acme/../shop", "https://gitlab.com/shop"),
        ] {
            assert_eq!(read(typed).as_deref(), Ok(kept), "{typed}");
            assert_eq!(read(kept).as_deref(), Ok(kept), "{kept}");
        }
    }

    #[test]
    fn what_is_no_address() {
        for (typed, code) in [
            ("", "required"),
            ("  ", "required"),
            ("shop", REFUSED),
            ("https://gitlab.com", REFUSED),
            ("https://gitlab.com/", REFUSED),
            ("https://gitlab.com//shop", REFUSED),
            ("https://gitlab.com/acme/shop?x=1", REFUSED),
            ("https://gitlab.com/acme/shop#readme", REFUSED),
            ("https://gitlab.com/acme/sh op", REFUSED),
            ("https://gitlab.com/acme/shop\n[core]", REFUSED),
            ("https://gitlab.com/acme/shop%0a", REFUSED),
            ("https://gitlab.com/acme/shop%2", REFUSED),
            ("https://gitlab.com/acme/$(id)", REFUSED),
            ("https://gitlab.com/acme/shop;id", REFUSED),
            ("https:\\\\gitlab.com\\acme", REFUSED),
            ("https://localhost/acme/shop", REFUSED),
            ("https://git/acme/shop", REFUSED),
            ("https://-x.example.com/acme/shop", REFUSED),
            ("ssh://-oProxyCommand=id/acme/shop", REFUSED),
            ("ssh://-x@gitlab.com/acme/shop", REFUSED),
            ("ssh://a%20b@gitlab.com/acme/shop", REFUSED),
            ("http://gitlab.com/acme/shop", REFUSED),
            ("git://gitlab.com/acme/shop", REFUSED),
            ("file:///etc/passwd", REFUSED),
            ("ext::sh -c id", REFUSED),
            ("https://gitlab.com:0/acme/shop", REFUSED),
            ("https://token@gitlab.com/acme/shop", "credentials_in_url"),
            ("https://me:secret@gitlab.com/acme/shop", "credentials_in_url"),
            ("ssh://git:secret@gitlab.com/acme/shop", "credentials_in_url"),
            ("https://127.0.0.1/acme/shop", "private_address"),
            ("https://10.1.2.3:3000/acme/shop", "private_address"),
            ("https://2130706433/acme/shop", "private_address"),
            ("ssh://git@192.168.1.2/acme/shop", "private_address"),
            ("ssh://git@[::1]/acme/shop", "private_address"),
        ] {
            assert_eq!(read(typed), Err(code), "{typed}");
        }
        assert_eq!(read(&format!("https://gitlab.com/{}", "a".repeat(LENGTH_MAX))), Err("too_long"));
        assert_eq!(read(&format!("gitlab.com/{}", "a".repeat(LENGTH_MAX - 12))), Err("too_long"));
    }

    #[test]
    fn the_same_repository_over_ssh() {
        let address = |raw: &str| Address::parse(raw).unwrap();
        let typed = address("https://gitlab.com/acme/shop.git");
        assert_eq!(typed.name(), "acme/shop");
        let ssh = typed.clone().over_ssh().unwrap();
        assert_eq!(ssh.to_string(), "ssh://git@gitlab.com/acme/shop.git");
        assert!(ssh.is_ssh() && ssh.same_repository(&typed));
        assert_eq!(ssh.clone().over_ssh(), Ok(ssh.clone()));
        let elsewhere = address("ssh://git@gitlab.com:2222/acme/shop");
        assert!(typed.same_repository(&elsewhere) && !typed.same_server(&elsewhere) && !ssh.same_server(&elsewhere));
        assert!(ssh.same_server(&address("ssh://git@gitlab.com:22/other/one")));
        assert!(!typed.same_repository(&address("https://gitlab.com/acme/shop2")));
        assert!(!typed.same_repository(&address("https://gitlab.example.com/acme/shop")));
        assert_eq!(address("https://git.example.com:3000/acme/shop").over_ssh(), Err("ssh_address_required"));
        assert_eq!(address("https://gitlab.com/acme/.git").name(), "acme/.git");
    }
}
