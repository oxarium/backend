//! Keys of SSH: the pair that opens a private repository, made here for one link and written as OpenSSH writes it, and
//! the ones by which a build knows a Git server.

use data_encoding::{BASE64, BASE64_NOPAD};
use ring::signature::{Ed25519KeyPair, KeyPair};

use crate::crypto::{random_array, sha256};
use crate::error::{AppError, AppResult};

const ED25519: &[u8] = b"ssh-ed25519";
const LINE_LENGTH: usize = 70;
/// The longest one in use has some 2,700 characters.
pub const HOST_KEY_MAX: usize = 4_000;

/// The keys that come with the release, as the makers of these servers publish them.
const KNOWN: [(&str, &str); 4] = [
    ("github.com", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"),
    ("gitlab.com", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf"),
    ("bitbucket.org", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO"),
    ("codeberg.org", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIVIC02vnjFyL+I4RHfvIGNtOgJMe769VTF1VR4EB3ZB"),
];

/// An Ed25519 pair. The seed is the private half.
pub struct Pair {
    seed: [u8; 32],
    public: [u8; 32],
}

impl Pair {
    pub fn new() -> AppResult<Self> {
        Self::of(random_array()?)
    }

    pub fn of(seed: [u8; 32]) -> AppResult<Self> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| AppError::internal("an Ed25519 seed"))?;
        let public = pair.public_key().as_ref().try_into().map_err(AppError::internal)?;
        Ok(Self { seed, public })
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn blob(&self) -> Vec<u8> {
        [text(ED25519), text(&self.public)].concat()
    }

    /// The line to add to the repository; `name` says there whose it is.
    pub fn public_line(&self, name: &str) -> String {
        format!("ssh-ed25519 {} {name}", BASE64.encode(&self.blob()))
    }

    /// The file for `ssh -i` (openssh-key-v1, without a password).
    pub fn private_file(&self) -> String {
        // The same four bytes twice show that a password was right.
        let mut private = b"oxaroxar".to_vec();
        for part in [text(ED25519), text(&self.public), text(&[self.seed, self.public].concat()), text(b"")] {
            private.extend(part);
        }
        let filled = private.len().next_multiple_of(8);
        private.extend((1..=8).take(filled - private.len()));
        let whole = [
            &b"openssh-key-v1\0"[..],
            &text(b"none"),
            &text(b"none"),
            &text(b""),
            &1_u32.to_be_bytes(),
            &text(&self.blob()),
            &text(&private),
        ];
        let encoded = BASE64.encode(&whole.concat());
        let mut file = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for (at, c) in encoded.chars().enumerate() {
            if at > 0 && at % LINE_LENGTH == 0 {
                file.push('\n');
            }
            file.push(c);
        }
        file.push_str("\n-----END OPENSSH PRIVATE KEY-----\n");
        file
    }
}

/// A string of SSH's: its length, then its bytes.
fn text(bytes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    [&length.to_be_bytes()[..], bytes].concat()
}

/// The key of a Git server as `type base64`, from a line that may say more. `None`: it is none.
pub fn host_key(line: &str) -> Option<String> {
    let mut words = line.split_ascii_whitespace();
    let (kind, key) = (words.next()?, words.next()?);
    let blob = BASE64.decode(key.as_bytes()).ok()?;
    let named = kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-@.".contains(&b))
        && blob.starts_with(&text(kind.as_bytes()));
    let short = format!("{kind} {key}");
    (named && short.len() <= HOST_KEY_MAX).then_some(short)
}

/// `SHA256:…`, as `ssh` shows a key.
pub fn fingerprint(host_key: &str) -> Option<String> {
    let key = BASE64.decode(host_key.split(' ').nth(1)?.as_bytes()).ok()?;
    Some(format!("SHA256:{}", BASE64_NOPAD.encode(&sha256(&key))))
}

/// The key of a large host, which nobody has to learn.
pub fn known(host: &str) -> Option<&'static str> {
    KNOWN.iter().find(|(name, _)| *name == host).map(|(_, key)| *key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ssh-keygen -y -f` reads this file and answers with this line.
    const FILE: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
        b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
        QyNTUxOQAAACADoQe/884Qvh1w3RjnS8CZZ+TWMJulDV8d3IZkElUxuAAAAIhveGFyb3hh\n\
        cgAAAAtzc2gtZWQyNTUxOQAAACADoQe/884Qvh1w3RjnS8CZZ+TWMJulDV8d3IZkElUxuA\n\
        AAAEAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHwOhB7/zzhC+HXDdGOdLwJln\n\
        5NYwm6UNXx3chmQSVTG4AAAAAAECAwQF\n\
        -----END OPENSSH PRIVATE KEY-----\n";
    const LINE: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4";

    #[test]
    fn a_pair_as_openssh_writes_it() {
        let pair = Pair::of(std::array::from_fn(|at| u8::try_from(at).unwrap())).unwrap();
        assert_eq!(pair.private_file(), FILE);
        assert_eq!(pair.public_line("oxarium-shop"), format!("{LINE} oxarium-shop"));
        assert_eq!(fingerprint(LINE).as_deref(), Some("SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg"));
        let (one, other) = (Pair::new().unwrap(), Pair::new().unwrap());
        assert_ne!(one.seed(), other.seed());
        assert_eq!(Pair::of(*one.seed()).unwrap().public_line(""), one.public_line(""));
    }

    #[test]
    fn a_servers_key() {
        assert_eq!(host_key(LINE).as_deref(), Some(LINE));
        assert_eq!(host_key(&format!("  {LINE}  root@git \n")).as_deref(), Some(LINE));
        for none in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 !!!",
            "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4",
            "SSH-ED25519 AAAAC3NzaC1lZDI1NTE5AAAAIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4",
        ] {
            assert_eq!(host_key(none), None, "{none}");
        }
        let long = [text(b"ssh-rsa"), text(&[7; HOST_KEY_MAX])].concat();
        assert_eq!(host_key(&format!("ssh-rsa {}", BASE64.encode(&long))), None);
    }

    #[test]
    fn the_large_hosts() {
        for (host, print) in [
            ("github.com", "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"),
            ("gitlab.com", "SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8"),
            ("bitbucket.org", "SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM"),
            ("codeberg.org", "SHA256:mIlxA9k46MmM6qdJOdMnAQpzGxF4WIVVL+fj+wZbw0g"),
        ] {
            let key = known(host).unwrap();
            assert_eq!(host_key(key).as_deref(), Some(key), "{host}");
            assert_eq!(fingerprint(key).as_deref(), Some(print), "{host}");
        }
        assert_eq!(known("git.example.com"), None);
    }
}
