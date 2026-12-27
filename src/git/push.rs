//! The message about a push (compute.md "Any other Git"): the proof that it comes from the repository's host, and what
//! it says. A build asks the repository itself for the head of the branch: whoever has got hold of the secret can have
//! that deployed again, and nothing else.

use std::borrow::Cow;

use data_encoding::HEXLOWER;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;

use crate::crypto::ct_eq_secret;
use crate::service::previews::is_branch;

/// Bitbucket names every branch of a push: so many of them are looked at.
const CHANGES_MAX: usize = 20;
const MESSAGE_MAX: usize = 500;
const AUTHOR_MAX: usize = 100;
const BRANCH: &str = "refs/heads/";

/// The headers that a message is read by: a host has its own names for its signature and for what has happened.
type Header<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Made with the secret of the link.
#[derive(Debug, PartialEq, Eq)]
pub enum Proof {
    /// HMAC-SHA-256 of the body.
    Signed([u8; 32]),
    /// The secret itself.
    Told(String),
}

impl Proof {
    pub fn read(header: Header<'_>) -> Option<Self> {
        let signed = |name: &str, before: &str| {
            let value = header(name)?;
            let hex = value.strip_prefix(before)?.to_ascii_lowercase();
            HEXLOWER.decode(hex.as_bytes()).ok()?.try_into().ok().map(Self::Signed)
        };
        let bearer = || {
            let value = header("authorization")?;
            let (scheme, secret) = value.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| secret.trim().to_owned())
        };
        // GitHub, Gitea and Forgejo; the last two again; Bitbucket; GitLab; a script.
        signed("x-hub-signature-256", "sha256=")
            .or_else(|| signed("x-gitea-signature", ""))
            .or_else(|| signed("x-hub-signature", "sha256="))
            .or_else(|| header("x-gitlab-token").or_else(bearer).map(Self::Told))
    }

    /// Whether it is the secret's. `None`: only the body can say it.
    pub fn told(&self, secret: &str) -> Option<bool> {
        match self {
            Self::Told(given) => Some(ct_eq_secret(given.as_bytes(), secret.as_bytes())),
            Self::Signed(_) => None,
        }
    }

    pub fn holds(&self, secret: &str, body: &Body<'_>) -> bool {
        let Self::Signed(given) = self else { return self.told(secret) == Some(true) };
        let signed = |text: &[u8]| {
            let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()) else { return false };
            mac.update(text);
            mac.verify_slice(given).is_ok()
        };
        // Of a form GitHub signs all, Gitea the JSON in it.
        signed(body.whole) || (matches!(body.json, Cow::Owned(_)) && signed(&body.json))
    }
}

/// A body as it came, and the JSON in it.
pub struct Body<'a> {
    whole: &'a [u8],
    json: Cow<'a, [u8]>,
}

impl<'a> Body<'a> {
    /// `is_form`: so its type says. `curl -d` says it of everything, so only `payload=` at its start makes it one.
    pub fn read(whole: &'a [u8], is_form: bool) -> Self {
        let field = url::form_urlencoded::parse(whole).next().filter(|_| is_form && whole.starts_with(b"payload="));
        let json = field.map_or(Cow::Borrowed(whole), |(_, json)| Cow::Owned(json.into_owned().into_bytes()));
        Self { whole, json }
    }
}

/// What has happened, by the host's own name for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Push,
    /// The same at Bitbucket, which writes it in its own way.
    Pushed,
    Deleted,
    Other,
}

impl Event {
    /// `None`: the message is no host's.
    pub fn read(header: Header<'_>) -> Option<Self> {
        if let Some(name) = header("x-gitlab-event") {
            return Some(if name == "Push Hook" { Self::Push } else { Self::Other });
        }
        if let Some(name) = header("x-event-key") {
            return Some(if name == "repo:push" { Self::Pushed } else { Self::Other });
        }
        let name =
            ["x-github-event", "x-forgejo-event", "x-gitea-event", "x-gogs-event"].into_iter().find_map(header)?;
        Some(match name.as_str() {
            "push" => Self::Push,
            "delete" => Self::Deleted,
            _ => Self::Other,
        })
    }
}

/// One branch that has moved or gone.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Change {
    /// `None`: the one of production.
    pub branch: Option<String>,
    /// `None`: its newest commit.
    pub sha: Option<String>,
    pub gone: bool,
    pub message: Option<String>,
    pub author: Option<String>,
    /// The repository's own one, where the host says it.
    pub default_branch: Option<String>,
}

/// The branches that a proven message is about. `Err`: it cannot be read.
pub fn changes(event: Option<Event>, body: &Body<'_>) -> Result<Vec<Change>, &'static str> {
    if event == Some(Event::Other) {
        return Ok(Vec::new());
    }
    if event.is_none() && body.json.trim_ascii().is_empty() {
        return Ok(vec![Change::default()]);
    }
    let said: Value = serde_json::from_slice(&body.json).map_err(|_| "The body is not JSON.")?;
    if !said.is_object() {
        return Err("The body is no JSON object.");
    }
    Ok(match event {
        Some(Event::Pushed) => at_bitbucket(&said),
        Some(Event::Deleted) => {
            let of_a_branch = said.get("ref_type").and_then(Value::as_str) == Some("branch");
            let branch = text(&said, "/ref").filter(|name| of_a_branch && is_branch(name));
            branch.map(|name| Change { branch: Some(name), gone: true, ..Change::default() }).into_iter().collect()
        }
        Some(_) => pushed(&said, false).into_iter().collect(),
        // A script names a branch as people do, or nothing.
        None if said.get("ref").is_none() => vec![Change::default()],
        None => pushed(&said, true).into_iter().collect(),
    })
}

fn pushed(said: &Value, by_a_script: bool) -> Option<Change> {
    let name = text(said, "/ref")?;
    let branch = match name.strip_prefix(BRANCH) {
        Some(branch) => branch,
        None if by_a_script && !name.starts_with("refs/") => &name,
        None => return None,
    };
    if !is_branch(branch) {
        return None;
    }
    let after = text(said, "/after").unwrap_or_default();
    // A branch that has gone ends with a commit of zeros.
    let gone = said.get("deleted").and_then(Value::as_bool) == Some(true)
        || (!after.is_empty() && after.bytes().all(|b| b == b'0'));
    let commit = said.pointer("/head_commit").filter(|commit| commit.is_object()).or_else(|| {
        let commits = said.get("commits")?.as_array()?;
        commits.iter().find(|commit| commit.get("id").and_then(Value::as_str) == Some(after.as_str()))
    });
    let of_commit = |at: &str, max: usize| commit.and_then(|commit| clipped(commit, &[at], max));
    let default_branch = text(said, "/repository/default_branch").or_else(|| text(said, "/project/default_branch"));
    Some(Change {
        branch: Some(branch.to_owned()),
        gone,
        message: of_commit("/message", MESSAGE_MAX),
        author: of_commit("/author/name", AUTHOR_MAX)
            .or_else(|| clipped(said, &["/pusher/name", "/pusher/full_name", "/user_name"], AUTHOR_MAX)),
        sha: Some(after).filter(|sha| !gone && is_sha(sha)),
        default_branch: default_branch.filter(|name| is_branch(name)),
    })
}

/// Bitbucket lists the branches and tags of a push, each as it was (`old`) and as it is (`new`).
fn at_bitbucket(said: &Value) -> Vec<Change> {
    let changes = said.pointer("/push/changes").and_then(Value::as_array);
    let read = |change: &Value| {
        let new = change.get("new").filter(|new| new.is_object());
        let place = new.or_else(|| change.get("old"))?;
        if place.get("type").and_then(Value::as_str) != Some("branch") {
            return None;
        }
        Some(Change {
            branch: Some(text(place, "/name").filter(|name| is_branch(name))?),
            sha: text(place, "/target/hash").filter(|sha| new.is_some() && is_sha(sha)),
            gone: new.is_none(),
            message: new.and_then(|new| clipped(new, &["/target/message"], MESSAGE_MAX)),
            author: new.and_then(|new| clipped(new, &["/target/author/user/display_name"], AUTHOR_MAX)),
            default_branch: None,
        })
    };
    changes.into_iter().flatten().filter_map(read).take(CHANGES_MAX).collect()
}

/// A commit of a repository with SHA-1 names, as nearly all are.
pub fn is_sha(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn text(value: &Value, at: &str) -> Option<String> {
    value.pointer(at).and_then(Value::as_str).map(str::to_owned)
}

/// The first of these that is there and says something, cut to `max` characters.
pub fn clipped(value: &Value, places: &[&str], max: usize) -> Option<String> {
    let said = |at: &&str| value.pointer(at)?.as_str().map(str::trim).filter(|text| !text.is_empty());
    let found = places.iter().find_map(said)?;
    Some(found.chars().filter(|c| !c.is_control() || *c == '\n').take(max).collect())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SECRET: &str = "oxw_a-secret-of-a-link";
    const SHA: &str = "da1560886d4f094c3e6c9ef40349f7d38b5d27d7";
    const NONE: &str = "0000000000000000000000000000000000000000";

    fn headers(list: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        move |name| list.iter().find(|(n, _)| *n == name).map(|(_, value)| (*value).to_owned())
    }

    fn sign(text: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(text);
        mac.finalize().into_bytes().into()
    }

    fn read(event: Option<Event>, said: &Value) -> Vec<Change> {
        let body = said.to_string();
        changes(event, &Body::read(body.as_bytes(), false)).unwrap()
    }

    #[test]
    fn a_proof_is_read_from_each_hosts_header() {
        let hex = "ab".repeat(32);
        let with = |name: &'static str, value: String| Proof::read(&move |n: &str| (n == name).then(|| value.clone()));
        let signed = Some(Proof::Signed([0xab; 32]));
        assert_eq!(with("x-hub-signature-256", format!("sha256={hex}")), signed);
        assert_eq!(with("x-gitea-signature", hex.to_uppercase()), signed);
        assert_eq!(with("x-hub-signature", format!("sha256={hex}")), signed);
        assert_eq!(with("x-gitlab-token", "it".into()), Some(Proof::Told("it".into())));
        assert_eq!(with("authorization", "Bearer it".into()), Some(Proof::Told("it".into())));
        for (name, value) in [
            ("x-hub-signature-256", hex.clone()),
            ("x-hub-signature-256", format!("sha256={}", &hex[2..])),
            ("x-hub-signature", format!("sha1={}", &hex[..40])),
            ("x-gitea-signature", "zz".repeat(32)),
            ("authorization", "Basic aXQ6aXQ=".into()),
            ("x-other", hex.clone()),
        ] {
            assert_eq!(with(name, value.clone()), None, "{name}: {value}");
        }
        // Gitea and GitHub send an old one along.
        let both = headers(&[("x-hub-signature", "sha1=abcd"), ("x-gitlab-token", "it")]);
        assert_eq!(Proof::read(&both), Some(Proof::Told("it".into())));
    }

    #[test]
    fn a_proof_holds_for_its_body_and_its_secret() {
        let json = br#"{"ref":"refs/heads/main"}"#;
        let plain = Body::read(json, false);
        assert!(Proof::Signed(sign(json)).holds(SECRET, &plain));
        assert!(!Proof::Signed(sign(json)).holds("another", &plain));
        assert!(!Proof::Signed(sign(b"{}")).holds(SECRET, &plain));
        assert!(Proof::Told(SECRET.into()).holds(SECRET, &plain));
        assert!(!Proof::Told("another".into()).holds(SECRET, &plain));
        assert_eq!(Proof::Told("another".into()).told(SECRET), Some(false));
        assert_eq!(Proof::Signed([0; 32]).told(SECRET), None);
        // A form: GitHub signs all of it, Gitea what is in it.
        let form = b"payload=%7B%22ref%22%3A%22refs%2Fheads%2Fmain%22%7D";
        let filled = Body::read(form, true);
        assert!(Proof::Signed(sign(form)).holds(SECRET, &filled));
        assert!(Proof::Signed(sign(json)).holds(SECRET, &filled));
        assert_eq!(changes(Some(Event::Push), &filled).unwrap()[0].branch.as_deref(), Some("main"));
        assert!(!Proof::Signed(sign(b"form")).holds(SECRET, &filled));
        assert!(!Proof::Signed(sign(json)).holds(SECRET, &Body::read(form, false)));
        // `curl -d '{"ref":"main"}'` calls it a form.
        let script = Body::read(br#"{"ref":"main&payload={}"}"#, true);
        assert_eq!(changes(None, &script).unwrap()[0].branch.as_deref(), Some("main&payload={}"));
        assert_eq!(changes(None, &Body::read(b"", true)), Ok(vec![Change::default()]));
    }

    #[test]
    fn hosts_name_what_has_happened() {
        for (list, event) in [
            (&[("x-github-event", "push")][..], Some(Event::Push)),
            (&[("x-github-event", "ping")], Some(Event::Other)),
            (&[("x-github-event", "delete")], Some(Event::Deleted)),
            (&[("x-gitea-event", "push"), ("x-github-event", "push")], Some(Event::Push)),
            (&[("x-forgejo-event", "issues")], Some(Event::Other)),
            (&[("x-gitlab-event", "Push Hook")], Some(Event::Push)),
            (&[("x-gitlab-event", "Tag Push Hook")], Some(Event::Other)),
            (&[("x-event-key", "repo:push")], Some(Event::Pushed)),
            (&[("x-event-key", "pullrequest:created")], Some(Event::Other)),
            (&[("content-type", "application/json")], None),
        ] {
            assert_eq!(Event::read(&headers(list)), event, "{list:?}");
        }
        assert_eq!(read(Some(Event::Other), &json!({ "ref": "refs/heads/main", "after": SHA })), []);
    }

    #[test]
    fn a_push_to_github_gitea_and_gitlab() {
        let github = json!({
            "ref": "refs/heads/main", "before": NONE, "after": SHA, "deleted": false,
            "repository": { "full_name": "acme/shop", "default_branch": "main" }, "pusher": { "name": "alice" },
            "head_commit": { "id": SHA, "message": "Fix the cart\n\nIt was empty.", "author": { "name": "Alice A" } },
        });
        let change = Change {
            branch: Some("main".into()),
            sha: Some(SHA.into()),
            gone: false,
            message: Some("Fix the cart\n\nIt was empty.".into()),
            author: Some("Alice A".into()),
            default_branch: Some("main".into()),
        };
        assert_eq!(read(Some(Event::Push), &github), [change]);
        // The commit is found in the list; it need not be the last one there.
        let gitlab = json!({
            "object_kind": "push", "ref": "refs/heads/feature/cart", "after": SHA, "checkout_sha": SHA,
            "user_name": "Bob", "project": { "default_branch": "trunk" },
            "commits": [
                { "id": SHA, "message": "The newest\t one", "author": { "name": "" } },
                { "id": "b6568db1bc1dcd7f8b4d5a946b0b91f9dacd7327", "message": "Older" },
            ],
        });
        let change = Change {
            branch: Some("feature/cart".into()),
            sha: Some(SHA.into()),
            gone: false,
            message: Some("The newest one".into()),
            author: Some("Bob".into()),
            default_branch: Some("trunk".into()),
        };
        assert_eq!(read(Some(Event::Push), &gitlab), [change]);
        let moved = |said: Value| read(Some(Event::Push), &said);
        assert_eq!(moved(json!({ "ref": "refs/tags/v1", "after": SHA })), []);
        assert_eq!(moved(json!({ "ref": "main", "after": SHA })), []);
        assert_eq!(moved(json!({ "ref": "refs/heads/bad branch", "after": SHA })), []);
        assert_eq!(moved(json!({ "after": SHA })), []);
        // Names of commits in SHA-256 are longer: the newest commit is taken.
        let long = moved(json!({ "ref": "refs/heads/main", "after": "ab".repeat(32) }));
        assert_eq!((long[0].sha.as_deref(), long[0].gone), (None, false));
    }

    #[test]
    fn a_branch_that_has_gone() {
        for (event, said) in [
            (Event::Push, json!({ "ref": "refs/heads/old", "after": NONE })),
            (Event::Push, json!({ "ref": "refs/heads/old", "after": NONE, "deleted": true })),
            (Event::Deleted, json!({ "ref": "old", "ref_type": "branch" })),
            (
                Event::Pushed,
                json!({ "push": { "changes": [
                    { "new": null, "old": { "type": "branch", "name": "old", "target": { "hash": SHA } }, "closed": true },
                ] } }),
            ),
        ] {
            let gone = Change { branch: Some("old".into()), gone: true, ..Change::default() };
            assert_eq!(read(Some(event), &said), [gone], "{said}");
        }
        assert_eq!(read(Some(Event::Deleted), &json!({ "ref": "v1", "ref_type": "tag" })), []);
    }

    #[test]
    fn a_push_to_bitbucket() {
        let branch = |name: &str| {
            let author = json!({ "raw": "Carol <carol@example.com>", "user": { "display_name": "Carol" } });
            json!({ "old": null, "new": { "type": "branch", "name": name,
                    "target": { "type": "commit", "hash": SHA, "message": "Pay\n", "author": author } } })
        };
        let tag = json!({ "new": { "type": "tag", "name": "v1", "target": { "hash": SHA } } });
        let said = json!({ "push": { "changes": [branch("main"), tag, branch("pay")] }, "actor": {} });
        let change = |name: &str| Change {
            branch: Some(name.into()),
            sha: Some(SHA.into()),
            gone: false,
            message: Some("Pay".into()),
            author: Some("Carol".into()),
            default_branch: None,
        };
        assert_eq!(read(Some(Event::Pushed), &said), [change("main"), change("pay")]);
        let many: Vec<Value> = (0..CHANGES_MAX + 5).map(|n| branch(&format!("b{n}"))).collect();
        assert_eq!(read(Some(Event::Pushed), &json!({ "push": { "changes": many } })).len(), CHANGES_MAX);
        assert_eq!(read(Some(Event::Pushed), &json!({})), []);
    }

    #[test]
    fn a_script_names_a_branch_or_nothing() {
        let said = |text: &str| changes(None, &Body::read(text.as_bytes(), false));
        for (text, branch) in [
            ("", None),
            (" \n", None),
            ("{}", None),
            (r#"{"ref":"main"}"#, Some("main")),
            (r#"{"ref":"refs/heads/feature/cart"}"#, Some("feature/cart")),
        ] {
            let change = Change { branch: branch.map(str::to_owned), ..Change::default() };
            assert_eq!(said(text), Ok(vec![change]), "{text}");
        }
        assert_eq!(said(r#"{"ref":"refs/tags/v1"}"#), Ok(vec![]));
        assert_eq!(said(r#"{"ref":7}"#), Ok(vec![]));
        assert!(said("[]").is_err() && said("ref=main").is_err());
        assert!(changes(Some(Event::Push), &Body::read(b"", false)).is_err());
    }
}
