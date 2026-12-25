//! Passkeys (auth.md "Phase B: passkeys"): what they are bound to, the question that a device answers, and what is kept
//! of them. Whether an answer is right is [`webauthn`](super::webauthn)'s, which knows nothing of workspaces and
//! projects.

use std::sync::LazyLock;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use super::Tenant;
use super::clients::Client;
use super::factors::Passkey;
use super::flow::{FLOW_TTL_S, Macs};
use super::store::{PERSON_STATUS, USER_JSON, User, user_json_in};
use super::users::ACCOUNT_ID;
use super::webauthn::{ALGORITHMS, Kept, Place, Refused, Shown};
use crate::config::{Config, is_domain_name};
use crate::crypto::random_array;
use crate::error::{AppError, AppResult};
use crate::names::below;
use crate::service::enduser_auth::Methods;
use crate::state::AppState;
use crate::wsdb::{Conn, DbResult, Json};
use crate::{params, repo};

/// How a session says that a passkey opened it (`amr`, GoTrue's word).
pub const PASSKEY: &str = "passkey";
/// Seconds that a device may take to answer. A question of a project's API counts for no longer.
pub const ANSWER_S: i64 = 300;

/// They answer every name below them with the address that stands in it.
const OF_ADDRESSES: [&str; 2] = ["nip.io", "sslip.io"];

// ------------------------------------------------------------------ what they are bound to

/// Whether passkeys can be bound to `name`: a name of its own, not an address. One that is made from an address goes
/// with the server's first real domain, and every passkey with it.
pub fn bindable(name: &str) -> bool {
    is_domain_name(name)
        && name.rsplit('.').next().is_some_and(|last| last.bytes().any(|b| b.is_ascii_lowercase()))
        && !OF_ADDRESSES.iter().any(|service| name == *service || below(name, service).is_some())
}

/// Whether a page on `host` may ask for passkeys that are bound to `name`: so browsers decide it.
pub fn covers(name: &str, host: &str) -> bool {
    host == name || below(host, name).is_some()
}

/// Why the passkeys of a project whose pages are on `hosts` cannot be bound to `name` (the code of the field).
pub fn unbindable<'a>(config: &Config, mut hosts: impl Iterator<Item = &'a str>, name: &str) -> Option<&'static str> {
    let console = Url::parse(&config.public_dashboard_url).ok();
    let console = console.as_ref().and_then(Url::host_str);
    let ours = [config.compute.apps_domain.as_deref(), config.auth.domain.as_deref(), console];
    if !is_domain_name(name) {
        Some("invalid_format")
    } else if !bindable(name) {
        Some("needs_domain")
    } else if ours.into_iter().flatten().any(|ours| covers(name, ours)) {
        // The app of every other project here could ask for them.
        Some("reserved")
    } else if !hosts.any(|host| covers(name, host)) {
        Some("not_a_hostname")
    } else {
        None
    }
}

/// Whether this server's sign-in pages, one host for each workspace, can have passkeys.
pub fn on_pages(config: &Config) -> bool {
    config.auth.domain.as_deref().is_some_and(bindable)
}

/// The sign-in pages, when the workspace has passkeys on there. As this process remembers it: good for what somebody is
/// shown or told, and nothing opens by it ([`on_now`]).
pub fn pages_of(state: &AppState, tenant: &Tenant) -> Option<Site> {
    let on = Methods::of(&state.config, &tenant.settings).passkey;
    Site::pages(&tenant.issuer).filter(|_| on)
}

/// Whether the workspace has passkeys on its pages now. This process remembers the settings for a while, and passkeys
/// that somebody has just switched off open nothing.
pub async fn on_now(state: &AppState, workspace_id: Uuid) -> AppResult<bool> {
    let settings = repo::enduser::settings(&state.db, workspace_id).await?;
    Ok(settings.is_some_and(|row| Methods::of(&state.config, &row).passkey))
}

/// Whether a page of a project's app may ask for passkeys at this moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Still {
    Here,
    /// They are off, or bound to another name.
    Off,
    /// Its hostname is not production's any more.
    Left,
}

/// Asks the settings of `project`, whose passkeys are bound to `name`, about a page of `origin`. This process remembers
/// them for a while, and what somebody has just taken away must open nothing: whoever gets the hostname next could let
/// a device sign there.
pub async fn still(state: &AppState, project: Uuid, name: &str, origin: &str) -> AppResult<Still> {
    let page = Url::parse(origin).map_err(AppError::internal)?;
    let host = page.host_str().unwrap_or_default();
    let label = state.config.compute.apps_domain.as_deref().and_then(|apps| below(host, apps));
    Ok(match repo::enduser::passkeys_now(&state.db, project, name, host, label).await? {
        (false, _) => Still::Off,
        (true, false) => Still::Left,
        (true, true) => Still::Here,
    })
}

/// Where passkeys sign somebody in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    /// The project whose accounts they open; none: the workspace's pages.
    pub project: Option<Uuid>,
    /// The name that they are bound to.
    pub name: String,
    /// The origins whose pages may ask for one.
    pub origins: Vec<String>,
}

impl Site {
    /// The sign-in pages at `issuer`: the whole name of their host, and no other page.
    pub fn pages(issuer: &str) -> Option<Self> {
        let url = Url::parse(issuer).ok()?;
        let origins = vec![url.origin().ascii_serialization()];
        Some(Self { project: None, name: url.host_str()?.to_owned(), origins })
    }

    /// The pages of a project's app that may ask for the passkeys of its accounts: those on a hostname of production
    /// that is their name or below it. None while they are off, or when there is no such page.
    pub fn project(config: &Config, client: &Client) -> Option<Self> {
        let name = client.row.passkeys_rp_id.clone().filter(|name| client.row.passkeys && bindable(name))?;
        let hosts = client.automatic.production().filter(|host| covers(&name, host));
        let origins: Vec<String> = hosts.map(|host| config.edge_url(host)).collect();
        (!origins.is_empty()).then_some(Self { project: Some(client.row.project_id), name, origins })
    }

    /// On the pages a passkey is both steps, so there the device has to check who holds it.
    pub fn place(&self) -> Place<'_> {
        Place { name: &self.name, origins: &self.origins, verified: self.project.is_none() }
    }

    /// Whether the device has to check who holds it, as the browser is told.
    fn verification(&self) -> &'static str {
        if self.place().verified { "required" } else { "preferred" }
    }

    /// Seconds for which a question counts. One of the pages stands in the page and is for one browser only, so it
    /// counts for as long as the page: nobody has touched the device for nothing.
    fn lasts(&self) -> i64 {
        if self.project.is_none() { FLOW_TTL_S } else { ANSWER_S }
    }
}

// ------------------------------------------------------------------ the question

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    SignIn,
    Add,
}

/// What a device is asked. Anybody may ask, so nothing is stored: the challenge says itself until when it counts, with
/// a MAC over that and over everything that it is for. It works once, because its random part is written down with
/// what the answer does ([`Used`]).
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    pub site: &'a Site,
    pub purpose: Purpose,
    /// Who is asked: the browser on the pages, or the session that adds a passkey. Empty at an app's sign-in, where
    /// nobody is known yet.
    pub whom: &'a [u8],
}

/// Why an answer is to no question of ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unasked {
    /// Made up, or asked for something else.
    Unknown,
    /// It took too long.
    Over,
}

#[derive(Clone, Debug)]
pub struct Challenge {
    /// Its random part.
    pub id: Uuid,
    /// In seconds since 1970.
    pub ends_at: i64,
    bytes: Vec<u8>,
}

impl Question<'_> {
    pub fn ask(&self, macs: &Macs, now: OffsetDateTime) -> AppResult<Challenge> {
        let id = uuid::Builder::from_random_bytes(random_array()?).into_uuid();
        Ok(self.challenge(macs, id, now.unix_timestamp() + self.site.lasts()))
    }

    fn challenge(&self, macs: &Macs, id: Uuid, ends_at: i64) -> Challenge {
        let purpose: &[u8] = match self.purpose {
            Purpose::SignIn => b"passkey/sign-in/v1/",
            Purpose::Add => b"passkey/add/v1/",
        };
        let project = self.site.project.as_ref().map_or(&[][..], |project| &project.as_bytes()[..]);
        let mut bytes = [&id.as_bytes()[..], &ends_at.to_be_bytes()].concat();
        let mac = macs.mac(purpose, &[project, self.site.name.as_bytes(), self.whom, &bytes]);
        bytes.extend_from_slice(&mac);
        Challenge { id, ends_at, bytes }
    }

    /// The id of `challenge`, if it was asked just this and lasts.
    pub fn answered(&self, macs: &Macs, challenge: &[u8], now: OffsetDateTime) -> Result<Uuid, Unasked> {
        let (id, rest) = challenge.split_first_chunk::<16>().ok_or(Unasked::Unknown)?;
        let (ends_at, _) = rest.split_first_chunk::<8>().ok_or(Unasked::Unknown)?;
        let (id, ends_at) = (Uuid::from_bytes(*id), i64::from_be_bytes(*ends_at));
        if !bool::from(self.challenge(macs, id, ends_at).bytes.as_slice().ct_eq(challenge)) {
            return Err(Unasked::Unknown);
        }
        if ends_at <= now.unix_timestamp() { Err(Unasked::Over) } else { Ok(id) }
    }
}

impl Challenge {
    pub fn text(&self) -> String {
        BASE64URL_NOPAD.encode(&self.bytes)
    }

    /// What the browser's `get` takes. It names no passkey: whoever asks learns nothing, and the device offers what it
    /// has for the name.
    pub fn to_sign_in(&self, site: &Site) -> Value {
        json!({
            "challenge": self.text(),
            "timeout": ANSWER_S * 1000,
            "rpId": site.name,
            "userVerification": site.verification(),
        })
    }

    /// What the browser's `create` takes: a passkey that the device finds by itself. A device that has one of `known`
    /// makes no other.
    pub fn to_add(&self, site: &Site, holder: &Holder<'_>, known: &[Passkey]) -> Value {
        let known = known.iter().filter(|passkey| passkey.may_be_for(&site.name)).filter_map(|passkey| {
            let id = HEXLOWER.decode(passkey.credential_id.as_bytes()).ok()?;
            Some(json!({ "type": "public-key", "id": BASE64URL_NOPAD.encode(&id), "transports": passkey.transports }))
        });
        let mut options = json!({
            "challenge": self.text(),
            "timeout": ANSWER_S * 1000,
            "rp": { "id": site.name, "name": holder.at },
            "user": {
                "id": BASE64URL_NOPAD.encode(holder.id.to_string().as_bytes()),
                "name": holder.name,
                "displayName": holder.shown,
            },
            "pubKeyCredParams": ALGORITHMS.map(|alg| json!({ "type": "public-key", "alg": alg })),
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": site.verification(),
            },
            "attestation": "none",
        });
        let known: Vec<Value> = known.collect();
        if !known.is_empty() {
            options["excludeCredentials"] = known.into();
        }
        options
    }
}

/// Whose passkey a device makes.
#[derive(Clone, Copy, Debug)]
pub struct Holder<'a> {
    /// The account's id, or the person's: the passkey keeps it and says it at each sign-in.
    pub id: Uuid,
    /// What the device lists it under.
    pub name: &'a str,
    pub shown: &'a str,
    /// The app, or the workspace.
    pub at: &'a str,
}

/// SQL: writes down that the question `id` (SQL of a uuid) was answered. The row stays for two hours
/// ([`purge_expired`](super::store::purge_expired)), and no question counts for that long.
pub(crate) fn answered_sql(id: &str) -> String {
    format!(
        "INSERT INTO auth_private.challenges (id, kind, expires_at) \
         VALUES ({id}, 'webauthn', now() + interval '1 hour')"
    )
}

// ------------------------------------------------------------------ what is kept

crate::columns! {
    /// What is kept of the passkey `f`, as a sign-in reads it.
    pub struct Stored() {
        pub id: Uuid = "f.id",
        public_key: String = "encode(f.public_key, 'hex')",
        sign_count: i64 = "f.sign_count",
        backup_eligible: bool = "f.backup_eligible",
        holder_checked: bool = "f.holder_checked",
    }
}

crate::columns! {
    /// Somebody's passkey `f`, and whose it is.
    pub struct Held(user: &str, id: &str, unconfirmed: &str) {
        passkey: Stored = Stored::select(),
        pub user: Json<User> = user,
        /// The person's, or their account's: what the passkey says as well.
        id: Uuid = id,
        /// Nobody has shown yet that the address is theirs.
        pub unconfirmed: bool = unconfirmed,
    }
}

/// The person whose passkey for the pages of the name `$2` has the id `$1`, in hex.
static OF_A_PERSON: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT {held} FROM auth_private.factors f JOIN auth.users u ON u.id = f.user_id \
          WHERE f.kind = 'passkey' AND f.credential_id = decode($1, 'hex') AND f.rp_id = $2 \
            AND f.project_id IS NULL AND u.email IS NOT NULL",
        held = Held::select(USER_JSON, "u.id", "NOT u.email_verified"),
    )
});

/// The account of the project `$3` with such a passkey. Also one whose person has withdrawn their consent: they give
/// it again as they sign in to the app. A passkey without a name came with an import: what its device has signed is
/// for `$2`, so that is its name ([`store::enter`](super::store::enter) writes it down).
static OF_AN_ACCOUNT: LazyLock<String> = LazyLock::new(|| {
    let unconfirmed = "c.email IS NOT NULL AND c.email_confirmed_at IS NULL";
    format!(
        "SELECT {held} FROM auth_private.factors f JOIN auth.users u ON u.id = f.user_id \
           JOIN auth.consents c ON c.user_id = f.user_id AND c.project_id = f.project_id \
          WHERE f.kind = 'passkey' AND f.credential_id = decode($1, 'hex') AND (f.rp_id = $2 OR f.rp_id IS NULL) \
            AND f.project_id = $3::uuid AND c.deleted_at IS NULL AND {PERSON_STATUS} <> 'deleted'",
        held = Held::select(&user_json_in("$3::uuid"), ACCOUNT_ID, unconfirmed),
    )
});

/// Whose passkey has signed `shown`, which answers the question `asked` of `site`. `Err`: why it opens nothing. That is
/// for the log; whoever sent it gets one answer for all of it.
pub async fn proven(
    conn: &mut Conn,
    site: &Site,
    asked: Uuid,
    shown: &Shown,
) -> DbResult<Result<(Used, Held), String>> {
    let mut values = params![HEXLOWER.encode(&shown.credential_id), site.name];
    let sql = match site.project {
        Some(project) => {
            values.extend(params![project]);
            &OF_AN_ACCOUNT
        }
        None => &OF_A_PERSON,
    };
    let Some(held) = conn.row::<Held>(sql, values).await? else { return Ok(Err("nobody has it".to_owned())) };
    if shown.handle != held.id.to_string().as_bytes() {
        return Ok(Err("it is somebody else's than it says".to_owned()));
    }
    Ok(match held.passkey.proven(site, asked, shown) {
        Ok(used) if site.place().verified && !used.verified => Err(Refused::Verification.to_string()),
        Ok(used) => Ok((used, held)),
        Err(why) => Err(why.to_string()),
    })
}

impl Stored {
    /// It has signed `shown`, which answers the question `asked` of `site`.
    fn proven(&self, site: &Site, asked: Uuid, shown: &Shown) -> Result<Used, Refused> {
        let public_key = HEXLOWER.decode(self.public_key.as_bytes()).map_err(|_| Refused::Key)?;
        let proof = shown.proven(&Kept {
            public_key: &public_key,
            sign_count: self.sign_count,
            backup_eligible: self.backup_eligible,
            verified: self.holder_checked,
        })?;
        Ok(Used {
            asked,
            passkey: self.id,
            name: site.name.clone(),
            sign_count: proof.sign_count,
            backed_up: proof.backed_up,
            verified: proof.verified,
        })
    }
}

/// A passkey that has just proven who somebody is. [`store::enter`](super::store::enter) writes it down with the
/// session that it opens.
#[derive(Clone, Debug)]
pub struct Used {
    /// The id of the question.
    asked: Uuid,
    pub passkey: Uuid,
    name: String,
    sign_count: i64,
    backed_up: bool,
    /// The device has checked who holds it, now and when the passkey was added.
    pub verified: bool,
}

impl Used {
    /// The question, the passkey, its name, the device's counter, whether it is copied, and whether the holder was
    /// checked.
    pub(crate) fn params(&self) -> Vec<Option<String>> {
        params![self.asked, self.passkey, self.name, self.sign_count, self.backed_up, self.verified]
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    #[test]
    fn a_passkey_is_bound_to_a_name_that_lasts() {
        for name in ["auth.example.com", "kopi.auth.example.com", "shop.example", "nip.io.example.com", "xnip.io"] {
            assert!(bindable(name), "{name}");
        }
        for name in [
            "203.0.113.5",
            "2001:db8::5",
            "[2001:db8::5]",
            "localhost",
            "auth.203-0-113-5.nip.io",
            "kopi.auth.10.0.0.1.sslip.io",
            "nip.io",
            "auth.example.com.",
            "Auth.example.com",
            "auth.example.com:8443",
            "https://auth.example.com",
            "",
        ] {
            assert!(!bindable(name), "{name}");
        }
    }

    #[test]
    fn the_pages_are_one_name_and_one_origin() {
        let site = Site::pages("https://kopi.auth.example.com").unwrap();
        assert_eq!((site.name.as_str(), site.project), ("kopi.auth.example.com", None));
        assert_eq!(site.origins, ["https://kopi.auth.example.com"]);
        let ported = Site::pages("https://kopi.auth.example.com:8443").unwrap();
        assert_eq!(ported.name, site.name, "a passkey is bound to no port");
        assert_eq!(ported.origins, ["https://kopi.auth.example.com:8443"]);
        assert_eq!(Site::pages("kopi"), None);
        assert!(site.place().verified && !Site { project: Some(Uuid::nil()), ..site }.place().verified);
    }

    #[test]
    fn a_device_is_told_what_it_has_already() {
        let site = Site::pages("https://kopi.auth.example.com").unwrap();
        let question = Question { site: &site, purpose: Purpose::Add, whom: b"a session" };
        let asked = question.ask(&Macs::new([7; 32], Uuid::nil()), OffsetDateTime::now_utc()).unwrap();
        let known = |credential_id: &str, rp_id: Option<&str>| Passkey {
            id: Uuid::nil(),
            name: String::new(),
            rp_id: rp_id.map(str::to_owned),
            credential_id: credential_id.to_owned(),
            transports: vec!["usb".to_owned()],
            created_at: OffsetDateTime::UNIX_EPOCH,
            last_used_at: None,
        };
        let holder = Holder { id: Uuid::nil(), name: "ana@example.com", shown: "Ana", at: "Kopi" };
        let here = [
            known("00ff", Some("kopi.auth.example.com")),
            known("01ff", Some("auth.example.com")),
            known("02ff", None),
        ];
        let options = asked.to_add(&site, &holder, &here);
        assert_eq!(
            options,
            json!({
                "challenge": asked.text(),
                "timeout": 300_000,
                "rp": { "id": "kopi.auth.example.com", "name": "Kopi" },
                "user": {
                    "id": "MDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAw",
                    "name": "ana@example.com",
                    "displayName": "Ana",
                },
                "pubKeyCredParams": [
                    { "type": "public-key", "alg": -7 },
                    { "type": "public-key", "alg": -8 },
                    { "type": "public-key", "alg": -257 },
                ],
                "excludeCredentials": [
                    { "type": "public-key", "id": "AP8", "transports": ["usb"] },
                    { "type": "public-key", "id": "Av8", "transports": ["usb"] },
                ],
                "authenticatorSelection": {
                    "residentKey": "required",
                    "requireResidentKey": true,
                    "userVerification": "required",
                },
                "attestation": "none",
            })
        );
        assert_eq!(asked.to_sign_in(&Site { project: Some(Uuid::nil()), ..site })["userVerification"], "preferred");
    }

    #[test]
    fn a_question_is_answered_for_what_it_was_asked() {
        let workspace = Uuid::now_v7();
        let macs = Macs::new([7; 32], workspace);
        let (site, now) = (Site::pages("https://kopi.auth.example.com").unwrap(), OffsetDateTime::now_utc());
        let question = Question { site: &site, purpose: Purpose::SignIn, whom: b"a browser" };
        let asked = question.ask(&macs, now).unwrap();
        assert_eq!(question.answered(&macs, &asked.bytes, now), Ok(asked.id));
        assert_ne!(question.ask(&macs, now).unwrap().id, asked.id);

        let elsewhere = Site { name: "auth.example.com".to_owned(), ..site.clone() };
        let project = |project| Site { project: Some(Uuid::from_u128(project)), ..site.clone() };
        let (shop, blog) = (project(1), project(2));
        let others = [
            Question { purpose: Purpose::Add, ..question },
            Question { whom: b"another", ..question },
            Question { whom: b"", ..question },
            Question { site: &elsewhere, ..question },
            Question { site: &shop, ..question },
        ];
        for other in others {
            assert_eq!(other.answered(&macs, &asked.bytes, now), Err(Unasked::Unknown), "{other:?}");
        }
        let of_shop = Question { site: &shop, ..question };
        let shops = of_shop.ask(&macs, now).unwrap();
        assert_eq!(of_shop.answered(&macs, &shops.bytes, now), Ok(shops.id));
        assert_eq!(Question { site: &blog, ..question }.answered(&macs, &shops.bytes, now), Err(Unasked::Unknown));
        for macs in [Macs::new([7; 32], Uuid::now_v7()), Macs::new([8; 32], workspace)] {
            assert_eq!(question.answered(&macs, &asked.bytes, now), Err(Unasked::Unknown));
        }

        // Nothing of it can be changed, its end neither.
        for bit in 0..asked.bytes.len() * 8 {
            let mut bytes = asked.bytes.clone();
            bytes[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(question.answered(&macs, &bytes, now), Err(Unasked::Unknown), "bit {bit}");
        }
        for length in 0..asked.bytes.len() {
            assert_eq!(question.answered(&macs, &asked.bytes[..length], now), Err(Unasked::Unknown), "{length} bytes");
        }
        let longer = [&asked.bytes[..], &[0]].concat();
        assert_eq!(question.answered(&macs, &longer, now), Err(Unasked::Unknown));

        assert_eq!((site.lasts(), shop.lasts()), (3600, 300));
        let last = now + Duration::seconds(site.lasts() - 1);
        assert_eq!(question.answered(&macs, &asked.bytes, last), Ok(asked.id));
        assert_eq!(question.answered(&macs, &asked.bytes, last + Duration::seconds(1)), Err(Unasked::Over));
    }
}
