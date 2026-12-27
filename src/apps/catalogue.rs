//! The apps that install with one click (apps.md "Catalogue"): `catalog.tar.gz` of the public
//! repository `oxarium/apps`, its compose files, their settings and logos.
//!
//! A release carries the newest one, compiled in. Once a day one of the consoles asks for a newer
//! one (`APPS_CATALOG_URL`) and stores it for all of them. No request waits for that. Whichever of
//! the two is newer is read when somebody asks for apps, by one request for all that ask at the same
//! time, and is forgotten when nobody has for a while.
//!
//! Everybody can propose an app, so an archive is read as if a stranger had made it, and one that
//! holds what it should not changes nothing: the one before stays. An app that this version cannot
//! read is left out, and the others are there.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as Slot;
use std::fmt;
use std::io::{BufReader, Read};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use data_encoding::HEXLOWER;
use oxa_compose::{Code, Finding, Given, Plan, Question, Settings, Version};
use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::Mutex;

use super::archive::Archive;
use crate::crypto::sha256;
use crate::error::{AppError, AppResult};
use crate::outbound::{self, Request};
use crate::repo::app_catalogue as repo;
use crate::state::AppState;

/// The one that this release carries. The release workflow puts it here; every other build carries
/// an empty file, which is none.
static CARRIED: &[u8] = include_bytes!("catalog.tar.gz");
static CARRIED_AT: LazyLock<Option<OffsetDateTime>> = LazyLock::new(|| {
    #[derive(Deserialize)]
    struct Head {
        #[serde(with = "time::serde::rfc3339")]
        generated_at: OffsetDateTime,
    }
    let mut archive = Archive::new(CARRIED, UNPACKED_MAX);
    while archive.next_file().ok()??.0 != FILE {}
    let head: Head = serde_json::from_reader(BufReader::new(archive)).ok()?;
    Some(head.generated_at)
});

/// What an archive says about its apps.
const FILE: &str = "catalog.json";
/// The address of the newest one, unless `APPS_CATALOG_URL` says another.
pub const NEWEST: &str = "https://github.com/oxarium/apps/releases/latest/download/catalog.tar.gz";

/// Limits of an archive. Its makers have smaller ones.
pub const PACKED_MAX: usize = 8 << 20;
pub const UNPACKED_MAX: u64 = 32 << 20;
const APPS_MAX: usize = 1000;
/// All that the archive says about one app, as JSON.
const APP_MAX: usize = 512 * 1024;
const TEXT_MAX: usize = 64 * 1024;
const LOGO_MAX: u64 = 128 * 1024;
/// A logo that is a PNG has so many pixels at most in each direction.
const PIXELS_MAX: u32 = 1024;

const REDIRECTS_MAX: usize = 5;
const DOWNLOAD: Duration = Duration::from_secs(60);
/// A console looks so long after its start whether it is time to ask, and then so often.
const FIRST_LOOK: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_secs(300);
/// Another console may have stored a newer one: after so long somebody's question looks for it.
pub const LOOK_AGAIN: Duration = Duration::from_secs(10);
/// The catalogue is forgotten when nobody has asked for it for so long.
pub const UNUSED: Duration = Duration::from_secs(300);

/// What the API calls them. A newer catalogue may have more.
const CATEGORIES: [&str; 16] = [
    "ai",
    "analytics",
    "automation",
    "business",
    "chat",
    "database",
    "development",
    "documents",
    "email",
    "files",
    "media",
    "monitoring",
    "reading",
    "security",
    "website",
    OTHER,
];
const OTHER: &str = "other";

/// This version of Oxarium, for apps that need a newer one.
pub fn ours() -> Version {
    Version::read(env!("CARGO_PKG_VERSION")).unwrap_or(Version([0; 3]))
}

/// All apps that this server can install.
pub struct Catalogue {
    /// When its makers made it. None: there is no catalogue.
    pub generated_at: Option<OffsetDateTime>,
    /// The answer of `GET /v1/apps`, and what it is known by.
    pub list: Bytes,
    pub etag: String,
    apps: BTreeMap<String, Arc<Entry>>,
}

/// One app.
pub struct Entry {
    pub slug: String,
    pub name: String,
    /// Another one when an install would become something else.
    pub revision: String,
    pub updated_at: OffsetDateTime,
    /// Its `docker-compose.yml`.
    pub compose: String,
    /// Its `oxarium.json`: [`Settings::of_catalogue`] has read it once.
    pub settings: Box<RawValue>,
    /// By their names in the compose file.
    pub images: BTreeMap<String, Image>,
    pub questions: Vec<Question>,
    /// The variables that a project gets when it is added to one (addons.md). None: that cannot be.
    pub gives: Vec<String>,
    /// It can be a project of its own.
    pub alone: bool,
    /// What a server without any of its images downloads.
    pub download_bytes: i64,
    pub logo: Logo,
}

/// An image as its makers have tested it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Image {
    /// `sha256:…` for linux/amd64.
    pub digest: String,
    /// What a server downloads for it.
    pub bytes: i64,
}

pub struct Logo {
    pub bytes: Bytes,
    pub media_type: &'static str,
    /// Of its bytes. It stands in the address, so that a browser keeps the picture for good.
    pub hash: String,
}

impl Entry {
    pub fn logo_url(&self) -> String {
        format!("/v1/apps/{}/logo?v={}", self.slug, self.logo.hash)
    }
}

/// An app that is not listed, by its slug or its number, and why.
pub type LeftOut = (String, String);

impl Catalogue {
    pub fn get(&self, slug: &str) -> Option<&Arc<Entry>> {
        self.apps.get(slug)
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    /// Reads all of it. Err: it is not used at all, and why.
    pub fn read(packed: &[u8]) -> Result<(Self, Vec<LeftOut>), String> {
        let mut archive = Archive::new(packed, UNPACKED_MAX);
        let mut file: Option<File> = None;
        let mut logos = BTreeMap::new();
        while let Some((name, bytes)) = archive.next_file().map_err(|e| e.to_string())? {
            if name == FILE && file.is_none() {
                let text = serde_json::from_reader(BufReader::new(&mut archive));
                file = Some(text.map_err(|e| format!("{FILE}: {}", misread(&e)))?);
            } else if name.starts_with("logos/") && bytes <= LOGO_MAX {
                let mut logo = Vec::new();
                archive.read_to_end(&mut logo).map_err(|e| e.to_string())?;
                logos.insert(name, logo);
            }
        }
        let File { format, generated_at, apps: texts } = file.ok_or_else(|| format!("there is no {FILE} in it"))?;
        if format != 1 {
            return Err(format!("its format is {format}, and this version of Oxarium reads 1"));
        }
        if texts.len() > APPS_MAX {
            return Err(format!("there are more than {APPS_MAX} apps in it"));
        }
        let (mut apps, mut left_out) = (BTreeMap::new(), Vec::new());
        let mut list = Vec::new();
        for (n, text) in texts.into_iter().enumerate() {
            let mut known = format!("no. {}", n + 1);
            match app(&text, &mut known, &mut logos) {
                Ok(Some((entry, summary))) => match apps.entry(entry.slug.clone()) {
                    Slot::Vacant(slot) => {
                        slot.insert(Arc::new(entry));
                        list.push(summary);
                    }
                    Slot::Occupied(_) => left_out.push((known, "another app has this name".to_owned())),
                },
                Ok(None) => {}
                Err(why) => left_out.push((known, why)),
            }
        }
        // An empty shop is no news: they have changed what this version does not know.
        if apps.is_empty() {
            return Err(match left_out.into_iter().next() {
                Some((app, why)) => format!("no app in it can be read. {app}: {why}"),
                None => "there is no app in it".to_owned(),
            });
        }
        Ok((Self::of(Some(generated_at), apps, &list), left_out))
    }

    fn of(generated_at: Option<OffsetDateTime>, apps: BTreeMap<String, Arc<Entry>>, list: &[Box<RawValue>]) -> Self {
        #[derive(Serialize)]
        struct AppList<'a> {
            data: &'a [Box<RawValue>],
            #[serde(with = "time::serde::rfc3339::option")]
            generated_at: Option<OffsetDateTime>,
        }
        let list = serde_json::to_vec(&AppList { data: list, generated_at }).unwrap_or_default();
        Self { generated_at, etag: format!("\"{}\"", hash(&list)), list: list.into(), apps }
    }
}

fn hash(bytes: &[u8]) -> String {
    HEXLOWER.encode(&sha256(bytes)[..12])
}

/// Where it stops being what it should be. What serde says can have a text of the file in it.
fn misread(error: &serde_json::Error) -> String {
    if error.is_io() {
        return error.to_string();
    }
    let (line, column) = (error.line(), error.column());
    format!("this version of Oxarium cannot read it at line {line}, column {column}")
}

/// `catalog.json`. A key that is not named here is passed over.
#[derive(Deserialize)]
struct File {
    format: u32,
    #[serde(with = "time::serde::rfc3339")]
    generated_at: OffsetDateTime,
    #[serde(deserialize_with = "texts")]
    apps: Vec<Box<RawValue>>,
}

/// The apps, each one as it stands there: one that is wrong does not end the reading of the others.
/// Of too many there is one more than [`APPS_MAX`].
fn texts<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<Box<RawValue>>, D::Error> {
    struct Texts;

    impl<'de> Visitor<'de> for Texts {
        type Value = Vec<Box<RawValue>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of apps")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut from: A) -> Result<Self::Value, A::Error> {
            let mut texts = Vec::new();
            while texts.len() <= APPS_MAX
                && let Some(text) = from.next_element()?
            {
                texts.push(text);
            }
            while from.next_element::<IgnoredAny>()?.is_some() {}
            Ok(texts)
        }
    }

    from.deserialize_seq(Texts)
}

/// One of `apps` in `catalog.json`.
#[derive(Deserialize)]
struct Text {
    revision: String,
    #[serde(with = "time::serde::rfc3339")]
    updated_at: OffsetDateTime,
    settings: Box<RawValue>,
    compose: String,
    logo: String,
    images: BTreeMap<String, Image>,
}

/// An app, and what the list says of it. `known` becomes its slug as soon as that is one. None: it
/// needs a newer Oxarium.
fn app(
    text: &RawValue,
    known: &mut String,
    logos: &mut BTreeMap<String, Vec<u8>>,
) -> Result<Option<(Entry, Box<RawValue>)>, String> {
    #[derive(Deserialize)]
    struct Named {
        slug: String,
    }

    if text.get().len() > APP_MAX {
        return Err("it is too long".to_owned());
    }
    let slug = serde_json::from_str::<Named>(text.get()).map_err(|e| misread(&e))?.slug;
    if !is_slug(&slug) {
        return Err("its slug is none".to_owned());
    }
    known.clone_from(&slug);
    let Text { revision, updated_at, settings, compose, logo, images } =
        serde_json::from_str(text.get()).map_err(|e| misread(&e))?;
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    if !(1..=64).contains(&revision.len()) || !revision.bytes().all(word) {
        return Err("its revision is none".to_owned());
    }
    if compose.len() > TEXT_MAX {
        return Err("its compose file is longer than 64 KiB".to_owned());
    }
    let said = |findings: Vec<Finding>| findings.first().map_or_else(String::new, ToString::to_string);
    let Some(read) = Settings::of_catalogue(settings.get(), ours()).map_err(said)? else { return Ok(None) };
    if let Some(key) = read.missing().first() {
        return Err(format!("its settings have no `{key}`"));
    }
    let given = Given { settings: Some(&read), catalogue: true, ..Given::default() };
    let plan = Plan::of(&compose, &given).map_err(|finding| finding.to_string())?;
    if let Some(wrong) = plan.errors.iter().find(|finding| finding.code != Code::NeedsAnswer) {
        return Err(wrong.to_string());
    }
    // Two services of one image download it once.
    let used: BTreeMap<&str, Option<&Image>> =
        plan.services.iter().map(|service| (&*service.image, images.get(&*service.image))).collect();
    let mut download_bytes = 0_i64;
    for image in used.into_values() {
        let fits = image.filter(|image| is_digest(&image.digest) && image.bytes >= 0);
        download_bytes = download_bytes.saturating_add(fits.ok_or("the digest of an image is missing")?.bytes);
    }
    let logo = logos.remove(&logo).ok_or("its logo is missing, or too large")?;
    let logo = Logo::of(logo).ok_or("its logo is neither an SVG nor a small PNG")?;
    let entry = Entry {
        name: read.name.clone().unwrap_or_default(),
        slug,
        revision,
        updated_at: updated_at.to_offset(UtcOffset::UTC),
        compose,
        settings,
        images,
        questions: plan.questions,
        gives: read.gives.iter().map(|(name, _)| name.clone()).collect(),
        alone: read.alone(),
        download_bytes,
        logo,
    };
    let summary = serde_json::value::to_raw_value(&Summary::of(&entry, &read)).map_err(|e| e.to_string())?;
    Ok(Some((entry, summary)))
}

/// 2 to 40 small letters, digits and `-`, the first no `-`: it stands in addresses.
pub fn is_slug(slug: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (2..=40).contains(&slug.len()) && !slug.starts_with('-') && slug.bytes().all(word)
}

fn is_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

impl Logo {
    /// By what it is, whatever its name says. A browser draws it without scripts and without anything
    /// from elsewhere (`GET /v1/apps/{slug}/logo`), so only what draws without an end is refused here.
    fn of(bytes: Vec<u8>) -> Option<Self> {
        const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
        let media_type = if bytes.starts_with(PNG) {
            let pixels = |at: usize| Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
            [pixels(16)?, pixels(20)?].iter().all(|side| (1..=PIXELS_MAX).contains(side)).then_some("image/png")?
        } else {
            let text = std::str::from_utf8(&bytes).ok()?;
            // An entity may stand for ten others.
            (text.contains("<svg") && !text.contains("<!ENTITY")).then_some("image/svg+xml")?
        };
        Some(Self { hash: hash(&bytes), media_type, bytes: bytes.into() })
    }
}

/// `AppSummary` of the API.
#[derive(Serialize)]
struct Summary<'a> {
    slug: &'a str,
    name: &'a str,
    description: &'a str,
    category: &'a str,
    tags: &'a [String],
    memory_mb: u32,
    managed: &'static [&'static str],
    gives: &'a [String],
    alone: bool,
    logo_url: String,
    revision: &'a str,
    translations: Translations,
}

/// `AppTranslations` of the API: what a person reads of an app in other languages, by their codes.
pub type Translations = BTreeMap<String, Translated>;

#[derive(Serialize)]
pub struct Translated {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    ask: BTreeMap<String, String>,
}

pub fn translations(settings: &Settings) -> Translations {
    let of = |(language, texts): &(String, oxa_compose::Translation)| {
        let (description, note) = (texts.description.clone(), texts.note.clone());
        (language.clone(), Translated { description, note, ask: texts.ask.iter().cloned().collect() })
    };
    settings.translations.iter().map(of).collect()
}

impl<'a> Summary<'a> {
    fn of(entry: &'a Entry, settings: &'a Settings) -> Self {
        let category = settings.category.as_deref().unwrap_or_default();
        Self {
            slug: &entry.slug,
            name: &entry.name,
            description: settings.description.as_deref().unwrap_or_default(),
            category: if CATEGORIES.contains(&category) { category } else { OTHER },
            tags: &settings.tags,
            memory_mb: settings.memory.unwrap_or_default(),
            managed: if settings.managed.as_ref().is_some_and(|m| !m.is_empty()) { &["postgres"] } else { &[] },
            gives: &entry.gives,
            alone: entry.alone,
            logo_url: entry.logo_url(),
            revision: &entry.revision,
            translations: translations(settings),
        }
    }
}

/// `App` of the API: one app as `GET /v1/apps/{slug}` answers it.
pub fn page(entry: &Entry) -> AppResult<Vec<u8>> {
    #[derive(Serialize)]
    struct App<'a> {
        #[serde(flatten)]
        summary: Summary<'a>,
        website: &'a str,
        docs: Option<&'a str>,
        source: Option<&'a str>,
        #[serde(with = "time::serde::rfc3339")]
        updated_at: OffsetDateTime,
        compose: &'a str,
        settings: &'a RawValue,
        download_bytes: i64,
        questions: Vec<Asked<'a>>,
    }

    #[derive(Serialize)]
    struct Asked<'a> {
        name: &'a str,
        label: &'a str,
        #[serde(rename = "type")]
        kind: &'static str,
        choices: &'a [String],
        default: Option<&'a str>,
        optional: bool,
        generated: bool,
    }

    let unread = || AppError::internal("an app of the catalogue cannot be read again");
    let settings = Settings::of_catalogue(entry.settings.get(), ours()).ok().flatten().ok_or_else(unread)?;
    let questions = entry.questions.iter().map(|question| Asked {
        name: &question.name,
        label: &question.label,
        kind: question.kind.as_str(),
        choices: &question.choices,
        default: question.default.as_deref(),
        optional: question.optional,
        generated: question.generated,
    });
    serde_json::to_vec(&App {
        summary: Summary::of(entry, &settings),
        website: settings.website.as_deref().unwrap_or_default(),
        docs: settings.docs.as_deref(),
        source: settings.source.as_deref(),
        updated_at: entry.updated_at,
        compose: &entry.compose,
        settings: &entry.settings,
        download_bytes: entry.download_bytes,
        questions: questions.collect(),
    })
    .map_err(AppError::internal)
}

/// What `oxarium-backend apps` says: the release workflow looks whether the binary carries one.
pub fn carried() -> Result<(Catalogue, Vec<LeftOut>), String> {
    Catalogue::read(CARRIED)
}

/// The catalogue, while people look at it.
#[derive(Default)]
pub struct Keeper(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    now: Option<Now>,
    /// The one whose missing apps the log has named.
    told: Option<OffsetDateTime>,
}

struct Now {
    catalogue: Arc<Catalogue>,
    /// When the stored one was made that was there at the last look.
    stored: Option<OffsetDateTime>,
    looked: Instant,
    used: Instant,
}

impl Keeper {
    /// Forgets the catalogue when nobody has asked for it for so long ([`UNUSED`]).
    pub fn forget_unused(&self, since: Duration) {
        // Whoever holds the lock is somebody who asks.
        let Ok(mut kept) = self.0.try_lock() else { return };
        if kept.now.as_ref().is_some_and(|now| now.used.elapsed() >= since) {
            kept.now = None;
        }
    }
}

/// The app with this slug, as `GET /v1/apps` lists it.
pub async fn get(state: &AppState, slug: &str) -> AppResult<Option<Arc<Entry>>> {
    Ok(list(state).await?.get(slug).cloned())
}

/// The newest catalogue that this server has.
pub async fn list(state: &AppState) -> AppResult<Arc<Catalogue>> {
    // Whoever comes while it is read waits here for the one who reads it.
    let mut kept = state.apps.catalogue.0.lock().await;
    let asked = Instant::now();
    if let Some(now) = &mut kept.now
        && asked.saturating_duration_since(now.looked) < LOOK_AGAIN
    {
        now.used = asked;
        return Ok(now.catalogue.clone());
    }
    let stored = repo::generated_at(&state.db).await?;
    if let Some(now) = &mut kept.now
        && now.stored == stored
    {
        (now.looked, now.used) = (asked, asked);
        return Ok(now.catalogue.clone());
    }
    let file = if stored > *CARRIED_AT { repo::file(&state.db).await? } else { None };
    let read = move || {
        // The carried one steps in for a stored one that this version cannot read: a later version
        // may have stored it before it was taken back.
        let packed = file.as_deref().into_iter().chain([CARRIED]).filter(|packed| !packed.is_empty());
        packed.map(Catalogue::read).find_map(|read| {
            read.inspect_err(|why| tracing::warn!(%why, "the catalogue of apps that is here cannot be read")).ok()
        })
    };
    let read = tokio::task::spawn_blocking(read).await.map_err(AppError::internal)?;
    let (catalogue, left_out) = read.unwrap_or_else(|| (Catalogue::of(None, BTreeMap::new(), &[]), Vec::new()));
    if kept.told != catalogue.generated_at {
        for (app, why) in &left_out {
            tracing::warn!(%app, %why, "an app of the catalogue is left out");
        }
        kept.told = catalogue.generated_at;
    }
    let catalogue = Arc::new(catalogue);
    kept.now = Some(Now { catalogue: catalogue.clone(), stored, looked: asked, used: asked });
    Ok(catalogue)
}

/// Asks for a newer catalogue, day after day. None: `APPS_CATALOG_URL` is off.
pub fn spawn(state: &AppState) -> Option<tokio::task::JoinHandle<()>> {
    let url = state.config.apps_catalog_url.clone()?;
    let state = state.clone();
    Some(tokio::spawn(async move {
        // Not at once: a start has more important things to do.
        let mut wait = FIRST_LOOK;
        loop {
            tokio::time::sleep(wait).await;
            wait = TICK;
            if let Err(error) = ask(&state, &url).await
                && !crate::http::inflight::starved(&error, "the catalogue of apps")
            {
                tracing::warn!(%error, "looking for a newer catalogue of apps failed");
            }
        }
    }))
}

/// Asks when it is time to, and stores what comes when it is newer than what is here.
pub async fn ask(state: &AppState, url: &str) -> AppResult<()> {
    let carried = *CARRIED_AT;
    {
        let _turn = state.turns.take("the catalogue of apps").await;
        repo::begin(&state.db, carried).await?;
        if !repo::take_turn(&state.db).await? {
            return Ok(());
        }
    }
    let packed = match download(state, url).await {
        Ok(packed) => packed,
        Err(why) => {
            tracing::warn!(%why, "the newest catalogue of apps did not come, and in an hour it is asked for again");
            return Ok(());
        }
    };
    let bytes = packed.clone();
    let read = tokio::task::spawn_blocking(move || Catalogue::read(&bytes)).await.map_err(AppError::internal)?;
    let _turn = state.turns.take("the catalogue of apps").await;
    // One from the day after tomorrow would keep all others out until then.
    let latest = OffsetDateTime::now_utc() + time::Duration::DAY;
    match read.map(|(catalogue, _)| (catalogue.generated_at, catalogue.len())) {
        Ok((Some(at), apps)) if at <= latest => {
            if Some(at) > carried && repo::store(&state.db, at, &packed).await? {
                tracing::info!(apps, "there is a newer catalogue of apps");
                state.apps.catalogue.forget_unused(Duration::ZERO);
            }
        }
        Ok(_) => tracing::warn!("the newest catalogue of apps says that it was made in the future, so it is not used"),
        Err(why) => tracing::warn!(%why, "the newest catalogue of apps cannot be read, so the one before stays"),
    }
    Ok(repo::asked(&state.db).await?)
}

async fn download(state: &AppState, url: &str) -> Result<Bytes, String> {
    let mut url: url::Url = url.parse().map_err(|_| "its address is none")?;
    for _ in 0..=REDIRECTS_MAX {
        let request = Request { max_bytes: PACKED_MAX, timeout: DOWNLOAD, ..Request::get(url.as_str()) };
        // It goes to public addresses only, and only with https.
        let answer = outbound::fetch(state, request).await.map_err(|e| e.to_string())?;
        match answer.status.as_u16() {
            200 => return Ok(answer.body),
            301 | 302 | 303 | 307 | 308 => {
                let to = answer.header("location").and_then(|to| url.join(to).ok()).ok_or("it leads nowhere")?;
                if url.scheme() == "https" && to.scheme() != "https" {
                    return Err("it leads to an address without https".to_owned());
                }
                url = to;
            }
            status => return Err(format!("the answer was {status}")),
        }
    }
    Err("it leads from one address to the next".to_owned())
}
