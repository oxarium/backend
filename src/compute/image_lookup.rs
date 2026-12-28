//! What an image of a compose file is (apps.md "Looking up an image"): the digest of its version for
//! linux/amd64, its size, and what it says about itself. Without a login, so only of images that
//! everybody may pull.
//!
//! The name of an image leads to any server, and that one names others: who gives out its tokens,
//! where its files lie. So every request goes through [`outbound`], and what comes for a digest is
//! taken only when it has that digest.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use data_encoding::HEXLOWER;
use futures_util::StreamExt;
use hyper::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};

use super::registry::{Challenge, challenge, endpoint_of, is_registry_host, outbound_plain, token_in, token_url};
use crate::cache::TtlCache;
use crate::crypto::sha256;
use crate::outbound::{self, FetchError, Request, Response};
use crate::state::AppState;

const DOCKER_HUB: &str = "docker.io";
/// So many images of one call are asked for at a time, and so many of all calls together.
const AT_A_TIME: usize = 8;
const AT_A_TIME_ALL: usize = 64;
/// All requests of one call together: a person waits for it, and the API gives a request 30 seconds.
const ONE_CALL: Duration = Duration::from_secs(25);
/// A redirect and a token are one step each.
const STEPS_MAX: usize = 6;
/// A list of versions, a manifest or a config is no longer than this.
const ANSWER_MAX: usize = 1 << 20;
const TOKEN_ANSWER_MAX: usize = 64 * 1024;
const MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, \
                         application/vnd.docker.distribution.manifest.list.v2+json, \
                         application/vnd.oci.image.manifest.v1+json, \
                         application/vnd.docker.distribution.manifest.v2+json";

/// What a digest names never changes, so it is asked for once a day: Docker Hub counts such requests.
const KNOWN_FOR: Duration = Duration::from_secs(24 * 3600);
const KNOWN_MAX: usize = 512;
/// An image with more words than a usual one is asked for each time.
const KNOWN_WORDS_MAX: usize = 4 * 1024;
/// A registry that takes no more requests is left alone for so long: a page that shows an app asks for its images again
/// and again.
const BUSY_FOR: Duration = Duration::from_secs(60);
const BUSY_MAX: usize = 64;
/// All words of an image that are kept, and what else of it is.
const WORDS_MAX: usize = 32 * 1024;
const VOLUMES_MAX: usize = 32;
const PATH_MAX: usize = 1024;
const PORTS_MAX: usize = 64;

/// An image as a compose file names it, read by Docker's rules: `postgres` is
/// `docker.io/library/postgres:latest`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ImageRef {
    /// `docker.io`, `registry.example.com:5000`.
    host: String,
    /// `library/postgres`, `acme/tools/web`.
    repository: String,
    tag: Option<String>,
    digest: Option<String>,
}

impl ImageRef {
    /// `None`: that is no name of an image.
    pub fn parse(text: &str) -> Option<Self> {
        let (name, digest) = match text.split_once('@') {
            Some((name, digest)) => (name, Some(digest)),
            None => (text, None),
        };
        // A colon in front of the last slash is the port of the registry.
        let (name, tag) = match name.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') => (name, Some(tag)),
            _ => (name, None),
        };
        let (host, path) = match name.split_once('/') {
            Some((host, path)) if host.contains(['.', ':']) || host == "localhost" => (host, path),
            _ => (DOCKER_HUB, name),
        };
        let host = match host.to_ascii_lowercase() {
            host if host == "index.docker.io" => DOCKER_HUB.to_owned(),
            host => host,
        };
        let short = host == DOCKER_HUB && !path.contains('/');
        let repository = if short { format!("library/{path}") } else { path.to_owned() };
        let valid = is_registry_host(&host)
            && repository.split('/').all(is_part)
            && host.len() + repository.len() < 255
            && tag.is_none_or(is_tag)
            && digest.is_none_or(is_digest);
        valid.then(|| Self { host, repository, tag: tag.map(str::to_owned), digest: digest.map(str::to_owned) })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// The one that it names itself.
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// Without its tag and its digest.
    fn name(&self) -> String {
        format!("{}/{}", self.host, self.repository)
    }

    /// The image with the digest that was found for it, as a deployment keeps it.
    pub fn at(&self, digest: &str) -> String {
        let tag = self.tag.as_deref().map(|tag| format!(":{tag}")).unwrap_or_default();
        format!("{}{tag}@{digest}", self.name())
    }
}

/// A part of a repository's name: small letters and digits, with `.`, `_`, `__` or any number of `-`
/// between them.
fn is_part(part: &str) -> bool {
    let word = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let between = |text: &str| matches!(text, "" | "." | "_" | "__") || text.bytes().all(|b| b == b'-');
    part.starts_with(word) && part.ends_with(word) && part.split(word).all(between)
}

fn is_tag(tag: &str) -> bool {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    tag.len() <= 128 && tag.bytes().next().is_some_and(word) && tag.bytes().all(|b| word(b) || matches!(b, b'.' | b'-'))
}

fn is_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// An image as it is now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// `sha256:…` of its version for linux/amd64.
    pub digest: String,
    /// What a server downloads for it.
    pub bytes: i64,
    pub config: ImageConfig,
}

/// What an image says about itself, as far as a compose file may leave it open.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageConfig {
    /// The paths of its `VOLUME`s.
    pub volumes: Vec<String>,
    /// The TCP ports that it `EXPOSE`s, the lowest first.
    pub ports: Vec<u16>,
    /// Its `CMD`.
    pub command: Vec<String>,
    pub health: Option<ImageHealth>,
}

impl ImageConfig {
    /// What its words take in memory.
    fn size(&self) -> usize {
        let test = self.health.iter().flat_map(|health| &health.test);
        self.volumes.iter().chain(&self.command).chain(test).map(|word| word.len() + size_of::<String>()).sum()
    }
}

/// Its `HEALTHCHECK`. The times are in nanoseconds and 0 is none, as Docker writes them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageHealth {
    /// `CMD …`, `CMD-SHELL …` or `NONE`.
    pub test: Vec<String>,
    pub interval: i64,
    pub timeout: i64,
    pub start_period: i64,
    pub retries: i64,
}

/// Why an image cannot be had. As text it is a sentence for a person, without the image's name: that
/// is a value of somebody's file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupError {
    /// There is none, or only for those who sign in.
    NotFound,
    /// It has no version for linux/amd64, only for these.
    WrongPlatform(Vec<String>),
    /// Something else has this name: a chart, a very old image.
    NotAnImage,
    /// The registry counts its visitors' requests, and this server's are used up.
    TooMany { docker_hub: bool },
    /// The registry could not be asked, and why.
    Unreachable(&'static str),
}

impl LookupError {
    /// The word of the API (`AppFinding.code`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongPlatform(_) => "image_wrong_platform",
            _ => "image_not_found",
        }
    }
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str(
                "There is no such image that everybody may pull. Check its name and its tag; one that needs a login \
                 cannot be used here",
            ),
            Self::WrongPlatform(others) if others.is_empty() => {
                f.write_str("This image has no version for linux/amd64, which it needs to run here")
            }
            Self::WrongPlatform(others) => write!(
                f,
                "This image has no version for linux/amd64, which it needs to run here, only for {}",
                others.join(", ")
            ),
            Self::NotAnImage => f.write_str("What has this name is not the image of a container"),
            Self::TooMany { docker_hub: true } => f.write_str(
                "Docker Hub takes no more requests from this server for now: without a login it allows only so many of \
                 them. Try again in an hour",
            ),
            Self::TooMany { docker_hub: false } => {
                f.write_str("The image's registry takes no more requests from this server for now. Try again later")
            }
            Self::Unreachable(why) => write!(f, "The image's registry could not be asked: {why}"),
        }
    }
}

impl std::error::Error for LookupError {}

/// What the process keeps for all lookups.
pub struct Images {
    /// Images by their names and the digests that their registries gave for them.
    known: TtlCache<(String, String), Resolved>,
    /// The registries that take no more requests for now, by their hosts, and whether that is Docker Hub's word.
    busy: TtlCache<String, bool>,
    turns: Semaphore,
}

impl Default for Images {
    fn default() -> Self {
        Self {
            known: TtlCache::new(KNOWN_FOR, KNOWN_MAX),
            busy: TtlCache::new(BUSY_FOR, BUSY_MAX),
            turns: Semaphore::new(AT_A_TIME_ALL),
        }
    }
}

impl Images {
    /// What the image's registry has just said when it takes no more requests, unless this one needs none: then nobody
    /// has to ask it.
    pub fn refused(&self, image: &ImageRef) -> Option<LookupError> {
        let docker_hub = self.busy.get(&image.host)?;
        let is_known = |digest: &String| self.known.get(&(image.name(), digest.clone())).is_some();
        (!image.digest.as_ref().is_some_and(is_known)).then_some(LookupError::TooMany { docker_hub })
    }
}

/// What each of `images` is now, in their order. It takes [`ONE_CALL`] at most.
pub async fn resolve(state: &AppState, images: &[ImageRef]) -> Vec<Result<Resolved, LookupError>> {
    let mut asked: Vec<&ImageRef> = Vec::new();
    for image in images {
        if !asked.contains(&image) {
            asked.push(image);
        }
    }
    let until = Instant::now() + ONE_CALL;
    let lookups: Vec<_> = asked.iter().map(|image| one(state, image, until)).collect();
    let found: Vec<_> = futures_util::stream::iter(lookups).buffered(AT_A_TIME).collect().await;
    let of = |image: &ImageRef| found.get(asked.iter().position(|other| *other == image)?).cloned();
    images.iter().map(|image| of(image).unwrap_or(Err(LookupError::NotFound))).collect()
}

/// The same of an image in the server's own registry, with `token`: whoever asks has the right to it.
pub async fn resolve_own(state: &AppState, image: &ImageRef, token: String) -> Result<Resolved, LookupError> {
    let lookup = Lookup { state, image, tokens: vec![(None, token)], own: true };
    ask(state, lookup, Instant::now() + ONE_CALL).await
}

async fn one(state: &AppState, image: &ImageRef, until: Instant) -> Result<Resolved, LookupError> {
    ask(state, Lookup { state, image, tokens: Vec::new(), own: false }, until).await
}

async fn ask(state: &AppState, lookup: Lookup<'_>, until: Instant) -> Result<Resolved, LookupError> {
    let lookup = async {
        let _turn = state.compute.images.turns.acquire().await;
        lookup.run().await
    };
    timeout_at(until, lookup).await.unwrap_or(Err(LookupError::Unreachable("it did not answer in time")))
}

/// One image, at its registry and at the servers that this one names.
struct Lookup<'a> {
    state: &'a AppState,
    image: &'a ImageRef,
    /// The tokens so far, by the origin they are for. `None`: the image's registry itself.
    tokens: Vec<(Option<String>, String)>,
    /// It is in the server's own registry. What is found there is kept for nobody: the next one who asks may have no
    /// right to it.
    own: bool,
}

impl Lookup<'_> {
    async fn run(mut self) -> Result<Resolved, LookupError> {
        if let Some(why) = self.state.compute.images.refused(self.image).filter(|_| !self.own) {
            return Err(why);
        }
        let tag = self.image.tag.as_deref().unwrap_or("latest");
        let mut digest = self.image.digest.clone();
        if digest.is_none() {
            // Docker Hub counts whoever reads a manifest, and not who asks for its digest.
            let head = self.ask(Method::HEAD, &format!("manifests/{tag}")).await?;
            digest = head.header("docker-content-digest").filter(|digest| is_digest(digest)).map(str::to_owned);
        }
        let known = &self.state.compute.images.known;
        let mut key = (self.image.name(), digest.unwrap_or_default());
        if let Some(found) = known.get(&key).filter(|_| !self.own) {
            return Ok(found);
        }
        let epoch = known.epoch();
        let by = if key.1.is_empty() { tag } else { key.1.as_str() };
        let (mut manifest, mut digest) = self.document("manifests", by, Manifest::of).await?;
        key.1.clone_from(&digest);
        let mut said = false;
        if let Manifest::Versions(version) = manifest {
            said = version.said;
            (manifest, digest) = self.document("manifests", &version.digest, Manifest::of).await?;
        }
        let Manifest::Image { config, bytes } = manifest else { return Err(LookupError::NotAnImage) };
        let (config, _) = self.document("blobs", &config, |config| said_by(config, said)).await?;
        let found = Resolved { digest, bytes, config };
        if found.config.size() <= KNOWN_WORDS_MAX && !self.own {
            known.insert_if_epoch(epoch, key, found.clone());
        }
        Ok(found)
    }

    /// What `read` takes from the JSON text of this kind with a digest, or a tag, and the text's
    /// digest. As values such a text may take [`ANSWER_MAX`] many times, so they are gone before
    /// anything else is waited for.
    async fn document<T>(
        &mut self,
        kind: &str,
        name: &str,
        read: impl FnOnce(&Value) -> Result<T, LookupError>,
    ) -> Result<(T, String), LookupError> {
        let answer = self.ask(Method::GET, &format!("{kind}/{name}")).await?;
        let digest = format!("sha256:{}", HEXLOWER.encode(&sha256(&answer.body)));
        if is_digest(name) && name != digest {
            return Err(LookupError::Unreachable("it sent something else than it was asked for"));
        }
        Ok((read(&answer.json().ok_or(LookupError::NotAnImage)?)?, digest))
    }

    async fn ask(&mut self, method: Method, path: &str) -> Result<Response, LookupError> {
        let ImageRef { host, repository, .. } = self.image;
        // From the inside of a network with address translation the public address of the registry on this server often
        // leads nowhere.
        let internal = self.state.config.compute.registry_internal.filter(|_| self.own);
        let plain = internal.is_some() || outbound_plain(self.state, host);
        let url = format!("{}://{}/v2/{repository}/{path}", if plain { "http" } else { "https" }, endpoint_of(host));
        let mut url: url::Url = url.parse().map_err(|_| LookupError::NotFound)?;
        let own = url.origin();
        for _ in 0..STEPS_MAX {
            let origin = url.origin();
            let of_registry = origin == own;
            let origin = origin.ascii_serialization();
            let is_for = |of: &Option<String>| of.as_ref().map_or(of_registry, |of| *of == origin);
            let token = self.tokens.iter().find(|(of, _)| is_for(of)).map(|(_, token)| token);
            let mut request = Request { method: method.clone(), max_bytes: ANSWER_MAX, ..Request::get(url.as_str()) }
                .header("accept", if path.starts_with("manifests/") { MANIFESTS } else { "*/*" });
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            let answer = self.fetch(request, internal.filter(|_| of_registry)).await?;
            match answer.status.as_u16() {
                200 => return Ok(answer),
                301 | 302 | 303 | 307 | 308 => {
                    let to = answer.header("location").and_then(|to| url.join(to).ok());
                    url = to.ok_or(LookupError::Unreachable("it leads nowhere"))?;
                }
                401 if token.is_none() => {
                    let mut headers = answer.headers.get_all("www-authenticate").iter();
                    let challenge = headers.find_map(|header| challenge(header.to_str().ok()?));
                    drop(answer);
                    let token = self.token(&challenge.ok_or(LookupError::NotFound)?).await?;
                    self.tokens.push((Some(origin), token));
                }
                _ => return Err(self.refused(&answer)),
            }
        }
        Err(LookupError::Unreachable("it leads from one server to the next"))
    }

    /// A token as everybody gets one, from where the registry says.
    async fn token(&self, challenge: &Challenge) -> Result<String, LookupError> {
        let own = format!("repository:{}:pull", self.image.repository);
        let url = token_url(challenge, challenge.scope.as_deref().unwrap_or(&own))
            .ok_or(LookupError::Unreachable("it names no server that gives out its tokens"))?;
        let request = Request { max_bytes: TOKEN_ANSWER_MAX, ..Request::get(url.as_str()) };
        let answer = self.fetch(request, None).await?;
        if !answer.status.is_success() {
            return Err(self.refused(&answer));
        }
        token_in(&answer).ok_or(LookupError::NotFound)
    }

    async fn fetch(&self, request: Request<'_>, at: Option<SocketAddr>) -> Result<Response, LookupError> {
        let answer = match at {
            Some(address) => outbound::fetch_at(address, request).await,
            None => outbound::fetch(self.state, request).await,
        };
        answer.map_err(|error| {
            tracing::debug!(registry = %self.image.host, %error, "an image's registry cannot be asked");
            LookupError::Unreachable(match error {
                FetchError::Blocked => "its address is not a public one",
                FetchError::Timeout => "it did not answer in time",
                FetchError::TooLarge => "its answer is too long",
                FetchError::Url(_) => "it leads to an address that is not asked",
                FetchError::Io(_) => "there is no connection to it",
            })
        })
    }

    /// What an answer means that is none of those that go on.
    fn refused(&self, answer: &Response) -> LookupError {
        match answer.status.as_u16() {
            429 => {
                // Others have their images there under a name of their own.
                let docker_hub = self.image.host == DOCKER_HUB || answer.header("docker-ratelimit-source").is_some();
                let busy = &self.state.compute.images.busy;
                busy.insert_if_epoch(busy.epoch(), self.image.host.clone(), docker_hub);
                LookupError::TooMany { docker_hub }
            }
            400..=499 => LookupError::NotFound,
            _ => LookupError::Unreachable("it has a problem of its own"),
        }
    }
}

/// What a manifest leads to.
enum Manifest {
    /// It is a list of versions, and this is the one to take.
    Versions(Version),
    /// The digest of the image's config, and the size of all its parts.
    Image { config: String, bytes: i64 },
}

/// The version of an image to take.
struct Version {
    digest: String,
    /// Whether the list says that it is one for linux/amd64.
    said: bool,
}

impl Manifest {
    fn of(text: &Value) -> Result<Self, LookupError> {
        if let Some(versions) = text["manifests"].as_array() {
            return for_this_platform(versions).map(Self::Versions);
        }
        let config = text["config"]["digest"].as_str().filter(|digest| is_digest(digest));
        let (Some(config), Some(layers)) = (config, text["layers"].as_array()) else {
            return Err(LookupError::NotAnImage);
        };
        let sizes = layers.iter().chain([&text["config"]]).filter_map(|part| part["size"].as_i64());
        let bytes = sizes.filter(|size| *size > 0).fold(0_i64, i64::saturating_add);
        Ok(Self::Image { config: config.to_owned(), bytes })
    }
}

/// The entry of a list of versions that runs here, chosen as the server's agent does: linux/amd64
/// without a variant, else one with. A list may leave out what its entries are for.
fn for_this_platform(versions: &[Value]) -> Result<Version, LookupError> {
    let fit = |version: &Value| {
        let platform = &version["platform"];
        let of = |key: &str| platform[key].as_str().unwrap_or_default();
        match (of("os"), of("architecture"), of("variant")) {
            ("linux", "amd64", "") => 3,
            ("linux", "amd64", _) => 2,
            _ if platform.is_null() => 1,
            _ => 0,
        }
    };
    let digest = |version: &Value| version["digest"].as_str().filter(|digest| is_digest(digest)).map(str::to_owned);
    let best = versions.iter().filter_map(|version| Some((fit(version), digest(version)?))).max_by_key(|(fit, _)| *fit);
    match best {
        Some((fit, digest)) if fit > 0 => Ok(Version { digest, said: fit > 1 }),
        _ => {
            let mut others: Vec<String> = Vec::new();
            let usable = versions.iter().filter(|version| digest(version).is_some());
            for other in usable.filter_map(|version| shown(&version["platform"])) {
                if others.len() < 6 && !others.contains(&other) {
                    others.push(other);
                }
            }
            Err(LookupError::WrongPlatform(others))
        }
    }
}

/// `linux/arm64/v8`, from the image's own words. `None` for what is no platform.
fn shown(platform: &Value) -> Option<String> {
    let word = |key: &str| {
        let word = platform[key].as_str()?;
        let plain = word.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        (plain && (1..=16).contains(&word.len()) && word != "unknown").then_some(word)
    };
    let variant = word("variant").map(|variant| format!("/{variant}")).unwrap_or_default();
    Some(format!("{}/{}{variant}", word("os")?, word("architecture")?))
}

/// What is taken from an image's config. A stranger wrote it: what is too long is left out whole.
/// `runs_here`: the list of its versions said already that this one is for linux/amd64.
fn said_by(config: &Value, runs_here: bool) -> Result<ImageConfig, LookupError> {
    match (config["os"].as_str(), config["architecture"].as_str()) {
        _ if runs_here => {}
        (Some("linux"), Some("amd64")) => {}
        (Some(_), Some(_)) => return Err(LookupError::WrongPlatform(shown(config).into_iter().collect())),
        _ => return Err(LookupError::NotAnImage),
    }
    let own = &config["config"];
    let mut room = WORDS_MAX;
    let mut words = |list: &Value| -> Option<Vec<String>> {
        let words: Vec<&str> = list.as_array()?.iter().map(Value::as_str).collect::<Option<_>>()?;
        let bytes = words.iter().map(|word| word.len() + size_of::<String>()).sum();
        room = room.checked_sub(bytes)?;
        Some(words.into_iter().map(str::to_owned).collect())
    };
    let command = words(&own["Cmd"]).unwrap_or_default();
    let check = &own["Healthcheck"];
    let number = |key: &str| check[key].as_i64().unwrap_or(0).max(0);
    let health = words(&check["Test"]).filter(|test| !test.is_empty()).map(|test| ImageHealth {
        test,
        interval: number("Interval"),
        timeout: number("Timeout"),
        start_period: number("StartPeriod"),
        retries: number("Retries"),
    });
    let names = |of: &'static str| own[of].as_object().into_iter().flat_map(|object| object.keys());
    let mut volumes: Vec<String> = names("Volumes").filter_map(|path| folder(path)).take(VOLUMES_MAX).collect();
    volumes.sort_unstable();
    volumes.dedup();
    let port = |port: &String| {
        let (number, protocol) = port.split_once('/').unwrap_or((port.as_str(), "tcp"));
        number.parse::<u16>().ok().filter(|number| *number > 0 && protocol == "tcp")
    };
    let mut ports: Vec<u16> = names("ExposedPorts").filter_map(port).collect();
    ports.sort_unstable();
    ports.dedup();
    ports.truncate(PORTS_MAX);
    Ok(ImageConfig { volumes, ports, command, health })
}

/// The path of a `VOLUME`, without a slash at its end. `None` for what is no folder in an image.
fn folder(path: &str) -> Option<String> {
    let path = path.trim_end_matches('/');
    let mut parts = path.strip_prefix('/')?.split('/');
    let plain = path.len() <= PATH_MAX && parts.all(|part| !matches!(part, "" | "." | ".."));
    plain.then(|| path.to_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn digest(n: u8) -> String {
        format!("sha256:{}", format!("{n:02x}").repeat(32))
    }

    #[test]
    fn names_are_read_as_docker_reads_them() {
        let taken = |text: &str| ImageRef::parse(text).map(|image| image.at("sha256:0"));
        let with_digest = format!("redis:7@{}", digest(2));
        for (text, name) in [
            ("postgres", "docker.io/library/postgres"),
            ("postgres:17", "docker.io/library/postgres:17"),
            ("n8nio/n8n", "docker.io/n8nio/n8n"),
            ("docker.io/redis:7", "docker.io/library/redis:7"),
            ("index.docker.io/acme/web", "docker.io/acme/web"),
            ("ghcr.io/acme/tools/web:v1.2_x", "ghcr.io/acme/tools/web:v1.2_x"),
            ("GHCR.io/acme/web", "ghcr.io/acme/web"),
            ("registry.example.com:5000/web", "registry.example.com:5000/web"),
            ("localhost/web:1", "localhost/web:1"),
            ("a__b/c--d.e:latest", "docker.io/a__b/c--d.e:latest"),
            (with_digest.as_str(), "docker.io/library/redis:7"),
        ] {
            assert_eq!(taken(text), Some(format!("{name}@sha256:0")), "{text}");
        }
        let (long_tag, long_name) = (format!("a:{}", "x".repeat(129)), "x".repeat(250));
        for text in [
            "",
            ":",
            "Postgres",
            "a b",
            "a//b",
            "/a",
            "a/",
            "a/../b",
            "a.b/../c",
            "a:b:c/d",
            "a:-x",
            "a___b",
            "a._b",
            "-a",
            "a-",
            "a@sha256:12",
            "https://ghcr.io/a",
            "gr\u{fc}n",
            long_tag.as_str(),
            long_name.as_str(),
        ] {
            assert_eq!(taken(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_list_of_versions_leads_to_the_one_that_runs_here() {
        let entry = |n: u8, platform: Value| json!({ "digest": digest(n), "platform": platform });
        let taken = |versions: &[Value]| for_this_platform(versions).map(|version| (version.digest, version.said));
        let arm = entry(1, json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }));
        let amd = entry(2, json!({ "os": "linux", "architecture": "amd64" }));
        let newer = entry(3, json!({ "os": "linux", "architecture": "amd64", "variant": "v3" }));
        let notes = entry(4, json!({ "os": "unknown", "architecture": "unknown" }));
        let windows = entry(5, json!({ "os": "windows", "architecture": "amd64", "os.version": "10.0.1" }));
        let odd = entry(6, json!({ "os": "a\nb", "architecture": "amd64" }));
        let silent = json!({ "digest": digest(7) });
        let broken = json!({ "digest": "sha256:1", "platform": { "os": "linux", "architecture": "amd64" } });
        assert_eq!(taken(&[arm.clone(), amd, newer.clone(), notes.clone()]), Ok((digest(2), true)));
        assert_eq!(taken(&[newer, arm.clone()]), Ok((digest(3), true)));
        assert_eq!(taken(&[arm.clone(), silent]), Ok((digest(7), false)));
        let others = vec!["linux/arm64/v8".to_owned(), "windows/amd64".to_owned()];
        assert_eq!(taken(&[arm.clone(), arm, notes, windows, odd, broken]), Err(LookupError::WrongPlatform(others)));
        assert_eq!(taken(&[]), Err(LookupError::WrongPlatform(Vec::new())));
    }

    #[test]
    fn what_an_image_says_is_taken_as_far_as_it_fits() {
        let said = |config: Value| said_by(&json!({ "config": config }), true);
        let usual = said(json!({
            "Cmd": ["postgres", "-c", "x=y"],
            "Volumes": { "/data": {}, "/data/": {}, "/b/c/": {}, "relative": {}, "/": {}, "/a/../b": {}, "/a//b": {} },
            "ExposedPorts": { "8080/tcp": {}, "443": {}, "443/tcp": {}, "53/udp": {}, "0/tcp": {}, "x/tcp": {} },
            "Healthcheck": { "Test": ["CMD-SHELL", "pg_isready"], "Interval": 5_000_000_000_i64, "Retries": 3 }
        }));
        let test = vec!["CMD-SHELL".to_owned(), "pg_isready".to_owned()];
        assert_eq!(
            usual,
            Ok(ImageConfig {
                volumes: ["/b/c", "/data"].map(str::to_owned).to_vec(),
                ports: vec![443, 8080],
                command: ["postgres", "-c", "x=y"].map(str::to_owned).to_vec(),
                health: Some(ImageHealth { test, interval: 5_000_000_000, retries: 3, ..Default::default() }),
            })
        );
        // Docker writes null for what is not there.
        let nothing = json!({ "Cmd": null, "Volumes": null, "ExposedPorts": null, "Healthcheck": null });
        for config in [nothing, json!(null), json!({ "Cmd": "a text", "Volumes": [], "Healthcheck": {} })] {
            assert_eq!(said(config), Ok(ImageConfig::default()));
        }
        let many =
            |name: fn(usize) -> String| -> Value { Value::Object((1..=100).map(|n| (name(n), json!({}))).collect()) };
        let long = said(json!({
            "Cmd": vec!["x".repeat(1024); 40],
            "Volumes": many(|n| format!("/{n}")),
            "ExposedPorts": many(|n| format!("{n}/tcp")),
            "Healthcheck": { "Test": ["CMD", "true"] }
        }))
        .unwrap_or_default();
        assert_eq!((long.command.len(), long.volumes.len(), long.ports.len()), (0, VOLUMES_MAX, PORTS_MAX));
        assert!(long.health.is_some(), "it fits after what did not");
    }
}
