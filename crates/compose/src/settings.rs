//! `oxarium.json`: what Oxarium has to know about an app beyond its compose file.

use std::ops::RangeInclusive;

use crate::finding::{Code, Finding, shown};
use crate::gives;
use crate::json::Json;
use crate::release::{self, Release};
use crate::secret::Secret;

const BYTES_MAX: usize = 64 * 1024;
/// How many characters the texts have that a person reads, in every language.
const DESCRIPTION: RangeInclusive<usize> = 10..=80;
const LABEL: RangeInclusive<usize> = 2..=80;
const NOTE: RangeInclusive<usize> = 1..=200;

/// The file, read and checked. All of it may be missing for a compose file of one's own; an app of
/// the catalogue has what [`Settings::missing`] names.
#[derive(Default)]
pub struct Settings {
    pub name: Option<String>,
    pub description: Option<String>,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub website: Option<String>,
    pub docs: Option<String>,
    pub source: Option<String>,
    /// MiB that the app takes, without the services that Oxarium provides.
    pub memory: Option<u32>,
    /// The first one is the app's address. An empty list: it has none.
    pub web: Option<Vec<Web>>,
    /// Services that Oxarium provides. None: the key is not there.
    pub managed: Option<Vec<String>>,
    /// Where the value of each `${NAME}` comes from, in the order of the file.
    pub values: Vec<(String, Source)>,
    pub login: Option<Login>,
    /// The variables that a project gets when the app is added to it, in the order of the file.
    pub gives: Vec<(String, String)>,
    /// What runs once before a service starts in a new version. None: the key is not there.
    pub release: Option<Vec<Release>>,
    /// The texts in other languages, by the language's code.
    pub translations: Vec<(String, Translation)>,
    /// The lowest version of Oxarium that can run the app.
    pub oxarium: Option<Version>,
}

/// Three numbers: `0.3.0` and `0.3.0-rc.1` are the same one here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub [u32; 3]);

impl Version {
    pub fn read(text: &str) -> Option<Self> {
        let numbers = text.split_once(['-', '+']).map_or(text, |(numbers, _)| numbers);
        let mut parts = numbers.split('.').map(|part| {
            let fits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            part.parse().ok().filter(|_| fits)
        });
        let version = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(Self(version))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [major, minor, patch] = self.0;
        write!(f, "{major}.{minor}.{patch}")
    }
}

/// What a person reads, in another language. What is missing stays English.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Translation {
    pub description: Option<String>,
    /// That of the login.
    pub note: Option<String>,
    /// The labels of the questions, by their names.
    pub ask: Vec<(String, String)>,
}

/// A service that gets an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Web {
    /// Its name in the compose file.
    pub service: String,
    pub port: u16,
    /// What `Open` opens.
    pub path: Option<String>,
}

/// How to get in the first time. The texts may use `${NAME}`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Login {
    pub user: Option<String>,
    pub password: Option<String>,
    pub note: Option<String>,
}

pub enum Source {
    /// A person answers it.
    Ask(Ask),
    /// It is made once, at the install.
    Generate(Secret),
    /// It is always the same. `${url}`, `${host}`, `${url.<service>}` and `${host.<service>}` are
    /// addresses.
    Value(String),
}

pub struct Ask {
    pub label: String,
    pub kind: Kind,
    pub choices: Vec<String>,
    pub default: Option<String>,
    pub optional: bool,
}

/// The kind of a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    Email,
    Url,
    Number,
    Secret,
    Choice,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Email => "email",
            Self::Url => "url",
            Self::Number => "number",
            Self::Secret => "secret",
            Self::Choice => "choice",
        }
    }

    /// Whether an answer has the form that was asked for.
    pub fn fits(self, text: &str, choices: &[String]) -> bool {
        let plain = !text.contains(|c: char| c.is_whitespace() || c.is_control());
        match self {
            Self::Text | Self::Secret => !text.contains('\0'),
            Self::Email => {
                let parts = text.rsplit_once('@');
                plain && text.len() <= 254 && parts.is_some_and(|(name, host)| !name.is_empty() && !host.is_empty())
            }
            Self::Url => {
                let rest = text.strip_prefix("https://").or_else(|| text.strip_prefix("http://"));
                plain && rest.is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
            }
            Self::Number => {
                let digits = text.strip_prefix('-').unwrap_or(text);
                let (whole, part) = digits.split_once('.').unwrap_or((digits, "0"));
                [whole, part].iter().all(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            }
            Self::Choice => choices.iter().any(|c| c == text),
        }
    }
}

impl Settings {
    /// Every place that is wrong, by its path (`settings.values.DB_PASSWORD.length`).
    pub fn read(text: &str) -> Result<Self, Vec<Finding>> {
        Self::checked(&parsed(text)?, Checks::default())
    }

    /// The same for an app of the catalogue. A server reads catalogues that are newer than itself, so
    /// a key that it does not know is passed over. None: the app needs a newer Oxarium than `ours`.
    pub fn of_catalogue(text: &str, ours: Version) -> Result<Option<Self>, Vec<Finding>> {
        let json = parsed(text)?;
        let needs = if let Json::Map(map) = &json { map.iter().find(|(key, _)| key == "oxarium") } else { None };
        let needs = needs.and_then(|(_, json)| if let Json::Text(text) = json { Version::read(text) } else { None });
        if needs.is_some_and(|needs| needs > ours) {
            return Ok(None);
        }
        Self::checked(&json, Checks { newer: true, ..Checks::default() }).map(Some)
    }

    /// Said when this Oxarium is too old for the app.
    pub fn too_new(&self, ours: Version) -> Option<Finding> {
        let needs = self.oxarium.filter(|needs| *needs > ours)?;
        Some(about("oxarium", format!("This app needs Oxarium {needs} or newer, and here is {ours}")))
    }

    fn checked(json: &Json, mut c: Checks) -> Result<Self, Vec<Finding>> {
        let mut s = Self::default();
        for (key, json) in c.map("", json) {
            match key.as_str() {
                "$schema" => {}
                "name" => s.name = c.line(key, json, 1..=40),
                "description" => s.description = c.line(key, json, DESCRIPTION),
                "category" => s.category = c.line(key, json, 2..=24),
                "tags" => s.tags = c.lines(key, json, 6, 1..=24),
                "website" => s.website = c.link(key, json),
                "docs" => s.docs = c.link(key, json),
                "source" => s.source = c.link(key, json),
                "memory" => s.memory = c.number(key, json, 10..=32_768),
                "web" => s.web = Some(c.web(json)),
                "managed" => s.managed = Some(c.managed(json)),
                "values" => s.values = c.values(json),
                "login" => s.login = c.login(json),
                "gives" => s.gives = c.gives(json),
                "release" => s.release = Some(c.release(json)),
                "translations" => s.translations = c.translations(json),
                "oxarium" => s.oxarium = c.version(key, json),
                _ => c.unknown(key),
            }
        }
        if c.wrong.is_empty() { Ok(s) } else { Err(c.wrong) }
    }

    /// Whether it can be a project of its own, because it has a web page.
    pub fn alone(&self) -> bool {
        self.web.as_ref().is_some_and(|web| !web.is_empty())
    }

    /// What an app of the catalogue has and this file does not.
    pub fn missing(&self) -> Vec<&'static str> {
        let needed = [
            ("name", self.name.is_none()),
            ("description", self.description.is_none()),
            ("category", self.category.is_none()),
            ("website", self.website.is_none()),
            ("memory", self.memory.is_none()),
            ("web", !self.alone() && self.gives.is_empty()),
        ];
        needed.into_iter().filter(|(_, missing)| *missing).map(|(key, _)| key).collect()
    }
}

fn parsed(text: &str) -> Result<Json, Vec<Finding>> {
    if text.len() > BYTES_MAX {
        return Err(vec![about("", "`oxarium.json` is larger than 64 KiB")]);
    }
    serde_json::from_str(text).map_err(|e| vec![about("", format!("`oxarium.json` is not valid JSON: {e}"))])
}

#[derive(Default)]
struct Checks {
    wrong: Vec<Finding>,
    /// The file may be made for a newer Oxarium.
    newer: bool,
}

impl Checks {
    fn wrong(&mut self, path: &str, message: impl Into<String>) {
        self.wrong.push(about(path, message));
    }

    fn unknown(&mut self, path: &str) {
        if !self.newer {
            self.wrong(path, "Oxarium does not know this key");
        }
    }

    fn map<'j>(&mut self, path: &str, json: &'j Json) -> &'j [(String, Json)] {
        if let Json::Map(map) = json {
            return map;
        }
        self.wrong(path, "This has to be an object, `{ … }`");
        &[]
    }

    fn list<'j>(&mut self, path: &str, json: &'j Json, most: usize) -> &'j [Json] {
        match json {
            Json::List(list) if list.len() <= most => return list,
            Json::List(_) => self.wrong(path, format!("These are more than {most}")),
            _ => self.wrong(path, "This has to be a list, `[ … ]`"),
        }
        &[]
    }

    fn text(&mut self, path: &str, json: &Json, length: RangeInclusive<usize>) -> Option<String> {
        let Json::Text(text) = json else {
            self.wrong(path, "This has to be a text");
            return None;
        };
        if !length.contains(&text.chars().count()) {
            self.wrong(path, format!("This has {} to {} characters", length.start(), length.end()));
            return None;
        }
        Some(text.clone())
    }

    /// A text for the screen.
    fn line(&mut self, path: &str, json: &Json, length: RangeInclusive<usize>) -> Option<String> {
        let text = self.text(path, json, length)?;
        if text.trim() != text || text.contains(char::is_control) {
            self.wrong(path, "This is one line, without blanks around it");
            return None;
        }
        Some(text)
    }

    fn lines(&mut self, path: &str, json: &Json, most: usize, length: RangeInclusive<usize>) -> Vec<String> {
        let list = self.list(path, json, most);
        list.iter()
            .enumerate()
            .filter_map(|(n, json)| self.line(&format!("{path}[{n}]"), json, length.clone()))
            .collect()
    }

    fn link(&mut self, path: &str, json: &Json) -> Option<String> {
        let text = self.line(path, json, 9..=300)?;
        if !text.starts_with("https://") || !Kind::Url.fits(&text, &[]) {
            self.wrong(path, "This has to begin with `https://`");
            return None;
        }
        Some(text)
    }

    fn number(&mut self, path: &str, json: &Json, range: RangeInclusive<u32>) -> Option<u32> {
        let number = if let Json::Number(Some(number)) = json { u32::try_from(*number).ok() } else { None };
        let number = number.filter(|n| range.contains(n));
        if number.is_none() {
            self.wrong(path, format!("This has to be a whole number from {} to {}", range.start(), range.end()));
        }
        number
    }

    fn service(&mut self, path: &str, name: &str) -> bool {
        let fits = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
        let fine = name.len() <= 63 && name.starts_with(|c: char| c.is_ascii_alphanumeric()) && name.bytes().all(fits);
        if !fine {
            self.wrong(path, "This has to be the name of a service of the compose file");
        }
        fine
    }

    fn web(&mut self, json: &Json) -> Vec<Web> {
        let mut web = Vec::new();
        for (n, json) in self.list("web", json, 5).iter().enumerate() {
            let at = format!("web[{n}]");
            let (mut service, mut port, mut path) = (None, None, None);
            for (key, json) in self.map(&at, json) {
                let at = format!("{at}.{key}");
                match key.as_str() {
                    "service" => service = self.text(&at, json, 1..=63).filter(|name| self.service(&at, name)),
                    "port" => port = self.number(&at, json, 1..=65_535),
                    "path" => {
                        path = self.text(&at, json, 1..=200);
                        if path.as_ref().is_some_and(|p| !p.starts_with('/') || p.contains(char::is_whitespace)) {
                            self.wrong(&at, "This has to begin with `/`, without blanks");
                        }
                    }
                    _ => self.unknown(&at),
                }
            }
            match (service, port.and_then(|p| u16::try_from(p).ok())) {
                (Some(service), Some(port)) => web.push(Web { service, port, path }),
                _ if self.wrong.is_empty() => self.wrong(&at, "This needs `service` and `port`"),
                _ => {}
            }
        }
        web
    }

    fn managed(&mut self, json: &Json) -> Vec<String> {
        let mut managed = Vec::new();
        for (service, json) in self.map("managed", json) {
            let at = format!("managed.{service}");
            if !matches!(json, Json::Text(kind) if kind == "postgres") {
                self.wrong(&at, "Oxarium provides `\"postgres\"` only");
            } else if self.service(&at, service) {
                managed.push(service.clone());
            }
        }
        managed
    }

    fn values(&mut self, json: &Json) -> Vec<(String, Source)> {
        let map = self.map("values", json);
        if map.len() > 50 {
            self.wrong("values", "These are more than 50");
            return Vec::new();
        }
        let mut values = Vec::new();
        for (name, json) in map {
            let at = format!("values.{name}");
            if self.name(&at, name)
                && let Some(source) = self.source(&at, json)
            {
                values.push((name.clone(), source));
            }
        }
        values
    }

    /// The name of a `${NAME}`.
    fn name(&mut self, at: &str, name: &str) -> bool {
        let fits = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let first = name.starts_with(|c: char| !c.is_ascii_digit());
        let fine = first && name.len() <= 64 && name.bytes().all(fits);
        if !fine {
            self.wrong(at, "A name has letters, digits and `_`, 64 at most, and no digit first");
        }
        fine
    }

    fn source(&mut self, at: &str, json: &Json) -> Option<Source> {
        let map = self.map(at, json);
        let get = |key: &str| map.iter().find(|(k, _)| k == key).map(|(_, json)| json);
        let known: &[&str] = match (get("generate"), get("ask"), get("value")) {
            (Some(_), None, None) => &["generate", "length"],
            (None, Some(_), None) => &["ask", "type", "choices", "default", "optional"],
            (None, None, Some(_)) => &["value"],
            _ => {
                self.wrong(at, "This needs one of `generate`, `ask` and `value`");
                return None;
            }
        };
        for (key, _) in map.iter().filter(|(k, _)| !known.contains(&k.as_str())) {
            self.unknown(&format!("{at}.{key}"));
        }
        if let Some(json) = get("value") {
            return self.text(&format!("{at}.value"), json, 0..=500).map(Source::Value);
        }
        if let Some(json) = get("ask") {
            return self.ask(at, json, &get).map(Source::Ask);
        }
        let length = get("length").and_then(|json| self.number(&format!("{at}.length"), json, 8..=128));
        let length = |default: u16| length.and_then(|n| u16::try_from(n).ok()).unwrap_or(default);
        let kind = if let Some(Json::Text(kind)) = get("generate") { kind.as_str() } else { "" };
        Some(Source::Generate(match kind {
            "password" => Secret::Password(length(32)),
            "hex" => Secret::Hex(length(64)),
            "base64" => Secret::Base64(32),
            "uuid" => Secret::Uuid,
            "username" => Secret::Username,
            _ => {
                self.wrong(&format!("{at}.generate"), "This is `password`, `hex`, `base64`, `uuid` or `username`");
                return None;
            }
        }))
    }

    fn ask<'j>(&mut self, at: &str, label: &Json, get: &dyn Fn(&str) -> Option<&'j Json>) -> Option<Ask> {
        let choices = get("choices").map_or(Vec::new(), |json| self.lines(&format!("{at}.choices"), json, 20, 1..=80));
        let kind = match get("type") {
            None if choices.is_empty() => Kind::Text,
            None => Kind::Choice,
            Some(json) => {
                let word = if let Json::Text(word) = json { word.as_str() } else { "" };
                let all = [Kind::Text, Kind::Email, Kind::Url, Kind::Number, Kind::Secret, Kind::Choice];
                let Some(kind) = all.into_iter().find(|k| k.as_str() == word) else {
                    let message = "This is `text`, `email`, `url`, `number`, `secret` or `choice`";
                    self.wrong(&format!("{at}.type"), message);
                    return None;
                };
                kind
            }
        };
        if kind == Kind::Choice && choices.len() < 2 {
            self.wrong(&format!("{at}.choices"), "A choice needs two at least");
        }
        let default = get("default").and_then(|json| self.text(&format!("{at}.default"), json, 0..=500));
        if default.as_ref().is_some_and(|d| !d.is_empty() && !kind.fits(d, &choices)) {
            self.wrong(&format!("{at}.default"), "This does not fit the question's `type`");
        }
        let optional = match get("optional") {
            None => false,
            Some(Json::Bool(yes)) => *yes,
            Some(_) => {
                self.wrong(&format!("{at}.optional"), "This is `true` or `false`");
                return None;
            }
        };
        let label = self.line(&format!("{at}.ask"), label, LABEL)?;
        Some(Ask { label, kind, choices, default, optional })
    }

    fn login(&mut self, json: &Json) -> Option<Login> {
        let mut login = Login::default();
        for (key, json) in self.map("login", json) {
            let at = format!("login.{key}");
            match key.as_str() {
                "user" => login.user = self.line(&at, json, 1..=200),
                "password" => login.password = self.line(&at, json, 1..=200),
                "note" => login.note = self.line(&at, json, NOTE),
                _ => self.unknown(&at),
            }
        }
        Some(login)
    }

    fn gives(&mut self, json: &Json) -> Vec<(String, String)> {
        let map = self.map("gives", json);
        if map.len() > 30 {
            self.wrong("gives", "These are more than 30");
            return Vec::new();
        }
        let mut gives = Vec::new();
        for (name, json) in map {
            let at = format!("gives.{name}");
            if self.name(&at, name)
                && let Some(text) = self.text(&at, json, 1..=500)
            {
                if !gives::fits(&text) {
                    self.wrong(&at, "A `$` has to begin `${NAME}`, `${name}` or `${name.<service>}`");
                }
                gives.push((name.clone(), text));
            }
        }
        gives
    }

    fn release(&mut self, json: &Json) -> Vec<Release> {
        let map = self.map("release", json);
        if map.len() > release::MOST {
            self.wrong("release", format!("These are more than {}", release::MOST));
            return Vec::new();
        }
        let mut all = Vec::new();
        for (service, json) in map {
            let at = format!("release.{service}");
            if self.service(&at, service)
                && let Some(command) = self.line(&at, json, 1..=500)
            {
                all.push(Release { service: service.clone(), command });
            }
        }
        all
    }

    /// The same lengths as the English texts have.
    fn translations(&mut self, json: &Json) -> Vec<(String, Translation)> {
        let map = self.map("translations", json);
        if map.len() > 50 {
            self.wrong("translations", "These are more than 50");
            return Vec::new();
        }
        let mut translations = Vec::new();
        for (language, json) in map {
            let at = format!("translations.{language}");
            let fits = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
            if !(2..=16).contains(&language.len()) || !language.bytes().all(fits) {
                self.wrong(&at, "This has to be the code of a language, such as `id`");
                continue;
            }
            let mut translation = Translation::default();
            for (key, json) in self.map(&at, json) {
                let at = format!("{at}.{key}");
                match key.as_str() {
                    "description" => translation.description = self.line(&at, json, DESCRIPTION),
                    "note" => translation.note = self.line(&at, json, NOTE),
                    "ask" => {
                        for (name, json) in self.map(&at, json) {
                            let at = format!("{at}.{name}");
                            if self.name(&at, name)
                                && let Some(label) = self.line(&at, json, LABEL)
                            {
                                translation.ask.push((name.clone(), label));
                            }
                        }
                    }
                    _ => self.unknown(&at),
                }
            }
            translations.push((language.clone(), translation));
        }
        translations
    }

    fn version(&mut self, path: &str, json: &Json) -> Option<Version> {
        let version = if let Json::Text(text) = json { Version::read(text) } else { None };
        if version.is_none() {
            self.wrong(path, "This has to be a version, such as `\"0.3.0\"`");
        }
        version
    }
}

/// Something about `oxarium.json`. It has no line: the numbers in a finding belong to the compose file.
pub(crate) fn about(path: &str, message: impl Into<String>) -> Finding {
    let key = if path.is_empty() { "settings".to_owned() } else { format!("settings.{}", shown(path)) };
    Finding { service: None, key: Some(key), place: None, code: Code::Invalid, message: message.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrong(text: &str) -> String {
        match Settings::read(text) {
            Ok(_) => String::new(),
            Err(all) => all.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"),
        }
    }

    #[test]
    fn a_whole_file() {
        let text = r#"{
            "$schema": "../schema.json", "name": "Umami", "description": "Website statistics without cookies.",
            "category": "analytics", "tags": ["statistics", "privacy"], "website": "https://umami.is",
            "docs": "https://umami.is/docs", "source": "https://github.com/umami-software/umami", "memory": 300,
            "web": [{ "service": "umami", "port": 3000, "path": "/login" }], "managed": { "db": "postgres" },
            "values": {
                "Z": { "generate": "password", "length": 24 }, "A": { "generate": "hex" }, "U": { "value": "${url}" },
                "M": { "ask": "Your address", "type": "email" },
                "C": { "ask": "Which one?", "choices": ["a", "b"], "default": "b", "optional": true }
            },
            "login": { "user": "admin", "password": "${Z}", "note": "Change it." }, "oxarium": "0.2.0",
            "gives": { "UMAMI_URL": "http://${name}:3000", "UMAMI_KEY": "${A}" },
            "translations": { "id": { "description": "Statistik situs tanpa cookie.", "ask": { "M": "Alamatmu" } } }
        }"#;
        let s = Settings::read(text).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(s.missing().is_empty());
        let web = Web { service: "umami".into(), port: 3000, path: Some("/login".into()) };
        assert_eq!(s.web.as_deref(), Some(&[web][..]));
        assert_eq!(s.managed.as_deref(), Some(&["db".to_owned()][..]));
        // The order of the file is the order of the questions.
        assert_eq!(s.values.iter().map(|(name, _)| name.as_str()).collect::<String>(), "ZAUMC");
        assert!(matches!(s.values[0].1, Source::Generate(Secret::Password(24))));
        assert!(matches!(s.values[1].1, Source::Generate(Secret::Hex(64))));
        assert!(matches!(&s.values[4].1, Source::Ask(ask) if ask.kind == Kind::Choice && ask.optional));
        assert_eq!(s.gives.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["UMAMI_URL", "UMAMI_KEY"]);
        assert_eq!((s.translations.len(), s.translations[0].0.as_str()), (1, "id"));
        assert_eq!(s.translations[0].1.ask, [("M".to_owned(), "Alamatmu".to_owned())]);
        let ours = |text| Version::read(text).unwrap_or_else(|| panic!("{text}"));
        assert!(s.too_new(ours("0.2.0-rc.1")).is_none());
        let said = s.too_new(ours("0.1.9")).map(|f| f.to_string());
        assert_eq!(said.as_deref(), Some("settings.oxarium: This app needs Oxarium 0.2.0 or newer, and here is 0.1.9"));
        assert_eq!(Settings::read("{}").unwrap_or_else(|e| panic!("{e:?}")).missing().len(), 6);
        // Something for other projects needs no page of its own.
        let gives = Settings::read(r#"{"gives": {"A": "${name}"}}"#).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(!gives.alone() && !gives.missing().contains(&"web") && s.alone());
    }

    #[test]
    fn refusals_name_their_path() {
        for (text, wanted) in [
            ("{", "settings: `oxarium.json` is not valid JSON: EOF while parsing an object at line 1 column 1"),
            (
                r#"{"name": "a", "name": "b"}"#,
                "settings: `oxarium.json` is not valid JSON: `name` stands there twice at line 1 column 20",
            ),
            ("[]", "settings: This has to be an object, `{ … }`"),
            (r#"{"nam": 1}"#, "settings.nam: Oxarium does not know this key"),
            (r#"{"memory": 1.5}"#, "settings.memory: This has to be a whole number from 10 to 32768"),
            (r#"{"web": [{"service": "a"}]}"#, "settings.web[0]: This needs `service` and `port`"),
            (
                r#"{"web": [{"service": "a", "port": 0}]}"#,
                "settings.web[0].port: This has to be a whole number from 1 to 65535",
            ),
            (r#"{"managed": {"db": "redis"}}"#, "settings.managed.db: Oxarium provides `\"postgres\"` only"),
            (r#"{"website": "http://a.b"}"#, "settings.website: This has to begin with `https://`"),
            (r#"{"release": {"a": "b\nc"}}"#, "settings.release.a: This is one line, without blanks around it"),
            (r#"{"release": {"a": ""}}"#, "settings.release.a: This has 1 to 500 characters"),
            (r#"{"values": {"A": {}}}"#, "settings.values.A: This needs one of `generate`, `ask` and `value`"),
            (
                r#"{"values": {"A": {"value": "x", "lenght": 3}}}"#,
                "settings.values.A.lenght: Oxarium does not know this key",
            ),
            (
                r#"{"values": {"A": {"generate": "hex", "length": 4}}}"#,
                "settings.values.A.length: This has to be a whole number from 8 to 128",
            ),
            (
                r#"{"values": {"A": {"ask": "How many?", "type": "number", "default": "x"}}}"#,
                "settings.values.A.default: This does not fit the question's `type`",
            ),
            (
                r#"{"values": {"1A": {"value": "x"}}}"#,
                "settings.values.1A: A name has letters, digits and `_`, 64 at most, and no digit first",
            ),
        ] {
            assert_eq!(wrong(text), wanted, "{text}");
        }
        for (text, wanted) in [
            (r#"{"oxarium": "1.0"}"#, "settings.oxarium: This has to be a version, such as `\"0.3.0\"`"),
            (
                r#"{"gives": {"A": "${B:-c}", "B C": "d", "D": 1}}"#,
                "settings.gives.A: A `$` has to begin `${NAME}`, `${name}` or `${name.<service>}`\n\
                 settings.gives.B C: A name has letters, digits and `_`, 64 at most, and no digit first\n\
                 settings.gives.D: This has to be a text",
            ),
            (
                r#"{"translations": {"id": {"description": "Pendek"}}}"#,
                "settings.translations.id.description: This has 10 to 80 characters",
            ),
            (
                r#"{"translations": {"bahasa indonesia": {}}}"#,
                "settings.translations.bahasa indonesia: This has to be the code of a language, such as `id`",
            ),
            (
                r#"{"translations": {"id": {"ask": {"A": "x"}, "asks": {}}}}"#,
                "settings.translations.id.ask.A: This has 2 to 80 characters\n\
                 settings.translations.id.asks: Oxarium does not know this key",
            ),
        ] {
            assert_eq!(wrong(text), wanted, "{text}");
        }
        // Every wrong place at once.
        assert_eq!(wrong(r#"{"a": 1, "b": 2, "login": {"c": 3}}"#).lines().count(), 3);
    }

    #[test]
    fn a_catalogue_that_is_newer_than_the_server() {
        let read = |text: &str| Settings::of_catalogue(text, Version([0, 2, 0]));
        // What it does not know is passed over, at every depth.
        let known = read(r#"{"name": "a", "screenshots": [], "web": [{"service": "a", "port": 1, "icon": "x"}]}"#);
        let known = known.unwrap_or_else(|e| panic!("{e:?}")).unwrap_or_else(|| panic!("too new"));
        assert_eq!(known.web.map_or(0, |web| web.len()), 1);
        // What it knows has to be right.
        assert!(read(r#"{"name": 1}"#).is_err() && read("[]").is_err());
        // An app for a newer one is not looked at any further.
        assert!(matches!(read(r#"{"managed": {"db": "mysql"}, "oxarium": "0.3.0"}"#), Ok(None)));
        assert!(read(r#"{"managed": {"db": "mysql"}, "oxarium": "0.2.0"}"#).is_err());
        assert!(matches!(read(r#"{"oxarium": "0.2.0-rc.4"}"#), Ok(Some(_))));
    }

    #[test]
    fn versions() {
        for (text, wanted) in [
            ("0.3.0", Some([0, 3, 0])),
            ("1.20.3-rc.4", Some([1, 20, 3])),
            ("0.1.0+abc", Some([0, 1, 0])),
            ("0.3", None),
            ("0.3.0.1", None),
            ("v0.3.0", None),
            ("0.3.+1", None),
            ("0..0", None),
            ("", None),
        ] {
            assert_eq!(Version::read(text).map(|v| v.0), wanted, "{text}");
        }
        assert!(Version([0, 10, 0]) > Version([0, 9, 9]));
    }

    #[test]
    fn answers() {
        let choices = ["a".to_owned(), "b".to_owned()];
        for (kind, fine, not) in [
            (Kind::Email, "a@b.example", "a@ b@c@ @b a"),
            (Kind::Url, "https://a.example/x http://10.0.0.1:80", "ftp://a a.example https:// https:///x"),
            (Kind::Number, "1 -2 0.5 007", "1e3 . 1. x -"),
            (Kind::Choice, "a b", "c A"),
        ] {
            for text in fine.split(' ') {
                assert!(kind.fits(text, &choices), "{text}");
            }
            for text in not.split(' ') {
                assert!(!kind.fits(text, &choices), "{text}");
            }
        }
        assert!(Kind::Text.fits("any\nthing", &[]) && !Kind::Secret.fits("a\0", &[]));
    }
}
