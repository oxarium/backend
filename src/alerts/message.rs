//! What a message says (contract insights.md "Alerts"): its facts, which wait in the queue and are
//! the body that a `webhook` channel gets, and the words that every other type of channel makes of
//! them when it is sent.
//!
//! The names of projects, services and people and the lines of commits are other people's text: a
//! chat gets them so that they mention nobody and hide no link. Nothing in here is a secret, the
//! value of a variable, a log line or the text of a query.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

/// So many are listed when many are told at once; of the others only the number is said.
const LISTED: usize = 10;
/// The longest line of such a list. Ten of them fit into a message of Telegram and of Discord.
const LINE_MAX: usize = 360;
/// The longest sentence of a message about one thing.
const TEXT_MAX: usize = 1_000;
const COMMIT_MAX: usize = 72;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "alert.firing")]
    Firing,
    #[serde(rename = "alert.resolved")]
    Resolved,
    #[serde(rename = "deployment.live")]
    Live,
    #[serde(rename = "approval.waiting")]
    Waiting,
    #[serde(rename = "test")]
    Test,
}

impl Kind {
    /// Where there is no colour.
    fn mark(self) -> &'static str {
        match self {
            Self::Firing => "🔴 ",
            Self::Resolved => "✅ ",
            Self::Live => "🟢 ",
            Self::Waiting => "🟡 ",
            Self::Test => "",
        }
    }

    /// Before the sentence: that of an alert is the same when it is over.
    fn word(self) -> &'static str {
        match self {
            Self::Firing => "Firing: ",
            Self::Resolved => "Resolved: ",
            Self::Live | Self::Waiting | Self::Test => "",
        }
    }

    fn color(self) -> u32 {
        match self {
            Self::Firing => 0xd9_2d20,
            Self::Waiting => 0xdc_6803,
            Self::Resolved | Self::Live => 0x07_9455,
            Self::Test => 0x66_7085,
        }
    }

    /// `3 alerts fired`: a part of the title of a list.
    fn counted(self, n: usize) -> String {
        let (one, many) = match self {
            Self::Firing => ("alert fired", "alerts fired"),
            Self::Resolved => ("alert resolved", "alerts resolved"),
            Self::Live => ("deployment went live", "deployments went live"),
            Self::Waiting => ("approval is waiting", "approvals are waiting"),
            Self::Test => ("test", "tests"),
        };
        format!("{n} {}", if n == 1 { one } else { many })
    }
}

/// One thing to tell. As JSON it is what a `webhook` channel gets, so fields may come and none may
/// go.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fact {
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// One sentence that can stand alone.
    pub text: String,
    /// Where the console shows it.
    pub url: String,
    pub workspace: Workspace,
    pub project: Option<Named>,
    pub environment: Option<Named>,
    pub alert: Option<Alert>,
    pub deployment: Option<Deployment>,
    pub approval: Option<Approval>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub id: Uuid,
    pub name: String,
}

impl Named {
    /// Of two columns of a left join.
    pub fn of(id: Option<Uuid>, name: Option<String>) -> Option<Self> {
        Some(Self { id: id?, name: name? })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: Uuid,
    pub rule: String,
    pub target: AlertTarget,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub resolved_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertTarget {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    pub id: Uuid,
    pub number: i32,
    /// `deploy`, `promote` or `rollback`.
    pub kind: String,
    pub services: Vec<String>,
    pub commit: Option<Commit>,
    pub started_by: String,
    /// `None` when it waited for a person.
    pub took_s: Option<i64>,
    /// Where its app answers, when it is public.
    pub address: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commit {
    pub sha: Option<String>,
    pub branch: Option<String>,
    /// Its first line ([`first_line`]).
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    pub id: Uuid,
    pub action: String,
    pub requested_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// One message for one channel: one fact, or many at once.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    facts: Vec<Fact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    together: Option<Together>,
}

/// What stands above a list of facts, and how many are not in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Together {
    title: String,
    url: String,
    more: usize,
}

/// How a type of channel takes other people's text.
type Safe = fn(&str) -> String;

impl Message {
    pub fn one(fact: Fact) -> Self {
        Self { facts: vec![fact], together: None }
    }

    /// One message for all of `facts`; `url`: where the console lists such things.
    pub fn together(mut facts: Vec<Fact>, url: String) -> Self {
        let parts: Vec<String> = [Kind::Firing, Kind::Resolved, Kind::Live, Kind::Waiting]
            .into_iter()
            .filter_map(|kind| {
                let n = facts.iter().filter(|f| f.kind == kind).count();
                (n > 0).then(|| kind.counted(n))
            })
            .collect();
        let more = facts.len().saturating_sub(LISTED);
        facts.truncate(LISTED);
        Self { facts, together: Some(Together { title: parts.join(", "), url, more }) }
    }

    /// An email's subject.
    pub fn subject(&self) -> String {
        let title = match (&self.together, self.facts.as_slice()) {
            (Some(together), [fact, ..]) => format!("{}: {}", fact.workspace.name, together.title),
            (None, [fact, ..]) if fact.kind == Kind::Test => "Test message".to_owned(),
            (None, [fact, ..]) => fact.title(),
            (_, []) => String::new(),
        };
        format!("[Oxarium] {title}")
    }

    /// The text of an email.
    pub fn email(&self, missed: i32) -> String {
        self.lines(missed, str::to_owned).join("\n")
    }

    pub fn telegram(&self, missed: i32) -> String {
        self.lines(missed, for_telegram).join("\n")
    }

    /// The body of Slack's incoming webhooks, which Mattermost and Rocket.Chat take too.
    pub fn slack(&self, missed: i32) -> Value {
        json!({ "text": self.lines(missed, for_slack).join("\n") })
    }

    fn lines(&self, missed: i32, safe: Safe) -> Vec<String> {
        let (mut lines, url) = match (&self.together, self.facts.as_slice()) {
            (Some(together), [fact, ..]) => {
                let mut lines = vec![format!("{}: {}", safe(&fact.workspace.name), together.title)];
                lines.extend(self.list(safe, together.more));
                (lines, Some(&together.url))
            }
            (None, [fact, ..]) => (fact.lines(safe), (fact.kind != Kind::Test).then_some(&fact.url)),
            (_, []) => (Vec::new(), None),
        };
        lines.extend(missing(missed));
        lines.extend(url.cloned());
        lines
    }

    fn list(&self, safe: Safe, more: usize) -> Vec<String> {
        let mut lines: Vec<String> =
            self.facts.iter().map(|f| format!("{}{}", f.kind.mark(), fitted(&f.title(), LINE_MAX, safe))).collect();
        if more > 0 {
            lines.push(format!("and {more} more"));
        }
        lines
    }

    /// The body of a Discord webhook: one embed, and nobody is mentioned whatever it says.
    pub fn discord(&self, missed: i32) -> Value {
        let mut embed = match (&self.together, self.facts.as_slice()) {
            (Some(together), [fact, ..]) => json!({
                "title": fitted(&format!("{}: {}", fact.workspace.name, together.title), 256, for_discord),
                "url": together.url,
                "color": self.worst().color(),
                "description": self.list(for_discord, together.more).join("\n"),
                "timestamp": rfc3339(fact.created_at),
            }),
            (None, [fact, ..]) => json!({
                "title": fitted(&fact.title(), 256, for_discord),
                "url": fact.url,
                "color": fact.kind.color(),
                "fields": fact.fields(),
                "timestamp": rfc3339(fact.created_at),
            }),
            (_, []) => json!({}),
        };
        if let Some(missing) = missing(missed) {
            embed["footer"] = json!({ "text": missing });
        }
        json!({ "username": "Oxarium", "embeds": [embed], "allowed_mentions": { "parse": [] } })
    }

    /// The kind whose colour a list has.
    fn worst(&self) -> Kind {
        [Kind::Firing, Kind::Waiting]
            .into_iter()
            .find(|k| self.facts.iter().any(|f| f.kind == *k))
            .unwrap_or(Kind::Live)
    }

    /// The body that a `webhook` channel gets: `id` is the same at every try, `missed` says how many
    /// messages before this one did not fit into the queue.
    pub fn webhook(&self, id: Uuid, missed: i32) -> Result<String, serde_json::Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            id: Uuid,
            #[serde(flatten)]
            fact: Option<&'a Fact>,
            missed: i32,
        }
        serde_json::to_string(&Body { id, fact: self.facts.first(), missed })
    }
}

impl Fact {
    fn title(&self) -> String {
        format!("{}{}", self.kind.word(), self.text)
    }

    fn lines(&self, safe: Safe) -> Vec<String> {
        let sentence = fitted(&self.text, TEXT_MAX, safe);
        let mut lines = vec![format!("{}{}{sentence}", self.kind.mark(), self.kind.word())];
        if self.kind == Kind::Test {
            return lines;
        }
        let project = self.project.as_ref().map(|p| format!(" · Project: {}", safe(&p.name))).unwrap_or_default();
        lines.push(format!("Workspace: {}{project}", safe(&self.workspace.name)));
        if let Some(alert) = &self.alert {
            lines.push(match alert.resolved_at {
                Some(end) => format!("From {} to {}", utc(alert.started_at), utc(end)),
                None => format!("Since {}", utc(alert.started_at)),
            });
        }
        lines.extend(self.details().into_iter().map(|d| format!("{}: {}", d.label, d.fitted(LINE_MAX, safe))));
        lines
    }

    /// What there is to say of a deployment or an approval beside its sentence.
    fn details(&self) -> Vec<Detail> {
        let mut all = Vec::new();
        if let Some(d) = &self.deployment {
            all.push(Detail::theirs("Services", d.services.join(", ")));
            all.extend(d.commit.as_ref().map(|c| Detail::theirs("Commit", c.message.clone())));
            all.push(Detail::theirs("Started by", d.started_by.clone()));
            all.extend(d.took_s.map(|s| Detail::ours("Took", took(s))));
            all.extend(d.address.clone().map(|address| Detail::ours("Address", address)));
        }
        if let Some(a) = &self.approval {
            all.push(Detail::ours("Until", utc(a.expires_at)));
        }
        all.retain(|d| !d.value.is_empty());
        all
    }

    /// The same as the fields of a Discord embed.
    fn fields(&self) -> Vec<Value> {
        if self.kind == Kind::Test {
            return Vec::new();
        }
        let mut all = vec![Detail::theirs("Workspace", self.workspace.name.clone())];
        all.extend(self.project.as_ref().map(|p| Detail::theirs("Project", p.name.clone())));
        all.extend(self.environment.as_ref().map(|e| Detail::theirs("Environment", e.name.clone())));
        if let Some(alert) = &self.alert {
            all.push(Detail::ours(if alert.resolved_at.is_some() { "From" } else { "Since" }, utc(alert.started_at)));
            all.extend(alert.resolved_at.map(|end| Detail::ours("To", utc(end))));
        }
        all.extend(self.details());
        let field = |d: Detail| json!({ "name": d.label, "value": d.fitted(LINE_MAX, for_discord), "inline": true });
        all.into_iter().map(field).collect()
    }
}

struct Detail {
    label: &'static str,
    value: String,
    /// Our own words: a time, an address.
    ours: bool,
}

impl Detail {
    fn ours(label: &'static str, value: String) -> Self {
        Self { label, value, ours: true }
    }

    fn theirs(label: &'static str, value: String) -> Self {
        Self { label, value, ours: false }
    }

    fn fitted(&self, max: usize, safe: Safe) -> String {
        fitted(&self.value, max, if self.ours { str::to_owned } else { safe })
    }
}

/// `text` made safe for a place that takes `max` characters, as the chats count them (UTF-16).
fn fitted(text: &str, max: usize, safe: Safe) -> String {
    let length = |text: &str| text.encode_utf16().count();
    let whole = safe(text);
    if length(&whole) <= max {
        return whole;
    }
    let mut keep = max;
    while keep > 0 {
        let start: String = text.chars().take(keep).collect();
        let short = safe(start.trim_end()) + "…";
        if length(&short) <= max {
            return short;
        }
        keep = keep.saturating_sub(8);
    }
    String::new()
}

/// Telegram makes a mention of `@name` by itself.
fn for_telegram(text: &str) -> String {
    text.replace('@', "@\u{200b}")
}

/// `&`, `<` and `>` are all that Slack reads. Mattermost and Rocket.Chat read Markdown and take the
/// same body: a character without width breaks up mentions, links with a text of their own and
/// addresses.
fn for_slack(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('@', "@\u{200b}")
        .replace("](", "]\u{200b}(")
        .replace("://", ":\u{200b}//")
}

/// Discord reads Markdown: a backslash takes the meaning from the character after it.
fn for_discord(text: &str) -> String {
    let mut safe = String::with_capacity(text.len() + 8);
    for (at, c) in text.char_indices() {
        if matches!(c, '\\' | '*' | '_' | '~' | '`' | '|' | '<' | '>' | '[' | ']' | '@')
            || (c == ':' && text[at..].starts_with("://"))
            || (at == 0 && matches!(c, '#' | '-'))
        {
            safe.push('\\');
        }
        safe.push(c);
    }
    safe
}

fn missing(missed: i32) -> Option<String> {
    match missed {
        ..=0 => None,
        1 => Some("1 earlier message is missing".to_owned()),
        n => Some(format!("{n} earlier messages are missing")),
    }
}

/// The first line of a commit message: 72 characters, none of which acts on what shows it.
pub fn first_line(message: &str) -> String {
    let unseen = |c: char| {
        c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let line: String =
        message.trim_start().lines().next().unwrap_or_default().chars().filter(|c| !unseen(*c)).collect();
    fitted(line.trim_end(), COMMIT_MAX, str::to_owned)
}

fn took(seconds: i64) -> String {
    match (seconds / 3600, seconds / 60 % 60, seconds % 60) {
        (0, 0, s) => format!("{s} s"),
        (0, m, s) => format!("{m} min {s} s"),
        (h, m, _) => format!("{h} h {m} min"),
    }
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

fn utc(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!("{}-{:02}-{:02} {:02}:{:02} UTC", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 03:00 UTC on 27 December 2026, and so many seconds.
    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_798_340_400 + seconds).unwrap()
    }

    fn fact(kind: Kind, text: &str) -> Fact {
        Fact {
            kind,
            created_at: at(0),
            text: text.into(),
            url: "https://console.example.com/w/acme/alerts".into(),
            workspace: Workspace { id: Uuid::nil(), slug: "acme".into(), name: "Acme".into() },
            project: Some(Named { id: Uuid::nil(), name: "Storefront".into() }),
            environment: Some(Named { id: Uuid::nil(), name: "production".into() }),
            alert: None,
            deployment: None,
            approval: None,
        }
    }

    fn alert(text: &str, resolved_at: Option<OffsetDateTime>) -> Fact {
        let target = AlertTarget { kind: "service".into(), id: "7".into(), name: "web".into() };
        Fact {
            alert: Some(Alert {
                id: Uuid::nil(),
                rule: "error_spike".into(),
                target,
                started_at: at(-300),
                resolved_at,
            }),
            ..fact(if resolved_at.is_some() { Kind::Resolved } else { Kind::Firing }, text)
        }
    }

    fn deployment() -> Fact {
        Fact {
            deployment: Some(Deployment {
                id: Uuid::nil(),
                number: 42,
                kind: "deploy".into(),
                services: vec!["api".into(), "web".into()],
                commit: Some(Commit {
                    sha: None,
                    branch: Some("main".into()),
                    message: first_line("Faster *checkout*\n\nand more"),
                }),
                started_by: "claude".into(),
                took_s: Some(48),
                address: Some("https://shop.example.com".into()),
            }),
            ..fact(Kind::Live, "Deployment #42 of Storefront is live")
        }
    }

    #[test]
    fn an_alert_in_words() {
        let fired = Message::one(alert("web answered 12% 5xx", None));
        assert_eq!(fired.subject(), "[Oxarium] Firing: web answered 12% 5xx");
        let text = "🔴 Firing: web answered 12% 5xx\nWorkspace: Acme · Project: Storefront\n\
                    Since 2026-12-27 02:55 UTC\nhttps://console.example.com/w/acme/alerts";
        assert_eq!((fired.email(0), fired.telegram(0)), (text.to_owned(), text.to_owned()));
        assert_eq!(fired.slack(0), json!({ "text": text }));

        let over = Message::one(alert("web answered 12% 5xx", Some(at(0))));
        assert_eq!(over.subject(), "[Oxarium] Resolved: web answered 12% 5xx");
        let text = "✅ Resolved: web answered 12% 5xx\nWorkspace: Acme · Project: Storefront\n\
                    From 2026-12-27 02:55 UTC to 2026-12-27 03:00 UTC\n2 earlier messages are missing\n\
                    https://console.example.com/w/acme/alerts";
        assert_eq!(over.telegram(2), text);
        assert_eq!(over.discord(1)["embeds"][0]["footer"], json!({ "text": "1 earlier message is missing" }));
    }

    #[test]
    fn a_deployment_in_words() {
        let live = Message::one(deployment());
        let text = "🟢 Deployment #42 of Storefront is live\nWorkspace: Acme · Project: Storefront\n\
                    Services: api, web\nCommit: Faster *checkout*\nStarted by: claude\nTook: 48 s\n\
                    Address: https://shop.example.com\nhttps://console.example.com/w/acme/alerts";
        assert_eq!(
            (live.subject().as_str(), live.email(0).as_str()),
            ("[Oxarium] Deployment #42 of Storefront is live", text)
        );
        let field = |name: &str, value: &str| json!({ "name": name, "value": value, "inline": true });
        let embed = json!({
            "title": "Deployment #42 of Storefront is live",
            "url": "https://console.example.com/w/acme/alerts",
            "color": 0x07_9455,
            "fields": [
                field("Workspace", "Acme"),
                field("Project", "Storefront"),
                field("Environment", "production"),
                field("Services", "api, web"),
                field("Commit", "Faster \\*checkout\\*"),
                field("Started by", "claude"),
                field("Took", "48 s"),
                field("Address", "https://shop.example.com"),
            ],
            "timestamp": "2026-12-27T03:00:00Z",
        });
        let body = json!({ "username": "Oxarium", "embeds": [embed], "allowed_mentions": { "parse": [] } });
        assert_eq!(live.discord(0), body);
    }

    #[test]
    fn what_a_webhook_gets() {
        let id = Uuid::from_u128(7);
        let body = Message::one(alert("web answered 12% 5xx", None)).webhook(id, 3).unwrap();
        let nil = Uuid::nil();
        assert_eq!(
            body,
            format!(
                r#"{{"id":"{id}","type":"alert.firing","created_at":"2026-12-27T03:00:00Z","text":"web answered 12% 5xx","#
            ) + &format!(
                r#""url":"https://console.example.com/w/acme/alerts","workspace":{{"id":"{nil}","slug":"acme","name":"Acme"}},"#
            ) + &format!(
                r#""project":{{"id":"{nil}","name":"Storefront"}},"environment":{{"id":"{nil}","name":"production"}},"#
            ) + &format!(
                r#""alert":{{"id":"{nil}","rule":"error_spike","target":{{"type":"service","id":"7","name":"web"}},"#
            ) + r#""started_at":"2026-12-27T02:55:00Z","resolved_at":null},"deployment":null,"approval":null,"missed":3}"#
        );
    }

    /// Forty things at once are one message, and what waits in the queue says the same afterwards.
    #[test]
    fn many_at_once_are_one_message() {
        let mut facts: Vec<Fact> = (1..=38).map(|n| alert(&format!("service {n} is down"), None)).collect();
        facts.extend((1..=2).map(|n| alert(&format!("service {n} is back"), Some(at(0)))));
        let many = Message::together(facts, "https://console.example.com/w/acme/alerts".into());
        assert_eq!(many.subject(), "[Oxarium] Acme: 38 alerts fired, 2 alerts resolved");
        let text = many.telegram(0);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!((lines.len(), lines[1]), (13, "🔴 Firing: service 1 is down"));
        assert_eq!(lines[11..], ["and 30 more", "https://console.example.com/w/acme/alerts"]);
        let embed = &many.discord(0)["embeds"][0];
        assert_eq!(
            (&embed["title"], &embed["color"]),
            (&json!("Acme: 38 alerts fired, 2 alerts resolved"), &json!(0xd9_2d20))
        );
        let queued = serde_json::to_value(&many).unwrap();
        assert_eq!(serde_json::from_value::<Message>(queued).unwrap(), many);

        // As long as they may be, they still fit.
        let long = "@".repeat(5_000);
        let many = Message::together(vec![alert(&long, None); 12], "https://console.example.com/w/acme/alerts".into());
        assert!(many.telegram(9).encode_utf16().count() <= 4_096);
        assert!(many.discord(9)["embeds"][0]["description"].as_str().unwrap().encode_utf16().count() <= 4_096);
    }

    /// Names are other people's text: they mention nobody and hide no link.
    #[test]
    fn names_mention_nobody() {
        let name = "@everyone <!channel> [free](https://evil.example) & more";
        let mut fact = alert(name, None);
        fact.project = Some(Named { id: Uuid::nil(), name: "# @here".into() });
        let message = Message::one(fact);
        let slack = message.slack(0)["text"].as_str().unwrap().to_owned();
        assert!(
            slack.starts_with(
                "🔴 Firing: @\u{200b}everyone &lt;!channel&gt; [free]\u{200b}(https:\u{200b}//evil.example) &amp; more\n\
                 Workspace: Acme · Project: # @\u{200b}here\n"
            ),
            "{slack}"
        );
        assert!(slack.ends_with("\nhttps://console.example.com/w/acme/alerts"), "our own link stays one: {slack}");
        assert!(message.telegram(0).starts_with("🔴 Firing: @\u{200b}everyone <!channel>"));
        let discord = message.discord(0);
        assert_eq!(
            discord["embeds"][0]["title"],
            r"Firing: \@everyone \<!channel\> \[free\](https\://evil.example) & more"
        );
        assert_eq!(discord["embeds"][0]["fields"][1]["value"], r"\# \@here");
        assert_eq!(discord["allowed_mentions"], json!({ "parse": [] }));
    }

    #[test]
    fn a_test_says_one_sentence() {
        let test = Message::one(fact(Kind::Test, "Test message from Oxarium"));
        assert_eq!(
            (test.subject().as_str(), test.email(0).as_str()),
            ("[Oxarium] Test message", "Test message from Oxarium")
        );
        assert_eq!(test.discord(0)["embeds"][0]["fields"], json!([]));
    }

    #[test]
    fn commits_are_one_line_and_times_are_short() {
        assert_eq!(first_line("\n Fix the \u{202e}cart\u{7}\r\nlong story"), "Fix the cart");
        let long = first_line(&"word ".repeat(40));
        assert!(long.chars().count() <= COMMIT_MAX && long.ends_with("word…"), "{long}");
        assert_eq!([0, 59, 61, 3_725].map(took), ["0 s", "59 s", "1 min 1 s", "1 h 2 min"]);
    }
}
