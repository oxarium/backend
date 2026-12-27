//! A browser on the workspace's sign-in pages, for the tests with two projects. It keeps its cookies, follows the
//! redirects of the pages, and sends their forms as they stand there, with the hidden fields.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use http::Method;

use crate::common::stack::HOST;
use crate::two_projects::{Answer, CALLBACK, EMAIL, PASSWORD, Site};

/// The code challenge of every sign-in, and what the app redeems its code with.
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

pub struct Browser<'a> {
    site: &'a Site,
    peer: String,
    cookies: BTreeMap<String, String>,
    /// The address it is at: a path of the pages, or all of it once it is back at an app.
    pub at: String,
    pub page: Answer,
}

impl<'a> Browser<'a> {
    /// A new one that is nowhere yet.
    pub fn new(site: &'a Site) -> Self {
        let page = Answer {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: serde_json::Value::Null,
            text: String::new(),
        };
        Self { site, peer: "203.0.113.8:40000".to_owned(), cookies: BTreeMap::new(), at: String::new(), page }
    }

    /// A new one, on the pages because the app of the project `key` sends it there.
    pub async fn at(site: &'a Site, key: &str) -> Self {
        let mut browser = Self::new(site);
        browser.enter(key).await;
        browser
    }

    /// The app of the project `key` sends it to the pages.
    pub async fn enter(&mut self, key: &str) -> &mut Self {
        self.asked(key, "").await
    }

    /// [`Self::enter`] with `more` in the query, as `&prompt=none`.
    pub async fn asked(&mut self, key: &str, more: &str) -> &mut Self {
        let back = url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>();
        let path = format!(
            "/oauth/authorize?response_type=code&client_id={key}&redirect_uri={back}\
             &scope=openid%20email%20profile%20offline_access&state=st-1&nonce=n-1&code_challenge={CHALLENGE}\
             &code_challenge_method=S256{more}"
        );
        self.open(&path).await
    }

    pub async fn open(&mut self, path: &str) -> &mut Self {
        let path = path.strip_prefix(&format!("https://{HOST}")).unwrap_or(path);
        self.go(Method::GET, path.to_owned(), None).await;
        self
    }

    /// Opens the link of the page that has `part` in its address.
    pub async fn follow(&mut self, part: &str) -> &mut Self {
        let html = &self.page.text;
        let mut links =
            html.split("<a href=\"").skip(1).map(|rest| rest[..rest.find('"').unwrap()].replace("&amp;", "&"));
        let to = links.find(|to| to.contains(part));
        let to = to.unwrap_or_else(|| panic!("no link with {part} at {}: {html}", self.at));
        self.open(&to).await
    }

    /// Where the page sends the browser on its own, when that is no app.
    pub fn onto(&self) -> String {
        let html = &self.page.text;
        let from = html.split_once("content=\"0;url=").unwrap_or_else(|| panic!("no way on at {}: {html}", self.at)).1;
        from[..from.find('"').unwrap()].replace("&amp;", "&")
    }

    /// Sends the form whose `action` is `path`, with `typed` in its fields.
    pub async fn send(&mut self, path: &str, typed: &[(&str, &str)]) -> &mut Self {
        let mut fields = self.fields(path);
        for (name, value) in typed {
            fields.insert((*name).to_owned(), (*value).to_owned());
        }
        self.post(path, fields).await
    }

    /// Sends a form that the page does not show.
    pub async fn post(&mut self, path: &str, fields: BTreeMap<String, String>) -> &mut Self {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
        self.go(Method::POST, path.to_owned(), Some(body)).await;
        self
    }

    /// Sends the form once more as it stands there, for many at a time: the browser stays where it is.
    pub async fn once(&self, path: &str, typed: &[(&str, &str)]) -> Answer {
        let mut fields = self.fields(path);
        fields.extend(typed.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())));
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
        self.request(Method::POST, path, Some(body)).await
    }

    /// The person signs in with their password.
    pub async fn password(&mut self) -> &mut Self {
        self.send("/signin/password", &[("email", EMAIL), ("password", PASSWORD)]).await
    }

    /// The person signs in with a mailed code.
    pub async fn mailed(&mut self) -> &mut Self {
        self.send("/signin/email", &[("email", EMAIL)]).await.type_code("/signin/code").await
    }

    /// Types the code of the newest mail into the form for `path`.
    pub async fn type_code(&mut self, path: &str) -> &mut Self {
        let code = self.site.mailed_code(EMAIL);
        self.send(path, &[("code", &code)]).await
    }

    /// Answers the question for the second step with `code`.
    pub async fn step(&mut self, code: &str) -> &mut Self {
        self.send("/signin/step", &[("code", code)]).await
    }

    /// The person agrees, where they are asked, that the app gets to know them. The code that the app has then.
    pub async fn onward(&mut self) -> Option<String> {
        if self.asks("/consent") {
            self.send("/consent", &[("decision", "allow")]).await;
        }
        self.code()
    }

    /// The server of the project `key` redeems the code that its app got.
    pub async fn redeem(&self, key: &str, secret: &str) -> Answer {
        let code = self.code().unwrap_or_else(|| panic!("no code at {}: {}", self.at, self.page.text));
        let basic = format!("Basic {}", data_encoding::BASE64.encode(format!("{key}:{secret}").as_bytes()));
        let headers = [("authorization", basic.as_str()), ("content-type", "application/x-www-form-urlencoded")];
        let asked = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CALLBACK),
            ("code_verifier", VERIFIER),
        ];
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(asked).finish();
        let host = crate::common::stack::api_host(key);
        self.site.call_from(&self.peer, &host, Method::POST, "/auth/v1/oauth/token", &headers, Some(body)).await
    }

    /// The page has a form for `path`.
    pub fn asks(&self, path: &str) -> bool {
        self.form(path).is_some()
    }

    /// What the form for `path` asks a passkey for, as the browser's call takes it.
    pub fn options(&self, path: &str) -> serde_json::Value {
        let form = self.form(path).unwrap_or_else(|| panic!("no form for {path} at {}: {}", self.at, self.page.text));
        serde_json::from_str(&attribute(&form, "data-options").unwrap()).unwrap()
    }

    /// The form for `path`, or the one with a button that sends it there: that button is its first tag then.
    fn form(&self, path: &str) -> Option<String> {
        let forms = || self.page.text.split("<form ").skip(1).map(|rest| &rest[..rest.find("</form>").unwrap()]);
        let own = forms().find(|form| attribute(form, "action").as_deref() == Some(path)).map(str::to_owned);
        own.or_else(|| {
            forms().find_map(|form| {
                let mut buttons = form.split("<button").skip(1);
                let there = buttons.find(|button| attribute(button, "formaction").as_deref() == Some(path))?;
                Some(format!("<input{}{form}", &there[..=there.find('>').unwrap()]))
            })
        })
    }

    /// The hidden and prefilled fields of the form for `path`, and of a list what it stands at.
    pub fn fields(&self, path: &str) -> BTreeMap<String, String> {
        let form = self.form(path).unwrap_or_else(|| panic!("no form for {path} at {}: {}", self.at, self.page.text));
        let tags = form.split("<input").skip(1).map(|rest| &rest[..rest.find('>').unwrap()]);
        let inputs =
            tags.filter_map(|tag| Some((attribute(tag, "name")?, attribute(tag, "value").unwrap_or_default())));
        let lists = form.split("<select").skip(1).filter_map(|rest| {
            let options: Vec<&str> = rest[..rest.find("</select>")?].split("<option").skip(1).collect();
            let at = options.iter().find(|option| option.contains(" selected>")).or(options.first())?;
            Some((attribute(rest, "name")?, attribute(at, "value")?))
        });
        inputs.chain(lists).collect()
    }

    /// What the page offers in a list: each value with its text.
    pub fn choices(&self) -> Vec<(String, String)> {
        let options = self.page.text.split("<option").skip(1);
        let text = |option: &str| option[option.find('>')? + 1..].split('<').next().map(str::to_owned);
        options.filter_map(|option| Some((attribute(option, "value")?, text(option)?))).collect()
    }

    /// The code that the app got, when the browser is back there.
    pub fn code(&self) -> Option<String> {
        self.answer("code")
    }

    /// What the app got in its address as `name`.
    pub fn answer(&self, name: &str) -> Option<String> {
        let at = url::Url::parse(&self.at).ok()?;
        at.query_pairs().find(|(n, _)| n == name).map(|(_, value)| value.into_owned())
    }

    /// Signed in on the pages, as far as the browser knows.
    pub fn sso(&self) -> Option<&str> {
        self.cookie("__Host-oxa_sso")
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }

    async fn request(&self, method: Method, path: &str, form: Option<String>) -> Answer {
        let cookie = self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
        let headers = [
            ("cookie", if cookie.is_empty() { "none" } else { cookie.as_str() }),
            ("content-type", if form.is_some() { "application/x-www-form-urlencoded" } else { "none" }),
            ("sec-fetch-site", if form.is_some() { "same-origin" } else { "none" }),
        ];
        self.site.call_from(&self.peer, HOST, method, path, &headers, form).await
    }

    async fn go(&mut self, method: Method, path: String, form: Option<String>) {
        let (mut method, mut path, mut form) = (method, path, form);
        for _ in 0..10 {
            self.page = self.request(method, &path, form).await;
            for value in self.page.headers.get_all("set-cookie") {
                let (name, value) = value.to_str().unwrap().split(';').next().unwrap().split_once('=').unwrap();
                if value.is_empty() {
                    self.cookies.remove(name);
                } else {
                    self.cookies.insert(name.to_owned(), value.to_owned());
                }
            }
            self.at = path;
            let Some(next) = self.page.headers.get("location").map(|to| to.to_str().unwrap().to_owned()) else {
                return;
            };
            let own = next.strip_prefix(&format!("https://{HOST}")).unwrap_or(&next).to_owned();
            if !own.starts_with('/') {
                self.at = next;
                return;
            }
            (method, path, form) = (Method::GET, own, None);
        }
        panic!("the pages send the browser in a circle: {}", self.at);
    }
}

/// The value of an attribute of the tag that `tag` begins with.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let tag = &tag[..tag.find('>').unwrap_or(tag.len())];
    let from = tag.find(&format!(" {name}=\""))? + name.len() + 3;
    Some(tag[from..from + tag[from..].find('"')?].replace("&quot;", "\"").replace("&amp;", "&"))
}
