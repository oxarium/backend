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
    /// A new one, on the pages because the app of the project `key` sends it there.
    pub async fn at(site: &'a Site, key: &str) -> Self {
        let page = Answer {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: serde_json::Value::Null,
            text: String::new(),
        };
        let mut browser =
            Self { site, peer: "203.0.113.8:40000".to_owned(), cookies: BTreeMap::new(), at: String::new(), page };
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
            "/authorize?response_type=code&client_id={key}&redirect_uri={back}\
             &scope=openid%20email%20profile%20offline_access&state=st-1&nonce=n-1&code_challenge={CHALLENGE}\
             &code_challenge_method=S256{more}"
        );
        self.open(&path).await
    }

    pub async fn open(&mut self, path: &str) -> &mut Self {
        self.go(Method::GET, path.to_owned(), None).await;
        self
    }

    /// Sends the form whose `action` is `path`, with `typed` in its fields.
    pub async fn send(&mut self, path: &str, typed: &[(&str, &str)]) -> &mut Self {
        let mut fields = self.fields(path);
        for (name, value) in typed {
            fields.insert((*name).to_owned(), (*value).to_owned());
        }
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
        self.go(Method::POST, path.to_owned(), Some(body)).await;
        self
    }

    /// The person signs in with their password.
    pub async fn password(&mut self) -> &mut Self {
        self.send("/signin/password", &[("email", EMAIL), ("password", PASSWORD)]).await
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
        self.page.text.contains(&format!("<form method=\"post\" action=\"{path}\">"))
    }

    /// The hidden and prefilled fields of the form for `path`.
    pub fn fields(&self, path: &str) -> BTreeMap<String, String> {
        let html = &self.page.text;
        let from = html.find(&format!("<form method=\"post\" action=\"{path}\">"));
        let from = from.unwrap_or_else(|| panic!("no form for {path} at {}: {html}", self.at));
        let form = &html[from..from + html[from..].find("</form>").unwrap()];
        let attribute = |tag: &str, name: &str| {
            let from = tag.find(&format!(" {name}=\""))? + name.len() + 3;
            Some(tag[from..from + tag[from..].find('"')?].replace("&quot;", "\"").replace("&amp;", "&"))
        };
        let tags = form.split("<input").skip(1).map(|rest| &rest[..rest.find('>').unwrap()]);
        tags.filter_map(|tag| Some((attribute(tag, "name")?, attribute(tag, "value").unwrap_or_default()))).collect()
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
        self.cookies.get("__Host-oxa_sso").map(String::as_str)
    }

    async fn go(&mut self, method: Method, path: String, form: Option<String>) {
        let (mut method, mut path, mut form) = (method, path, form);
        for _ in 0..10 {
            let cookie = self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            let headers = [
                ("cookie", if cookie.is_empty() { "none" } else { cookie.as_str() }),
                ("content-type", if form.is_some() { "application/x-www-form-urlencoded" } else { "none" }),
            ];
            self.page = self.site.call_from(&self.peer, HOST, method, &path, &headers, form).await;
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
