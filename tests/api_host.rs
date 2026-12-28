//! The project's API host (auth.md "The project's API host"): `<ref>.<APPS_DOMAIN>` serves GoTrue's
//! calls for one project; the host decides the project and `/preview/<name>` the environment, and
//! nothing else does. The seven tests of the contract, and the mailed link's page.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/google.rs"]
mod google_stub;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::net::SocketAddr;

use axum::body::Body;
use common::stack::{HOST, api_host};
use data_encoding::BASE64URL_NOPAD;
use http::{HeaderMap, Method, Request, StatusCode};
use oxarium_backend::enduser::flow::{new_token, token_hash};
use oxarium_backend::enduser::keys::{KeyKind, Signer};
use oxarium_backend::enduser::limits::IN_FLIGHT_OWNER;
use oxarium_backend::enduser::{connect, store, users};
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::totp;
use oxarium_backend::wsdb::Conn;
use serde_json::{Value, json};
use sqlx::Connection;
use tower::ServiceExt;
use two_projects::{
    Answer, CALLBACK, EMAIL, LOCAL, PASSWORD, Site, captured_logs, claims_of, code_of, github_site, issuer, site,
    site_with,
};
use uuid::Uuid;

/// Test 1: one person with an account in A and in B. A's token at B's host is `403 bad_jwt`, also
/// with `iss`, `kid` and `sub` rewritten to B's and signed with A's key.
#[tokio::test]
async fn a_token_of_one_project_is_nothing_at_another() {
    let site = site().await;
    let state = &site.stack.app.state;
    let signed = site.sign_in(&site.a, "").await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.text);
    let access = signed.body["access_token"].as_str().unwrap().to_owned();
    let claims = claims_of(&access);
    assert_eq!(claims["iss"], issuer(&site.a, ""));
    assert_eq!(claims["aud"], "authenticated");
    assert_eq!(claims["client_id"], site.a.as_str());
    assert_eq!(site.get_user(&site.a, "", &access).await.status, StatusCode::OK);

    let at_b = site.get_user(&site.b, "", &access).await;
    assert_eq!((at_b.status, &at_b.body["code"]), (StatusCode::FORBIDDEN, &json!("bad_jwt")), "{}", at_b.text);

    // B's account of the same person, its key's id, B's issuer: signed with A's key.
    let b_keys = oxarium_backend::enduser::project_key_set(state, site.b_id, KeyKind::Production).await.unwrap();
    let row = oxarium_backend::repo::enduser::project_signing_keys(&state.db, site.a_id, "production")
        .await
        .unwrap()
        .remove(0);
    let aad =
        oxarium_backend::crypto::Aad::AuthProjectSigningKey { project_id: site.a_id, kid: &row.kid, preview: false };
    let pkcs8 = state.keyring.open(&row.private_key_id, &row.private_sealed, aad).unwrap();
    let forger = Signer::from_pkcs8(b_keys.signer.kid.clone(), &pkcs8).unwrap();
    let signed_b = site.sign_in(&site.b, "").await;
    assert_eq!(signed_b.status, StatusCode::OK, "{}", signed_b.text);
    let mut forged = claims.clone();
    forged["iss"] = json!(issuer(&site.b, ""));
    forged["sub"] = claims_of(signed_b.body["access_token"].as_str().unwrap())["sub"].clone();
    forged["client_id"] = json!(site.b);
    let forged = forger.sign(&forged).unwrap();
    let r = site.get_user(&site.b, "", &forged).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::FORBIDDEN, &json!("bad_jwt")), "{}", r.text);
    // A key of another project: unknown.
    let path = "/auth/v1/token?grant_type=password";
    let body = json!({ "email": EMAIL, "password": PASSWORD });
    let r = site.call(&api_host(&site.a), Method::POST, path, &[("apikey", site.b.as_str())], Some(body)).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")), "{}", r.text);
    // The JWKS of the host: A's production key only.
    let r = site.call(&api_host(&site.a), Method::GET, "/auth/v1/.well-known/jwks.json", &[], None).await;
    let kids: Vec<&str> = r.body["keys"].as_array().unwrap().iter().filter_map(|k| k["kid"].as_str()).collect();
    assert_eq!(kids, vec![row.kid.as_str()], "{}", r.text);
    site.stack.teardown().await;
}

/// Test 3: the API host never sends `Set-Cookie`, ignores `Cookie`, and serves no page of the sign-in
/// host; the sign-in host serves no `/auth/v1`.
#[tokio::test]
async fn no_cookie_and_no_page_on_the_api_host() {
    let site = site().await;
    let host = api_host(&site.a);
    for path in [
        "/signin",
        "/account",
        "/logout",
        "/authorize?client_id=x",
        "/oauth/authorize?client_id=x",
        "/token",
        "/userinfo",
        "/.well-known/jwks.json",
        "/.well-known/openid-configuration",
        "/webhooks/0198c0de-0000-7000-8000-000000000000",
        "/",
    ] {
        let r = site.call(&host, Method::GET, path, &[("cookie", "oxa_pre=x; oxa_sso=y")], None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {}", r.text);
        assert!(r.headers.get("set-cookie").is_none(), "{path}");
    }
    for path in [
        "/auth/v1/user",
        "/auth/v1/.well-known/jwks.json",
        "/auth/v1/.well-known/openid-configuration",
        "/.well-known/oxarium-webhook-keys",
        "/preview/pr-7/auth/v1/user",
    ] {
        let r = site.call(HOST, Method::GET, path, &[("apikey", site.a.as_str())], None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "sign-in host {path}: {}", r.text);
    }
    let signed = site.sign_in(&site.a, "").await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.text);
    assert!(signed.headers.get("set-cookie").is_none());
    // The mailed link's page and its form: no cookie either way.
    let r = site
        .call(&host, Method::POST, "/auth/v1/otp", &[("apikey", site.a.as_str())], Some(json!({ "email": EMAIL })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (_, link) = site.mail(EMAIL);
    let url = url::Url::parse(&link).unwrap();
    assert_eq!(url.host_str(), Some(host.as_str()), "{link}");
    let page_path = format!("{}?{}", url.path(), url.query().unwrap());
    let page = site.call(&host, Method::GET, &page_path, &[("cookie", "oxa_pre=x")], None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.headers.get("set-cookie").is_none());
    // Unknown labels and names: 404, as an unknown host.
    for (host, path) in [
        ("zzzzzzzzzz.apps.example.test".to_owned(), "/auth/v1/.well-known/jwks.json".to_owned()),
        (host.clone(), "/preview/nope/auth/v1/.well-known/jwks.json".to_owned()),
        (host.clone(), "/preview/production/auth/v1/.well-known/jwks.json".to_owned()),
        (format!("web-{}.apps.example.test", site.a), "/auth/v1/.well-known/jwks.json".to_owned()),
    ] {
        assert_eq!(site.call(&host, Method::GET, &path, &[], None).await.status, StatusCode::NOT_FOUND, "{host}{path}");
    }
    site.stack.teardown().await;
}

/// A page of another origin may make every call of supabase-js. Before most of them its browser asks
/// (a preflight), and calls nothing whose method or header the answer leaves out: `updateUser` is a
/// `PUT`, `unlinkIdentity` a `DELETE`, and an app may add headers of its own (`global.headers`).
#[tokio::test]
async fn a_page_of_any_origin_may_make_every_call() {
    let site = site().await;
    let host = api_host(&site.a);
    let names = |r: &Answer, header: &str| -> Vec<String> {
        let list = r.headers.get(header).and_then(|v| v.to_str().ok()).unwrap_or("");
        list.split(',').map(|name| name.trim().to_ascii_lowercase()).collect()
    };
    for (method, path) in [
        ("POST", "/token?grant_type=password"),
        ("POST", "/signup"),
        ("POST", "/otp"),
        ("POST", "/verify"),
        ("POST", "/resend"),
        ("POST", "/recover"),
        ("POST", "/logout?scope=global"),
        ("GET", "/user"),
        ("PUT", "/user"),
        ("GET", "/reauthenticate"),
        ("GET", "/user/identities/authorize?provider=github"),
        ("DELETE", "/user/identities/0198c0de-0000-7000-8000-000000000000"),
        ("GET", "/settings"),
    ] {
        for prefix in ["", "/preview/pr-7"] {
            let path = format!("{prefix}/auth/v1{path}");
            let asked = [
                ("origin", "https://shop.example"),
                ("access-control-request-method", method),
                ("access-control-request-headers", "apikey,authorization,x-client-info,x-my-app"),
            ];
            let r = site.call(&host, Method::OPTIONS, &path, &asked, None).await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{method} {path}: {}", r.text);
            assert_eq!(names(&r, "access-control-allow-origin"), ["*"], "{method} {path}");
            let methods = names(&r, "access-control-allow-methods");
            assert!(methods.contains(&method.to_ascii_lowercase()), "{method} {path}: {methods:?}");
            // `*` is every header but `authorization`, which has to be named.
            let headers = names(&r, "access-control-allow-headers");
            for needed in ["authorization", "apikey", "*"] {
                assert!(headers.iter().any(|h| h == needed), "{method} {path}: {needed} in {headers:?}");
            }
            assert!(r.headers.get("access-control-allow-credentials").is_none(), "{method} {path}: no cookies");
        }
    }
    // The page may read the answer as well, a refusal too.
    let headers = [("origin", "https://shop.example"), ("apikey", site.a.as_str())];
    let r = site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(json!({ "data": {} }))).await;
    assert!(r.status.is_client_error(), "nobody is signed in: {} {}", r.status, r.text);
    assert_eq!(names(&r, "access-control-allow-origin"), ["*"]);
    site.stack.teardown().await;
}

/// A page can read whatever its project's address answers, a refusal or a failure of any layer too, also of the server
/// API: without the header its browser hands over nothing. GoTrue's admin calls are for an app's server; a page is told
/// nothing of them, whatever they answer.
#[tokio::test]
async fn a_page_can_read_every_answer_but_those_of_admin_calls() {
    let site = site_with(|vars| {
        vars.insert("AUTH_REQUESTS_PER_SECOND".into(), "200".into());
    })
    .await;
    let (state, host) = (&site.stack.app.state, api_host(&site.a));
    let signed = site.sign_in(&site.a, "").await;
    let user = format!("Bearer {}", signed.body["access_token"].as_str().unwrap());
    let secret = format!("Bearer {}", site.a_secret);
    let ask = async |host: &str, method: Method, path: &str, authorization: &str, body: Option<Value>| {
        let page = [("origin", "https://shop.example"), ("apikey", site.a.as_str()), ("authorization", authorization)];
        let r = site.call(host, method, path, &page, body).await;
        let open = r.headers.get("access-control-allow-origin").map(|v| v.to_str().unwrap().to_owned());
        (r.status.as_u16(), open)
    };
    let everybody = || Some("*".to_owned());
    let nobodys = api_host("zzzzzzzzzz");
    let too_long = json!({ "email": "a".repeat(200_000) });
    for (what, host, method, path, authorization, body, status) in [
        ("the server API", &host, Method::GET, "/v1/me", &user, None, 200),
        ("a secret key at the server API", &host, Method::GET, "/v1/me", &secret, None, 401),
        ("a secret key at the sign-in", &host, Method::GET, "/auth/v1/user", &secret, None, 401),
        ("no such project", &nobodys, Method::GET, "/auth/v1/settings", &user, None, 404),
        ("no such preview", &host, Method::GET, "/preview/nope/auth/v1/settings", &user, None, 404),
        ("no such call", &host, Method::GET, "/auth/v1/nothing", &user, None, 404),
        ("no such call of the server API", &host, Method::GET, "/v1/nothing", &user, None, 404),
        ("a page of the sign-in host", &host, Method::GET, "/signin", &user, None, 404),
        ("no such method", &host, Method::DELETE, "/auth/v1/token", &user, None, 405),
        ("too long a body", &host, Method::POST, "/auth/v1/token?grant_type=password", &user, Some(too_long), 413),
        ("may it call the server API", &host, Method::OPTIONS, "/v1/me/attributes", &user, None, 204),
        ("may it call nobody", &nobodys, Method::OPTIONS, "/auth/v1/user", &user, None, 204),
    ] {
        assert_eq!(ask(host, method, path, authorization, body).await, (status, everybody()), "{what}");
    }
    let r = site.call(&host, Method::OPTIONS, "/v1/me/attributes", &[("origin", "https://shop.example")], None).await;
    assert!(r.headers["access-control-allow-methods"].to_str().unwrap().contains("PATCH"), "{:?}", r.headers);

    let admin = ["/auth/v1/admin/users", "/auth/v1/invite", "/auth/v1/admin", "/preview/pr-7/auth/v1/admin/users"];
    for path in admin {
        for method in [Method::OPTIONS, Method::GET, Method::POST] {
            let (status, open) = ask(&host, method.clone(), path, &secret, None).await;
            assert!((400..500).contains(&status) && open.is_none(), "{method} {path}: {status} {open:?}");
        }
    }
    let r = site.call(&host, Method::GET, admin[0], &[("authorization", &secret)], None).await;
    assert_eq!((r.status, r.headers.get("access-control-allow-origin")), (StatusCode::OK, None), "{}", r.text);
    assert_eq!(ask(HOST, Method::GET, "/auth/v1/settings", &user, None).await, (404, None), "the sign-in host");

    // Every place in flight is taken.
    let held = (0..IN_FLIGHT_OWNER).map(|_| state.enduser.limits.fly(site.a_id).unwrap()).collect::<Vec<_>>();
    assert_eq!(ask(&host, Method::GET, "/auth/v1/settings", &user, None).await, (503, everybody()));
    assert_eq!(ask(&host, Method::GET, admin[0], "", None).await, (503, None));
    drop(held);
    // The project's calls of this second are spent. A new one comes every 10 ms.
    let limiter = state.enduser.limits.api_host.as_ref().unwrap();
    let mut answers = Vec::new();
    while !answers.iter().any(|(status, _)| *status == 429) && answers.len() < 50 {
        while limiter.check(&site.a_id).is_ok() {}
        answers.push(ask(&host, Method::GET, "/auth/v1/settings", &user, None).await);
    }
    assert_eq!(answers.last(), Some(&(429, everybody())));
    // The platform's database is away: nobody knows whose address it is.
    state.db.close().await;
    assert_eq!(ask(&api_host("yyyyyyyyyy"), Method::GET, "/auth/v1/user", &user, None).await, (500, everybody()));
    site.stack.teardown().await;
}

/// `/rest/v1` and `/realtime/v1` come here while nothing serves them: the project's Data API is off, or its
/// realtime. The answer is one of the Data API's own, for the page's client library (docs/data-api.md section 1),
/// and it says nothing about the project: one that is not there gets the same, and so does any key.
#[tokio::test]
async fn a_page_can_read_that_the_data_api_is_off() {
    let site = site().await;
    let (host, nobodys) = (api_host(&site.a), api_host("zzzzzzzzzz"));
    let bearer = format!("Bearer {}", site.a_secret);
    let ask = async |host: &str, method: Method, path: &str, key: (&str, &str)| {
        let r = site.call(host, method, path, &[("origin", "https://shop.example"), key], None).await;
        assert_eq!(r.headers["access-control-allow-origin"], "*", "{host}{path}: {} {}", r.status, r.text);
        assert!(r.headers.get("access-control-allow-credentials").is_none(), "no cookies");
        r
    };
    let mut answers = std::collections::BTreeSet::new();
    for (host, path) in [
        (host.as_str(), "/rest/v1/todos?select=*"),
        (host.as_str(), "/rest/v1"),
        (host.as_str(), "/preview/pr-7/rest/v1/rpc/add"),
        (host.as_str(), "/preview/nope/rest/v1/todos"),
        (host.as_str(), "/realtime/v1/api/broadcast"),
        (host.as_str(), "/preview/pr-7/realtime/v1/websocket?vsn=2.0.0"),
        (nobodys.as_str(), "/rest/v1/todos"),
    ] {
        for key in [("apikey", site.a.as_str()), ("apikey", site.a_secret.as_str()), ("authorization", bearer.as_str())]
        {
            for method in [Method::GET, Method::POST, Method::PATCH, Method::DELETE] {
                let r = ask(host, method.clone(), path, key).await;
                assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {host}{path}: {}", r.text);
                assert_eq!(r.body["code"], "PGRST125", "{method} {host}{path}: {}", r.text);
                assert_eq!(r.headers["content-type"], "application/json", "{method} {host}{path}");
                answers.insert(r.text);
            }
        }
        let r = ask(host, Method::OPTIONS, path, ("access-control-request-method", "PATCH")).await;
        assert_eq!((r.status, r.text.as_str()), (StatusCode::NO_CONTENT, ""), "{host}{path}");
        assert!(r.headers["access-control-allow-methods"].to_str().unwrap().contains("PATCH"), "{:?}", r.headers);
    }
    assert_eq!(answers.len(), 1, "the same everywhere: {answers:?}");
    for path in ["/rest", "/rest/v10/todos", "/x/rest/v1/todos", "/preview/pr-7/x/rest/v1/todos", "/realtime"] {
        let r = ask(&host, Method::GET, path, ("apikey", site.a.as_str())).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {}", r.text);
        assert_ne!(r.body["code"], "PGRST125", "{path} is no path of the Data API");
    }
    site.stack.teardown().await;
}

/// Test 4: `X-Forwarded-Host` and an absolute URL in the request line do not change the project.
#[tokio::test]
async fn only_the_host_decides_the_project() {
    let site = site().await;
    let (host_a, host_b) = (api_host(&site.a), api_host(&site.b));
    let path = "/auth/v1/token?grant_type=password";
    let body = json!({ "email": EMAIL, "password": PASSWORD });
    let headers = [("apikey", site.b.as_str()), ("x-forwarded-host", host_b.as_str())];
    let r = site.call(&host_a, Method::POST, path, &headers, Some(body.clone())).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")), "{}", r.text);
    let absolute = format!("https://{host_b}{path}");
    let r = site.call(&host_a, Method::POST, &absolute, &[("apikey", site.a.as_str())], Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(claims_of(r.body["access_token"].as_str().unwrap())["iss"], issuer(&site.a, ""));
    site.stack.teardown().await;
}

/// Test 5: a flood at A's host leaves B's sign-in working.
#[tokio::test]
async fn a_flood_at_one_project_leaves_the_others_their_sign_in() {
    // The cloud's rate: a self-hosted server has none.
    let site = site_with(|vars| {
        vars.insert("AUTH_REQUESTS_PER_SECOND".into(), "200".into());
    })
    .await;
    let host_a = api_host(&site.a);
    // 300 at once, from many addresses: more than A's half of the workspace's rate.
    let router = oxarium_backend::enduser::runtime::router(site.stack.app.state.clone());
    let flood = (0..300).map(|i| {
        let mut req =
            Request::get("/auth/v1/.well-known/jwks.json").header("host", &host_a).body(Body::empty()).unwrap();
        let peer: SocketAddr = format!("198.51.100.{}:4000", i % 250).parse().unwrap();
        req.extensions_mut().insert(PeerAddr(peer));
        router.clone().oneshot(req)
    });
    let answers = futures_util::future::join_all(flood).await;
    let limited = answers.iter().filter(|r| r.as_ref().unwrap().status() == StatusCode::TOO_MANY_REQUESTS).count();
    assert!(limited > 0, "A's host has its own limit");
    let r = site.sign_in(&site.b, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    site.stack.teardown().await;
}

/// Test 6: a preview's tokens, refresh tokens and mailed codes are nothing at production, and
/// production's nothing at the preview; production's secret key is unknown there.
#[tokio::test]
async fn a_preview_and_production_share_nothing_but_the_accounts() {
    let site = site().await;
    let preview = "/preview/pr-7";
    let at_preview = site.sign_in(&site.a, preview).await;
    assert_eq!(at_preview.status, StatusCode::OK, "{}", at_preview.text);
    let at_production = site.sign_in(&site.a, "").await;
    assert_eq!(at_production.status, StatusCode::OK, "{}", at_production.text);
    let (p_access, p_refresh) =
        (at_preview.body["access_token"].as_str().unwrap(), at_preview.body["refresh_token"].as_str().unwrap());
    let (o_access, o_refresh) =
        (at_production.body["access_token"].as_str().unwrap(), at_production.body["refresh_token"].as_str().unwrap());
    let claims = claims_of(p_access);
    assert_eq!((&claims["iss"], &claims["env"]), (&json!(issuer(&site.a, preview)), &json!("preview")));
    assert_eq!(claims_of(o_access)["sub"], claims["sub"], "the same account");
    // The sign-in at the preview marked the account.
    let seen = site
        .stack
        .scalar(&format!(
            "SELECT count(*) FROM auth.consents WHERE project_id = '{}' AND preview_seen_at IS NOT NULL",
            site.a_id
        ))
        .await;
    assert_eq!(seen, 1);

    assert_eq!(site.get_user(&site.a, preview, p_access).await.status, StatusCode::OK);
    for (prefix, token) in [("", p_access), (preview, o_access)] {
        let r = site.get_user(&site.a, prefix, token).await;
        assert_eq!((r.status, &r.body["code"]), (StatusCode::FORBIDDEN, &json!("bad_jwt")), "{prefix}: {}", r.text);
    }
    // The other kind's key, with the issuer and kid rewritten: still nothing.
    let state = &site.stack.app.state;
    let preview_keys = oxarium_backend::enduser::project_key_set(state, site.a_id, KeyKind::Preview).await.unwrap();
    let mut forged = claims_of(o_access);
    forged["iss"] = json!(issuer(&site.a, preview));
    let r = site.get_user(&site.a, "", &preview_keys.signer.sign(&forged).unwrap()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    // Refresh tokens: unknown at the other address, like one that never existed.
    let unknown = site.refresh(&site.a, "", "0123456789abcdef0123456789abcdef0123456789a").await;
    for (prefix, token) in [("", p_refresh), (preview, o_refresh)] {
        let r = site.refresh(&site.a, prefix, token).await;
        assert_eq!((r.status, &r.body["code"]), (unknown.status, &unknown.body["code"]), "{prefix}: {}", r.text);
    }
    let r = site.refresh(&site.a, preview, p_refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(claims_of(r.body["access_token"].as_str().unwrap())["iss"], issuer(&site.a, preview));
    // A mailed code of the preview: unknown at production, good at the preview.
    let host = api_host(&site.a);
    let otp = format!(
        "{preview}/auth/v1/otp?redirect_to={}",
        url::form_urlencoded::byte_serialize(LOCAL.as_bytes()).collect::<String>()
    );
    let r = site.call(&host, Method::POST, &otp, &[("apikey", site.a.as_str())], Some(json!({ "email": EMAIL }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (code, _) = site.mail(EMAIL);
    let verify = json!({ "email": EMAIL, "token": code, "type": "email" });
    let r =
        site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify.clone())).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::FORBIDDEN, &json!("otp_expired")), "{}", r.text);
    let path = format!("{preview}/auth/v1/verify");
    let r = site.call(&host, Method::POST, &path, &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // A redirect of production's own hostnames is not the preview's.
    let otp = format!(
        "{preview}/auth/v1/otp?redirect_to={}",
        url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>()
    );
    let r = site.call(&host, Method::POST, &otp, &[("apikey", site.a.as_str())], Some(json!({ "email": EMAIL }))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    // Production's secret key is unknown here; the preview's own is the app's server.
    for (secret, expected) in [(&site.a_secret, StatusCode::UNAUTHORIZED), (&site.preview_secret, StatusCode::OK)] {
        let path = format!("{preview}/auth/v1/token?grant_type=password");
        let r = site
            .call(
                &host,
                Method::POST,
                &path,
                &[("apikey", secret.as_str())],
                Some(json!({ "email": EMAIL, "password": PASSWORD })),
            )
            .await;
        assert_eq!(r.status, expected, "{}", r.text);
    }
    // Each address lists its own keys.
    let jwks = |prefix: &'static str| {
        let path = format!("{prefix}/auth/v1/.well-known/jwks.json");
        let host = host.clone();
        let site = &site;
        async move { site.call(&host, Method::GET, &path, &[], None).await.body["keys"].clone() }
    };
    let (production_jwks, preview_jwks) = (jwks("").await, jwks(preview).await);
    assert_ne!(production_jwks, preview_jwks);
    assert_eq!(preview_jwks[0]["kid"], json!(preview_keys.signer.kid));
    site.stack.teardown().await;
}

/// The mailed link's page on the API host: its form is accepted from its own origin only. With
/// `Referrer-Policy: no-referrer` a browser sends `Origin: null` to its own origin, so
/// `Sec-Fetch-Site` decides when it is there; the page asks for `same-origin`, so that older
/// browsers send a real `Origin`. Its stylesheets are served on the same host.
#[tokio::test]
async fn the_mailed_link_page_is_used_from_its_own_origin_only() {
    let site = site().await;
    let host = api_host(&site.a);
    let r = site
        .call(&host, Method::POST, "/auth/v1/otp", &[("apikey", site.a.as_str())], Some(json!({ "email": EMAIL })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (_, link) = site.mail(EMAIL);
    let url = url::Url::parse(&link).unwrap();
    let page = site.call(&host, Method::GET, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert_eq!(page.headers["referrer-policy"], "same-origin");
    assert!(page.text.contains("<meta name=\"referrer\" content=\"same-origin\">"), "{}", page.text);
    // Every stylesheet and image of the page is there.
    for attribute in ["href=\"", "src=\""] {
        for rest in page.text.split(attribute).skip(1) {
            let target = rest.split('"').next().unwrap();
            if target.starts_with("https://") {
                continue;
            }
            let r = site.call(&host, Method::GET, target, &[], None).await;
            assert_eq!(r.status, StatusCode::OK, "{target}: {}", r.text);
        }
    }
    let token =
        page.text.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
    let action = page.text.split("action=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    assert_eq!(action, "/auth/v1/verify/link");
    let form = format!("csrf=&token={}", url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>());
    let own = format!("https://{host}");
    let post = |headers: Vec<(&'static str, String)>| {
        let mut all: Vec<(&str, String)> = vec![("content-type", "application/x-www-form-urlencoded".to_owned())];
        all.extend(headers);
        let form = form.clone();
        let host = host.clone();
        let site = &site;
        let action = action.clone();
        async move {
            let refs: Vec<(&str, &str)> = all.iter().map(|(n, v)| (*n, v.as_str())).collect();
            site.call_from("203.0.113.7:40000", &host, Method::POST, &action, &refs, Some(form)).await
        }
    };
    for refused in [
        vec![("sec-fetch-site", "cross-site".to_owned()), ("origin", own.clone())],
        vec![("sec-fetch-site", "same-site".to_owned()), ("origin", own.clone())],
        vec![("origin", "https://evil.example.test".to_owned())],
        vec![("origin", "null".to_owned())],
        vec![],
    ] {
        let r = post(refused.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{refused:?}: {}", r.text);
    }
    let r = post(vec![("sec-fetch-site", "same-origin".to_owned()), ("origin", "null".to_owned())]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let location = r.headers["location"].to_str().unwrap();
    assert!(location.starts_with(CALLBACK), "{location}");
    site.stack.teardown().await;
}

/// Test 7, first part: what the hosted pages store for a sign-in at a preview's redirect URI (a
/// plain hash, `env = 'preview'`) is unknown at production's address, and is neither used up nor
/// revoked there; production's own still work.
#[tokio::test]
async fn a_hosted_sign_in_at_a_preview_is_nothing_at_production() {
    let site = site().await;
    let signed_in = site.sign_in(&site.a, "").await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text);
    let refresh = signed_in.body["refresh_token"].as_str().unwrap().to_owned();
    let hash = oxarium_backend::enduser::flow::token_hash(&refresh);
    let set_env = |table: &'static str, column: &'static str, hash: String, env: &'static str| {
        let site = &site;
        async move {
            let mut admin = site.stack.admin().await;
            let sql = format!("UPDATE auth_private.{table} SET env = $2 WHERE {column} = decode($1, 'hex')");
            let done = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(hash).bind(env).execute(&mut admin).await.unwrap();
            assert_eq!(done.rows_affected(), 1);
        }
    };

    // A refresh token.
    set_env("refresh_tokens", "token_hash", hash.clone(), "preview").await;
    let unknown = site.refresh(&site.a, "", "0123456789abcdef0123456789abcdef0123456789a").await;
    let r = site.refresh(&site.a, "", &refresh).await;
    assert_eq!((r.status, &r.body["code"]), (unknown.status, &unknown.body["code"]), "{}", r.text);
    let kept = site
        .stack
        .scalar(&format!("SELECT count(*) FROM auth_private.refresh_tokens WHERE token_hash = decode('{hash}', 'hex')"))
        .await;
    assert_eq!(kept, 1, "nothing revoked");
    set_env("refresh_tokens", "token_hash", hash.clone(), "production").await;
    let r = site.refresh(&site.a, "", &refresh).await;
    assert_eq!(r.status, StatusCode::OK, "production's own: {}", r.text);

    // An authorization code, as the hosted pages store it, on the sign-in's session.
    let code = "codecodecodecodecodecodecodecodecodecodecod";
    let verifier = "verifier-verifier-verifier-verifier-verifier";
    let challenge = BASE64URL_NOPAD.encode(&<sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes()));
    let code_hash = oxarium_backend::enduser::flow::token_hash(code);
    let mut admin = site.stack.admin().await;
    sqlx::query(
        "INSERT INTO auth_private.grants (code_hash, family_id, client_id, project_id, redirect_uri, code_challenge, \
                                          user_id, session_id, scope, env, expires_at) \
         SELECT decode($1, 'hex'), $2, $3, t.project_id, $4, $5, t.user_id, t.session_id, \
                'openid email profile offline_access attributes', 'preview', now() + interval '60 seconds' \
           FROM auth_private.refresh_tokens t WHERE t.token_hash = decode($6, 'hex')",
    )
    .bind(&code_hash)
    .bind(Uuid::now_v7())
    .bind(&site.a)
    .bind(CALLBACK)
    .bind(&challenge)
    .bind(&hash)
    .execute(&mut admin)
    .await
    .unwrap();
    admin.close().await.ok();
    let host = api_host(&site.a);
    let redeem = || {
        let (site, host) = (&site, &host);
        async move {
            let headers = [("apikey", site.a.as_str())];
            let body = json!({ "auth_code": code, "code_verifier": verifier });
            site.call(host, Method::POST, "/auth/v1/token?grant_type=pkce", &headers, Some(body)).await
        }
    };
    let r = redeem().await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::BAD_REQUEST, &json!("flow_state_not_found")), "{}", r.text);
    let unused = site
        .stack
        .scalar(&format!(
            "SELECT count(*) FROM auth_private.grants WHERE code_hash = decode('{code_hash}', 'hex') \
              AND consumed_at IS NULL"
        ))
        .await;
    assert_eq!(unused, 1, "not used up");
    set_env("grants", "code_hash", code_hash.clone(), "production").await;
    let r = redeem().await;
    assert_eq!(r.status, StatusCode::OK, "production's own: {}", r.text);
    site.stack.teardown().await;
}

/// Test 7, second part: `signOut` below a preview's path, with every scope, leaves production's
/// session alive; at production, `local` leaves the preview's and `others` and `global` end it.
#[tokio::test]
async fn a_sign_out_at_a_preview_leaves_production_signed_in() {
    let site = site().await;
    let preview = "/preview/pr-7";
    for (at, scope, other_alive) in [
        (preview, "local", true),
        (preview, "others", true),
        (preview, "global", true),
        ("", "local", true),
        ("", "others", false),
        ("", "global", false),
    ] {
        let other = if at.is_empty() { preview } else { "" };
        let mine = site.sign_in(&site.a, at).await;
        let theirs = site.sign_in(&site.a, other).await;
        assert_eq!((mine.status, theirs.status), (StatusCode::OK, StatusCode::OK), "{}", theirs.text);
        let access = mine.body["access_token"].as_str().unwrap();
        let bearer = format!("Bearer {access}");
        let path = format!("{at}/auth/v1/logout?scope={scope}");
        let r = site
            .call(
                &api_host(&site.a),
                Method::POST,
                &path,
                &[("apikey", site.a.as_str()), ("authorization", bearer.as_str())],
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{at} {scope}: {}", r.text);
        // The caller's own session: gone except with `others`.
        let own = site.get_user(&site.a, at, access).await.status;
        assert_eq!(own == StatusCode::OK, scope == "others", "{at} {scope}: own session");
        let their_access = theirs.body["access_token"].as_str().unwrap();
        let r = site.get_user(&site.a, other, their_access).await;
        assert_eq!(r.status == StatusCode::OK, other_alive, "{at} {scope}: the other environment's session");
        let r = site.refresh(&site.a, other, theirs.body["refresh_token"].as_str().unwrap()).await;
        assert_eq!(r.status == StatusCode::OK, other_alive, "{at} {scope}: its refresh token: {}", r.text);
        // Start clean.
        let mut admin = site.stack.admin().await;
        sqlx::query("DELETE FROM auth_private.sessions").execute(&mut admin).await.unwrap();
        admin.close().await.ok();
    }
    site.stack.teardown().await;
}

/// docs/auth-parity.md section 4, rule 4: a project's API tries the account's own password, and the
/// person's only when the account has none. One hash per attempt. Rule 1: the rehash of an
/// account's old hash (bcrypt, from an import) goes back to the account's row, never the person's.
#[tokio::test]
async fn a_project_api_takes_the_account_password_first() {
    let site = site().await;
    let own = "the account's very own password";
    let hash = bcrypt::hash(own, 4).unwrap();
    let person_hash = || {
        site.stack.text(format!(
            "SELECT p.hash FROM auth_private.passwords p JOIN auth.users u ON u.id = p.user_id WHERE u.email = '{EMAIL}'"
        ))
    };
    let person_before = person_hash().await;
    let mut admin = site.stack.admin().await;
    sqlx::query(
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
         SELECT $1, u.id, $2 FROM auth.users u WHERE u.email = $3",
    )
    .bind(site.a_id)
    .bind(&hash)
    .bind(EMAIL)
    .execute(&mut admin)
    .await
    .unwrap();
    admin.close().await.ok();
    let try_password = |key: &str, password: &str| {
        let body = json!({ "email": EMAIL, "password": password });
        let key = key.to_owned();
        let site = &site;
        async move {
            site.call(
                &api_host(&key),
                Method::POST,
                "/auth/v1/token?grant_type=password",
                &[("apikey", key.as_str())],
                Some(body),
            )
            .await
            .status
        }
    };
    // A: the account's password opens it; the person's does not, since the account has one.
    assert_eq!(try_password(&site.a, own).await, StatusCode::OK);
    let account_hash = site
        .stack
        .text(format!("SELECT hash FROM auth_private.project_passwords WHERE project_id = '{}'", site.a_id))
        .await;
    assert!(account_hash.starts_with("$argon2id$"), "rehashed in the account's row: {account_hash}");
    assert_eq!(person_hash().await, person_before, "the person's row is untouched");
    assert_eq!(try_password(&site.a, PASSWORD).await, StatusCode::BAD_REQUEST);
    // B: no password of its own, so the person's; A's account password opens nothing there.
    assert_eq!(try_password(&site.b, PASSWORD).await, StatusCode::OK);
    assert_eq!(try_password(&site.b, own).await, StatusCode::BAD_REQUEST);

    // A rehash whose password changed after the check writes nothing.
    use oxarium_backend::enduser::store::PasswordCheck;
    let state = &site.stack.app.state;
    let person: Uuid = serde_json::from_value(json!(
        site.stack.text(format!("SELECT id::text FROM auth.users WHERE email = '{EMAIL}'")).await
    ))
    .unwrap();
    let checked: PasswordCheck = serde_json::from_value(json!({
        "user": null, "hash": person_before, "user_failures": 0, "address_failures": 0
    }))
    .unwrap();
    let rehash = checked.source().rehash("$argon2id$new".to_owned()).unwrap();
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.passwords SET hash = 'changed meanwhile' WHERE user_id = $1")
        .bind(person)
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.ok();
    let mut conn = oxarium_backend::enduser::connect(state, site.stack.owner.workspace_id).await.unwrap();
    let (sql, params) = rehash.statement(person, None);
    conn.execute(&sql, params).await.unwrap();
    drop(conn);
    assert_eq!(person_hash().await, "changed meanwhile");
    site.stack.teardown().await;
}

/// The failures of a password attempt count under the typed address, also in the write that opens
/// the session: an account found by an address of its own never counts against its person's.
#[tokio::test]
async fn failures_count_under_the_typed_address() {
    let site = site().await;
    let typed = "own.address@example.test";
    let own = "the account's very own password";
    let hash = site.stack.app.state.passwords.hash(own.to_owned()).await.unwrap();
    let mut admin = site.stack.admin().await;
    sqlx::query(
        "WITH acc AS (UPDATE auth.consents c SET email = $3 FROM auth.users u \
                       WHERE u.id = c.user_id AND u.email = $4 AND c.project_id = $1 RETURNING c.user_id) \
         INSERT INTO auth_private.project_passwords (project_id, user_id, hash) SELECT $1, user_id, $2 FROM acc",
    )
    .bind(site.a_id)
    .bind(&hash)
    .bind(typed)
    .bind(EMAIL)
    .execute(&mut admin)
    .await
    .unwrap();
    admin.close().await.ok();
    let attempt = |password: &'static str| {
        let site = &site;
        async move {
            let host = api_host(&site.a);
            let headers = [("apikey", site.a.as_str())];
            let body = json!({ "email": typed, "password": password });
            site.call(&host, Method::POST, "/auth/v1/token?grant_type=password", &headers, Some(body)).await.status
        }
    };
    assert_eq!(attempt(own).await, StatusCode::OK, "the account's own address and password");
    for _ in 0..5 {
        assert_eq!(attempt("wrong wrong wrong").await, StatusCode::BAD_REQUEST);
    }
    assert_ne!(attempt(own).await, StatusCode::OK, "over the limit of the typed address");
    let failures = |email: &str| {
        let key = oxarium_backend::enduser::limits::failure_key("password_user", email.as_bytes());
        let sql = format!(
            "SELECT count(*) FROM auth_private.attempts WHERE kind = 'password_user' AND key = decode('{key}', 'hex')"
        );
        let site = &site;
        async move { site.stack.scalar(&sql).await }
    };
    assert!(failures(typed).await >= 5);
    assert_eq!(failures(EMAIL).await, 0, "the person's address counts nothing");
    site.stack.teardown().await;
}

/// auth.md "Workspace DB changes": while an update's sign-in schema is being applied, a sign-in waits
/// for it instead of answering `503` at once.
#[tokio::test]
async fn a_sign_in_waits_for_a_pending_schema() {
    let site = site().await;
    let state = site.stack.app.state.clone();
    let latest = oxarium_backend::enduser::schema::LATEST;
    let rename = "UPDATE database_system_migrations SET name = $2 WHERE name = $1";
    let pending = format!("{latest}.pending");
    sqlx::query(rename).bind(latest).bind(&pending).execute(&state.db).await.unwrap();
    state.enduser.forget_workspace(site.stack.owner.workspace_id);
    let db = state.db.clone();
    let restore = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        sqlx::query(rename).bind(pending).bind(latest).execute(&db).await.unwrap();
    });
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    restore.await.unwrap();
    site.stack.teardown().await;
}

/// docs/auth-parity.md "A ban outlives what its user deletes": an erasure keeps each ban that lasts, by a keyed hash of
/// the address only; a sign-up at a project's API with a code gets the person's ban back, then the project's.
#[tokio::test]
async fn a_sign_up_at_the_api_gets_the_bans_back_an_erasure_kept() {
    let site = site().await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let mut admin = site.stack.admin().await;
    let person: Uuid = sqlx::query_scalar("SELECT id FROM auth.users WHERE email = $1")
        .bind(EMAIL)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    sqlx::query("UPDATE auth.users SET status = 'banned', banned_until = now() + interval '1 day' WHERE id = $1")
        .bind(person)
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query("UPDATE auth.consents SET banned_until = 'infinity', banned_reason = 'spam' WHERE project_id = $1")
        .bind(site.a_id)
        .execute(&mut admin)
        .await
        .unwrap();
    let r = app
        .delete_json(&format!("/v1/workspaces/{ws}/users/{person}"), &owner.auth, json!({ "confirm_email": EMAIL }))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    let kept: Vec<(Option<Uuid>, i32)> = sqlx::query_as(
        "SELECT project_id, octet_length(address_hash) FROM auth_private.kept_bans ORDER BY project_id NULLS FIRST",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(kept, [(None, 32), (Some(site.a_id), 32)], "the person's and A's; B banned nothing");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.users").await, 0);

    let host = api_host(&site.a);
    let sign_up = || async {
        let r = site
            .call(&host, Method::POST, "/auth/v1/otp", &[("apikey", site.a.as_str())], Some(json!({ "email": EMAIL })))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let (code, _) = site.mail(EMAIL);
        let verify = json!({ "email": EMAIL, "token": code, "type": "email" });
        site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await
    };
    // The person comes back banned by the workspace.
    let r = sign_up().await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::BAD_REQUEST, &json!("user_banned")), "{}", r.text);
    let status: String = sqlx::query_scalar("SELECT status FROM auth.users WHERE email = $1")
        .bind(EMAIL)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(status, "banned");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.kept_bans").await, 1, "given back once");

    // Lifted by the workspace: the account at A comes back banned by A.
    sqlx::query("UPDATE auth.users SET status = 'active', banned_until = NULL").execute(&mut admin).await.unwrap();
    // Past the resend wait of the first code.
    sqlx::query("UPDATE auth_private.codes SET created_at = now() - interval '2 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let r = sign_up().await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::BAD_REQUEST, &json!("user_banned")), "{}", r.text);
    let until: String = sqlx::query_scalar("SELECT banned_until::text FROM auth.consents WHERE project_id = $1")
        .bind(site.a_id)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(until, "infinity");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.kept_bans").await, 0);
    site.stack.teardown().await;
}

/// docs/auth-parity.md rule 2: a mailed code is proof, so an account that waits for the address in the project (no
/// person: an import, a key's createUser) joins the person it makes, keeps its id, and loses what nobody vouched for
/// (rule 3). Sign-ups closed do not stop it: the account is there already.
#[tokio::test]
async fn a_code_at_the_api_joins_the_account_that_waits_for_the_address() {
    let site = site().await;
    let held = Uuid::now_v7();
    const HELD: &str = "held@example.test";
    let mut admin = site.stack.admin().await;
    sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)").bind(held).execute(&mut admin).await.unwrap();
    for sql in [
        "INSERT INTO auth.consents (user_id, project_id, email, confirmed_by) VALUES ($1, $2, $3, 'outside')",
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) SELECT $2, $1, 'set by a stranger' \
          WHERE $3::text IS NOT NULL",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(held).bind(site.a_id).bind(HELD).execute(&mut admin).await.unwrap();
    }
    let host = api_host(&site.a);
    let r = site
        .call(&host, Method::POST, "/auth/v1/otp", &[("apikey", site.a.as_str())], Some(json!({ "email": HELD })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (code, _) = site.mail(HELD);
    let verify = json!({ "email": HELD, "token": code, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["id"], json!(held), "the account keeps its id");

    let (person, subject): (Uuid, Option<Uuid>) =
        sqlx::query_as("SELECT user_id, subject FROM auth.consents WHERE project_id = $1 AND email = $2")
            .bind(site.a_id)
            .bind(HELD)
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_ne!(person, held, "the account joined a person");
    assert_eq!(subject, Some(held));
    let email: Option<String> = sqlx::query_scalar("SELECT email FROM auth.users WHERE id = $1")
        .bind(person)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(email.as_deref(), Some(HELD));
    for (sql, what) in [
        ("SELECT count(*) FROM auth.users WHERE id = $1", "the holder went"),
        (
            "SELECT count(*) FROM auth_private.project_passwords WHERE user_id = $1",
            "nobody vouched: the password ended",
        ),
    ] {
        let id = if what.starts_with("the holder") { held } else { person };
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(id).fetch_one(&mut admin).await.unwrap();
        assert_eq!(n, 0, "{what}");
    }
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// docs/auth-parity.md rule 3: a code at a project's API is the first proof of an unproven person's address too, and
/// ends their password and their identities of before.
#[tokio::test]
async fn a_code_at_the_api_ends_what_was_set_before_the_first_proof() {
    let site = site().await;
    const UNPROVEN: &str = "unproven@example.test";
    let mut admin = site.stack.admin().await;
    let person = Uuid::now_v7();
    for sql in [
        "INSERT INTO auth.users (id, email, email_verified) VALUES ($1, $2, false)",
        "INSERT INTO auth_private.passwords (user_id, hash) SELECT $1, 'set by whoever typed the address' \
          WHERE $2::text IS NOT NULL",
        "INSERT INTO auth.identities (user_id, provider, subject) SELECT $1, 'github', $2",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(person).bind(UNPROVEN).execute(&mut admin).await.unwrap();
    }
    let host = api_host(&site.a);
    let r = site
        .call(&host, Method::POST, "/auth/v1/otp", &[("apikey", site.a.as_str())], Some(json!({ "email": UNPROVEN })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (code, _) = site.mail(UNPROVEN);
    let verify = json!({ "email": UNPROVEN, "token": code, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let left: (i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM auth_private.passwords WHERE user_id = $1), \
                (SELECT count(*) FROM auth.identities WHERE user_id = $1 AND provider = 'github'), \
                (SELECT email_verified FROM auth.users WHERE id = $1)",
    )
    .bind(person)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(left, (0, 0, true));
    site.stack.teardown().await;
}

/// auth.md "Phase A client calls (A4)": `GET /settings` answers from the project's settings in GoTrue's shape, without the
/// API version header (as GoTrue); `GET /health` names the service.
#[tokio::test]
async fn settings_and_health_follow_the_projects_settings() {
    let site = site().await;
    let host = api_host(&site.a);
    let r = site.call(&host, Method::GET, "/auth/v1/settings", &[("apikey", site.a.as_str())], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.headers.get("x-supabase-api-version").is_none());

    // An error's shape follows the request's version, as GoTrue's; errors carry the version header.
    let wrong = json!({ "email": EMAIL, "password": "not the right password" });
    let path = "/auth/v1/token?grant_type=password";
    for (version, shape) in [
        ("2024-01-01", json!({ "code": "invalid_credentials", "message": "Invalid login credentials" })),
        ("none", json!({ "code": 400, "error_code": "invalid_credentials", "msg": "Invalid login credentials" })),
        ("2024-02-30", json!({ "code": 400, "error_code": "invalid_credentials", "msg": "Invalid login credentials" })),
    ] {
        let headers = [("apikey", site.a.as_str()), ("x-supabase-api-version", version)];
        let r = site.call(&host, Method::POST, path, &headers, Some(wrong.clone())).await;
        assert_eq!((r.status, r.body.clone()), (StatusCode::BAD_REQUEST, shape), "{version}");
        assert_eq!(r.headers["x-supabase-api-version"], "2024-01-01", "{version}");
    }
    let signed = site.sign_in(&site.a, "").await;
    assert!(signed.headers.get("x-supabase-api-version").is_none(), "only errors carry it");
    assert_eq!(signed.body.get("weak_password"), Some(&Value::Null), "the password grant's: {}", signed.text);
    assert_eq!(r.body["external"]["email"], true);
    assert_eq!(r.body["external"]["github"], false);
    assert_eq!(r.body["external"]["anonymous_users"], false);
    assert_eq!(r.body["external"].as_object().map(|o| o.len()), Some(26), "{}", r.text);
    assert_eq!((r.body["disable_signup"].clone(), r.body["mailer_autoconfirm"].clone()), (json!(false), json!(false)));

    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "signup": "closed", "confirm_email": false, "anonymous": true } });
    let view = app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await;
    view.assert(StatusCode::OK, "");
    // The console shows what an app gives supabase-js.
    let client = json!({ "url": format!("https://{host}"), "publishable_key": site.a });
    assert_eq!(view.body["api"], client, "{}", view.text);
    let r = site.call(&host, Method::GET, "/auth/v1/settings", &[("apikey", site.a.as_str())], None).await;
    assert_eq!(r.body["disable_signup"], true, "{}", r.text);
    assert_eq!(r.body["mailer_autoconfirm"], true);
    assert_eq!(r.body["external"]["anonymous_users"], true);

    // Providers by GoTrue's names: on where the workspace has them and the project did not turn them off.
    let providers = json!([
        { "key": "github", "enabled": true, "client_id": "Iv1.abc", "client_secret": "github-secret-value-1" },
        { "key": "microsoft", "enabled": true, "client_id": "ms-app", "client_secret": "ms-secret-value-1" },
        { "key": "custom-acme", "enabled": true, "client_id": "acme", "client_secret": "acme-secret-value-1",
          "name": "Acme", "kind": "oidc", "issuer": "https://id.acme.example", "scopes": ["openid"],
          "claims": { "sub": "/sub" }, "email_trust": "never" },
    ]);
    let ws = owner.workspace_id;
    let body = json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true },
                       "providers": providers });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    let r = site.call(&host, Method::GET, "/auth/v1/settings", &[("apikey", site.a.as_str())], None).await;
    let external = &r.body["external"];
    assert_eq!((external["github"].clone(), external["azure"].clone()), (json!(true), json!(true)), "{}", r.text);
    assert_eq!((external["custom:acme"].clone(), external["google"].clone()), (json!(true), json!(false)));
    let set = json!({ "disabled_methods": ["github"] });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let r = site.call(&host, Method::GET, "/auth/v1/settings", &[("apikey", site.a.as_str())], None).await;
    assert_eq!(
        (r.body["external"]["github"].clone(), r.body["external"]["azure"].clone()),
        (json!(false), json!(true))
    );
    // A closed project's API makes no account: no code goes to a new address.
    let r = site
        .call(
            &host,
            Method::POST,
            "/auth/v1/otp",
            &[("apikey", site.a.as_str())],
            Some(json!({ "email": "new@example.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let live = "SELECT count(*) FROM auth_private.codes WHERE email = 'new@example.test' AND consumed_at IS NULL";
    assert_eq!(site.stack.scalar(live).await, 0);

    let r = site.call(&host, Method::GET, "/auth/v1/health", &[], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["name"], "oxarium-auth");
    site.stack.teardown().await;
}

/// An answer with its ids, times and address taken out.
fn signup_shape(v: &Value, email: &str) -> Value {
    match v {
        Value::String(s) if s == email => json!("<email>"),
        Value::String(s) if Uuid::parse_str(s).is_ok() => json!("<id>"),
        Value::String(s) if s.len() >= 20 && s.as_bytes()[4] == b'-' && s.as_bytes()[10] == b'T' => json!("<time>"),
        Value::Array(a) => Value::Array(a.iter().map(|x| signup_shape(x, email)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), signup_shape(x, email))).collect()),
        other => other.clone(),
    }
}

impl Site {
    async fn signup(&self, email: &str, password: &str) -> Answer {
        self.signup_with(email, password, json!({ "plan": "free" })).await
    }

    async fn signup_with(&self, email: &str, password: &str, data: Value) -> Answer {
        let body = json!({ "email": email, "password": password, "data": data });
        self.call(&api_host(&self.a), Method::POST, "/auth/v1/signup", &[("apikey", self.a.as_str())], Some(body)).await
    }

    async fn password_at_a(&self, email: &str, password: &str) -> Answer {
        let body = json!({ "email": email, "password": password });
        let path = "/auth/v1/token?grant_type=password";
        self.call(&api_host(&self.a), Method::POST, path, &[("apikey", self.a.as_str())], Some(body)).await
    }

    /// Opens the newest mailed link of `email` at A in a browser and exchanges its code with `verifier` (PKCE).
    async fn exchange_link(&self, email: &str, verifier: &str) -> Answer {
        let host = api_host(&self.a);
        let (_, link) = self.mail(email);
        let url = url::Url::parse(&link).unwrap();
        let page = self.call(&host, Method::GET, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        let token =
            page.text.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
        let form =
            format!("csrf=&token={}", url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>());
        let headers = [("content-type", "application/x-www-form-urlencoded"), ("sec-fetch-site", "same-origin")];
        let r = self
            .call_from("203.0.113.7:40000", &host, Method::POST, "/auth/v1/verify/link", &headers, Some(form))
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
        let location = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
        let code = location.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.into_owned()).expect("a code");
        let exchange = json!({ "auth_code": code, "code_verifier": verifier });
        let key = [("apikey", self.a.as_str())];
        self.call(&host, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await
    }

    /// `confirmed_by` of the account of `email` at A.
    async fn confirmed_by(&self, email: &str) -> Option<String> {
        let mut admin = self.stack.admin().await;
        sqlx::query_scalar("SELECT confirmed_by FROM auth.consents WHERE project_id = $1 AND email = $2")
            .bind(self.a_id)
            .bind(email)
            .fetch_one(&mut admin)
            .await
            .unwrap()
    }

    /// The mails of the last minutes no longer hold the next one back.
    async fn age_mails(&self) {
        let mut admin = self.stack.admin().await;
        sqlx::query("UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'")
            .execute(&mut admin)
            .await
            .unwrap();
    }
}

/// One connection to the workspace's database at a time: whoever holds it and asks for another is refused. On a server
/// that happens once as many of them do so as there are connections.
fn one_connection(vars: &mut std::collections::HashMap<String, String>) {
    vars.insert("WORKSPACE_DB_POOL_SIZE".into(), "1".into());
}

/// auth.md "Sign-up" and docs/auth-parity.md "Case / Result": every address gets the same answer; a typed code confirms
/// outside, so the password works and the account does not join; after two sign-ups with different passwords a typed code
/// starts neither.
#[tokio::test]
async fn a_sign_up_answers_alike_and_a_typed_code_confirms_without_joining() {
    let site = site_with(one_connection).await;
    const NEW: &str = "new@example.test";
    const OTHER: &str = "other@example.test";
    const SECOND: &str = "violet lantern orbit seven";
    site.stack.user("person-only@example.test").await;

    let mut shapes = Vec::new();
    for email in [NEW, EMAIL, "person-only@example.test"] {
        let r = site.signup(email, PASSWORD).await;
        assert_eq!(r.status, StatusCode::OK, "{email}: {}", r.text);
        assert_eq!(r.body["user_metadata"]["plan"], "free");
        shapes.push(signup_shape(&r.body, email));
    }
    let made: Uuid = account_id(&site, NEW).await;
    site.age_mails().await;
    let r = site.signup(NEW, PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_ne!(r.body["id"], json!(made), "a sign-up that waits gets a random id");
    shapes.push(signup_shape(&r.body, NEW));
    assert!(shapes.windows(2).all(|w| w[0] == w[1]), "{shapes:#?}");

    // Before the confirmation the right password is `email_not_confirmed`, a wrong one `invalid_credentials`.
    let r = site.password_at_a(NEW, PASSWORD).await;
    assert_eq!(
        (r.status, r.body["code"].clone()),
        (StatusCode::BAD_REQUEST, json!("email_not_confirmed")),
        "{}",
        r.text
    );
    let r = site.password_at_a(NEW, "not the password at all").await;
    assert_eq!(r.body["code"], "invalid_credentials", "{}", r.text);
    let (code, _) = site.mail(NEW);
    let verify = json!({ "email": NEW, "token": code, "type": "signup" });
    let host = api_host(&site.a);
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.password_at_a(NEW, PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "the password works after a confirmation outside: {}", r.text);
    let joined: i64 = site.stack.scalar(&format!("SELECT count(*) FROM auth.users WHERE email = '{NEW}'")).await;
    assert_eq!(joined, 0, "no person: the account did not join");

    let metadata = |email: &'static str| {
        format!(
            "SELECT user_metadata::text FROM auth.consents WHERE project_id = '{}' AND email = '{email}'",
            site.a_id
        )
    };
    let mut admin = site.stack.admin().await;
    let kept: String = sqlx::query_scalar(sqlx::AssertSqlSafe(metadata(NEW))).fetch_one(&mut admin).await.unwrap();
    assert_eq!(kept, r#"{"plan": "free"}"#, "the confirmed sign-up's data");

    // Two parties: neither password starts, neither one's data is taken.
    assert_eq!(site.signup_with(OTHER, PASSWORD, json!({ "who": "first" })).await.status, StatusCode::OK);
    let waiting: String = sqlx::query_scalar(sqlx::AssertSqlSafe(metadata(OTHER))).fetch_one(&mut admin).await.unwrap();
    assert_eq!(waiting, "{}", "a sign-up that waits keeps its data in its challenge");
    site.age_mails().await;
    assert_eq!(site.signup_with(OTHER, SECOND, json!({ "who": "second" })).await.status, StatusCode::OK);
    let (code, _) = site.mail(OTHER);
    let verify = json!({ "email": OTHER, "token": code, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    for password in [PASSWORD, SECOND] {
        assert_eq!(site.password_at_a(OTHER, password).await.status, StatusCode::BAD_REQUEST, "{password}");
    }
    let taken: String = sqlx::query_scalar(sqlx::AssertSqlSafe(metadata(OTHER))).fetch_one(&mut admin).await.unwrap();
    assert_eq!(taken, "{}", "a contested sign-up takes neither one's data");
    let mails = site.stack.app.state.mailer.captured();
    let offer = mails.iter().any(|m| m.to == OTHER && m.subject.starts_with("Choose a password"));
    assert!(offer, "a mail offers to set a password");

    // A stranger's sign-up waits; the address's owner signs in with a mailed code and gets nothing of it.
    const OWNER: &str = "owner@example.test";
    assert_eq!(site.signup_with(OWNER, PASSWORD, json!({ "role": "admin" })).await.status, StatusCode::OK);
    site.age_mails().await;
    let r = site
        .call(&host, Method::POST, "/auth/v1/otp", &[("apikey", site.a.as_str())], Some(json!({ "email": OWNER })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (code, _) = site.mail(OWNER);
    let verify = json!({ "email": OWNER, "token": code, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["user_metadata"].get("role"), None, "{}", r.text);
    let owned: String = sqlx::query_scalar(sqlx::AssertSqlSafe(metadata(OWNER))).fetch_one(&mut admin).await.unwrap();
    assert_eq!(owned, "{}");
    assert_eq!(site.password_at_a(OWNER, PASSWORD).await.status, StatusCode::BAD_REQUEST, "the stranger's password");

    // Refusals.
    let r = site.signup("third@example.test", "short").await;
    assert_eq!((r.status, r.body["code"].clone()), (StatusCode::UNPROCESSABLE_ENTITY, json!("weak_password")));
    assert_eq!(r.body["weak_password"]["reasons"], json!(["length"]), "{}", r.text);
    // `{"bio":"…"}` is 10 bytes and the text: 16 KiB exactly goes through, one byte more is 422 (not 413).
    let fits = json!({ "bio": "x".repeat(16 * 1024 - 10) });
    let r = site.signup_with("fifth@example.test", PASSWORD, fits).await;
    assert_eq!(r.status, StatusCode::OK, "{}", &r.text[..r.text.len().min(300)]);
    let big = json!({ "bio": "x".repeat(16 * 1024 - 9) });
    let r = site.signup_with("third@example.test", PASSWORD, big).await;
    assert_eq!(
        (r.status, r.body["code"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("validation_failed")),
        "{}",
        r.text
    );
    let r = site.signup("not an address", PASSWORD).await;
    assert_eq!(r.body["code"], "email_address_invalid", "{}", r.text);
    // OWNER's mail went last, after the codes were aged for it.
    let r = site.signup(OWNER, PASSWORD).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "a mail went a moment ago: {}", r.text);
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "signup": "closed" } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let r = site.signup("fourth@example.test", PASSWORD).await;
    assert_eq!(r.body["code"], "signup_disabled", "{}", r.text);
    site.stack.teardown().await;
}

/// With confirmations off a sign-up opens a session at once; a known address is GoTrue's `user_already_exists`.
#[tokio::test]
async fn a_sign_up_without_confirmations_opens_a_session() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "confirm_email": false } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let r = site.signup("quick@example.test", PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["access_token"].is_string(), "{}", r.text);
    assert_eq!(r.body["user"]["email"], "quick@example.test");
    let r = site.signup("quick@example.test", PASSWORD).await;
    assert_eq!((r.status, r.body["code"].clone()), (StatusCode::UNPROCESSABLE_ENTITY, json!("user_already_exists")));
    assert_eq!(site.password_at_a("quick@example.test", PASSWORD).await.status, StatusCode::OK);
    site.stack.teardown().await;
}

/// The id of the account of `email` in project A.
async fn account_id(site: &Site, email: &str) -> Uuid {
    let mut admin = site.stack.admin().await;
    sqlx::query_scalar("SELECT coalesce(subject, user_id) FROM auth.consents WHERE project_id = $1 AND email = $2")
        .bind(site.a_id)
        .bind(email)
        .fetch_one(&mut admin)
        .await
        .unwrap()
}

/// auth.md "Sign-up": `resend` renews the sign-up that waits, with its password; for an address without one it is the
/// same `{}` and sends nothing.
#[tokio::test]
async fn resend_renews_the_sign_up_that_waits() {
    let site = site_with(one_connection).await;
    const LATE: &str = "late@example.test";
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    assert_eq!(site.signup(LATE, PASSWORD).await.status, StatusCode::OK);
    let resend = |email: &str| json!({ "type": "signup", "email": email });
    let r = site.call(&host, Method::POST, "/auth/v1/resend", &key, Some(resend(LATE))).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "a mail went a moment ago: {}", r.text);
    site.age_mails().await;
    for email in [LATE, "nobody@example.test"] {
        let r = site.call(&host, Method::POST, "/auth/v1/resend", &key, Some(resend(email))).await;
        assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{email}: {}", r.text);
    }
    let nobody = "SELECT count(*) FROM auth_private.codes WHERE email = 'nobody@example.test' AND consumed_at IS NULL";
    assert_eq!(site.stack.scalar(nobody).await, 0, "nothing to send");
    // The limits count the call: a second one is 429 for both addresses alike.
    for email in [LATE, "nobody@example.test"] {
        let r = site.call(&host, Method::POST, "/auth/v1/resend", &key, Some(resend(email))).await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{email}: {}", r.text);
    }
    let codes = site
        .stack
        .scalar("SELECT count(*) FROM auth_private.codes WHERE email = 'late@example.test' AND consumed_at IS NULL")
        .await;
    assert_eq!(codes, 2, "a new code");
    let (code, _) = site.mail(LATE);
    let verify = json!({ "email": LATE, "token": code, "type": "signup" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.password_at_a(LATE, PASSWORD).await.status, StatusCode::OK, "the first password works");
    site.stack.teardown().await;
}

/// auth.md "Anonymous accounts": `signInAnonymously` while the project allows it, an account without an address.
#[tokio::test]
async fn an_anonymous_sign_in_follows_the_projects_setting() {
    let site = site().await;
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let body = json!({ "data": { "theme": "dark" } });
    let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(body.clone())).await;
    assert_eq!(
        (r.status, r.body["code"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("anonymous_provider_disabled"))
    );
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "anonymous": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["is_anonymous"], true, "{}", r.text);
    assert_eq!((&r.body["user"]["email"], r.body["user"].get("confirmed_at")), (&json!(""), None), "{}", r.text);
    assert_eq!(r.body["user"]["user_metadata"]["theme"], "dark", "{}", r.text);
    assert_eq!(r.body["user"]["app_metadata"], json!({}), "a guest came in by no provider: {}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(claims_of(&access)["is_anonymous"], true);
    let r = site.get_user(&site.a, "", &access).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site
        .call(&host, Method::POST, "/auth/v1/signup", &key, Some(json!({ "password": "a long and unusual pass" })))
        .await;
    assert_eq!(r.body["code"], "validation_failed", "{}", r.text);
    site.stack.teardown().await;
}

/// auth.md "Mails and their limits": the limits count the call, also when no mail may go out, so `signInWithOtp`
/// answers the second call within a minute with 429 for a known address, an unknown one while sign-up is closed and a
/// banned person alike.
#[tokio::test]
async fn the_mail_limits_count_calls_for_every_kind_of_address() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "signup": "closed" } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let banned = site.stack.user("barred@example.test").await;
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth.users SET status = 'banned', banned_until = now() + interval '1 day' WHERE id = $1")
        .bind(banned)
        .execute(&mut admin)
        .await
        .unwrap();
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    for email in [EMAIL, "unknown@example.test", "barred@example.test"] {
        let first = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": email }))).await;
        assert_eq!((first.status, first.body.clone()), (StatusCode::OK, json!({})), "{email}: {}", first.text);
        let second = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": email }))).await;
        assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS, "{email}: {}", second.text);
        assert_eq!(second.body["code"], "over_email_send_rate_limit");
    }
    let live = site.stack.scalar("SELECT count(*) FROM auth_private.codes WHERE consumed_at IS NULL").await;
    assert_eq!(live, 1, "only the known address got a code");
    site.stack.teardown().await;
}

/// auth.md "Sign-up": a person's own password goes first, so a stranger's sign-up that waits for their address in a
/// project does not lock them out; they enter and take the waiting account over.
#[tokio::test]
async fn a_persons_password_gets_in_while_a_strangers_sign_up_waits() {
    let site = site().await;
    const PERSON: &str = "pia@example.test";
    let person = site.stack.user(PERSON).await;
    let hash = site.stack.app.state.passwords.hash(PASSWORD.to_owned()).await.unwrap();
    let mut admin = site.stack.admin().await;
    sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1, $2)")
        .bind(person)
        .bind(hash)
        .execute(&mut admin)
        .await
        .unwrap();
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let body = json!({ "email": PERSON, "password": "the strangers own pass", "code_challenge": challenge,
                       "code_challenge_method": "s256" });
    let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.password_at_a(PERSON, PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "the person's own password: {}", r.text);
    let user_id: Uuid = sqlx::query_scalar("SELECT user_id FROM auth.consents WHERE project_id = $1 AND email = $2")
        .bind(site.a_id)
        .bind(PERSON)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(user_id, person, "the waiting account joined the person");
    let r = site.password_at_a(PERSON, "the strangers own pass").await;
    assert_eq!(r.body["code"], "invalid_credentials", "the stranger's sign-up ended as it joined: {}", r.text);
    site.stack.teardown().await;
}

/// auth.md "Sign-up": a sign-up's mailed link that comes back to the browser that asked (PKCE exchange) is a
/// confirmation inside: the account joins its person (made now) with its password and its data.
#[tokio::test]
async fn a_pkce_sign_up_link_exchanged_by_its_browser_joins() {
    let site = site().await;
    const INSIDE: &str = "inside@example.test";
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let body = json!({ "email": INSIDE, "password": PASSWORD, "data": { "plan": "pro" },
                       "code_challenge": challenge, "code_challenge_method": "s256" });
    let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (_, link) = site.mail(INSIDE);
    let url = url::Url::parse(&link).unwrap();
    let page = site.call(&host, Method::GET, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let token =
        page.text.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
    let form = format!("csrf=&token={}", url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>());
    let headers = [("content-type", "application/x-www-form-urlencoded"), ("sec-fetch-site", "same-origin")];
    let r =
        site.call_from("203.0.113.7:40000", &host, Method::POST, "/auth/v1/verify/link", &headers, Some(form)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let location = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let code = location.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.into_owned()).expect("a code");
    let exchange = json!({ "auth_code": code, "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" });
    let r = site.call(&host, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["access_token"].is_string(), "{}", r.text);

    let mut admin = site.stack.admin().await;
    let (person, confirmed_by, metadata): (Option<Uuid>, Option<String>, String) = sqlx::query_as(
        "SELECT (SELECT u.id FROM auth.users u WHERE u.id = c.user_id AND u.email = c.email), c.confirmed_by, \
                c.user_metadata::text \
           FROM auth.consents c WHERE c.project_id = $1 AND c.email = $2",
    )
    .bind(site.a_id)
    .bind(INSIDE)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(person.is_some(), "the account joined a person with the address");
    assert_eq!(confirmed_by.as_deref(), Some("inside"));
    assert_eq!(metadata, r#"{"plan": "pro"}"#);
    assert_eq!(site.password_at_a(INSIDE, PASSWORD).await.status, StatusCode::OK, "its password works");
    site.stack.teardown().await;
}

/// auth.md "Recovery": `resetPasswordForEmail` mails a sign-in taken with `type: recovery` only; it is proof, so for an
/// address whose sign-up waits it confirms the address and starts none of the waiting passwords. Nothing for an unknown
/// address, `403 not_in_preview` at a preview.
#[tokio::test]
async fn recovery_is_a_mailed_sign_in_of_its_own_type() {
    let site = site().await;
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let recover = |email: &str| json!({ "email": email });
    let r = site.call(&host, Method::POST, "/auth/v1/recover", &key, Some(recover(EMAIL))).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    let (code, _) = site.mail(EMAIL);
    for kind in ["email", "magiclink", "signup"] {
        let verify = json!({ "email": EMAIL, "token": code, "type": kind });
        let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
        assert_eq!(r.body["code"], "otp_expired", "{kind}: {}", r.text);
    }
    let verify = json!({ "email": EMAIL, "token": code, "type": "recovery" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["access_token"].is_string(), "{}", r.text);

    let r = site.call(&host, Method::POST, "/auth/v1/recover", &key, Some(recover("nobody@example.test"))).await;
    assert_eq!(r.body, json!({}), "{}", r.text);
    let live = "SELECT count(*) FROM auth_private.codes WHERE email = 'nobody@example.test' AND consumed_at IS NULL";
    assert_eq!(site.stack.scalar(live).await, 0);
    let r = site.call(&host, Method::POST, "/preview/pr-7/auth/v1/recover", &key, Some(recover(EMAIL))).await;
    assert_eq!((r.status, r.body["code"].clone()), (StatusCode::FORBIDDEN, json!("not_in_preview")), "{}", r.text);

    // A sign-up waits: recovery confirms the address and ends the waiting password.
    const WAITS: &str = "waits@example.test";
    assert_eq!(site.signup(WAITS, PASSWORD).await.status, StatusCode::OK);
    site.age_mails().await;
    let r = site.call(&host, Method::POST, "/auth/v1/recover", &key, Some(recover(WAITS))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (code, _) = site.mail(WAITS);
    let verify = json!({ "email": WAITS, "token": code, "type": "recovery" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.password_at_a(WAITS, PASSWORD).await;
    assert_eq!(r.body["code"], "invalid_credentials", "no waiting password started: {}", r.text);
    let person = format!("SELECT count(*) FROM auth.users WHERE email = '{WAITS}' AND email_verified");
    assert_eq!(site.stack.scalar(&person).await, 1, "the address is proven: a person");
    site.stack.teardown().await;
}

/// The `token` of the mailed link, as `verifyOtp({ token_hash, type })` sends it.
fn link_token(link: &str) -> String {
    let url = url::Url::parse(link).unwrap();
    url.query_pairs().find(|(k, _)| k == "token").map(|(_, v)| v.into_owned()).expect("a token")
}

/// auth.md "`token_hash`": the link's token completes a link asked for with PKCE without the verifier, and is then
/// outside: the sign-up's password works and the account does not join. Its `type` follows the row.
#[tokio::test]
async fn a_token_hash_completes_a_link_outside() {
    let site = site().await;
    const HASHED: &str = "hashed@example.test";
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let body = json!({ "email": HASHED, "password": PASSWORD, "code_challenge": challenge,
                       "code_challenge_method": "s256" });
    assert_eq!(site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(body)).await.status, StatusCode::OK);
    let (_, link) = site.mail(HASHED);
    let token = link_token(&link);
    let wrong = json!({ "token_hash": token, "type": "recovery" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(wrong)).await;
    assert_eq!(r.body["code"], "otp_expired", "{}", r.text);
    let right = json!({ "token_hash": token, "type": "signup" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(right)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["access_token"].is_string(), "{}", r.text);
    assert_eq!(site.password_at_a(HASHED, PASSWORD).await.status, StatusCode::OK, "the password works");
    let person = format!("SELECT count(*) FROM auth.users WHERE email = '{HASHED}'");
    assert_eq!(site.stack.scalar(&person).await, 0, "outside: no join");
    let again = json!({ "token_hash": token, "type": "signup" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(again)).await;
    assert_eq!(r.body["code"], "otp_expired", "used: {}", r.text);
    // `{ token_hash, type }` and nothing else: an address or a code beside it is refused, and uses nothing up.
    assert_eq!(site.signup("other-hashed@example.test", PASSWORD).await.status, StatusCode::OK);
    let token = link_token(&site.mail("other-hashed@example.test").1);
    for extra in [json!({ "email": EMAIL }), json!({ "token": "123456" })] {
        let mut body = json!({ "token_hash": token, "type": "signup" });
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(body)).await;
        assert_eq!((r.status, r.body["code"].clone()), (StatusCode::BAD_REQUEST, json!("validation_failed")));
    }
    let meta = json!({ "token_hash": token, "type": "signup", "gotrue_meta_security": {} });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(meta)).await;
    assert_eq!(r.status, StatusCode::OK, "the client's own field is no field of the request: {}", r.text);
    site.stack.teardown().await;
}

/// auth.md "At a preview's address": `updateUser({ data })` at a preview is kept apart and shown over production's
/// metadata only at previews; anything else there is `403 not_in_preview` and writes no `data` either.
#[tokio::test]
async fn a_previews_data_stays_with_the_previews() {
    let site = site().await;
    const PREVIEW: &str = "/preview/pr-7";
    let host = api_host(&site.a);
    let r = site.sign_in(&site.a, "").await;
    let production = r.body["access_token"].as_str().unwrap().to_owned();
    let r = site.sign_in(&site.a, PREVIEW).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let preview = r.body["access_token"].as_str().unwrap().to_owned();
    let put = |prefix: &str, access: &str, body: Value| {
        let path = format!("{prefix}/auth/v1/user");
        let bearer = format!("Bearer {access}");
        let site = &site;
        let host = host.clone();
        async move {
            let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
            site.call(&host, Method::PUT, &path, &headers, Some(body)).await
        }
    };
    let r = put("", &production, json!({ "data": { "theme": "dark", "plan": "free" } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = put(PREVIEW, &preview, json!({ "data": { "theme": "light" } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        (r.body["user_metadata"]["theme"].clone(), r.body["user_metadata"]["plan"].clone()),
        (json!("light"), json!("free"))
    );
    let r = put(PREVIEW, &preview, json!({ "data": { "theme": "blue" }, "password": "another long passphrase" })).await;
    assert_eq!((r.status, r.body["code"].clone()), (StatusCode::FORBIDDEN, json!("not_in_preview")), "{}", r.text);
    let r = site.get_user(&site.a, PREVIEW, &preview).await;
    assert_eq!(r.body["user_metadata"]["theme"], "light", "nothing written by a refused call: {}", r.text);
    let r = site.get_user(&site.a, "", &production).await;
    assert_eq!(r.body["user_metadata"]["theme"], "dark", "production does not see it: {}", r.text);
    let claims = claims_of(site.sign_in(&site.a, PREVIEW).await.body["access_token"].as_str().unwrap());
    assert_eq!(claims["user_metadata"]["theme"], "light", "a preview's token shows it: {claims}");
    let claims = claims_of(site.sign_in(&site.a, "").await.body["access_token"].as_str().unwrap());
    assert_eq!(claims["user_metadata"]["theme"], "dark", "{claims}");
    site.stack.teardown().await;
}

/// auth.md "Sign-up": every sign-up leaves a password that waits, so the answers after it tell nothing. For a new
/// address, one whose sign-up waits, an account here with and without a password, a person elsewhere and a banned
/// account, with and without PKCE: `signUp`, then `signInWithPassword` with that password and with another one, then
/// `resend`, all answer the same.
#[tokio::test]
async fn after_a_sign_up_every_address_answers_alike() {
    let site = site_with(one_connection).await;
    let host = api_host(&site.a);
    let older = site.stack.app.state.passwords.hash("an older password here".to_owned()).await.unwrap();
    // An account of project A without a person: `password` its own, `banned` a ban here.
    let account = |email: String, password: Option<String>, banned: bool| {
        let site = &site;
        async move {
            let mut admin = site.stack.admin().await;
            let holder = Uuid::now_v7();
            sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)")
                .bind(holder)
                .execute(&mut admin)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO auth.consents (user_id, project_id, email, email_confirmed_at, confirmed_by, \
                                            banned_until) \
                 VALUES ($1, $2, $3, now(), 'outside', CASE WHEN $4 THEN now() + interval '1 day' END)",
            )
            .bind(holder)
            .bind(site.a_id)
            .bind(&email)
            .bind(banned)
            .execute(&mut admin)
            .await
            .unwrap();
            if let Some(hash) = password {
                sqlx::query(
                    "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) VALUES ($1, $2, $3)",
                )
                .bind(site.a_id)
                .bind(holder)
                .bind(hash)
                .execute(&mut admin)
                .await
                .unwrap();
            }
        }
    };
    let mut seen = Vec::new();
    let mut n = 0;
    for pkce in [false, true] {
        for kind in ["new", "waiting", "account-password", "account-bare", "person-elsewhere", "banned"] {
            n += 1;
            let email = format!("{kind}-{pkce}@example.test");
            let peer = format!("198.51.100.{n}:4000");
            match kind {
                "waiting" => {
                    let body = json!({ "email": email, "password": "a first stranger's pass" });
                    let other = format!("198.51.100.{}:4000", n + 100);
                    let r = site
                        .call_from(
                            &other,
                            &host,
                            Method::POST,
                            "/auth/v1/signup",
                            &[("apikey", site.a.as_str())],
                            Some(body.to_string()),
                        )
                        .await;
                    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
                    site.age_mails().await;
                }
                "account-password" => account(email.clone(), Some(older.clone()), false).await,
                "account-bare" => account(email.clone(), None, false).await,
                "banned" => account(email.clone(), None, true).await,
                "person-elsewhere" => {
                    site.stack.user(&email).await;
                }
                _ => {}
            }
            let mut body = json!({ "email": email, "password": PASSWORD });
            if pkce {
                body["code_challenge"] = json!("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
                body["code_challenge_method"] = json!("s256");
            }
            let call = |path: &'static str, body: Value| {
                let (site, host, peer) = (&site, host.clone(), peer.clone());
                async move {
                    site.call_from(
                        &peer,
                        &host,
                        Method::POST,
                        path,
                        &[("apikey", site.a.as_str())],
                        Some(body.to_string()),
                    )
                    .await
                }
            };
            let signup = call("/auth/v1/signup", body).await;
            let token = "/auth/v1/token?grant_type=password";
            let right = call(token, json!({ "email": email, "password": PASSWORD })).await;
            let wrong = call(token, json!({ "email": email, "password": "not the one at all" })).await;
            site.age_mails().await;
            let resend = call("/auth/v1/resend", json!({ "type": "signup", "email": email })).await;
            let answers = (
                signup.status,
                right.status,
                right.body["code"].clone(),
                wrong.status,
                wrong.body["code"].clone(),
                resend.status,
                resend.body.clone(),
            );
            seen.push((email.clone(), answers));
            if kind.starts_with("account-") {
                let mails = site.stack.app.state.mailer.captured();
                let last = mails.iter().rev().find(|m| m.to == email).expect("a mail");
                assert!(last.text.contains("the new password was not used"), "{}", last.text);
            }
        }
    }
    let first = seen[0].1.clone();
    assert_eq!(
        first,
        (
            StatusCode::OK,
            StatusCode::BAD_REQUEST,
            json!("email_not_confirmed"),
            StatusCode::BAD_REQUEST,
            json!("invalid_credentials"),
            StatusCode::OK,
            json!({})
        ),
        "{seen:#?}"
    );
    assert!(seen.iter().all(|(_, a)| *a == first), "{seen:#?}");
    site.stack.teardown().await;
}

/// auth.md "Mails and their limits": a link lives as long as its purpose allows (sign-up 24 h, recovery 1 h) while its
/// typed code lives 10 minutes; the 60 s rule counts per address and purpose, so a sign-up's mail does not hold back a
/// recovery.
#[tokio::test]
async fn links_live_by_purpose_and_limits_count_per_purpose() {
    let site = site().await;
    const LONG: &str = "lifetime@example.test";
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    assert_eq!(site.signup(LONG, PASSWORD).await.status, StatusCode::OK);
    let lifetime = |email: &str| {
        format!(
            "SELECT round(extract(epoch FROM expires_at - created_at) / 60)::bigint FROM auth_private.codes \
              WHERE email = '{email}' ORDER BY created_at DESC LIMIT 1"
        )
    };
    assert_eq!(site.stack.scalar(&lifetime(LONG)).await, 24 * 60);
    let (code, link) = site.mail(LONG);
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.codes SET created_at = now() - interval '20 minutes' WHERE email = $1")
        .bind(LONG)
        .execute(&mut admin)
        .await
        .unwrap();
    let verify = json!({ "email": LONG, "token": code, "type": "signup" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
    assert_eq!(r.body["code"], "otp_expired", "the code is past its 10 minutes: {}", r.text);
    let hashed = json!({ "token_hash": link_token(&link), "type": "signup" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(hashed)).await;
    assert_eq!(r.status, StatusCode::OK, "the link still lives: {}", r.text);

    // A sign-up's mail to a known address, then a recovery at once: another purpose.
    assert_eq!(site.signup(EMAIL, PASSWORD).await.status, StatusCode::OK);
    let r = site.call(&host, Method::POST, "/auth/v1/recover", &key, Some(json!({ "email": EMAIL }))).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    assert_eq!(site.stack.scalar(&lifetime(EMAIL)).await, 60, "a recovery link lives an hour");
    let r = site.call(&host, Method::POST, "/auth/v1/recover", &key, Some(json!({ "email": EMAIL }))).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "the same purpose within 60 s: {}", r.text);
    site.stack.teardown().await;
}

/// auth.md "`updateUser`": `data` merges into the account's `user_metadata` at the top level and `null` removes a key;
/// past 16 KiB it is `422 validation_failed`; `phone` is `422 phone_provider_disabled`; a preview changes nothing.
#[tokio::test]
async fn update_user_merges_data() {
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {access}");
    let host = api_host(&site.a);
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let put = |body: Value| site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(body));
    let r = put(json!({ "data": { "theme": "dark", "lang": "id" } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user_metadata"]["theme"], "dark", "{}", r.text);
    let r = put(json!({ "data": { "theme": null, "plan": "free" } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user_metadata"].get("theme"), None, "{}", r.text);
    assert_eq!(
        (r.body["user_metadata"]["lang"].clone(), r.body["user_metadata"]["plan"].clone()),
        (json!("id"), json!("free"))
    );
    let r = put(json!({ "data": { "bio": "x".repeat(16 * 1024) } })).await;
    assert_eq!(
        (r.status, r.body["code"].clone()),
        (StatusCode::UNPROCESSABLE_ENTITY, json!("validation_failed")),
        "{}",
        r.text
    );
    let r = put(json!({ "phone": "6281234567890" })).await;
    assert_eq!(r.body["code"], "phone_provider_disabled", "{}", r.text);
    // Two changes at once: each one that was answered is kept (the write
    // stands under the metadata it read, and reads again when it changed).
    let (one, two) = tokio::join!(put(json!({ "data": { "one": 1 } })), put(json!({ "data": { "two": 2 } })));
    let r = site.get_user(&site.a, "", &access).await;
    assert_eq!(r.body["user_metadata"]["plan"], "free", "{}", r.text);
    for (answer, key) in [(one, "one"), (two, "two")] {
        assert!(matches!(answer.status, StatusCode::OK | StatusCode::CONFLICT), "{}", answer.text);
        if answer.status == StatusCode::OK {
            assert!(r.body["user_metadata"].get(key).is_some(), "{key} was answered but lost: {}", r.text);
        }
    }
    site.stack.teardown().await;
}

/// An import brings more `user_metadata` along than 16 KiB. It may shrink and not grow, for the user and for the
/// project's key, and is in the way of nothing else.
#[tokio::test]
async fn more_metadata_than_allowed_only_shrinks() {
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let bearer = format!("Bearer {}", r.body["access_token"].as_str().unwrap());
    let key = format!("Bearer {}", site.a_secret);
    let host = api_host(&site.a);
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let user = |body: Value| site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(body));
    let path = format!("/auth/v1/admin/users/{}", r.body["user"]["id"].as_str().unwrap());
    let by_key = [("authorization", key.as_str())];
    let admin = |body: Value| site.call(&host, Method::PUT, &path, &by_key, Some(body));

    let mut db = site.stack.admin().await;
    sqlx::query("UPDATE auth.consents SET user_metadata = jsonb_build_object('picture', repeat('x', 100000))")
        .execute(&mut db)
        .await
        .unwrap();
    let grow = json!({ "theme": "dark" });
    let refused = (StatusCode::UNPROCESSABLE_ENTITY, json!("validation_failed"));
    let r = user(json!({ "data": grow.clone() })).await;
    assert_eq!((r.status, r.body["code"].clone()), refused, "{}", r.text);
    let r = admin(json!({ "user_metadata": grow.clone() })).await;
    assert_eq!((r.status, r.body["code"].clone()), refused, "{}", r.text);

    let picture = |r: &Answer| r.body["user_metadata"]["picture"].as_str().map(str::len);
    let r = admin(json!({ "app_metadata": { "role": "editor" } })).await;
    assert_eq!((r.status, picture(&r)), (StatusCode::OK, Some(100_000)));
    assert_eq!(r.body["app_metadata"]["role"], "editor");
    let r = admin(json!({ "user_metadata": { "picture": "x".repeat(20_000) } })).await;
    assert_eq!((r.status, picture(&r)), (StatusCode::OK, Some(20_000)));
    let r = user(json!({ "data": { "picture": "x".repeat(18_000), "theme": "dark" } })).await;
    assert_eq!((r.status, picture(&r)), (StatusCode::OK, Some(18_000)), "still past 16 KiB");
    let r = user(json!({ "data": { "picture": "x".repeat(18_001) } })).await;
    assert_eq!((r.status, r.body["code"].clone()), refused, "{}", r.text);
    let r = user(json!({ "data": { "picture": null } })).await;
    assert_eq!((r.status, picture(&r), &r.body["user_metadata"]["theme"]), (StatusCode::OK, None, &json!("dark")));
    site.stack.teardown().await;
}

/// auth.md "Changing a password": the account's own password; weak and same are refused; it ends the other sessions and
/// keeps the caller's; with `secure_password_change` it needs a recent sign-in or the right `current_password`.
#[tokio::test]
async fn update_user_changes_the_accounts_password() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    const KEEPER: &str = "keeper@example.test";
    const SECOND: &str = "violet lantern orbit seven";
    const THIRD: &str = "copper meadow falcon ninety";
    const FOURTH: &str = "silver harbor maple thirty";
    const FIFTH: &str = "amber canyon river twelve";
    let set = json!({ "api_auth": { "confirm_email": false } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let r = site.signup(KEEPER, PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let other = site.password_at_a(KEEPER, PASSWORD).await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text);
    let host = api_host(&site.a);
    let put = |access: String, body: Value| {
        let (site, host) = (&site, host.clone());
        async move {
            let bearer = format!("Bearer {access}");
            let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
            site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(body)).await
        }
    };
    let code = |r: &Answer| (r.status, r.body["code"].clone());
    let r = put(access.clone(), json!({ "password": "short" })).await;
    assert_eq!(code(&r), (StatusCode::UNPROCESSABLE_ENTITY, json!("weak_password")), "{}", r.text);
    let r = put(access.clone(), json!({ "password": PASSWORD })).await;
    assert_eq!(code(&r), (StatusCode::UNPROCESSABLE_ENTITY, json!("same_password")), "{}", r.text);
    let r = put(access.clone(), json!({ "password": SECOND })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let refreshed = site.refresh(&site.a, "", other.body["refresh_token"].as_str().unwrap()).await;
    assert_ne!(refreshed.status, StatusCode::OK, "the other session ended: {}", refreshed.text);
    assert_eq!(site.get_user(&site.a, "", &access).await.status, StatusCode::OK, "the caller's stays");
    assert_ne!(site.password_at_a(KEEPER, PASSWORD).await.status, StatusCode::OK);
    assert_eq!(site.password_at_a(KEEPER, SECOND).await.status, StatusCode::OK);

    let set = json!({ "api_auth": { "secure_password_change": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.sessions SET auth_time = now() - interval '20 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let r = put(access.clone(), json!({ "password": THIRD })).await;
    assert_eq!(code(&r), (StatusCode::BAD_REQUEST, json!("reauthentication_needed")), "{}", r.text);
    let r = put(access.clone(), json!({ "password": THIRD, "current_password": "not the one at all" })).await;
    assert_eq!(code(&r), (StatusCode::BAD_REQUEST, json!("current_password_mismatch")), "{}", r.text);
    let r = put(access.clone(), json!({ "password": THIRD, "current_password": SECOND })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // The nonce of `reauthenticate`: a wrong one is no proof, the right one is, once.
    let bearer = format!("Bearer {access}");
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let r = site.call(&host, Method::GET, "/auth/v1/reauthenticate", &headers, None).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    let mails = site.stack.app.state.mailer.captured();
    let mail = mails.iter().rev().find(|m| m.to == KEEPER && m.subject.contains("confirmation code")).expect("a nonce");
    let nonce = mail.text.lines().map(str::trim).find(|l| l.len() == 6 && l.bytes().all(|b| b.is_ascii_digit()));
    let nonce = nonce.expect("six digits").to_owned();
    let wrong = if nonce == "000000" { "111111" } else { "000000" };
    let r = put(access.clone(), json!({ "password": FOURTH, "nonce": wrong })).await;
    assert_eq!(code(&r), (StatusCode::BAD_REQUEST, json!("reauthentication_needed")), "{}", r.text);
    let r = put(access.clone(), json!({ "password": FOURTH, "nonce": nonce })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = put(access.clone(), json!({ "password": FIFTH, "nonce": nonce })).await;
    assert_eq!(code(&r), (StatusCode::BAD_REQUEST, json!("reauthentication_needed")), "once: {}", r.text);
    // A sign-in a moment ago is proof enough.
    let fresh = site.password_at_a(KEEPER, FOURTH).await;
    let fresh = fresh.body["access_token"].as_str().unwrap().to_owned();
    let r = put(fresh, json!({ "password": FIFTH })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// auth.md "Mails and their limits": one call per address and purpose per 60 s. A sign-in by code, then at once
/// a reauthentication and an address change: each is a purpose of its own; each a second time waits.
#[tokio::test]
async fn reauthentication_and_an_address_change_do_not_wait_for_a_mailed_sign_in() {
    let site = site().await;
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": EMAIL }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (code, _) = site.mail(EMAIL);
    let verify = json!({ "email": EMAIL, "token": code, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let bearer = format!("Bearer {}", r.body["access_token"].as_str().unwrap());
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let change = json!({ "email": "ana.new@example.test" });
    for (round, status) in [(1, StatusCode::OK), (2, StatusCode::TOO_MANY_REQUESTS)] {
        let r = site.call(&host, Method::GET, "/auth/v1/reauthenticate", &headers, None).await;
        assert_eq!(r.status, status, "reauthenticate {round}: {}", r.text);
        let r = site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(change.clone())).await;
        assert_eq!(r.status, status, "address change {round}: {}", r.text);
    }
    // GoTrue's user object: the waiting address, and what it copies from the address into `user_metadata`.
    let r = site.call(&host, Method::GET, "/auth/v1/user", &headers, None).await;
    assert_eq!(r.body["new_email"], "ana.new@example.test", "{}", r.text);
    assert!(r.body["email_change_sent_at"].is_string(), "{}", r.text);
    let meta = &r.body["user_metadata"];
    assert_eq!((meta["email"].clone(), meta["email_verified"].clone()), (json!(EMAIL), json!(true)), "{}", r.text);
    assert_eq!((meta["sub"].clone(), meta["phone_verified"].clone()), (r.body["id"].clone(), json!(false)));
    // `data` saves none of them: they are rendered, and follow the address.
    let r = site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(json!({ "data": { "plan": "free" } }))).await;
    assert_eq!(r.body["user_metadata"]["plan"], "free", "{}", r.text);
    let mut admin = site.stack.admin().await;
    let stored: Value =
        sqlx::query_scalar("SELECT user_metadata FROM auth.consents WHERE email = $1 AND project_id = $2")
            .bind(EMAIL)
            .bind(site.a_id)
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_eq!(stored, json!({ "plan": "free" }));
    admin.close().await.ok();
    // And a sign-in code still waits for the first one.
    let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": EMAIL }))).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    site.stack.teardown().await;
}

/// auth.md "The user" and "Identities": the user object lists the account's `email` identity; `unlinkIdentity` needs
/// manual linking, refuses the last way in and an unknown id.
#[tokio::test]
async fn identities_list_the_account_and_the_last_way_in_stays() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let user = site.get_user(&site.a, "", &access).await;
    let identities = user.body["identities"].as_array().cloned().unwrap_or_default();
    assert_eq!(identities.len(), 1, "{}", user.text);
    assert_eq!((identities[0]["provider"].clone(), identities[0]["email"].clone()), (json!("email"), json!(EMAIL)));
    let id = identities[0]["identity_id"].as_str().unwrap().to_owned();
    let again = site.get_user(&site.a, "", &access).await;
    assert_eq!(again.body["identities"][0]["identity_id"], json!(id), "the same id every time");

    let host = api_host(&site.a);
    let bearer = format!("Bearer {access}");
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let unlink = |id: String| {
        let (site, host) = (&site, host.clone());
        async move { site.call(&host, Method::DELETE, &format!("/auth/v1/user/identities/{id}"), &headers, None).await }
    };
    let code = |r: &Answer| (r.status, r.body["code"].clone());
    let r = unlink(id.clone()).await;
    assert_eq!(code(&r), (StatusCode::NOT_FOUND, json!("manual_linking_disabled")), "{}", r.text);
    let set = json!({ "api_auth": { "manual_linking": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let r = unlink(id.clone()).await;
    assert_eq!(code(&r), (StatusCode::UNPROCESSABLE_ENTITY, json!("single_identity_not_deletable")), "{}", r.text);
    let r = unlink(Uuid::now_v7().to_string()).await;
    assert_eq!(code(&r), (StatusCode::UNPROCESSABLE_ENTITY, json!("identity_not_found")), "{}", r.text);
    let r = site.get_user(&site.a, "", &access).await;
    assert_eq!(r.body["identities"].as_array().map(Vec::len), Some(1), "nothing went");
    site.stack.teardown().await;
}

/// auth.md "Sign-up": a sign-up waits seven days, then it goes with its account, and the project is told
/// `user.deleted`; a confirmed one stays.
#[tokio::test]
async fn a_sign_up_goes_after_seven_days() {
    let site = site().await;
    const GONE: &str = "gone@example.test";
    const KEPT: &str = "kept@example.test";
    assert_eq!(site.signup(GONE, PASSWORD).await.status, StatusCode::OK);
    assert_eq!(site.signup(KEPT, PASSWORD).await.status, StatusCode::OK);
    let host = api_host(&site.a);
    let (code, _) = site.mail(KEPT);
    let verify = json!({ "email": KEPT, "token": code, "type": "signup" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let mut admin = site.stack.admin().await;
    for sql in [
        "UPDATE auth.consents SET granted_at = granted_at - interval '8 days', \
                                  last_seen_at = last_seen_at - interval '8 days'",
        "UPDATE auth_private.challenges \
            SET expires_at = now() - interval '1 day', created_at = now() - interval '8 days'",
    ] {
        sqlx::query(sql).execute(&mut admin).await.unwrap();
    }
    let state = &site.stack.app.state;
    let mut conn = oxarium_backend::enduser::connect(state, site.stack.owner.workspace_id).await.unwrap();
    oxarium_backend::enduser::store::purge_expired(&mut conn).await.unwrap();
    let accounts = |email: &str| format!("SELECT count(*) FROM auth.consents WHERE email = '{email}'");
    assert_eq!(site.stack.scalar(&accounts(GONE)).await, 0, "the waiting sign-up went");
    assert_eq!(site.stack.scalar(&accounts(KEPT)).await, 1, "the confirmed one stays");
    let told = "SELECT count(*) FROM auth_private.outbox WHERE type = 'user.deleted'";
    assert_eq!(site.stack.scalar(told).await, 1);
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// The S256 challenge of a PKCE verifier.
fn s256(verifier: &str) -> String {
    BASE64URL_NOPAD.encode(&oxarium_backend::crypto::sha256(verifier.as_bytes()))
}

/// auth.md "What a confirmation does": only the browser that chose the password confirms inside. A link that `resend`
/// mailed, exchanged by another browser, opens a session outside: the stranger's password does not join and ends with
/// the first mailed sign-in. A second `signUp` with the same password makes its browser the one that counts.
#[tokio::test]
async fn a_resent_link_is_not_inside() {
    let site = site().await;
    const VICTIM: &str = "victim@example.test";
    const AGAIN: &str = "again@example.test";
    let (first, second) = ("f".repeat(43), "g".repeat(43));
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let signup = |email: &str, verifier: &str| {
        let challenge = s256(verifier);
        json!({ "email": email, "password": PASSWORD, "code_challenge": challenge, "code_challenge_method": "s256" })
    };
    // A stranger signs up with the victim's address; the victim asks for the mail again in their own browser.
    let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(signup(VICTIM, &first))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    site.age_mails().await;
    let resend = json!({ "type": "signup", "email": VICTIM, "code_challenge": s256(&second),
                         "code_challenge_method": "s256" });
    let r = site.call(&host, Method::POST, "/auth/v1/resend", &key, Some(resend)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.exchange_link(VICTIM, &second).await;
    assert_eq!(r.status, StatusCode::OK, "the exchange still opens a session: {}", r.text);
    assert_eq!(site.confirmed_by(VICTIM).await.as_deref(), Some("outside"), "a resent link is not inside");
    // The victim signs in with a mailed code: the stranger's password goes.
    site.age_mails().await;
    let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": VICTIM }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (code, _) = site.mail(VICTIM);
    let verify = json!({ "email": VICTIM, "token": code, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_ne!(site.password_at_a(VICTIM, PASSWORD).await.status, StatusCode::OK, "the stranger's password is dead");

    // The same password again from another browser: that browser counts.
    let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(signup(AGAIN, &first))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    site.age_mails().await;
    let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(signup(AGAIN, &second))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.exchange_link(AGAIN, &second).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.confirmed_by(AGAIN).await.as_deref(), Some("inside"));
    site.stack.teardown().await;
}

/// auth.md "What a confirmation does": after two sign-ups with different passwords, the link exchanged by the browser
/// that asked starts its own password and takes its own data; the other password does not work.
#[tokio::test]
async fn a_contested_sign_up_finished_inside_starts_its_own() {
    let site = site().await;
    const BOTH: &str = "both@example.test";
    const SECOND: &str = "violet lantern orbit seven";
    let (first, second) = ("f".repeat(43), "g".repeat(43));
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    for (password, verifier, who) in [(PASSWORD, &first, "first"), (SECOND, &second, "second")] {
        let challenge = s256(verifier);
        let body = json!({ "email": BOTH, "password": password, "data": { "who": who },
                           "code_challenge": challenge, "code_challenge_method": "s256" });
        let r = site.call(&host, Method::POST, "/auth/v1/signup", &key, Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        site.age_mails().await;
    }
    let r = site.exchange_link(BOTH, &second).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.confirmed_by(BOTH).await.as_deref(), Some("inside"));
    assert_eq!(site.password_at_a(BOTH, SECOND).await.status, StatusCode::OK, "its own password works");
    assert_ne!(site.password_at_a(BOTH, PASSWORD).await.status, StatusCode::OK, "the other one does not");
    let mut admin = site.stack.admin().await;
    let data: String =
        sqlx::query_scalar("SELECT user_metadata::text FROM auth.consents WHERE project_id = $1 AND email = $2")
            .bind(site.a_id)
            .bind(BOTH)
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_eq!(data, r#"{"who": "second"}"#);
    let mails = site.stack.app.state.mailer.captured();
    let offer = mails.iter().any(|m| m.to == BOTH && m.subject.starts_with("Choose a password"));
    assert!(!offer, "a link that will be exchanged inside offers nothing");
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// auth.md "Changing a password": a change writes only while its session lasts. A change that waits in the hashing
/// queue while its session is ended (as the owner's own change ends every other session) answers `403
/// session_not_found` and writes nothing.
#[tokio::test]
async fn a_password_change_without_its_session_writes_nothing() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    const OWNED: &str = "owned@example.test";
    const THIEF: &str = "violet lantern orbit seven";
    let set = json!({ "api_auth": { "confirm_email": false } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    assert_eq!(site.signup(OWNED, PASSWORD).await.status, StatusCode::OK);
    let stolen = site.password_at_a(OWNED, PASSWORD).await;
    let access = stolen.body["access_token"].as_str().unwrap().to_owned();
    let claims = claims_of(&access);
    let session = Uuid::parse_str(claims["session_id"].as_str().unwrap()).unwrap();
    let host = api_host(&site.a);
    let bearer = format!("Bearer {access}");
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let state = &site.stack.app.state;
    // Every hashing slot is held: the change reads its session, then waits in the queue.
    let mut slots = Vec::new();
    for _ in 0..4 {
        slots.push(state.passwords.hold_slot().await.unwrap());
    }
    let change = site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(json!({ "password": THIEF })));
    let end = async {
        while state.passwords.queued() < 1 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mut admin = site.stack.admin().await;
        sqlx::query("DELETE FROM auth_private.sessions WHERE id = $1").bind(session).execute(&mut admin).await.unwrap();
        drop(slots);
    };
    let (r, ()) = tokio::join!(change, end);
    assert_eq!((r.status, r.body["code"].clone()), (StatusCode::FORBIDDEN, json!("session_not_found")), "{}", r.text);
    assert_eq!(site.password_at_a(OWNED, PASSWORD).await.status, StatusCode::OK, "the owner's password counts");
    assert_ne!(site.password_at_a(OWNED, THIEF).await.status, StatusCode::OK);
    site.stack.teardown().await;
}

/// auth.md "`type` picks, the row decides": a typed code is the newest of its client, place and purpose. A newer
/// sign-in code does not hide a live recovery code, another project's code does not hide this one's, and a code typed
/// at the wrong project costs that code nothing.
#[tokio::test]
async fn a_typed_code_is_taken_where_it_belongs() {
    let site = site().await;
    let (a, b) = (api_host(&site.a), api_host(&site.b));
    let (key_a, key_b) = ([("apikey", site.a.as_str())], [("apikey", site.b.as_str())]);
    let email = json!({ "email": EMAIL });
    let r = site.call(&a, Method::POST, "/auth/v1/recover", &key_a, Some(email.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (recovery, _) = site.mail(EMAIL);
    let r = site.call(&a, Method::POST, "/auth/v1/otp", &key_a, Some(email.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (signin_a, _) = site.mail(EMAIL);
    site.age_mails().await;
    let r = site.call(&b, Method::POST, "/auth/v1/otp", &key_b, Some(email.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (signin_b, _) = site.mail(EMAIL);
    let verify = |token: &str, kind: &str| json!({ "email": EMAIL, "token": token, "type": kind });

    let r = site.call(&a, Method::POST, "/auth/v1/verify", &key_a, Some(verify(&recovery, "recovery"))).await;
    assert_eq!(r.status, StatusCode::OK, "the recovery code is not hidden by newer ones: {}", r.text);
    if signin_b != signin_a {
        let r = site.call(&a, Method::POST, "/auth/v1/verify", &key_a, Some(verify(&signin_b, "email"))).await;
        assert_eq!(r.body["code"], "otp_expired", "B's code is nothing at A: {}", r.text);
    }
    let attempts = "SELECT attempts::bigint FROM auth_private.codes ORDER BY created_at DESC LIMIT 1";
    assert_eq!(site.stack.scalar(attempts).await, 0, "a wrong code at A costs B's code nothing");
    let r = site.call(&a, Method::POST, "/auth/v1/verify", &key_a, Some(verify(&signin_a, "email"))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.call(&b, Method::POST, "/auth/v1/verify", &key_b, Some(verify(&signin_b, "email"))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    site.stack.teardown().await;
}

/// auth.md `signup`: a closed project takes no new account in any way. A person of the workspace without an account
/// there is an unknown address: their password is `invalid_credentials`, a mailed code makes no account. A person
/// whose account waits there still comes in.
#[tokio::test]
async fn a_closed_project_takes_no_new_account() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    const OUTSIDER: &str = "outsider@example.test";
    const AWAITED: &str = "awaited@example.test";
    let hash = site.stack.app.state.passwords.hash(PASSWORD.to_owned()).await.unwrap();
    let mut admin = site.stack.admin().await;
    for email in [OUTSIDER, AWAITED] {
        let person = site.stack.user(email).await;
        sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1, $2)")
            .bind(person)
            .bind(&hash)
            .execute(&mut admin)
            .await
            .unwrap();
    }
    // A stranger's sign-up (with PKCE, so an account waits) for AWAITED's address, then the project closes.
    let challenge = s256(&"f".repeat(43));
    let body = json!({ "email": AWAITED, "password": "violet lantern orbit seven", "code_challenge": challenge,
                       "code_challenge_method": "s256" });
    let r = site
        .call(&api_host(&site.a), Method::POST, "/auth/v1/signup", &[("apikey", site.a.as_str())], Some(body))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let set = json!({ "api_auth": { "signup": "closed" } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let accounts = |email: &str| format!("SELECT count(*) FROM auth.consents WHERE email = '{email}'");

    let r = site.password_at_a(OUTSIDER, PASSWORD).await;
    assert_eq!(
        (r.status, r.body["code"].clone()),
        (StatusCode::BAD_REQUEST, json!("invalid_credentials")),
        "{}",
        r.text
    );
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": OUTSIDER }))).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    let mails = site.stack.app.state.mailer.captured();
    if let Some(mail) = mails.iter().rev().find(|m| m.to == OUTSIDER) {
        let code = mail.text.lines().map(str::trim).find(|l| l.len() == 6 && l.bytes().all(|b| b.is_ascii_digit()));
        let verify = json!({ "email": OUTSIDER, "token": code.unwrap(), "type": "email" });
        let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify)).await;
        assert_ne!(r.status, StatusCode::OK, "a mailed code makes no account: {}", r.text);
    }
    assert_eq!(site.stack.scalar(&accounts(OUTSIDER)).await, 0, "no account was made");

    let r = site.password_at_a(AWAITED, PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "the account that waits is the project's: {}", r.text);
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// auth.md "Recovery" and rule 6: `recover`, and `signInWithOtp` without new sign-ups, mail only an address with an
/// account in this project. A person of the workspace without one gets no code and the same answer.
#[tokio::test]
async fn only_an_account_here_gets_a_recovery_mail() {
    let site = site().await;
    const ELSEWHERE: &str = "elsewhere@example.test";
    site.stack.user(ELSEWHERE).await;
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let live = |email: &str| {
        format!("SELECT count(*) FROM auth_private.codes WHERE email = '{email}' AND consumed_at IS NULL")
    };
    let r = site.call(&host, Method::POST, "/auth/v1/recover", &key, Some(json!({ "email": ELSEWHERE }))).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    assert_eq!(site.stack.scalar(&live(ELSEWHERE)).await, 0, "no recovery code for a person without an account here");
    site.age_mails().await;
    let otp = json!({ "email": ELSEWHERE, "create_user": false });
    let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(otp)).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    assert_eq!(site.stack.scalar(&live(ELSEWHERE)).await, 0, "no sign-in code without sign-up either");
    let r = site.call(&host, Method::POST, "/auth/v1/recover", &key, Some(json!({ "email": EMAIL }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.stack.scalar(&live(EMAIL)).await, 1, "an account here gets one");
    site.stack.teardown().await;
}

/// auth.md "`updateUser`": `email` mails a code to the new address and to the current one; the first confirmation
/// answers GoTrue's `{ msg, code: "200" }`, the second makes the change. A code is taken only with
/// `type: email_change`.
#[tokio::test]
async fn an_address_change_needs_both_addresses() {
    let site = site().await;
    const NEW: &str = "ana.new@example.test";
    let r = site.sign_in(&site.a, "").await;
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {access}");
    let host = api_host(&site.a);
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let r = site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(json!({ "email": NEW }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!((r.body["email"].clone(), r.body["new_email"].clone()), (json!(EMAIL), json!(NEW)), "{}", r.text);
    assert!(r.body["email_change_sent_at"].is_string(), "{}", r.text);
    let (to_new, _) = site.mail(NEW);
    let (to_current, _) = site.mail(EMAIL);
    let key = [("apikey", site.a.as_str())];
    let verify = |email: &str, token: &str, kind: &str| json!({ "email": email, "token": token, "type": kind });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify(NEW, &to_new, "email"))).await;
    assert_eq!(r.body["code"], "otp_expired", "the type picks: {}", r.text);
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify(NEW, &to_new, "email_change"))).await;
    assert_eq!((r.status, r.body["code"].clone()), (StatusCode::OK, json!("200")), "{}", r.text);
    assert!(r.body["access_token"].is_null(), "no session after the first: {}", r.text);
    let r =
        site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify(EMAIL, &to_current, "email_change"))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap_or_else(|| panic!("a session: {}", r.text)).to_owned();
    let r = site.get_user(&site.a, "", &access).await;
    assert_eq!(r.body["email"], NEW, "{}", r.text);
    let mails = site.stack.app.state.mailer.captured();
    let notice = mails.iter().rev().find(|m| m.to == EMAIL).expect("a mail");
    assert!(notice.subject.starts_with("Your email address for"), "the old address is told: {}", notice.subject);
    assert!(!notice.text.contains(NEW), "the new address is not named to the old one: {}", notice.text);
    let r =
        site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(verify(EMAIL, &to_current, "email_change"))).await;
    assert_eq!(r.body["code"], "otp_expired", "used: {}", r.text);
    site.stack.teardown().await;
}

/// An address change asked by the user (`PUT /auth/v1/user { email }`) with a fresh session; returns the bearer.
async fn ask_change(site: &Site, to: &str, extra: Value) -> String {
    let r = site.sign_in(&site.a, "").await;
    let bearer = format!("Bearer {}", r.body["access_token"].as_str().unwrap());
    let mut body = json!({ "email": to });
    body.as_object_mut().unwrap().extend(extra.as_object().cloned().unwrap_or_default());
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let r = site.call(&api_host(&site.a), Method::PUT, "/auth/v1/user", &headers, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    bearer
}

async fn confirm_change(site: &Site, email: &str, code: &str) -> Answer {
    let body = json!({ "email": email, "token": code, "type": "email_change" });
    site.call(&api_host(&site.a), Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(body)).await
}

fn consents_with(email: &str) -> String {
    format!("SELECT count(*) FROM auth.consents WHERE email = '{email}'")
}

/// A new password in the same call as an address change ends every other waiting change, not the one just asked;
/// a sign-in code of the same address is taken apart from the change's.
#[tokio::test]
async fn an_address_change_with_a_new_password_keeps_its_own_mails() {
    let site = site().await;
    const NEW: &str = "ana.moved@example.test";
    ask_change(&site, NEW, json!({ "password": "a brand new long passphrase" })).await;
    let (to_new, _) = site.mail(NEW);
    let (to_current, _) = site.mail(EMAIL);
    // A sign-in code of the same address neither hides the change's code nor is hidden by it.
    site.age_mails().await;
    let key = [("apikey", site.a.as_str())];
    let host = api_host(&site.a);
    let otp = json!({ "email": EMAIL, "create_user": false });
    assert_eq!(site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(otp)).await.status, StatusCode::OK);
    let (sign_in, _) = site.mail(EMAIL);
    assert_ne!(sign_in, to_current);
    let wrong = json!({ "email": EMAIL, "token": to_current, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(wrong)).await;
    assert_eq!(r.body["code"], "otp_expired", "a change's code is no sign-in: {}", r.text);
    let right = json!({ "email": EMAIL, "token": sign_in, "type": "email" });
    let r = site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(right)).await;
    assert!(r.body["access_token"].is_string(), "{}", r.text);
    assert_eq!(confirm_change(&site, NEW, &to_new).await.body["code"], "200");
    let r = confirm_change(&site, EMAIL, &to_current).await;
    assert!(r.body["access_token"].is_string(), "{}", r.text);
    assert_eq!(site.stack.scalar(&consents_with(NEW)).await, 1);
    site.stack.teardown().await;
}

/// The user's own address change: when taking the address fails after the account left its person (a unique
/// violation, as two changes to one address at once), the leave is rolled back too and the account stays the person's.
#[tokio::test]
async fn a_failed_own_address_change_keeps_the_account_with_its_person() {
    let site = site().await;
    const NEW: &str = "ana.boom@example.test";
    ask_change(&site, NEW, json!({})).await;
    let (to_new, _) = site.mail(NEW);
    let (to_current, _) = site.mail(EMAIL);
    assert_eq!(confirm_change(&site, NEW, &to_new).await.body["code"], "200");
    let mut admin = site.stack.admin().await;
    for sql in [
        "CREATE FUNCTION public.boom() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN IF NEW.email = 'ana.boom@example.test' THEN RAISE unique_violation; END IF; RETURN NEW; END $$",
        "CREATE TRIGGER boom BEFORE UPDATE ON auth.consents FOR EACH ROW EXECUTE FUNCTION public.boom()",
    ] {
        sqlx::query(sql).execute(&mut admin).await.unwrap();
    }
    let r = confirm_change(&site, EMAIL, &to_current).await;
    assert!(r.body["access_token"].is_null(), "{}", r.text);
    let kept = format!(
        "SELECT count(*) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = '{}' AND u.email = '{EMAIL}'",
        site.a_id
    );
    assert_eq!(site.stack.scalar(&kept).await, 1, "the account is still the person's");
    sqlx::query("DROP TRIGGER boom ON auth.consents").execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// A banned account (the project's ban, then the person's) whose halves are both confirmed: `user_banned`, no
/// session, no change.
#[tokio::test]
async fn a_banned_account_does_not_change_its_address() {
    let site = site().await;
    const NEW: &str = "ana.banned@example.test";
    for ban in [
        format!("UPDATE auth.consents SET banned_until = 'infinity' WHERE project_id = '{}'", site.a_id),
        format!(
            "UPDATE auth.users SET status = 'banned', banned_until = now() + interval '1 day' WHERE email = '{EMAIL}'"
        ),
    ] {
        site.age_mails().await;
        ask_change(&site, NEW, json!({})).await;
        let (to_new, _) = site.mail(NEW);
        let (to_current, _) = site.mail(EMAIL);
        assert_eq!(confirm_change(&site, NEW, &to_new).await.body["code"], "200");
        let mut admin = site.stack.admin().await;
        sqlx::query(sqlx::AssertSqlSafe(ban.clone())).execute(&mut admin).await.unwrap();
        let r = confirm_change(&site, EMAIL, &to_current).await;
        assert_eq!(r.body["code"], "user_banned", "{ban}: {}", r.text);
        assert!(r.body["access_token"].is_null(), "{}", r.text);
        assert_eq!(site.stack.scalar(&consents_with(NEW)).await, 0, "{ban}");
        sqlx::query("UPDATE auth.consents SET banned_until = NULL").execute(&mut admin).await.unwrap();
        sqlx::query("UPDATE auth.users SET status = 'active', banned_until = NULL").execute(&mut admin).await.unwrap();
        admin.close().await.ok();
    }
    site.stack.teardown().await;
}

/// Both halves confirmed at the same moment: one change, one session.
#[tokio::test]
async fn two_confirmations_at_once_make_one_change() {
    let site = site().await;
    const NEW: &str = "ana.race@example.test";
    ask_change(&site, NEW, json!({})).await;
    let (to_new, _) = site.mail(NEW);
    let (to_current, _) = site.mail(EMAIL);
    let (one, two) = tokio::join!(confirm_change(&site, NEW, &to_new), confirm_change(&site, EMAIL, &to_current));
    let sessions = [&one, &two].iter().filter(|r| r.body["access_token"].is_string()).count();
    let waits = [&one, &two].iter().filter(|r| r.body["code"] == "200").count();
    assert_eq!((sessions, waits), (1, 1), "{} / {}", one.text, two.text);
    assert_eq!(site.stack.scalar(&consents_with(NEW)).await, 1);
    site.stack.teardown().await;
}

/// `@supabase/ssr` asks an address change with PKCE: both mails carry the challenge, and the half that completes
/// the change answers with `?code=` for the browser that asked.
#[tokio::test]
async fn an_address_change_with_pkce_ends_in_a_code() {
    let site = site().await;
    const NEW: &str = "ana.pkce@example.test";
    let verifier = "a-verifier-of-the-browser-that-asked-for-the-change-0123456789";
    let pkce = json!({ "code_challenge": s256(verifier), "code_challenge_method": "s256" });
    ask_change(&site, NEW, pkce).await;
    let (to_new, _) = site.mail(NEW);
    assert_eq!(confirm_change(&site, NEW, &to_new).await.body["code"], "200");
    let r = site.exchange_link(EMAIL, verifier).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(site.get_user(&site.a, "", &access).await.body["email"], NEW);
    site.stack.teardown().await;
}

/// `resend` with `type: email_change` mails every half that still waits again; the same answer when none waits.
#[tokio::test]
async fn resend_mails_the_waiting_halves_of_an_address_change() {
    let site = site().await;
    const NEW: &str = "ana.again@example.test";
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let resend = |email: &str| json!({ "type": "email_change", "email": email });
    let r = site.call(&host, Method::POST, "/auth/v1/resend", &key, Some(resend("nobody@example.test"))).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    ask_change(&site, NEW, json!({})).await;
    let (first, _) = site.mail(NEW);
    assert_eq!(confirm_change(&site, NEW, &first).await.body["code"], "200");
    site.age_mails().await;
    let r = site.call(&host, Method::POST, "/auth/v1/resend", &key, Some(resend(EMAIL))).await;
    assert_eq!((r.status, r.body.clone()), (StatusCode::OK, json!({})), "{}", r.text);
    let (again, _) = site.mail(EMAIL);
    let r = confirm_change(&site, EMAIL, &again).await;
    assert!(r.body["access_token"].is_string(), "{}", r.text);
    assert_eq!(site.stack.scalar(&consents_with(NEW)).await, 1);
    site.stack.teardown().await;
}

/// An address change to an address that a person already has: both halves confirmed, nothing changes and nothing
/// merges, the same answer as while a half waits, and the address hears why.
#[tokio::test]
async fn a_taken_address_is_told_and_nothing_changes() {
    let site = site().await;
    const TAKEN: &str = "taken@example.test";
    site.stack.user(TAKEN).await;
    ask_change(&site, TAKEN, json!({})).await;
    let (to_new, _) = site.mail(TAKEN);
    let (to_current, _) = site.mail(EMAIL);
    assert_eq!(confirm_change(&site, TAKEN, &to_new).await.body["code"], "200");
    let r = confirm_change(&site, EMAIL, &to_current).await;
    assert_eq!((r.status, r.body["code"].clone()), (StatusCode::OK, json!("200")), "{}", r.text);
    let at_a = format!("SELECT count(*) FROM auth.consents WHERE email = '{EMAIL}' AND project_id = '{}'", site.a_id);
    assert_eq!(site.stack.scalar(&at_a).await, 1, "the account keeps its address");
    let mails = site.stack.app.state.mailer.captured();
    let told = mails.iter().rev().find(|m| m.to == TAKEN).expect("a mail");
    assert!(told.subject.starts_with("This email address already has an account"), "{}", told.subject);
    site.stack.teardown().await;
}

/// `Sb-Forwarded-For` with the project's secret key names the person's address for the limits per address; with the
/// publishable key it is ignored, so it cannot get around the 20 password failures of an address. A browser's
/// secret key is refused, and anything but one address is `400`.
#[tokio::test]
async fn only_the_secret_key_names_the_persons_address() {
    let site = site().await;
    let host = api_host(&site.a);
    let path = "/auth/v1/token?grant_type=password";
    let wrong = |i: usize| json!({ "email": format!("nobody{i}@example.test"), "password": "not the password" });
    let from = "198.51.100.20:40000";
    let key = [("apikey", site.a.as_str())];
    for i in 0..20 {
        let r = site.call_from(from, &host, Method::POST, path, &key, Some(wrong(i).to_string())).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "failure {i}");
    }
    let named = [("apikey", site.a.as_str()), ("sb-forwarded-for", "192.0.2.44")];
    let r = site.call_from(from, &host, Method::POST, path, &named, Some(wrong(20).to_string())).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "the publishable key names no address: {}", r.text);
    // The app's server, with its secret key, speaks for another person.
    let server = [("apikey", site.a_secret.as_str()), ("sb-forwarded-for", "192.0.2.44")];
    let right = json!({ "email": EMAIL, "password": PASSWORD }).to_string();
    let r = site.call_from(from, &host, Method::POST, path, &server, Some(right.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let session_ip = "SELECT count(*) FROM auth_private.sessions WHERE ip LIKE '192.0.2.44%'";
    assert_eq!(site.stack.scalar(session_ip).await, 1, "the session has the person's address");
    for bad in ["192.0.2.44, 192.0.2.45", "not an address", ""] {
        let headers = [("apikey", site.a_secret.as_str()), ("sb-forwarded-for", bad)];
        let r = site.call_from(from, &host, Method::POST, path, &headers, Some(right.clone())).await;
        assert_eq!((r.status, r.body["code"].clone()), (StatusCode::BAD_REQUEST, json!("validation_failed")), "{bad}");
    }
    let browser = [("apikey", site.a_secret.as_str()), ("origin", "https://app.example.test")];
    let r = site.call_from("198.51.100.21:40000", &host, Method::POST, path, &browser, Some(right)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "a secret key from a browser: {}", r.text);
    site.stack.teardown().await;
}

/// A refresh token that fails is not a guess: an app's server sends those of all its users from one address. An
/// unknown PKCE code is one: 30 a minute, then `429`.
#[tokio::test]
async fn only_guesses_block_an_address_at_token() {
    let site = site().await;
    let host = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let from = "198.51.100.30:40000";
    for i in 0..40 {
        let body = json!({ "refresh_token": format!("not-a-token-{i}") }).to_string();
        let path = "/auth/v1/token?grant_type=refresh_token";
        let r = site.call_from(from, &host, Method::POST, path, &key, Some(body)).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "refresh {i}: {}", r.text);
    }
    let verifier = "v".repeat(43);
    let mut blocked = false;
    for i in 0..32 {
        let body = json!({ "auth_code": format!("{i:0>43}"), "code_verifier": verifier }).to_string();
        let r = site.call_from(from, &host, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(body)).await;
        blocked |= r.status == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(blocked, "unknown codes are guesses");
    site.stack.teardown().await;
}

/// A request whose body never comes.
fn slow(host: &str, method: Method, path: &str, peer: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut req =
        Request::builder().method(method).uri(path).header("host", host).header("content-type", "application/json");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let body = Body::from_stream(futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>());
    let mut req = req.body(body).unwrap();
    req.extensions_mut().insert(PeerAddr(peer.parse::<SocketAddr>().unwrap()));
    req
}

/// Slow bodies of one address hold no place of the project in flight: they are counted apart, one address at most a
/// quarter of them, and the project's sign-in goes on for everybody else.
#[tokio::test]
async fn slow_bodies_of_one_address_do_not_hold_a_project() {
    let site = site().await;
    let host = api_host(&site.a);
    let state = site.stack.app.state.clone();
    let router = oxarium_backend::enduser::runtime::router(state.clone());
    let path = "/auth/v1/token?grant_type=password";
    let quarter = oxarium_backend::http::bodies::ARRIVING_MAX / 4;
    let mut held = Vec::new();
    for _ in 0..quarter {
        let req = slow(&host, Method::POST, path, "198.51.100.40:40000", &[("apikey", site.a.as_str())]);
        held.push(tokio::spawn(router.clone().oneshot(req)));
    }
    for _ in 0..100 {
        if state.enduser.bodies.arriving().0 >= quarter {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(state.enduser.bodies.arriving().0, quarter);
    assert_eq!(state.enduser.limits.in_flight(), 0, "a body still arriving holds no place in flight");
    let req = slow(&host, Method::POST, path, "198.51.100.40:40001", &[("apikey", site.a.as_str())]);
    let over = router.clone().oneshot(req).await.unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE, "the address's quarter is full");
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "everybody else signs in: {}", r.text);
    for task in held {
        task.abort();
    }
    site.stack.teardown().await;
}

/// A proof upload and a provider notification look before they read: a payment that waits for no proof, or a
/// connection nobody has, is answered without its body, and made-up connection ids count against the address only.
#[tokio::test]
async fn proofs_and_notifications_look_before_they_read() {
    let site = site().await;
    let host = HOST;
    let router = oxarium_backend::enduser::runtime::router(site.stack.app.state.clone());
    let wait = std::time::Duration::from_secs(5);
    let req = slow(host, Method::POST, "/pay/not-a-token/proof", "198.51.100.41:40000", &[]);
    let r = tokio::time::timeout(wait, router.clone().oneshot(req)).await;
    assert!(r.is_ok(), "a proof nobody waits for is answered without its body");
    let mut statuses = Vec::new();
    for _ in 0..32 {
        let path = format!("/webhooks/{}", Uuid::now_v7());
        let req = slow(host, Method::POST, &path, "198.51.100.42:40000", &[]);
        let r = tokio::time::timeout(wait, router.clone().oneshot(req)).await;
        statuses.push(r.expect("answered without its body").unwrap().status());
    }
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS), "made-up ids are guesses of the address");
    let path = format!("/webhooks/{}", Uuid::now_v7());
    let req = slow(host, Method::POST, &path, "198.51.100.43:40000", &[]);
    let r = tokio::time::timeout(wait, router.clone().oneshot(req)).await.expect("answered").unwrap();
    assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS, "another address is not blocked");
    site.stack.teardown().await;
}

/// At a blocked address the app's own server still signs its people in after the key cache forgot its key; a made-up
/// key is refused without a lookup.
#[tokio::test]
async fn a_blocked_address_still_knows_the_apps_server() {
    let site = site().await;
    let host = api_host(&site.a);
    let state = site.stack.app.state.clone();
    let from = "198.51.100.44:40000";
    let path = "/auth/v1/token?grant_type=password";
    let right = json!({ "email": EMAIL, "password": PASSWORD }).to_string();
    let server = [("apikey", site.a_secret.as_str())];
    let r = site.call_from(from, &host, Method::POST, path, &server, Some(right.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let key = [("apikey", site.a.as_str())];
    let verifier = "v".repeat(43);
    for i in 0..31 {
        let body = json!({ "auth_code": format!("{i:0>43}"), "code_verifier": verifier }).to_string();
        site.call_from(from, &host, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(body)).await;
    }
    let r = site.call_from(from, &host, Method::POST, path, &key, Some(right.clone())).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "the address is blocked: {}", r.text);
    state.billing.secret_keys.remove_where(|_| true);
    let r = site.call_from(from, &host, Method::POST, path, &server, Some(right.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "the app's server after the cache forgot its key: {}", r.text);
    let cached = state.billing.secret_keys.len();
    let made_up = format!("{}{}", &site.a_secret[..site.a_secret.len() - 4], "zzzz");
    let r = site.call_from(from, &host, Method::POST, path, &[("apikey", made_up.as_str())], Some(right)).await;
    assert_ne!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(state.billing.secret_keys.len(), cached, "a made-up key was not looked up");
    site.stack.teardown().await;
}

/// Measures (not a check): planning against execution of `getUser`'s statement, as Postgres reports them.
#[tokio::test]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn get_user_planning_and_execution() {
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    let claims = claims_of(r.body["access_token"].as_str().unwrap());
    let (sub, session) =
        (claims["sub"].as_str().unwrap().to_owned(), claims["session_id"].as_str().unwrap().to_owned());
    let state = site.stack.app.state.clone();
    let mut conn = oxarium_backend::enduser::connect(&state, site.stack.owner.workspace_id).await.unwrap();
    let sql = format!("EXPLAIN (ANALYZE, SUMMARY) {}", oxarium_backend::enduser::store::gotrue_user_sql());
    let params = vec![Some(sub), Some(session), Some(site.a_id.to_string()), Some("false".to_owned())];
    println!("statement: {} bytes", sql.len());
    for round in 0..5 {
        let statement = oxarium_backend::db::pgwire::Statement { sql: &sql, params: params.clone() };
        let results = conn.run(&[statement]).await.unwrap();
        let lines: Vec<String> = results[0].rows.iter().filter_map(|row| row[0].clone()).collect();
        let times: Vec<&String> = lines.iter().filter(|l| l.contains("Time")).collect();
        println!("round {round}: {times:?}");
    }
    site.stack.teardown().await;
}

// ------------------------------------------------------------ a request that ends early

/// `work`, dropped once it was polled `polls` times: as the server drops a request whose client
/// goes away.
async fn cut_off<F: Future>(work: F, mut polls: usize) -> Option<F::Output> {
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        if polls == 0 {
            return std::task::Poll::Ready(None);
        }
        polls -= 1;
        work.as_mut().poll(cx).map(Some)
    })
    .await
}

/// A request that is cut off anywhere on its way leaves nothing of its answer to the next one: each
/// gets the user of its own token, on the connections the cut ones used.
#[tokio::test]
async fn a_request_cut_off_leaves_its_answer_to_nobody() {
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ana = r.body["access_token"].as_str().unwrap().to_owned();
    let other = "budi@example.test";
    let budi = site.stack.account(site.a_id, other).await;
    let mut admin = site.stack.admin().await;
    sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) SELECT $1, hash FROM auth_private.passwords")
        .bind(budi)
        .execute(&mut admin)
        .await
        .unwrap();
    let path = "/auth/v1/token?grant_type=password";
    let body = json!({ "email": other, "password": PASSWORD });
    let r = site.call(&api_host(&site.a), Method::POST, path, &[("apikey", site.a.as_str())], Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let mut refresh = r.body["refresh_token"].as_str().unwrap().to_owned();

    let mut cut = 0;
    loop {
        cut += 1;
        assert!(cut < 500, "the request never ended");
        let whole = cut_off(site.get_user(&site.a, "", &ana), cut).await.is_some();
        let r = site.get_user(&site.a, "", &access).await;
        assert_eq!((r.status, r.body["email"].as_str()), (StatusCode::OK, Some(other)), "cut at {cut}: {}", r.text);
        cut_off(site.get_user(&site.a, "", &ana), cut).await;
        let r = site.refresh(&site.a, "", &refresh).await;
        assert_eq!(r.status, StatusCode::OK, "cut at {cut}: {}", r.text);
        assert_eq!(r.body["user"]["email"], other, "cut at {cut}");
        refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
        if whole {
            break;
        }
    }
    // The first cut comes where a request waits first: for the answer of its database.
    assert!(cut > 1, "no request was cut");
    site.stack.teardown().await;
}

/// A refresh cut off at every poll runs to its end or not at all: the session goes on with the
/// old token, which answers the new one when the refresh happened (its grace period).
#[tokio::test]
async fn a_refresh_cut_off_anywhere_leaves_the_session_going() {
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let mut refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
    let limits = &site.stack.app.state.enduser.limits;
    let mut cut = 0;
    loop {
        cut += 1;
        assert!(cut < 2_000, "the request never ended");
        let whole = cut_off(site.refresh(&site.a, "", &refresh), cut).await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while limits.in_flight() > 0 {
            assert!(std::time::Instant::now() < deadline, "the cut refresh never ended");
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        let r = site.refresh(&site.a, "", &refresh).await;
        assert_eq!(r.status, StatusCode::OK, "after cut {cut}: {}", r.text);
        if let Some(whole) = whole {
            assert_eq!(r.body["refresh_token"], whole.body["refresh_token"], "the grace period's answer");
            break;
        }
        refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
    }
    assert!(cut > 1, "no request was cut");
    site.stack.teardown().await;
}

/// Cut requests make no request after them open a connection: the rest of each answer is read away
/// and the connection goes back to its pool, so 200 of them open at most as many as a pool holds.
#[tokio::test]
async fn cut_requests_open_no_connections_of_their_own() {
    use std::sync::atomic::Ordering;
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ana = r.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(site.get_user(&site.a, "", &ana).await.status, StatusCode::OK);
    let state = &site.stack.app.state;
    let (opened, settled) = (site.stack.router.connections.load(Ordering::SeqCst), state.wsdb.settled());
    for i in 0..200 {
        cut_off(site.get_user(&site.a, "", &ana), 1 + i % 25).await;
        let r = site.get_user(&site.a, "", &ana).await;
        assert_eq!((r.status, r.body["email"].as_str()), (StatusCode::OK, Some(EMAIL)), "after cut {i}: {}", r.text);
    }
    let opened = site.stack.router.connections.load(Ordering::SeqCst) - opened;
    let pool = state.config.billing.workspace_db_pool;
    assert!(opened <= pool, "200 cut requests opened {opened} connections; a pool holds {pool}");
    assert!(state.wsdb.settled() > settled, "some answers were read away");
    site.stack.teardown().await;
}

// ------------------------------------------------------------ named statements on a Workspace DB

/// A platform connection to the site's Workspace DB, with the account and session of a sign-in at A.
async fn platform(site: &Site) -> (oxarium_backend::wsdb::Conn, Uuid, Uuid) {
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let claims = claims_of(r.body["access_token"].as_str().unwrap());
    let sub = Uuid::parse_str(claims["sub"].as_str().unwrap()).unwrap();
    let session = Uuid::parse_str(claims["session_id"].as_str().unwrap()).unwrap();
    let conn = oxarium_backend::enduser::connect(&site.stack.app.state, site.stack.owner.workspace_id).await.unwrap();
    (conn, sub, session)
}

/// The names the server holds for this connection.
async fn held(conn: &mut oxarium_backend::wsdb::Conn) -> i64 {
    let n: Value = conn.query_one("SELECT to_jsonb(count(*)) FROM pg_prepared_statements", vec![]).await.unwrap();
    n.as_i64().unwrap()
}

/// Ten `getUser` on one connection: the statement is parsed twice (unnamed, then named), and bound
/// only from then on.
#[tokio::test]
async fn get_user_is_parsed_twice_on_a_connection() {
    let site = site().await;
    let (mut conn, sub, session) = platform(&site).await;
    let (before, _) = conn.statements();
    for _ in 0..10 {
        let user = oxarium_backend::enduser::store::gotrue_user(&mut conn, sub, session, site.a_id, false).await;
        assert!(user.unwrap().is_some_and(|u| !u.banned));
    }
    let (after, named) = conn.statements();
    assert_eq!(after - before, 2, "the first use unnamed, the second makes the name");
    assert_eq!(held(&mut conn).await, named as i64, "the server holds the names this side knows");
    site.stack.teardown().await;
}

/// One connection serves a production key and a preview key in turns, with the same named statement
/// (and, after five runs, its generic plan): each sees only its own accounts. The preview rule is a
/// setting read while the statement runs.
#[tokio::test]
async fn a_named_statement_keeps_production_and_preview_apart() {
    use oxarium_backend::enduser::users::IN_VIEW;
    use oxarium_backend::wsdb::preview_accounts_only;
    let site = site().await;
    // Ana signed in at production only: the preview's key does not see her account.
    let (mut conn, _, _) = platform(&site).await;
    let sql = format!(
        "SELECT coalesce(jsonb_agg(c.user_id), '[]') FROM auth.consents c WHERE c.project_id = $1 AND {IN_VIEW}"
    );
    for round in 0..10 {
        let production: Value = conn.query_one(&sql, oxarium_backend::params![site.a_id]).await.unwrap();
        assert_eq!(production.as_array().map(Vec::len), Some(1), "production, round {round}: {production}");
        let preview: Value =
            preview_accounts_only(conn.query_one(&sql, oxarium_backend::params![site.a_id])).await.unwrap();
        assert_eq!(preview, json!([]), "the preview, round {round}");
    }
    let plans: Value = conn
        .query_one(
            "SELECT to_jsonb(generic_plans + custom_plans) FROM pg_prepared_statements WHERE statement = $1",
            oxarium_backend::params![sql],
        )
        .await
        .unwrap();
    assert_eq!(plans, json!(19), "named at the second of 20 runs");
    site.stack.teardown().await;
}

/// A system migration changes a table and replaces a view under named statements: the next call
/// answers right (a result of another shape is planned again).
#[tokio::test]
async fn a_named_statement_follows_a_migration() {
    let site = site().await;
    let (mut conn, sub, session) = platform(&site).await;
    let mut admin = site.stack.admin().await;
    sqlx::raw_sql(
        "CREATE SCHEMA probe; GRANT USAGE ON SCHEMA probe TO PUBLIC; \
         CREATE VIEW probe.shape AS SELECT 1 AS n; GRANT SELECT ON probe.shape TO PUBLIC",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    let shape = oxarium_backend::wsdb::statement("SELECT * FROM probe.shape", vec![]);
    for _ in 0..3 {
        let user = oxarium_backend::enduser::store::gotrue_user(&mut conn, sub, session, site.a_id, false).await;
        assert!(user.unwrap().is_some());
        assert_eq!(conn.run(std::slice::from_ref(&shape)).await.unwrap()[0].rows, vec![vec![Some("1".to_owned())]]);
    }
    let (parses, named) = conn.statements();
    assert_eq!(named, 2);
    sqlx::raw_sql(
        "ALTER TABLE auth.users ADD COLUMN probe integer; \
         CREATE OR REPLACE VIEW probe.shape AS SELECT 2 AS n, 3 AS m",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    let user = oxarium_backend::enduser::store::gotrue_user(&mut conn, sub, session, site.a_id, false).await;
    assert_eq!(user.unwrap().unwrap().user().value().unwrap()["email"], json!(EMAIL));
    let rows = conn.run(std::slice::from_ref(&shape)).await.unwrap().remove(0).rows;
    assert_eq!(rows, vec![vec![Some("2".to_owned()), Some("3".to_owned())]], "the view's new shape");
    assert!(conn.statements().0 > parses, "the changed shape was parsed again");
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// At most `NAMED_MAX` names a connection: the least recently used one is closed in the same pipeline.
#[tokio::test]
async fn a_connection_holds_a_bounded_number_of_names() {
    let site = site().await;
    let (mut conn, _, _) = platform(&site).await;
    let texts: Vec<String> = (0..40).map(|i| format!("SELECT to_jsonb($1::int + {i})")).collect();
    for _ in 0..3 {
        for (i, text) in texts.iter().enumerate() {
            let n: Value = conn.query_one(text, oxarium_backend::params![1]).await.unwrap();
            assert_eq!(n, json!(i + 1), "{text}");
        }
    }
    assert_eq!(conn.statements().1, oxarium_backend::db::pgwire::NAMED_MAX);
    assert_eq!(held(&mut conn).await, oxarium_backend::db::pgwire::NAMED_MAX as i64, "the server holds no more");
    site.stack.teardown().await;
}

/// An error in the middle of a pipeline: a name whose Parse was skipped is forgotten, and the next
/// call is normal. A name the server lost (`DEALLOCATE ALL`) is made again without an error.
#[tokio::test]
async fn names_survive_an_error_and_a_lost_name() {
    use oxarium_backend::wsdb::statement;
    let site = site().await;
    let (mut conn, _, _) = platform(&site).await;
    let double = "SELECT to_jsonb($1::int * 2)";
    let n: Value = conn.query_one(double, oxarium_backend::params![1]).await.unwrap();
    assert_eq!(n, json!(2));
    // Its second use would make the name, but the statement before it fails.
    let failed =
        conn.run(&[statement("SELECT to_jsonb(1 / 0)", vec![]), statement(double, oxarium_backend::params![2])]).await;
    assert!(failed.is_err());
    // `held` runs first: its own statement may become a name.
    let server = held(&mut conn).await;
    assert_eq!(conn.statements().1 as i64, server, "no name this side the server lacks");
    for i in 0..3 {
        let n: Value = conn.query_one(double, oxarium_backend::params![i]).await.unwrap();
        assert_eq!(n, json!(i * 2));
    }
    // A name made before an error later in the same pipeline does exist.
    let first = "SELECT to_jsonb($1::int + 100)";
    conn.query_one::<Value>(first, oxarium_backend::params![1]).await.unwrap();
    let failed =
        conn.run(&[statement(first, oxarium_backend::params![1]), statement("SELECT to_jsonb(1 / 0)", vec![])]).await;
    assert!(failed.is_err());
    let server = held(&mut conn).await;
    assert_eq!(conn.statements().1 as i64, server, "the name made before the error is known");
    // The server forgets every name: the next call makes it again.
    conn.execute("DEALLOCATE ALL", vec![]).await.unwrap();
    let n: Value = conn.query_one(double, oxarium_backend::params![21]).await.unwrap();
    assert_eq!(n, json!(42));
    let n: Value = conn.query_one(first, oxarium_backend::params![1]).await.unwrap();
    assert_eq!(n, json!(101));
    site.stack.teardown().await;
}

/// Measures (not a check): after a mixed run on the API host, which named statements turned to a
/// generic plan, and what the cached plans take in the connection's server process.
#[tokio::test]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn named_statements_plans_and_memory() {
    let site = site().await;
    for _ in 0..8 {
        let r = site.sign_in(&site.a, "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let access = r.body["access_token"].as_str().unwrap().to_owned();
        assert_eq!(site.get_user(&site.a, "", &access).await.status, StatusCode::OK);
        let refreshed = site.refresh(&site.a, "", r.body["refresh_token"].as_str().unwrap()).await;
        assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text);
    }
    // The connection the run returned last.
    let mut conn =
        oxarium_backend::enduser::connect(&site.stack.app.state, site.stack.owner.workspace_id).await.unwrap();
    let me: Value = conn.query_one("SELECT to_jsonb(current_user)", vec![]).await.unwrap();
    let mut admin = site.stack.admin().await;
    let grant = format!("GRANT pg_read_all_stats TO \"{}\"", me.as_str().unwrap());
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant)).execute(&mut admin).await.unwrap();
    let plans: Value = conn
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object('generic', generic_plans, 'custom', custom_plans, \
                    'bytes', length(statement), 'sql', left(regexp_replace(statement, '\\s+', ' ', 'g'), 100)) \
                    ORDER BY generic_plans + custom_plans DESC), '[]') FROM pg_prepared_statements",
            vec![],
        )
        .await
        .unwrap();
    for plan in plans.as_array().unwrap() {
        println!("generic {:>3} custom {:>3} {:>6} B  {}", plan["generic"], plan["custom"], plan["bytes"], plan["sql"]);
    }
    let memory: Value = conn
        .query_one(
            "SELECT jsonb_build_object('cached_plans', sum(total_bytes) FILTER (WHERE name LIKE 'CachedPlan%'), \
                    'sources', count(*) FILTER (WHERE name = 'CachedPlanSource'), 'all', sum(total_bytes)) \
               FROM pg_backend_memory_contexts",
            vec![],
        )
        .await
        .unwrap();
    println!("memory of the connection's server process: {memory}");
    let each: Value = conn
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object('bytes', bytes, 'sql', sql) ORDER BY bytes DESC), '[]') \
               FROM (SELECT left(regexp_replace(coalesce(ident, name), '\\s+', ' ', 'g'), 70) AS sql, \
                            sum(total_bytes) AS bytes \
                       FROM pg_backend_memory_contexts WHERE name LIKE 'CachedPlan%' GROUP BY 1) per",
            vec![],
        )
        .await
        .unwrap();
    for plan in each.as_array().unwrap() {
        println!("{:>8} B  {}", plan["bytes"], plan["sql"]);
    }
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// CPU time of this process (user and system), from `/proc/self/stat`, in clock ticks of 10 ms.
fn process_cpu() -> std::time::Duration {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let fields: Vec<&str> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    std::time::Duration::from_millis(ticks * 10)
}

/// Measures (not a check): the control plane's CPU per `getUser` in this process, and what the
/// token's signature check and a SHA-256 of the token take of it. The router is built once; the
/// test's client (`get_user_once`) and the fake DB router (`common::router`) run in this process
/// too, on the same thread: a profile tells them apart by their frames. Postgres is another
/// process. `GET_USER_CALLS` sets the number of calls (2 000). For numbers that count, a release
/// build: `cargo test --release --test api_host get_user_cpu -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn get_user_cpu() {
    use oxarium_backend::enduser::keys::{KeySet, Signer, generate};
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let router = oxarium_backend::enduser::runtime::router(site.stack.app.state.clone());
    let (host, bearer) = (api_host(&site.a), format!("Bearer {access}"));
    for _ in 0..50 {
        get_user_once(&router, &host, &site.a, &bearer).await;
    }
    let calls: u32 = std::env::var("GET_USER_CALLS").ok().and_then(|n| n.parse().ok()).unwrap_or(2_000);
    let (cpu, wall) = (process_cpu(), std::time::Instant::now());
    for _ in 0..calls {
        get_user_once(&router, &host, &site.a, &bearer).await;
    }
    let (cpu, wall) = (process_cpu() - cpu, wall.elapsed());
    // A token of the same size, signed by a key of the same kind.
    let key = generate().unwrap();
    let signer = Signer::from_pkcs8(key.kid.clone(), &key.pkcs8).unwrap();
    let set = KeySet { signer, public: vec![(key.kid, key.public_key)] };
    let token = set.signer.sign(&claims_of(&access)).unwrap();
    let started = std::time::Instant::now();
    for _ in 0..calls {
        assert!(set.verify(&token).is_some());
    }
    let verify = started.elapsed();
    let started = std::time::Instant::now();
    for _ in 0..calls {
        std::hint::black_box(oxarium_backend::crypto::sha256(token.as_bytes()));
    }
    let hash = started.elapsed();
    println!(
        "getUser: {} µs CPU, {} µs wall per call ({calls} calls); signature check {} µs, SHA-256 of the token {} µs \
         ({} bytes)",
        cpu.as_micros() / u128::from(calls),
        wall.as_micros() / u128::from(calls),
        verify.as_micros() / u128::from(calls),
        hash.as_micros() / u128::from(calls),
        token.len(),
    );
    site.stack.teardown().await;
}

/// Measures (not a check): the control plane's CPU and wall time per refresh (a chain, each with
/// the token the one before answered) and per password sign-in, through a router built once.
/// `REFRESH_CALLS` sets the number of refreshes (500).
#[tokio::test]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn sign_in_and_refresh_cpu() {
    let site = site().await;
    let router = oxarium_backend::enduser::runtime::router(site.stack.app.state.clone());
    let host = api_host(&site.a);
    let sign_in = json!({ "email": EMAIL, "password": PASSWORD });
    let path = "/auth/v1/token?grant_type=password";
    let next = |answer: Value| answer["refresh_token"].as_str().unwrap().to_owned();
    let mut refresh = next(post_once(&router, &host, &site.a, path, &sign_in).await);
    let path = "/auth/v1/token?grant_type=refresh_token";
    for _ in 0..20 {
        refresh = next(post_once(&router, &host, &site.a, path, &json!({ "refresh_token": refresh })).await);
    }
    let calls: u32 = std::env::var("REFRESH_CALLS").ok().and_then(|n| n.parse().ok()).unwrap_or(500);
    let (cpu, wall) = (process_cpu(), std::time::Instant::now());
    for _ in 0..calls {
        refresh = next(post_once(&router, &host, &site.a, path, &json!({ "refresh_token": refresh })).await);
    }
    let (refresh_cpu, refresh_wall) = (process_cpu() - cpu, wall.elapsed());
    let sign_ins = 20u32;
    let path = "/auth/v1/token?grant_type=password";
    let (cpu, wall) = (process_cpu(), std::time::Instant::now());
    for _ in 0..sign_ins {
        post_once(&router, &host, &site.a, path, &sign_in).await;
    }
    let (sign_in_cpu, sign_in_wall) = (process_cpu() - cpu, wall.elapsed());
    println!(
        "refresh: {} µs CPU, {} µs wall per call ({calls} calls); password sign-in: {} µs CPU, {} µs wall \
         ({sign_ins} calls)",
        refresh_cpu.as_micros() / u128::from(calls),
        refresh_wall.as_micros() / u128::from(calls),
        sign_in_cpu.as_micros() / u128::from(sign_ins),
        sign_in_wall.as_micros() / u128::from(sign_ins),
    );
    site.stack.teardown().await;
}

/// One `POST` with a JSON body through a router built once; its answer (`200` only).
async fn post_once(router: &axum::Router, host: &str, key: &str, path: &str, body: &Value) -> Value {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("host", host)
        .header("apikey", key)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(PeerAddr("203.0.113.7:40000".parse::<SocketAddr>().unwrap()));
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&bytes));
    serde_json::from_slice(&bytes).unwrap()
}

/// One `GET /auth/v1/user` through a router built once (the client side of [`get_user_cpu`]).
async fn get_user_once(router: &axum::Router, host: &str, key: &str, bearer: &str) {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri("/auth/v1/user")
        .header("host", host)
        .header("apikey", key)
        .header("authorization", bearer)
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(PeerAddr("203.0.113.7:40000".parse::<SocketAddr>().unwrap()));
    let response = router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    std::hint::black_box(axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap());
}

/// Measures (not a check): `/v1/me` and introspection (`/v1/sessions/verify`) turn to a generic
/// plan on one connection.
#[tokio::test]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn me_and_introspection_plans() {
    use oxarium_backend::enduser::users;
    let site = site().await;
    let (mut conn, sub, session) = platform(&site).await;
    for _ in 0..8 {
        assert!(users::me(&mut conn, sub, session, site.a_id).await.unwrap().is_some());
        assert!(users::session_user(&mut conn, session, site.a_id).await.unwrap().is_some());
    }
    let plans: Value = conn
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object('generic', generic_plans, 'custom', custom_plans, \
                    'sql', left(regexp_replace(statement, '\\s+', ' ', 'g'), 100))), '[]') FROM pg_prepared_statements",
            vec![],
        )
        .await
        .unwrap();
    for plan in plans.as_array().unwrap() {
        println!("generic {:>3} custom {:>3}  {}", plan["generic"], plan["custom"], plan["sql"]);
    }
    site.stack.teardown().await;
}

/// A5 "Who may call": every admin route, walked from the router's own list, takes this project's
/// production secret key and nothing else; a browser's call is refused before anything is read.
#[tokio::test]
async fn admin_calls_take_only_the_projects_production_secret_key() {
    use oxarium_backend::enduser::gotrue::admin::ROUTES;
    let site = site().await;
    let host = api_host(&site.a);
    let access = site.sign_in(&site.a, "").await.body["access_token"].as_str().unwrap().to_owned();
    let user = format!("Bearer {access}");
    let (preview, other, good) = (
        format!("Bearer {}", site.preview_secret),
        format!("Bearer {}", site.b_secret),
        format!("Bearer {}", site.a_secret),
    );
    let refused = vec![
        (vec![], StatusCode::UNAUTHORIZED, "no_authorization"),
        (vec![("apikey", site.a.as_str())], StatusCode::FORBIDDEN, "not_admin"),
        (vec![("authorization", user.as_str())], StatusCode::FORBIDDEN, "not_admin"),
        // `Authorization` goes first: a user's token next to the secret key is that user.
        (
            vec![("authorization", user.as_str()), ("apikey", site.a_secret.as_str())],
            StatusCode::FORBIDDEN,
            "not_admin",
        ),
        (vec![("authorization", preview.as_str())], StatusCode::FORBIDDEN, "not_admin"),
        (vec![("authorization", other.as_str())], StatusCode::UNAUTHORIZED, "invalid_api_key"),
        (vec![("authorization", "Bearer oxs_not-a-key")], StatusCode::UNAUTHORIZED, "invalid_api_key"),
        (
            vec![("authorization", good.as_str()), ("origin", "https://app.example.test")],
            StatusCode::UNAUTHORIZED,
            "no_authorization",
        ),
        (
            vec![("apikey", site.a_secret.as_str()), ("sec-fetch-site", "cross-site")],
            StatusCode::UNAUTHORIZED,
            "no_authorization",
        ),
    ];
    // From a browser without this project's key (none, a made-up one, B's), nobody is told: nobody
    // raises the alarm without the key.
    let ws = site.stack.owner.workspace_id;
    let told = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND action = 'auth.key_in_browser'",
        )
        .bind(ws)
        .fetch_one(&site.stack.app.db)
        .await
        .unwrap()
    };
    let made_up = format!("Bearer oxs_{}", "a".repeat(43));
    for headers in [
        vec![("origin", "https://x.example")],
        vec![("origin", "https://x.example"), ("authorization", made_up.as_str())],
        vec![("origin", "https://x.example"), ("authorization", other.as_str())],
    ] {
        let r = site.call(&host, Method::GET, "/auth/v1/admin/users", &headers, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(told().await, 0, "no key of this project, nobody told");

    let nil = Uuid::nil().to_string();
    for (route, methods) in ROUTES {
        let path = route
            .replace("{id}", &nil)
            .replace("{factor_id}", &nil)
            .replace("{passkey_id}", &nil)
            .replace("{*rest}", "audit");
        for method in methods.iter() {
            let body =
                (*method == Method::POST || *method == Method::PUT).then(|| json!({ "email": "x@example.test" }));
            for (headers, status, code) in &refused {
                let r = site.call(&host, method.clone(), &path, headers, body.clone()).await;
                assert_eq!(
                    (r.status, r.body["code"].as_str()),
                    (*status, Some(*code)),
                    "{method} {path} {headers:?}: {}",
                    r.text
                );
                assert!(r.headers.get("access-control-allow-origin").is_none(), "{method} {path}: no CORS");
            }
        }
    }
    // With the real key, from a browser on every route: told once this day.
    for _ in 0..50 {
        if told().await > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(told().await, 1, "the real key from a browser: one notice a day");

    // A's production key at A's preview is no admin either.
    let r = site.call(&host, Method::GET, "/preview/pr-7/auth/v1/admin/users", &[("authorization", &good)], None).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin")), "{}", r.text);

    // The good key, in `Authorization` or in `apikey` alone.
    let r = site.call(&host, Method::GET, "/auth/v1/admin/users", &[("authorization", &good)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["aud"], "authenticated");
    assert_eq!(r.headers["x-total-count"], "1");
    assert!(r.body["users"][0]["identities"].is_null(), "as GoTrue's list: {}", r.text);
    let link = r.headers["link"].to_str().unwrap();
    assert!(
        link.starts_with(&format!("<https://{host}/auth/v1/admin/users?page=1&per_page=50>; rel=\"last\"")),
        "{link}"
    );
    let listed = &r.body["users"][0];
    assert_eq!(listed["email"], EMAIL);
    let id = listed["id"].as_str().unwrap().to_owned();
    let r = site.call(&host, Method::GET, "/auth/v1/admin/users", &[("apikey", &site.a_secret)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let get = |id: String| {
        let good = good.clone();
        let host = host.clone();
        let site = &site;
        async move {
            site.call(&host, Method::GET, &format!("/auth/v1/admin/users/{id}"), &[("authorization", &good)], None)
                .await
        }
    };
    let r = get(id.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!((r.body["id"].as_str(), r.body["email"].as_str()), (Some(id.as_str()), Some(EMAIL)));
    assert!(r.body.get("banned_until").is_none(), "{}", r.text);
    // An id nobody has here, and the nil one: the same answer.
    for unknown in [Uuid::now_v7().to_string(), nil.clone()] {
        let r = get(unknown.clone()).await;
        assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::NOT_FOUND, Some("user_not_found")), "{unknown}");
    }
    let r = get("not-a-uuid".to_owned()).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::NOT_FOUND, Some("validation_failed")), "{}", r.text);

    // More than the most is refused, never a shorter list; a filter that matches nobody is an empty page.
    let r =
        site.call(&host, Method::GET, "/auth/v1/admin/users?per_page=1001", &[("authorization", &good)], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r =
        site.call(&host, Method::GET, "/auth/v1/admin/users?filter=nobody%25", &[("authorization", &good)], None).await;
    assert_eq!((r.status, r.body["users"].clone()), (StatusCode::OK, json!([])), "{}", r.text);
    assert_eq!(r.headers["x-total-count"], "0");
    let r = site.call(&host, Method::GET, "/auth/v1/admin/users?filter=ANA", &[("authorization", &good)], None).await;
    assert_eq!(r.headers["x-total-count"], "1", "{}", r.text);

    // A page holds the project's place until it has been read: a client that reads nothing keeps it for 30 s at most.
    let mut req = Request::builder()
        .uri("/auth/v1/admin/users")
        .header("host", host.as_str())
        .header("authorization", good.as_str())
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(PeerAddr("203.0.113.7:40000".parse::<SocketAddr>().unwrap()));
    let started = std::time::Instant::now();
    let unread = oxarium_backend::enduser::runtime::router(site.stack.app.state.clone()).oneshot(req).await.unwrap();
    assert_eq!(unread.status(), StatusCode::OK);
    let r = site.call(&host, Method::GET, "/auth/v1/admin/users", &[("authorization", &good)], None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    assert!(started.elapsed() >= std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    tokio::time::sleep(std::time::Duration::from_secs(31).saturating_sub(started.elapsed())).await;
    let r = site.call(&host, Method::GET, "/auth/v1/admin/users", &[("authorization", &good)], None).await;
    assert_eq!(r.status, StatusCode::OK, "after 30 s the place is free again: {}", r.text);
    assert!(axum::body::to_bytes(unread.into_body(), 1 << 20).await.is_err(), "the unread page is gone");

    // Providers are the workspace's; what comes later is not there yet.
    let r = site.call(&host, Method::GET, "/auth/v1/admin/custom-providers", &[("authorization", &good)], None).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin")));
    let r = site.call(&host, Method::GET, "/auth/v1/admin/audit", &[("authorization", &good)], None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

/// `listUsers` shows an account as `getUserById` does, only without its identities. A page that would be longer than
/// 8 MiB is refused whole, and with fewer accounts on a page every one of them is seen once.
#[tokio::test]
async fn a_page_of_users_is_whole_or_refused() {
    // One of them is the account the site starts with.
    const PEOPLE: usize = 600;
    let site = site().await;
    let (host, good) = (api_host(&site.a), format!("Bearer {}", site.a_secret));
    let get = async |path: String| {
        site.call(&host, Method::GET, &format!("/auth/v1/admin/users{path}"), &[("authorization", &good)], None).await
    };
    let mut db = site.stack.admin().await;
    sqlx::query(
        "WITH people AS (INSERT INTO auth.users (id, email, email_verified) \
                         SELECT gen_random_uuid(), 'p' || n || '@example.test', true FROM generate_series(1, $2) n \
                         RETURNING id, email) \
         INSERT INTO auth.consents (user_id, project_id, email, email_confirmed_at, user_metadata) \
         SELECT id, $1, email, now(), jsonb_build_object('note', repeat('x', 15000), 'at', jsonb_build_array(1, email)) \
           FROM people",
    )
    .bind(site.a_id)
    .bind(PEOPLE as i32 - 1)
    .execute(&mut db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO auth.identities (user_id, provider, subject, email, project_id) \
         SELECT u.id, 'google', 'g-1', u.email, $1 FROM auth.users u WHERE u.email = 'p1@example.test'",
    )
    .bind(site.a_id)
    .execute(&mut db)
    .await
    .unwrap();
    db.close().await.ok();

    let r = get("?per_page=1000".to_owned()).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("validation_failed")), "{}", r.text);
    assert!(r.text.contains("8 MiB"), "{}", r.text);

    let mut seen = std::collections::HashSet::new();
    for page in 1..=PEOPLE / 50 {
        let r = get(format!("?per_page=50&page={page}")).await;
        assert_eq!((r.status, r.headers["x-total-count"].to_str().unwrap()), (StatusCode::OK, "600"));
        let users = r.body["users"].as_array().unwrap();
        assert_eq!(users.len(), 50, "page {page}");
        seen.extend(users.iter().map(|user| user["id"].as_str().unwrap().to_owned()));
    }
    assert_eq!(seen.len(), PEOPLE);
    let r = get(format!("?per_page=50&page={}", PEOPLE / 50 + 1)).await;
    assert_eq!(
        (r.status, &r.body["users"], r.headers["x-total-count"].to_str().unwrap()),
        (StatusCode::OK, &json!([]), "600")
    );

    let r = get("?filter=p1@example".to_owned()).await;
    let listed = r.body["users"][0].clone();
    assert_eq!((&listed["email"], &r.body["aud"]), (&json!("p1@example.test"), &json!("authenticated")));
    assert_eq!(listed["app_metadata"]["providers"], json!(["google"]));
    let mut alone = get(format!("/{}", listed["id"].as_str().unwrap())).await.body;
    assert_eq!(alone["identities"].as_array().unwrap().len(), 2);
    alone["identities"] = Value::Null;
    assert_eq!(alone, listed);
    site.stack.teardown().await;
}

/// A5 `createUser`: an account of this project only, the same whoever has the address elsewhere;
/// what the key may give, and what it may not.
#[tokio::test]
async fn create_user_makes_an_account_of_this_project_only() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let create = |body: Value| {
        let (host, good, site) = (host.clone(), good.clone(), &site);
        async move {
            let auth = [("authorization", good.as_str())];
            site.call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(body)).await
        }
    };
    let pass = "another long unusual pass";
    let body = |email: &str| {
        json!({ "email": email, "password": pass, "email_confirm": true,
                "user_metadata": { "plan": "pro", "gone": null }, "app_metadata": { "tier": "gold", "provider": "x" } })
    };
    // An address whose person has an account in B, and one that nobody has: the same answer.
    let bo = site.stack.user("bo@example.test").await;
    site.stack.join(site.b_id, &[bo]).await;
    let made = create(body("bo@example.test")).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.text);
    let fresh = create(body("cy@example.test")).await;
    assert_eq!(fresh.status, StatusCode::OK, "{}", fresh.text);
    assert_eq!(signup_shape(&made.body, "bo@example.test"), signup_shape(&fresh.body, "cy@example.test"));
    assert_ne!(made.body["id"], json!(bo.to_string()), "a new account, not the person's");
    assert_eq!(made.body["user_metadata"]["plan"], "pro");
    assert!(made.body["user_metadata"].get("gone").is_none(), "null removes a key: {}", made.text);
    // As GoTrue: only email_verified beside what the caller gave, and no sign-in yet.
    assert_eq!(made.body["user_metadata"], json!({ "email_verified": true, "plan": "pro" }), "{}", made.text);
    assert!(made.body.get("last_sign_in_at").is_none(), "left out, as GoTrue: {}", made.text);
    assert_eq!(made.body["app_metadata"]["tier"], "gold");
    assert_ne!(made.body["app_metadata"]["provider"], "x", "ours");
    assert!(made.body["email_confirmed_at"].is_string(), "{}", made.text);
    assert_eq!(site.confirmed_by("bo@example.test").await.as_deref(), Some("key"));
    let mut admin = site.stack.admin().await;
    let (b_holder, a_holder): (Uuid, Uuid) = sqlx::query_as(
        "SELECT (SELECT user_id FROM auth.consents WHERE project_id = $1 AND email = $3), \
                (SELECT user_id FROM auth.consents WHERE project_id = $2 AND email = $3)",
    )
    .bind(site.b_id)
    .bind(site.a_id)
    .bind("bo@example.test")
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(b_holder, bo, "B's account unchanged");
    assert_ne!(a_holder, bo, "the key's account has not joined the person");
    let r = site.password_at_a("bo@example.test", pass).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["id"], made.body["id"]);

    // The address is taken now; so is a named id, and nil is none.
    let r = create(body("bo@example.test")).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("email_exists")),
        "{}",
        r.text
    );
    let id = Uuid::now_v7().to_string();
    let r = create(json!({ "email": "di@example.test", "id": id })).await;
    assert_eq!((r.status, r.body["id"].as_str()), (StatusCode::OK, Some(id.as_str())), "{}", r.text);
    assert!(r.body["email_confirmed_at"].is_null(), "no email_confirm: nobody vouches");
    assert_eq!(site.confirmed_by("di@example.test").await, None);
    for taken in [id.clone(), Uuid::nil().to_string(), made.body["id"].as_str().unwrap().to_owned()] {
        let r = create(json!({ "email": "ed@example.test", "id": taken })).await;
        assert_eq!(
            (r.status, r.body["code"].as_str()),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("validation_failed")),
            "{taken}: {}",
            r.text
        );
    }

    // `null` is "not given" for every field, as at GoTrue.
    let nulls = json!({ "email": "go@example.test", "id": null, "aud": null, "role": null, "phone": null,
                        "password": null, "password_hash": null, "email_confirm": null, "phone_confirm": null,
                        "user_metadata": null, "app_metadata": null, "ban_duration": null });
    let r = create(nulls).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // What the key may not give.
    let refused = [
        (json!({ "email": "ed@example.test", "role": "service_role" }), StatusCode::BAD_REQUEST, "validation_failed"),
        (json!({ "email": "ed@example.test", "aud": "admin" }), StatusCode::BAD_REQUEST, "validation_failed"),
        (
            json!({ "email": "ed@example.test", "password": "password" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "weak_password",
        ),
        (
            json!({ "email": "ed@example.test", "phone": "15550100" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "phone_provider_disabled",
        ),
        (json!({ "email": "not an address" }), StatusCode::BAD_REQUEST, "validation_failed"),
        (json!({ "email": "ed@example.test", "ban_duration": "1d" }), StatusCode::BAD_REQUEST, "validation_failed"),
        (
            json!({ "email": "ed@example.test", "app_metadata": { "x": "y".repeat(1100) } }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
        ),
        (
            json!({ "email": "ed@example.test",
                 "password_hash": concat!("$argon2id$v=19$m=4194304,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$",
                                          "RdescudvJCsgt3ub+b+dWRWJTmaaJObG9XS9wMjOF1Q") }),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
        (
            json!({ "email": "ed@example.test", "password_hash": format!("$2b$31${}", "a".repeat(53)) }),
            StatusCode::BAD_REQUEST,
            "validation_failed",
        ),
    ];
    for (body, status, code) in refused {
        let r = create(body.clone()).await;
        assert_eq!((r.status, r.body["code"].as_str()), (status, Some(code)), "{body}: {}", r.text);
    }
    let nothing = "SELECT count(*) FROM auth.consents WHERE email = 'ed@example.test'";
    assert_eq!(site.stack.scalar(nothing).await, 0, "a refusal writes nothing");

    // A hash from elsewhere signs in with its password; a ban is the project's.
    let hash = bcrypt::hash(pass, 4).unwrap();
    let r = create(json!({ "email": "ed@example.test", "password_hash": hash, "email_confirm": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.password_at_a("ed@example.test", pass).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = create(json!({ "email": "fa@example.test", "ban_duration": "24h" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["banned_until"].is_string(), "{}", r.text);
    site.stack.teardown().await;
}

/// A5 `updateUserById`: the account of A whose person is also in B takes a new address, password
/// and ban; at B everything works as before, and another project's id is unknown here.
#[tokio::test]
async fn update_user_by_id_changes_the_account_of_this_project_only() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let update = |id: String, body: Value| {
        let (host, good, site) = (host.clone(), good.clone(), &site);
        async move {
            let auth = [("authorization", good.as_str())];
            site.call(&host, Method::PUT, &format!("/auth/v1/admin/users/{id}"), &auth, Some(body)).await
        }
    };
    let at_a = site.sign_in(&site.a, "").await;
    assert_eq!(at_a.status, StatusCode::OK, "{}", at_a.text);
    let id = at_a.body["user"]["id"].as_str().unwrap().to_owned();
    let refresh = at_a.body["refresh_token"].as_str().unwrap().to_owned();
    let at_b = site.sign_in(&site.b, "").await;
    assert_eq!(at_b.status, StatusCode::OK, "{}", at_b.text);
    let b_id = at_b.body["user"]["id"].as_str().unwrap().to_owned();

    // The id of a person whose account is in B only, and an unknown one: the same 404.
    let bo = site.stack.user("bo@example.test").await;
    site.stack.join(site.b_id, &[bo]).await;
    for unknown in [bo.to_string(), Uuid::now_v7().to_string()] {
        let r = update(unknown.clone(), json!({ "user_metadata": { "x": 1 } })).await;
        assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::NOT_FOUND, Some("user_not_found")), "{unknown}");
    }
    // An address another account here has: nothing is written.
    let other = json!({ "email": "cy@example.test", "email_confirm": true });
    let auth = [("authorization", good.as_str())];
    let r = site.call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(other)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = update(id.clone(), json!({ "email": "cy@example.test", "user_metadata": { "x": 1 } })).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("email_exists")),
        "{}",
        r.text
    );
    let r = update(id.clone(), json!({ "password_hash": "x" })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);

    // Address, password and metadata in one call.
    let pass = "a brand new unusual pass";
    let body = json!({ "email": "ana.new@example.test", "password": pass, "email_confirm": null,
                       "user_metadata": { "plan": "pro" }, "app_metadata": { "tier": "gold", "providers": ["x"] } });
    let r = update(id.clone(), body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!((r.body["id"].as_str(), r.body["email"].as_str()), (Some(id.as_str()), Some("ana.new@example.test")));
    assert_eq!(r.body["user_metadata"]["plan"], "pro");
    assert_eq!(r.body["app_metadata"]["tier"], "gold");
    assert_eq!(site.confirmed_by("ana.new@example.test").await, None, "nobody vouches for the new address");
    // The old sessions are gone; the new address and password sign in, to the same id.
    let r = site.refresh(&site.a, "", &refresh).await;
    assert_ne!(r.status, StatusCode::OK, "signed out everywhere: {}", r.text);
    let r = site.password_at_a("ana.new@example.test", pass).await;
    assert_eq!((r.status, r.body["user"]["id"].as_str()), (StatusCode::OK, Some(id.as_str())), "{}", r.text);
    // B: the person, their address and password, as before.
    let r = site.sign_in(&site.b, "").await;
    assert_eq!((r.status, r.body["user"]["id"].as_str()), (StatusCode::OK, Some(b_id.as_str())), "{}", r.text);
    let r = site.refresh(&site.b, "", at_b.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "B's session stays: {}", r.text);
    let person: i64 =
        site.stack.scalar(&format!("SELECT count(*) FROM auth.users WHERE email = '{EMAIL}' AND email_verified")).await;
    assert_eq!(person, 1, "the person keeps their address");

    // A ban is the project's: A refuses, B does not; `none` lifts it.
    let r = update(id.clone(), json!({ "ban_duration": "24h" })).await;
    assert!(r.body["banned_until"].is_string(), "{}", r.text);
    let r = site.password_at_a("ana.new@example.test", pass).await;
    assert_ne!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.sign_in(&site.b, "").await.status, StatusCode::OK);
    let r = update(id.clone(), json!({ "ban_duration": "none", "user_metadata": { "plan": null } })).await;
    assert!(r.body.get("banned_until").is_none(), "{}", r.text);
    assert!(r.body["user_metadata"].get("plan").is_none(), "null removes: {}", r.text);
    let r = site.password_at_a("ana.new@example.test", pass).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    site.stack.teardown().await;
}

/// A5 `updateUserById` waits for its hash without a connection, so a script's parallel calls leave the
/// workspace's sign-ins alone; and the account may get another holder while the hash waits.
#[tokio::test]
async fn update_user_by_id_holds_no_connection_while_its_hash_waits() {
    use oxarium_backend::enduser::member;
    let site = site().await;
    let state = site.stack.app.state.clone();
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let at_a = site.sign_in(&site.a, "").await;
    assert_eq!(at_a.status, StatusCode::OK, "{}", at_a.text);
    let id = at_a.body["user"]["id"].as_str().unwrap().to_owned();
    let person = Uuid::parse_str(&id).unwrap();
    let access = at_a.body["access_token"].as_str().unwrap().to_owned();
    // Every hashing slot held: the hashes wait.
    let mut held = Vec::new();
    while let Ok(Ok(slot)) =
        tokio::time::timeout(std::time::Duration::from_millis(100), state.passwords.hold_slot()).await
    {
        held.push(slot);
    }
    assert!(!held.is_empty());
    let pass = "a brand new unusual pass";
    let path = format!("/auth/v1/admin/users/{id}");
    let auth = [("authorization", good.as_str())];
    // More calls than the workspace has connections (4).
    let updates = futures_util::future::join_all(
        (0..10).map(|_| site.call(&host, Method::PUT, &path, &auth, Some(json!({ "password": pass })))),
    );
    let meanwhile = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let r = site.get_user(&site.a, "", &access).await;
        assert_eq!(r.status, StatusCode::OK, "a sign-in's call answers meanwhile: {}", r.text);
        // Another holder while the hashes wait: the account leaves its person.
        let mut conn = oxarium_backend::enduser::connect(&state, site.stack.owner.workspace_id).await.unwrap();
        let left = member::leave(&mut conn, site.a_id, person).await.unwrap();
        assert!(matches!(left, member::Left::Holder(_)), "{left:?}");
        drop(conn);
        drop(held);
    };
    let (answers, ()) = tokio::join!(updates, meanwhile);
    for r in &answers {
        assert_eq!((r.status, r.body["id"].as_str()), (StatusCode::OK, Some(id.as_str())), "{}", r.text);
    }
    let stray = format!(
        "SELECT count(*) FROM auth_private.project_passwords p WHERE p.project_id = '{}' \
            AND NOT EXISTS (SELECT 1 FROM auth.consents c WHERE c.project_id = p.project_id AND c.user_id = p.user_id)",
        site.a_id
    );
    assert_eq!(site.stack.scalar(&stray).await, 0, "no password without an account");
    let r = site.password_at_a(EMAIL, pass).await;
    assert_eq!((r.status, r.body["user"]["id"].as_str()), (StatusCode::OK, Some(id.as_str())), "{}", r.text);
    site.stack.teardown().await;
}

/// A5 `inviteUserByEmail`: an account without a password, a mail whose link (another browser, no PKCE) signs in
/// to it; a confirmed account is `email_exists`; a redirect that is not the project's sends nothing.
#[tokio::test]
async fn invite_mails_a_link_that_signs_in_to_the_account() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let auth = [("authorization", good.as_str())];
    let invite = |path: &'static str, body: Value| {
        let (host, site) = (host.clone(), &site);
        async move { site.call(&host, Method::POST, path, &auth, Some(body)).await }
    };
    let r = invite("/auth/v1/invite?redirect_to=https%3A%2F%2Fevil.example%2F", json!({ "email": "iv@example.test" }))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.consents WHERE email = 'iv@example.test'").await, 0);

    let r = invite("/auth/v1/invite", json!({ "email": "iv@example.test", "data": { "team": "red" } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let id = r.body["id"].as_str().unwrap().to_owned();
    assert!(r.body["invited_at"].is_string(), "{}", r.text);
    assert_eq!(r.body["user_metadata"]["team"], "red");
    // The link, opened in another browser without a verifier: the session in the fragment.
    let (_, link) = site.mail("iv@example.test");
    let url = url::Url::parse(&link).unwrap();
    let page = site.call(&host, Method::GET, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let token =
        page.text.split("name=\"token\" value=\"").nth(1).unwrap().split('"').next().unwrap().replace("&amp;", "&");
    let form = format!("csrf=&token={}", url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>());
    let headers = [("content-type", "application/x-www-form-urlencoded"), ("sec-fetch-site", "same-origin")];
    let r =
        site.call_from("203.0.113.9:40000", &host, Method::POST, "/auth/v1/verify/link", &headers, Some(form)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let location = r.headers["location"].to_str().unwrap().to_owned();
    let fragment = location.split_once('#').map(|(_, f)| f.to_owned()).unwrap_or_default();
    let access = url::form_urlencoded::parse(fragment.as_bytes())
        .find(|(k, _)| k == "access_token")
        .map(|(_, v)| v.into_owned())
        .expect("a session");
    let me = site.get_user(&site.a, "", &access).await;
    assert_eq!((me.status, me.body["id"].as_str()), (StatusCode::OK, Some(id.as_str())), "{}", me.text);
    // Confirmed now: a second invite is refused.
    let r = invite("/auth/v1/invite", json!({ "email": "iv@example.test" })).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("email_exists")),
        "{}",
        r.text
    );

    // An account the key made without confirming it is taken, with its id.
    let r = site
        .call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(json!({ "email": "jo@example.test" })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let jo = r.body["id"].clone();
    let r = invite("/auth/v1/invite", json!({ "email": "jo@example.test" })).await;
    assert_eq!((r.status, &r.body["id"]), (StatusCode::OK, &jo), "{}", r.text);
    let r = invite("/auth/v1/invite", json!({})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    site.stack.teardown().await;
}

/// A5 `generateLink`: mails nothing; its code signs in to the account (amr `admin_link`), joins no person, and
/// neither ends nor hides a code that was mailed; a wrong code counts for both.
#[tokio::test]
async fn generate_link_signs_in_without_proof_and_leaves_the_mailed_code() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let auth = [("authorization", good.as_str())];
    let generate = |body: Value| site.call(&host, Method::POST, "/auth/v1/admin/generate_link", &auth, Some(body));

    // Unknown address: recovery is 404, magiclink makes the account and says signup.
    let r = generate(json!({ "type": "recovery", "email": "gl@example.test" })).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let r = generate(json!({ "type": "magiclink", "email": "gl@example.test" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["verification_type"], "signup", "{}", r.text);
    for field in ["action_link", "email_otp", "hashed_token", "redirect_to", "id"] {
        assert!(r.body[field].is_string(), "{field}: {}", r.text);
    }
    let id = r.body["id"].as_str().unwrap().to_owned();
    let mailed_to = |to: &str| site.stack.app.state.mailer.captured().iter().filter(|m| m.to == to).count();
    assert_eq!(mailed_to("gl@example.test"), 0, "nothing is mailed");

    // A mailed code, then a generated one: both stay live; a wrong code counts for both.
    let apikey = [("apikey", site.a.as_str())];
    let r = site.call(&host, Method::POST, "/auth/v1/otp", &apikey, Some(json!({ "email": "gl@example.test" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (mailed, _) = site.mail("gl@example.test");
    let r = generate(json!({ "type": "magiclink", "email": "gl@example.test" })).await;
    let generated = r.body["email_otp"].as_str().unwrap().to_owned();
    let wrong = if mailed == "000000" || generated == "000000" { "111111" } else { "000000" };
    let verify = |code: String| {
        let body = json!({ "type": "email", "email": "gl@example.test", "token": code });
        site.call(&host, Method::POST, "/auth/v1/verify", &apikey, Some(body))
    };
    assert_eq!(verify(wrong.to_owned()).await.status, StatusCode::FORBIDDEN);
    let attempts = site
        .stack
        .scalar("SELECT count(*) FROM auth_private.codes WHERE email = 'gl@example.test' AND attempts = 1")
        .await;
    // The newest mailed code and the newest generated one; the first generated code is older and not tried.
    assert_eq!(attempts, 2, "a wrong code counts for the mailed and the generated one");
    let r = verify(generated.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["id"].as_str(), Some(id.as_str()), "{}", r.text);
    let amr = claims_of(r.body["access_token"].as_str().unwrap())["amr"].to_string();
    assert!(amr.contains("admin_link"), "{amr}");
    // The account is not joined to a person: its holder has no address.
    let joined = site
        .stack
        .scalar(&format!(
            "SELECT count(*) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
              WHERE coalesce(c.subject, c.user_id) = '{id}' AND u.email IS NOT NULL"
        ))
        .await;
    assert_eq!(joined, 0, "a generated link joins nobody");
    // The mailed code still works.
    let r = verify(mailed).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // signup needs a password; invite of a confirmed account is email_exists.
    let r = generate(json!({ "type": "signup", "email": "gs@example.test" })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = generate(json!({ "type": "invite", "email": "gl@example.test" })).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("email_exists")),
        "{}",
        r.text
    );
    let r = generate(json!({ "type": "invite", "email": "gi@example.test" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["invited_at"].is_string(), "{}", r.text);
    // A signup link of an account that is there takes only the metadata.
    let r = generate(
        json!({ "type": "signup", "email": "gi@example.test", "password": "a long new pass 7", "data": { "x": 1 } }),
    )
    .await;
    assert_eq!((r.status, &r.body["user_metadata"]["x"]), (StatusCode::OK, &json!(1)), "{}", r.text);
    site.stack.teardown().await;
}

/// A5 `admin.signOut(jwt, scope)`: the user's token in `Authorization` next to the secret key in `apikey` is that
/// user, so `/logout` ends that user's sessions by the scope, as `signOut`; a token that is no user's is `403`.
#[tokio::test]
async fn admin_sign_out_ends_the_users_sessions_by_scope() {
    let site = site().await;
    let host = api_host(&site.a);
    let logout = |access: String, scope: &'static str| {
        let (host, site) = (host.clone(), &site);
        async move {
            let bearer = format!("Bearer {access}");
            let headers = [("apikey", site.a_secret.as_str()), ("authorization", bearer.as_str())];
            site.call(&host, Method::POST, &format!("/auth/v1/logout{scope}"), &headers, None).await
        }
    };
    let first = site.sign_in(&site.a, "").await;
    let second = site.sign_in(&site.a, "").await;
    assert_eq!((first.status, second.status), (StatusCode::OK, StatusCode::OK), "{}", second.text);
    let access = |a: &Answer| a.body["access_token"].as_str().unwrap().to_owned();
    let r = logout(access(&first), "?scope=others").await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert_eq!(site.get_user(&site.a, "", &access(&first)).await.status, StatusCode::OK);
    assert_ne!(site.get_user(&site.a, "", &access(&second)).await.status, StatusCode::OK);
    let r = site.refresh(&site.a, "", second.body["refresh_token"].as_str().unwrap()).await;
    assert_ne!(r.status, StatusCode::OK, "{}", r.text);
    // No scope: global.
    let third = site.sign_in(&site.a, "").await;
    let r = logout(access(&first), "").await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    for gone in [&first, &third] {
        assert_ne!(site.get_user(&site.a, "", &access(gone)).await.status, StatusCode::OK);
    }
    // A token that is no user's: GoTrue's `403 bad_jwt`, and the secret key beside it is not taken instead.
    let r = logout("not-a-token".to_owned(), "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    site.stack.teardown().await;
}

/// A5 audit: each admin change is in the workspace's audit log with the key's id, the account and the names of the
/// fields, never a value; reads are not written one by one.
#[tokio::test]
async fn admin_changes_are_in_the_audit_log_without_values() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let auth = [("authorization", good.as_str())];
    let state = &site.stack.app.state;
    let made =
        json!({ "email": "au@example.test", "password": "secret value 12345", "user_metadata": { "plan": "gold" } });
    let r = site.call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(made)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let id = r.body["id"].as_str().unwrap().to_owned();
    let path = format!("/auth/v1/admin/users/{id}");
    let r = site.call(&host, Method::PUT, &path, &auth, Some(json!({ "app_metadata": { "tier": "x" } }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.call(&host, Method::GET, &path, &auth, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.call(&host, Method::POST, "/auth/v1/invite", &auth, Some(json!({ "email": "ai@example.test" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let body = json!({ "type": "magiclink", "email": "au@example.test" });
    let r = site.call(&host, Method::POST, "/auth/v1/admin/generate_link", &auth, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = site.call(&host, Method::DELETE, &path, &auth, Some(json!({ "should_soft_delete": true }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // Relayed twice, as after a relay that died between its two commits: each event once.
    let mut admin = site.stack.admin().await;
    sqlx::query("CREATE TABLE public.outbox_copy AS SELECT * FROM auth_private.outbox WHERE type LIKE 'auth.%'")
        .execute(&mut admin)
        .await
        .unwrap();
    oxarium_backend::enduser::relay::relay_workspace(state, site.stack.owner.workspace_id).await.unwrap();
    sqlx::query("INSERT INTO auth_private.outbox SELECT * FROM public.outbox_copy").execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    oxarium_backend::enduser::relay::relay_workspace(state, site.stack.owner.workspace_id).await.unwrap();

    let rows: Vec<(String, String, Option<String>, Value)> = sqlx::query_as(
        "SELECT action, actor_type, resource_id, metadata FROM audit_events \
          WHERE action LIKE 'auth.%' AND resource_type = 'end_user' ORDER BY id",
    )
    .fetch_all(&state.db)
    .await
    .unwrap();
    let actions: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(
        actions,
        [
            "auth.user_created",
            "auth.user_updated",
            "auth.user_created",
            "auth.user_invited",
            "auth.link_generated",
            "auth.user_deleted"
        ],
        "{rows:?}"
    );
    let ours: Vec<_> = rows.iter().filter(|r| r.2.as_deref() == Some(id.as_str())).collect();
    assert_eq!(ours.len(), 4, "{rows:?}");
    assert!(rows.iter().all(|r| r.1 == "token"), "{rows:?}");
    assert_eq!(rows[0].3["fields"], json!(["email", "password", "user_metadata"]), "{rows:?}");
    assert_eq!(rows[5].3["soft"], json!(true), "{rows:?}");
    assert_eq!(rows[4].3["type"], json!("magiclink"), "{rows:?}");
    let text = format!("{rows:?}");
    for value in ["secret value", "gold", "au@example.test", "tier"] {
        assert!(!text.contains(value), "no value in the log: {value}");
    }
    // The read is not an event of its own.
    assert!(!actions.contains(&"auth.users_read"));
    site.stack.teardown().await;
}

/// A5 `generateLink` `email_change_*`: one link per call, each proving only its side; the change is made when both are
/// confirmed; a second call for the same address keeps the other half; a taken address is `email_exists`.
#[tokio::test]
async fn generated_address_change_links_prove_only_their_side() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let auth = [("authorization", good.as_str())];
    let apikey = [("apikey", site.a.as_str())];
    let generate = |body: Value| site.call(&host, Method::POST, "/auth/v1/admin/generate_link", &auth, Some(body));
    let verify = |email: &'static str, code: String| {
        let body = json!({ "type": "email_change", "email": email, "token": code });
        site.call(&host, Method::POST, "/auth/v1/verify", &apikey, Some(body))
    };
    let made = json!({ "email": "old@example.test", "email_confirm": true });
    let r = site.call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(made)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let id = r.body["id"].as_str().unwrap().to_owned();
    let r = site
        .call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(json!({ "email": "taken@example.test" })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let r =
        generate(json!({ "type": "email_change_new", "email": "old@example.test", "new_email": "taken@example.test" }))
            .await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("email_exists")),
        "{}",
        r.text
    );
    let r = generate(json!({ "type": "email_change_new", "email": "old@example.test" })).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r =
        generate(json!({ "type": "email_change_new", "email": "nobody@example.test", "new_email": "n@example.test" }))
            .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);

    // The new side: accepted, and the change waits for the current side.
    let r =
        generate(json!({ "type": "email_change_new", "email": "old@example.test", "new_email": "new@example.test" }))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["verification_type"], "email_change", "{}", r.text);
    let new_code = r.body["email_otp"].as_str().unwrap().to_owned();
    let r = verify("new@example.test", new_code).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::OK, Some("200")), "{}", r.text);
    let user = site.call(&host, Method::GET, &format!("/auth/v1/admin/users/{id}"), &auth, None).await;
    assert_eq!(user.body["email"], "old@example.test", "one side changes nothing: {}", user.text);

    // The current side, for the same address: the kept half completes the change.
    let r = generate(
        json!({ "type": "email_change_current", "email": "old@example.test", "new_email": "new@example.test" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let current_code = r.body["email_otp"].as_str().unwrap().to_owned();
    let r = verify("old@example.test", current_code).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["access_token"].is_string(), "{}", r.text);
    let amr = claims_of(r.body["access_token"].as_str().unwrap())["amr"].to_string();
    assert!(amr.contains("admin_link"), "{amr}");
    let user = site.call(&host, Method::GET, &format!("/auth/v1/admin/users/{id}"), &auth, None).await;
    assert_eq!(user.body["email"], "new@example.test", "{}", user.text);
    assert!(site.stack.app.state.mailer.captured().iter().all(|m| m.to != "new@example.test"), "nothing mailed to it");

    // An account without a confirmed address: email_change_current is refused and the change that waits stays.
    let r = site
        .call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(json!({ "email": "unc@example.test" })))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r =
        generate(json!({ "type": "email_change_new", "email": "unc@example.test", "new_email": "unc2@example.test" }))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let waiting = "SELECT count(*) FROM auth_private.challenges \
                    WHERE kind = 'email_change_new' AND email = 'unc2@example.test' AND consumed_at IS NULL";
    assert_eq!(site.stack.scalar(waiting).await, 1);
    let r = generate(
        json!({ "type": "email_change_current", "email": "unc@example.test", "new_email": "unc3@example.test" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(site.stack.scalar(waiting).await, 1, "a refused call changes nothing");

    // An address whose person is only in project B: the same as a free address (rule 6): a session, the address
    // taken, confirmed by the key, nothing merged, nothing mailed to it.
    let his = site.stack.user("his@example.test").await;
    site.stack.join(site.b_id, &[his]).await;
    let made = json!({ "email": "mine@example.test", "email_confirm": true });
    let r = site.call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(made)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let mine = r.body["id"].as_str().unwrap().to_owned();
    let mailed_before = site.stack.app.state.mailer.captured().len();
    let half =
        |kind: &'static str| json!({ "type": kind, "email": "mine@example.test", "new_email": "his@example.test" });
    let r = generate(half("email_change_new")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = verify("his@example.test", r.body["email_otp"].as_str().unwrap().to_owned()).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::OK, Some("200")), "{}", r.text);
    let r = generate(half("email_change_current")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = verify("mine@example.test", r.body["email_otp"].as_str().unwrap().to_owned()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["access_token"].is_string(), "the same answer as for a free address: {}", r.text);
    let user = site.call(&host, Method::GET, &format!("/auth/v1/admin/users/{mine}"), &auth, None).await;
    assert_eq!(user.body["email"], "his@example.test", "{}", user.text);
    let by_key = format!(
        "SELECT count(*) FROM auth.consents WHERE coalesce(subject, user_id) = '{mine}' AND confirmed_by = 'key' \
            AND user_id <> '{his}'"
    );
    assert_eq!(site.stack.scalar(&by_key).await, 1, "confirmed by the key, and not the person's");
    let to_him = site
        .stack
        .app
        .state
        .mailer
        .captured()
        .iter()
        .skip(mailed_before)
        .filter(|m| m.to == "his@example.test")
        .count();
    assert_eq!(to_him, 0, "no mail tells the address that it is taken");
    site.stack.teardown().await;
}

/// A5: a key ends only what is its project's. `updateUserById({ password })` of a person's account deletes this
/// project's refresh tokens and its sessions; the person's workspace session (`project_id` null) stays, even when only
/// this project's token hung on it.
#[tokio::test]
async fn a_key_leaves_the_persons_workspace_session() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let auth = [("authorization", good.as_str())];
    let person = site.stack.user("sso@example.test").await;
    site.stack.join(site.a_id, &[person]).await;
    let (session, token) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    let mut admin = site.stack.admin().await;
    sqlx::query(
        "INSERT INTO auth_private.sessions (id, user_id, token_hash, expires_at, project_id) \
         VALUES ($1, $2, sha256(gen_random_uuid()::text::bytea), now() + interval '1 day', NULL)",
    )
    .bind(session)
    .bind(person)
    .execute(&mut admin)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                  project_id, scope, env, expires_at) \
         VALUES ($1, $1, sha256(gen_random_uuid()::text::bytea), $2, $3, 'x', $4, 'openid', 'production', \
                 now() + interval '1 day')",
    )
    .bind(token)
    .bind(person)
    .bind(session)
    .bind(site.a_id)
    .execute(&mut admin)
    .await
    .unwrap();
    admin.close().await.ok();
    let path = format!("/auth/v1/admin/users/{person}");
    let r = site.call(&host, Method::PUT, &path, &auth, Some(json!({ "password": "a new long password 42" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let left = |table: &str, id: uuid::Uuid| format!("SELECT count(*) FROM auth_private.{table} WHERE id = '{id}'");
    assert_eq!(site.stack.scalar(&left("refresh_tokens", token)).await, 0, "this project's token ends");
    assert_eq!(site.stack.scalar(&left("sessions", session)).await, 1, "the workspace session stays");
    site.stack.teardown().await;
}

/// A5: an error writes nothing, also when the account leaves its person: a unique violation after the leave (two
/// changes to one address at once) leaves the account with its person.
#[tokio::test]
async fn a_failed_address_change_keeps_the_account_with_its_person() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let auth = [("authorization", good.as_str())];
    let person = site.stack.user("both@example.test").await;
    site.stack.join(site.a_id, &[person]).await;
    site.stack.join(site.b_id, &[person]).await;
    let mut admin = site.stack.admin().await;
    for sql in [
        "CREATE FUNCTION public.boom() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN IF NEW.email = 'boom@example.test' THEN RAISE unique_violation; END IF; RETURN NEW; END $$",
        "CREATE TRIGGER boom BEFORE UPDATE ON auth.consents FOR EACH ROW EXECUTE FUNCTION public.boom()",
    ] {
        sqlx::query(sql).execute(&mut admin).await.unwrap();
    }
    let path = format!("/auth/v1/admin/users/{person}");
    let r = site.call(&host, Method::PUT, &path, &auth, Some(json!({ "email": "boom@example.test" }))).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("email_exists")),
        "{}",
        r.text
    );
    let kept = format!(
        "SELECT count(*) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.user_id = '{person}' AND c.project_id = '{}' AND u.email = 'both@example.test'",
        site.a_id
    );
    assert_eq!(site.stack.scalar(&kept).await, 1, "the account is still the person's");
    sqlx::query("DROP TRIGGER boom ON auth.consents").execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// A5, imported hashes that cost much: fifty wrong passwords at once against fifty accounts of A whose imported
/// Argon2id asks for the most (m=64 MiB, t=4, p=4), while B signs in with ordinary hashes (production's cost): B
/// gets no 503, A's are refused at once or wait their turn, and the first good sign-in rehashes to ours. The rule
/// that keeps B fast is checked without a clock in `password.rs`; [`costly_imported_hashes_measured`] times it.
#[tokio::test]
async fn costly_imported_hashes_cost_the_other_projects_nothing() {
    costly_imported_hashes(false).await;
}

/// [`costly_imported_hashes_cost_the_other_projects_nothing`] as a measurement: B's p95 with A's fifty under twice
/// its value without them. Alone on a machine (`--ignored`), never beside the other tests.
#[tokio::test]
#[ignore = "a measurement: run alone"]
async fn costly_imported_hashes_measured() {
    costly_imported_hashes(true).await;
}

async fn costly_imported_hashes(measure: bool) {
    use argon2::PasswordHasher;

    let site = site_with(|vars| {
        vars.insert("TEST_ARGON2".into(), "7168,5,4".into());
    })
    .await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let auth = [("authorization", good.as_str())];
    let params = argon2::Params::new(65_536, 4, 4, None).unwrap();
    let hasher = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let imported = hasher.hash_password_with_salt(b"the right one", &[5; 16]).unwrap().to_string();
    let email = |i: usize| format!("old{i}@example.test");
    for i in 0..50 {
        let body = json!({ "email": email(i), "password_hash": imported, "email_confirm": true });
        let r = site.call(&host, Method::POST, "/auth/v1/admin/users", &auth, Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
    let at_b = || async {
        let started = std::time::Instant::now();
        let r = site.sign_in(&site.b, "").await;
        assert_eq!(r.status, StatusCode::OK, "B is never refused: {}", r.text);
        started.elapsed()
    };
    let p95 = |mut took: Vec<std::time::Duration>| {
        took.sort();
        took[took.len() * 95 / 100 - 1]
    };
    const ROUNDS: usize = 40;
    let mut alone = Vec::new();
    for _ in 0..ROUNDS {
        alone.push(at_b().await);
    }
    let (site, host) = (&site, host.as_str());
    let wrong = (0..50).map(|i| {
        let (peer, body) = (format!("198.51.100.{}:40000", i + 1), json!({ "email": email(i), "password": "wrong" }));
        let path = "/auth/v1/token?grant_type=password";
        async move {
            let key = [("apikey", site.a.as_str())];
            site.call_from(&peer, host, Method::POST, path, &key, Some(body.to_string())).await.status
        }
    });
    let b = async {
        let mut took = Vec::new();
        for _ in 0..ROUNDS {
            took.push(at_b().await);
        }
        took
    };
    let (statuses, with) = tokio::join!(futures_util::future::join_all(wrong), b);
    let (base, loaded) = (p95(alone), p95(with));
    let busy = statuses.iter().filter(|s| **s == StatusCode::SERVICE_UNAVAILABLE).count();
    let answered = statuses.iter().filter(|s| **s == StatusCode::BAD_REQUEST).count();
    eprintln!("B p95 alone {base:?}, with A's fifty {loaded:?}; A: {answered} wrong, {busy} busy");
    assert_eq!(answered + busy, 50, "{statuses:?}");
    if measure {
        assert!(loaded < base * 2, "B's p95 {loaded:?} against {base:?} without A's");
    }

    // The first good sign-in rehashes to ours.
    let r = site.password_at_a(&email(0), "the right one").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ours = format!(
        "SELECT count(*) FROM auth_private.project_passwords p JOIN auth.consents c ON c.user_id = p.user_id \
          WHERE c.email = '{}' AND p.hash LIKE '$argon2id$v=19$m=7168,t=5,p=1$%'",
        email(0)
    );
    assert_eq!(site.stack.scalar(&ours).await, 1, "rehashed to ours");
    site.stack.teardown().await;
}

/// An account that `createUser` made at the project of publishable key `key` with its secret key; its id.
async fn made_by_key(site: &Site, key: &str, secret: &str, email: &str) -> String {
    let auth = format!("Bearer {secret}");
    let body = json!({ "email": email, "email_confirm": false });
    let headers = [("authorization", auth.as_str())];
    let r = site.call(&api_host(key), Method::POST, "/auth/v1/admin/users", &headers, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body["id"].as_str().unwrap().to_owned()
}

/// The console's accounts of a project (openapi `EndUserAccount`, `EndUserAccountDetail`): the list and one account
/// by its id in this project. Another project's account, a person's id there and an unknown id are the same 404.
#[tokio::test]
async fn the_console_lists_a_projects_accounts_and_shows_one() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let mut admin = site.stack.admin().await;
    let person: Uuid = sqlx::query_scalar("SELECT id FROM auth.users WHERE email = $1")
        .bind(EMAIL)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    admin.close().await.ok();
    let made = made_by_key(&site, &site.a, &site.a_secret, "made@example.test").await;
    let only_b = made_by_key(&site, &site.b, &site.b_secret, "elsewhere@example.test").await;

    let r = app.get(&format!("/v1/projects/{}/users", site.a_id), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["total"], 2, "{}", r.text);
    let rows = r.body["data"].as_array().unwrap();
    assert_eq!(rows[0]["id"], made.as_str(), "the newest first: {}", r.text);
    assert_eq!((rows[0]["status"].as_str(), rows[1]["status"].as_str()), (Some("unconfirmed"), Some("active")));
    for key in ["email_confirmed_at", "invitation", "phone", "name", "picture_url", "ban", "methods", "last_seen_at"] {
        assert!(rows[0].get(key).is_some(), "{key}: {}", rows[0]);
    }
    assert_eq!(rows[1]["methods"], json!(["email_code", "password"]), "{}", rows[1]);
    let r = app.get(&format!("/v1/projects/{}/users?status=unconfirmed", site.a_id), &owner.auth).await;
    assert_eq!(r.body["data"].as_array().map(Vec::len), Some(1), "{}", r.text);
    let r = app.get(&format!("/v1/projects/{}/users?search=MADE", site.a_id), &owner.auth).await;
    assert_eq!(r.body["data"][0]["id"], made.as_str(), "{}", r.text);
    let r = app.get(&format!("/v1/projects/{}/users?status=gone", site.a_id), &owner.auth).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);

    let account = |project: Uuid, id: &str| format!("/v1/projects/{project}/users/{id}");
    let r = app.get(&account(site.a_id, &person.to_string()), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let whose = json!({ "id": person.to_string(), "accounts": 2, "second_step": false });
    assert_eq!(r.body["person"], whose, "{}", r.text);
    assert_eq!(r.body["sessions"].as_array().map(Vec::len), Some(1), "{}", r.text);
    assert!(r.body["sessions"][0].get("user_agent").is_none(), "{}", r.text);
    assert!(r.body["sessions"][0].get("browser").is_some(), "{}", r.text);
    let kinds: Vec<&str> = r.body["ways_in"].as_array().unwrap().iter().filter_map(|w| w["kind"].as_str()).collect();
    assert_eq!(kinds, ["email_code", "password"], "{}", r.text);
    for key in ["events", "attributes", "user_metadata", "app_metadata"] {
        assert!(r.body.get(key).is_some(), "{key}: {}", r.text);
    }
    let r = app.get(&account(site.a_id, &made), &owner.auth).await;
    assert_eq!(r.body["person"], Value::Null, "an account a key made has no person: {}", r.text);
    let unknown = Uuid::now_v7().to_string();
    for (project, id) in [(site.a_id, only_b.as_str()), (site.a_id, unknown.as_str()), (site.b_id, made.as_str())] {
        let r = app.get(&account(project, id), &owner.auth).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{project} {id}: {}", r.text);
    }
    site.stack.teardown().await;
}

/// The console adds an account (confirmed by the admin, with a password), invites one (a mail with a link to the
/// project's API host; again while it is not accepted: 200), refuses an address of this project only, and deletes
/// with the address typed back. Each change is in the audit log with the person as its actor.
#[tokio::test]
async fn the_console_adds_invites_and_deletes_accounts() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let users = format!("/v1/projects/{}/users", site.a_id);
    let password = "a long console passphrase 7";
    let r = app
        .post(&users, &owner.auth, json!({ "email": "Added@Example.test", "invite": false, "password": password }))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let added = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!((r.body["email"].as_str(), r.body["status"].as_str()), (Some("added@example.test"), Some("active")));
    assert_eq!(r.body["methods"], json!(["email_code", "password"]), "{}", r.text);
    let signed = site.password_at_a("added@example.test", password).await;
    assert_eq!(signed.status, StatusCode::OK, "the password works: {}", signed.text);
    let r = app.post(&users, &owner.auth, json!({ "email": "added@example.test", "invite": false })).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::CONFLICT, Some("email_taken")), "{}", r.text);
    // An address only B has: added here as any other, nothing told.
    made_by_key(&site, &site.b, &site.b_secret, "only.b@example.test").await;
    let r = app.post(&users, &owner.auth, json!({ "email": "only.b@example.test", "invite": false })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    for bad in [
        json!({ "email": "x@example.test" }),
        json!({ "email": "x@example.test", "invite": true, "password": password }),
    ] {
        let r = app.post(&users, &owner.auth, bad).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    }

    let r = app.post(&users, &owner.auth, json!({ "email": "guest@example.test", "invite": true })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let guest = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!(r.body["status"], "unconfirmed", "{}", r.text);
    assert!(r.body["invitation"]["expires_at"].is_string(), "{}", r.text);
    let (_, link) = site.mail("guest@example.test");
    assert!(link.starts_with(&format!("https://{}/auth/v1/verify", api_host(&site.a))), "{link}");
    // The address's own mail limit holds for the console too; past it, invited again.
    let r = app.post(&users, &owner.auth, json!({ "email": "guest@example.test", "invite": true })).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    site.age_mails().await;
    let r = app.post(&users, &owner.auth, json!({ "email": "guest@example.test", "invite": true })).await;
    assert_eq!((r.status, r.body["id"].as_str()), (StatusCode::OK, Some(guest.as_str())), "again: {}", r.text);
    let r = app.post(&users, &owner.auth, json!({ "email": "added@example.test", "invite": true })).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "a confirmed account is not invited: {}", r.text);

    let account = format!("{users}/{added}");
    let r = app.delete_json(&account, &owner.auth, json!({ "confirm": "someone@example.test" })).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = app.delete_json(&account, &owner.auth, json!({ "confirm": "ADDED@example.test" })).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert_eq!(app.get(&account, &owner.auth).await.status, StatusCode::NOT_FOUND);
    let r = app.delete_json(&account, &owner.auth, json!({ "confirm": "added@example.test" })).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);

    let events: Vec<(String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT action, actor_type, project_id FROM audit_events WHERE resource_type = 'end_user' \
          AND action LIKE 'auth.user_%' ORDER BY occurred_at, id",
    )
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    let console: Vec<&str> =
        events.iter().filter(|e| e.1 == "account" && e.2 == Some(site.a_id)).map(|e| e.0.as_str()).collect();
    assert_eq!(
        console,
        ["auth.user_created", "auth.user_created", "auth.user_invited", "auth.user_invited", "auth.user_deleted"],
        "{events:?}"
    );
    site.stack.teardown().await;
}

/// The console bans an account in this project only (its sessions here end at once, B is untouched), unbans it,
/// refuses to lift a ban of the person (409), ends one session and all of them; a token's ban waits for approval
/// `user.ban` and an owner's approval applies it.
#[tokio::test]
async fn the_console_bans_unbans_and_signs_out_accounts() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let a = site.sign_in(&site.a, "").await;
    let b = site.sign_in(&site.b, "").await;
    let (a_refresh, b_refresh) =
        (a.body["refresh_token"].as_str().unwrap().to_owned(), b.body["refresh_token"].as_str().unwrap().to_owned());
    let mut admin = site.stack.admin().await;
    let person: Uuid = sqlx::query_scalar("SELECT id FROM auth.users WHERE email = $1")
        .bind(EMAIL)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    let account = format!("/v1/projects/{}/users/{person}", site.a_id);

    let r = app.post(&format!("{account}/ban"), &owner.auth, json!({ "reason": "" })).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = app.post(&format!("{account}/ban"), &owner.auth, json!({ "reason": "spam", "until": null })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["status"], "banned", "{}", r.text);
    assert_eq!((r.body["ban"]["reason"].as_str(), r.body["ban"]["everywhere"].as_bool()), (Some("spam"), Some(false)));
    assert_eq!(r.body["ban"]["until"], Value::Null, "{}", r.text);
    assert_ne!(site.refresh(&site.a, "", &a_refresh).await.status, StatusCode::OK, "A's tokens end at once");
    assert_eq!(site.refresh(&site.b, "", &b_refresh).await.status, StatusCode::OK, "B's stay");
    let r = app.post_empty(&format!("{account}/unban"), &owner.auth).await;
    assert_eq!((r.status, r.body["status"].as_str()), (StatusCode::OK, Some("active")), "{}", r.text);
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM auth_private.account_events WHERE user_id = $1 AND project_id = $2 ORDER BY at, id",
    )
    .bind(person)
    .bind(site.a_id)
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(kinds, ["banned", "unbanned"]);

    // A ban of the person is the workspace's to lift.
    sqlx::query("UPDATE auth.users SET status = 'banned', banned_until = now() + interval '1 day' WHERE id = $1")
        .bind(person)
        .execute(&mut admin)
        .await
        .unwrap();
    let r = app.post_empty(&format!("{account}/unban"), &owner.auth).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::CONFLICT, Some("conflict")), "{}", r.text);
    sqlx::query("UPDATE auth.users SET status = 'active', banned_until = NULL WHERE id = $1")
        .bind(person)
        .execute(&mut admin)
        .await
        .unwrap();

    // One session, then all of them; an unknown session is 404.
    let r = site.sign_in(&site.a, "").await;
    let refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
    let page = app.get(&account, &owner.auth).await;
    let session = page.body["sessions"][0]["id"].as_str().unwrap().to_owned();
    let unknown = Uuid::now_v7();
    let r = app.delete(&format!("{account}/sessions/{unknown}"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let r = app.delete(&format!("{account}/sessions/{session}"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert_ne!(site.refresh(&site.a, "", &refresh).await.status, StatusCode::OK);
    site.sign_in(&site.a, "").await;
    let r = app.post_empty(&format!("{account}/sessions/revoke"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert_eq!(app.get(&account, &owner.auth).await.body["sessions"], json!([]));

    // A token's ban waits for approval; the owner approves and it applies.
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["auth:read", "auth:write"], None).await;
    let r = app.post(&format!("{account}/ban"), &token, json!({ "reason": "abuse" })).await;
    assert_eq!((r.status, r.body["action"].as_str()), (StatusCode::ACCEPTED, Some("user.ban")), "{}", r.text);
    assert_eq!(app.get(&account, &owner.auth).await.body["status"], "active", "nothing before the approval");
    let approval = r.body["id"].as_str().unwrap().to_owned();
    let r = app.post_empty(&format!("/v1/approvals/{approval}/approve"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let page = app.get(&account, &owner.auth).await;
    assert_eq!((page.body["status"].as_str(), page.body["ban"]["reason"].as_str()), (Some("banned"), Some("abuse")));
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// The console mails an account the password link (never in the answer, under the address's limit), writes its
/// attributes (a token only shared ones that name the project as a writer; another project's are unknown) and
/// exports it: human-only, nothing of another project or of the person alone, and audited before the answer.
#[tokio::test]
async fn the_console_mails_a_password_link_writes_attributes_and_exports() {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let ws = owner.workspace_id;
    assert_eq!(site.sign_in(&site.a, "").await.status, StatusCode::OK);
    assert_eq!(site.sign_in(&site.b, "").await.status, StatusCode::OK);
    let mut admin = site.stack.admin().await;
    let person: Uuid = sqlx::query_scalar("SELECT id FROM auth.users WHERE email = $1")
        .bind(EMAIL)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    let account = format!("/v1/projects/{}/users/{person}", site.a_id);

    let r = app.post_empty(&format!("{account}/password-link"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert!(r.text.is_empty(), "{}", r.text);
    let (_, link) = site.mail(EMAIL);
    assert!(link.starts_with(&format!("https://{}/auth/v1/verify", api_host(&site.a))), "{link}");
    let r = app.post_empty(&format!("{account}/password-link"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    let unknown = format!("/v1/projects/{}/users/{}/password-link", site.a_id, Uuid::now_v7());
    assert_eq!(app.post_empty(&unknown, &owner.auth).await.status, StatusCode::NOT_FOUND);

    let define = |path: String, name: &'static str| async move {
        let r = app.post(&path, &owner.auth, json!({ "name": name, "type": "string" })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    };
    define(format!("/v1/workspaces/{ws}/attributes"), "plan").await;
    define(format!("/v1/projects/{}/attributes", site.a_id), "theme").await;
    define(format!("/v1/projects/{}/attributes", site.b_id), "b_only").await;
    let attributes = format!("{account}/attributes");
    let r = app.patch(&attributes, &owner.auth, json!({ "plan": "pro", "theme": "dark" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["attributes"], json!({ "plan": "pro", "theme": "dark" }), "{}", r.text);
    assert_eq!(r.body["id"], json!(person), "the account's page");
    let r = app.patch(&attributes, &owner.auth, json!({ "b_only": "x" })).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("unknown_attribute"), "{}", r.text);
    let (_, token) = app.create_token(&owner.auth, ws, &["auth:read", "auth:write"], None).await;
    let r = app.patch(&attributes, &token, json!({ "plan": "free" })).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("not_writable"), "{}", r.text);
    let r = app.patch(&attributes, &token, json!({ "theme": null })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["attributes"], json!({ "plan": "pro" }), "{}", r.text);

    let export = format!("{account}/export");
    assert_eq!(app.get(&export, &token).await.status, StatusCode::FORBIDDEN);
    let r = app.get(&export, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["account"]["id"], json!(person));
    assert_eq!(r.body["project_id"], json!(site.a_id));
    assert_eq!(r.body["attributes"], json!({ "plan": "pro" }));
    assert!(!r.body["sessions"].as_array().unwrap().is_empty(), "{}", r.text);
    assert!(r.body["sessions"][0].get("user_agent").is_some(), "{}", r.text);
    assert!(r.body.get("person").is_none() && r.body["account"].get("methods").is_none(), "{}", r.text);
    assert!(!r.text.contains(&site.b_id.to_string()), "nothing of B: {}", r.text);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE project_id = $1 AND resource_type = 'end_user' ORDER BY occurred_at, id",
    )
    .bind(site.a_id)
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(
        actions,
        ["user.password_link_sent", "user.attributes_updated", "user.attributes_updated", "user.exported"]
    );
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// How many wait for a lock in the workspace's database.
async fn waiting(site: &Site) -> i64 {
    let sql = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'";
    site.stack.scalar(sql).await
}

/// A moment, between two looks at who waits.
async fn moment() {
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
}

/// The refresh token of hash `hash` that follows `presented`.
fn following<'a>(presented: &'a store::Presented, hash: &'a str) -> store::NewRefresh<'a> {
    let g = &presented.granted;
    store::NewRefresh {
        id: Uuid::now_v7(),
        family_id: g.family_id,
        token_hash: hash,
        user_id: g.profile.holder,
        session_id: g.session_id,
        client_id: &g.client_id,
        project_id: g.project_id,
        scope: &g.scope,
        env: &g.env,
        confidential: presented.confidential,
        step: None,
    }
}

/// A refresh in its two halves: the token is locked and read, then the next one is written and committed.
struct Refreshing {
    conn: Conn,
    /// Its connection, as Postgres names it.
    pid: i64,
    presented: store::Presented,
}

impl Refreshing {
    /// None when there is no such token (any more).
    async fn begin(site: &Site, token: &str) -> Option<Self> {
        let mut conn = connect(&site.stack.app.state, site.stack.owner.workspace_id).await.unwrap();
        let pid = conn.query_one("SELECT to_jsonb(pg_backend_pid())", Vec::new()).await.unwrap();
        let presented = store::lock_refresh(&mut conn, &token_hash(token), "production").await.unwrap()?;
        Some(Self { conn, pid, presented })
    }

    /// Returns the next token.
    async fn end(mut self) -> String {
        let next = new_token().unwrap();
        let hash = token_hash(&next);
        let new = following(&self.presented, &hash);
        store::rotate(&mut self.conn, self.presented.id, &new, "k1", b"sealed").await.unwrap();
        next
    }

    /// Returns once somebody waits for it.
    async fn waited_for(&self, site: &Site) {
        let sql = format!("SELECT count(*) FROM pg_stat_activity WHERE {} = ANY(pg_blocking_pids(pid))", self.pid);
        while site.stack.scalar(&sql).await == 0 {
            moment().await;
        }
    }
}

/// Whoever is signed out while their apps refresh is signed out, also of a single sign-on that stays for other
/// projects, and also when one app refreshes twice while the sign-out waits for another one.
#[tokio::test]
async fn a_refresh_that_has_begun_ends_with_the_sign_out() {
    let site = site().await;
    let (host, secret) = (api_host(&site.a), format!("Bearer {}", site.a_secret));
    let mut admin = site.stack.admin().await;
    for way in ["signOut", "a password from the key", "the person's sessions", "the token revoked"] {
        // Two single sign-ons, each with a token of the other project too.
        let (first, second) = (site.sign_in(&site.a, "").await, site.sign_in(&site.a, "").await);
        let [one, two] = [&first, &second].map(|signed| signed.body["refresh_token"].as_str().unwrap());
        let shared = format!(
            "INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                      project_id, scope, env, confidential, expires_at) \
             SELECT uuidv7(), uuidv7(), sha256('b'::bytea || token_hash), user_id, session_id, '{}', '{}', scope, env, \
                    confidential, expires_at FROM auth_private.refresh_tokens; \
             UPDATE auth_private.sessions SET project_id = NULL",
            site.b, site.b_id
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(shared)).execute(&mut admin).await.unwrap();
        let access = second.body["access_token"].as_str().unwrap();
        let claims = claims_of(access);
        let way_out = async {
            let r = match way {
                "signOut" => {
                    let bearer = format!("Bearer {access}");
                    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
                    site.call(&host, Method::POST, "/auth/v1/logout?scope=global", &headers, None).await
                }
                "a password from the key" => {
                    let path = format!("/auth/v1/admin/users/{}", claims["sub"].as_str().unwrap());
                    let headers = [("authorization", secret.as_str())];
                    site.call(&host, Method::PUT, &path, &headers, Some(json!({ "password": PASSWORD }))).await
                }
                "the token revoked" => {
                    let headers = [("content-type", "application/x-www-form-urlencoded")];
                    let form = format!("token={one}&client_id={}", site.a);
                    let path = "/auth/v1/oauth/revoke";
                    site.call_from("203.0.113.7:40000", &host, Method::POST, path, &headers, Some(form)).await
                }
                _ => {
                    let (state, workspace) = (&site.stack.app.state, site.stack.owner.workspace_id);
                    let person = "SELECT DISTINCT user_id::text FROM auth_private.sessions".to_owned();
                    let person = site.stack.text(person).await.parse().unwrap();
                    let mut conn = connect(state, workspace).await.unwrap();
                    let ended = users::revoke_sessions(&mut conn, person).await.unwrap();
                    assert!(ended.is_some_and(|ended| !ended.is_empty()));
                    return;
                }
            };
            assert!(r.status.is_success(), "{way}: {}", r.text);
        };
        let first = Refreshing::begin(&site, one).await.unwrap();
        let refreshes = async {
            first.waited_for(&site).await;
            if way == "the token revoked" {
                first.end().await;
                return;
            }
            let second = Refreshing::begin(&site, two).await.unwrap();
            let next = first.end().await;
            second.waited_for(&site).await;
            // The first app at once again: it waits for the sign-out too, and then there is no token.
            let again = Refreshing::begin(&site, &next);
            tokio::pin!(again);
            let mut begun = None;
            while begun.is_none() && waiting(&site).await < 2 {
                begun = tokio::time::timeout(std::time::Duration::from_millis(5), &mut again).await.ok();
            }
            second.end().await;
            let begun = match begun {
                Some(begun) => begun,
                None => again.await,
            };
            if let Some(again) = begun {
                again.end().await;
            }
        };
        tokio::join!(way_out, refreshes);
        let left = async |project: Uuid| {
            let sql = "SELECT count(*) FROM auth_private.refresh_tokens WHERE rotated_at IS NULL AND project_id =";
            site.stack.scalar(&format!("{sql} '{project}'")).await
        };
        let expected = match way {
            "the token revoked" => (1, 2),
            "the person's sessions" => (0, 0),
            _ => (0, 2),
        };
        assert_eq!((left(site.a_id).await, left(site.b_id).await), expected, "{way}");
        sqlx::raw_sql("DELETE FROM auth_private.sessions").execute(&mut admin).await.unwrap();
    }
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// A new password and a sign-in hold the person's row, one after the other. So the new one ends the sign-ins that had
/// begun, wherever it is set, and the first proof of an address does too.
#[tokio::test]
async fn a_new_password_ends_the_sign_ins_that_have_begun() {
    let site = site().await;
    let (host, secret) = (api_host(&site.a), format!("Bearer {}", site.a_secret));
    let apikey = ("apikey", site.a.as_str());
    let mut admin = site.stack.admin().await;
    let state = &site.stack.app.state;
    let hash = state.passwords.hash(PASSWORD.to_owned()).await.unwrap();
    let new = json!({ "password": "copper meadow drum nine" });
    let begun = "WITH s AS (INSERT INTO auth_private.sessions (id, user_id, project_id, token_hash, amr, expires_at) \
                            SELECT uuidv7(), user_id, project_id, sha256(token_hash), '{begun}', expires_at \
                              FROM auth_private.sessions RETURNING id) \
                 INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                          project_id, scope, env, confidential, expires_at) \
                 SELECT uuidv7(), uuidv7(), sha256(t.token_hash), t.user_id, s.id, t.client_id, t.project_id, t.scope, \
                        t.env, t.confidential, t.expires_at FROM auth_private.refresh_tokens t, s";
    for way in ["updateUser", "the key", "the pages", "the first proof"] {
        let signed = site.sign_in(&site.a, "").await;
        let access = signed.body["access_token"].as_str().unwrap();
        let claims = claims_of(access);
        let (person, session) = (claims["sub"].as_str().unwrap(), claims["sid"].as_str().unwrap().parse().unwrap());
        let mut code = String::new();
        if way == "the first proof" {
            sqlx::raw_sql("UPDATE auth.users SET email_verified = false").execute(&mut admin).await.unwrap();
            let r = site.call(&host, Method::POST, "/auth/v1/otp", &[apikey], Some(json!({ "email": EMAIL }))).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            code = site.mail(EMAIL).0;
        }
        let set = async {
            let r = match way {
                "updateUser" => {
                    let bearer = format!("Bearer {access}");
                    let headers = [apikey, ("authorization", bearer.as_str())];
                    site.call(&host, Method::PUT, "/auth/v1/user", &headers, Some(new.clone())).await
                }
                "the key" => {
                    let path = format!("/auth/v1/admin/users/{person}");
                    let headers = [("authorization", secret.as_str())];
                    site.call(&host, Method::PUT, &path, &headers, Some(new.clone())).await
                }
                "the pages" => {
                    let mut conn = connect(state, site.stack.owner.workspace_id).await.unwrap();
                    let person = person.parse().unwrap();
                    let set = store::set_password(&mut conn, person, &hash, EMAIL, session, None).await;
                    assert!(set.unwrap().is_some_and(|written| !written.ended.is_empty()));
                    return;
                }
                _ => {
                    let body = json!({ "type": "email", "email": EMAIL, "token": code });
                    site.call(&host, Method::POST, "/auth/v1/verify", &[apikey], Some(body)).await
                }
            };
            assert_eq!(r.status, StatusCode::OK, "{way}: {}", r.text);
        };
        site.stack.meanwhile(begun, set).await;
        let left = "SELECT count(*) FROM auth_private.sessions WHERE amr = '{begun}'";
        assert_eq!(site.stack.scalar(left).await, 0, "{way}");
        let over = "DELETE FROM auth_private.sessions; DELETE FROM auth_private.project_passwords";
        sqlx::raw_sql(over).execute(&mut admin).await.unwrap();
    }
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// The other way around: a password that is no longer the one that counts opens nothing, also when somebody replaces it
/// while a sign-in hashes. A new hash of the same password is no new one.
#[tokio::test]
async fn a_password_that_is_replaced_during_a_sign_in_opens_nothing() {
    let site = site().await;
    let mut admin = site.stack.admin().await;
    let own = format!(
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
         SELECT '{}', user_id, hash FROM auth_private.passwords",
        site.a_id
    );
    for (meanwhile, opens) in [
        ("UPDATE auth_private.passwords SET hash = hash", true),
        ("UPDATE auth_private.passwords SET updated_at = now()", false),
        // The account gets one of its own, and from here on that one counts.
        (own.as_str(), false),
        ("UPDATE auth_private.project_passwords SET hash = hash", true),
        ("UPDATE auth_private.project_passwords SET updated_at = now()", false),
        ("DELETE FROM auth_private.project_passwords", false),
        ("DELETE FROM auth_private.passwords", false),
    ] {
        let r = site.stack.meanwhile(meanwhile, site.sign_in(&site.a, "")).await;
        let sessions = site.stack.scalar("SELECT count(*) FROM auth_private.sessions").await;
        let failed = "SELECT count(*) FROM auth_private.attempts WHERE kind = 'password_user'";
        let failed = site.stack.scalar(failed).await;
        let expected = if opens { (StatusCode::OK, 1, 0) } else { (StatusCode::BAD_REQUEST, 0, 1) };
        assert_eq!((r.status, sessions, failed), expected, "{meanwhile}: {}", r.text);
        if !opens {
            assert_eq!(r.body["code"], "invalid_credentials", "{meanwhile}: {}", r.text);
        }
        let over = "DELETE FROM auth_private.sessions; DELETE FROM auth_private.attempts";
        sqlx::raw_sql(over).execute(&mut admin).await.unwrap();
    }
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// An account that joins its person locks the user, the sessions and the tokens, and so does a refresh: the second of
/// the two waits, and Postgres need not end one of them.
#[tokio::test]
async fn a_refresh_and_a_joining_account_do_not_wait_for_each_other() {
    let site = site().await;
    let signed = site.sign_in(&site.a, "").await;
    let token = signed.body["refresh_token"].as_str().unwrap();
    let mut join = site.stack.admin().await;
    sqlx::raw_sql("BEGIN; SELECT 1 FROM auth.users FOR UPDATE").execute(&mut join).await.unwrap();
    let (refreshed, ()) = tokio::join!(site.refresh(&site.a, "", token), async {
        while waiting(&site).await == 0 {
            moment().await;
        }
        let rest = "UPDATE auth_private.sessions SET last_seen_at = now(); \
                    UPDATE auth_private.refresh_tokens SET scope = scope; COMMIT";
        sqlx::raw_sql(rest).execute(&mut join).await.unwrap();
    });
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text);
    let again = site.refresh(&site.a, "", refreshed.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    join.close().await.ok();
    site.stack.teardown().await;
}

/// A code redeemed while its session ends stores no token: it is a code that is not known, and no error of ours.
#[tokio::test]
async fn a_code_redeemed_while_its_session_ends_stores_no_token() {
    let site = site().await;
    let signed = site.sign_in(&site.a, "").await;
    let token = signed.body["refresh_token"].as_str().unwrap();
    let Refreshing { mut conn, presented, .. } = Refreshing::begin(&site, token).await.unwrap();
    conn.rollback().await.unwrap();
    let new = following(&presented, "00");
    let mut admin = site.stack.admin().await;
    sqlx::raw_sql("BEGIN; DELETE FROM auth_private.sessions").execute(&mut admin).await.unwrap();
    let (stored, ()) = tokio::join!(store::create_refresh(&mut conn, &new), async {
        while waiting(&site).await == 0 {
            moment().await;
        }
        sqlx::raw_sql("COMMIT").execute(&mut admin).await.unwrap();
    });
    assert!(!stored.unwrap(), "it ended meanwhile");
    assert!(!store::create_refresh(&mut conn, &new).await.unwrap(), "it has ended");
    drop(conn);
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// Every way out tells the Data API exactly what ended (fleet-protocol.md "Data API service"): with the API on
/// for A, the account signs in twice, leaves by one way, and the entries written since name exactly the sessions
/// that ended (the one that must stay is not among them); a ban and a deletion close the account before and after.
#[tokio::test]
async fn every_way_out_tells_the_data_api_what_ended() {
    #[derive(Clone, Copy, Debug)]
    enum Way {
        LogoutLocal,
        LogoutOthers,
        LogoutGlobal,
        OwnPassword,
        KeyPassword,
        KeyBan,
        ConsoleEndOne,
        ConsoleRevoke,
        ConsoleBan,
        WorkspaceRevoke,
        KeyDelete,
    }
    // (way, the sessions of the two that end, whether the account is closed)
    let table: &[(Way, &[usize], bool)] = &[
        (Way::LogoutLocal, &[0], false),
        (Way::LogoutOthers, &[1], false),
        (Way::LogoutGlobal, &[0, 1], false),
        (Way::OwnPassword, &[1], false),
        (Way::KeyPassword, &[0, 1], false),
        (Way::KeyBan, &[0, 1], true),
        (Way::ConsoleEndOne, &[0], false),
        (Way::ConsoleRevoke, &[0, 1], false),
        (Way::ConsoleBan, &[], true),
        (Way::WorkspaceRevoke, &[0, 1], false),
        (Way::KeyDelete, &[], true),
    ];
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    {
        let mut conn = app.owner_db.acquire().await.unwrap();
        let row = oxarium_backend::repo::data_api::DataApiRow {
            enabled: true,
            server_bypasses_rls: Some(false),
            ..oxarium_backend::repo::data_api::DataApiRow::defaults(site.a_id)
        };
        oxarium_backend::repo::data_api::put(&mut conn, &row).await.unwrap();
    }
    oxarium_backend::service::data_revocations::refresh(&app.state).await;
    let host = api_host(&site.a);
    let secret = format!("Bearer {}", site.a_secret);
    let newer = "another long and unusual pass";
    let last_seq = || async {
        sqlx::query_scalar::<_, i64>("SELECT coalesce(max(seq), 0) FROM data_revocations")
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };
    for &(way, ending, closed) in table {
        // Each way starts with exactly the two sessions it signs in.
        let mut admin = site.stack.admin().await;
        sqlx::query("DELETE FROM auth_private.sessions").execute(&mut admin).await.unwrap();
        admin.close().await.ok();
        let first = site.sign_in(&site.a, "").await;
        let second = site.sign_in(&site.a, "").await;
        assert_eq!((first.status, second.status), (StatusCode::OK, StatusCode::OK), "{way:?}: {}", second.text);
        let claims = [
            claims_of(first.body["access_token"].as_str().unwrap()),
            claims_of(second.body["access_token"].as_str().unwrap()),
        ];
        let sessions: Vec<Uuid> =
            claims.iter().map(|c| Uuid::parse_str(c["session_id"].as_str().unwrap()).unwrap()).collect();
        let sub = Uuid::parse_str(claims[0]["sub"].as_str().unwrap()).unwrap();
        let access = first.body["access_token"].as_str().unwrap().to_owned();
        let bearer = format!("Bearer {access}");
        let user = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
        let key = [("authorization", secret.as_str())];
        let account = format!("/v1/projects/{}/users/{sub}", site.a_id);
        let since = last_seq().await;
        let r = match way {
            Way::LogoutLocal => site.call(&host, Method::POST, "/auth/v1/logout?scope=local", &user, None).await,
            Way::LogoutOthers => site.call(&host, Method::POST, "/auth/v1/logout?scope=others", &user, None).await,
            Way::LogoutGlobal => site.call(&host, Method::POST, "/auth/v1/logout?scope=global", &user, None).await,
            Way::OwnPassword => {
                site.call(&host, Method::PUT, "/auth/v1/user", &user, Some(json!({ "password": newer }))).await
            }
            Way::KeyPassword => {
                let path = format!("/auth/v1/admin/users/{sub}");
                site.call(&host, Method::PUT, &path, &key, Some(json!({ "password": newer }))).await
            }
            Way::KeyBan => {
                let path = format!("/auth/v1/admin/users/{sub}");
                site.call(&host, Method::PUT, &path, &key, Some(json!({ "ban_duration": "24h" }))).await
            }
            Way::KeyDelete => {
                let path = format!("/auth/v1/admin/users/{sub}");
                site.call(&host, Method::DELETE, &path, &key, Some(json!({ "should_soft_delete": true }))).await
            }
            Way::ConsoleEndOne | Way::ConsoleRevoke | Way::ConsoleBan | Way::WorkspaceRevoke => {
                let r = match way {
                    Way::ConsoleEndOne => app.delete(&format!("{account}/sessions/{}", sessions[0]), &owner.auth).await,
                    Way::ConsoleRevoke => app.post_empty(&format!("{account}/sessions/revoke"), &owner.auth).await,
                    Way::ConsoleBan => {
                        app.post(&format!("{account}/ban"), &owner.auth, json!({ "reason": "spam" })).await
                    }
                    _ => {
                        let path = format!("/v1/workspaces/{}/users/{sub}/sessions/revoke", owner.workspace_id);
                        app.post_empty(&path, &owner.auth).await
                    }
                };
                assert!(r.status.is_success(), "{way:?}: {}", r.text);
                Answer { status: r.status, headers: HeaderMap::new(), body: Value::Null, text: r.text }
            }
        };
        assert!(r.status.is_success(), "{way:?}: {}", r.text);
        // Project, sessions, account, and the kind of address whose tokens alone it refuses.
        type Told = (Uuid, Option<Vec<Uuid>>, Option<Uuid>, Option<String>);
        let rows: Vec<Told> = sqlx::query_as(
            "SELECT project_id, session_ids, sub, env FROM data_revocations WHERE seq > $1 ORDER BY seq",
        )
        .bind(since)
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
        assert!(rows.iter().all(|r| r.0 == site.a_id), "{way:?}: only A has the API on: {rows:?}");
        assert!(rows.iter().all(|r| r.3.is_none()), "{way:?}: at a preview's address too: {rows:?}");
        let mut told: Vec<Uuid> = rows.iter().flat_map(|r| r.1.clone().unwrap_or_default()).collect();
        told.sort();
        told.dedup();
        let mut expected: Vec<Uuid> = ending.iter().map(|&i| sessions[i]).collect();
        expected.sort();
        assert_eq!(told, expected, "{way:?}: exactly the sessions that ended");
        let subs: Vec<Uuid> = rows.iter().filter_map(|r| r.2).collect();
        assert_eq!(subs, if closed { vec![sub, sub] } else { vec![] }, "{way:?}: closed before and after");
        // Back to where the next way starts.
        match way {
            Way::OwnPassword | Way::KeyPassword => {
                let path = format!("/auth/v1/admin/users/{sub}");
                let r = site.call(&host, Method::PUT, &path, &key, Some(json!({ "password": PASSWORD }))).await;
                assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            }
            Way::KeyBan => {
                let path = format!("/auth/v1/admin/users/{sub}");
                let r = site.call(&host, Method::PUT, &path, &key, Some(json!({ "ban_duration": "none" }))).await;
                assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            }
            Way::ConsoleBan => {
                let r = app.post_empty(&format!("{account}/unban"), &owner.auth).await;
                assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            }
            _ => {}
        }
    }
    site.stack.teardown().await;
}

/// A5 `deleteUser`: soft, the id stays and the account has no way in and no second step, its address free for a new
/// one; for good, nothing of it stays. A person's account in B is not touched.
#[tokio::test]
async fn delete_user_soft_keeps_the_id_and_no_way_in() {
    let site = site().await;
    let host = api_host(&site.a);
    let good = format!("Bearer {}", site.a_secret);
    let admin = |method: Method, path: String, body: Option<Value>| {
        let (host, good, site) = (host.clone(), good.clone(), &site);
        async move { site.call(&host, method, &path, &[("authorization", good.as_str())], body).await }
    };
    let at_a = site.sign_in(&site.a, "").await;
    assert_eq!(at_a.status, StatusCode::OK, "{}", at_a.text);
    let id = at_a.body["user"]["id"].as_str().unwrap().to_owned();
    let access = at_a.body["access_token"].as_str().unwrap().to_owned();
    let refresh = at_a.body["refresh_token"].as_str().unwrap().to_owned();
    let path = format!("/auth/v1/admin/users/{id}");
    // A second step in A and in B.
    let mut db = site.stack.admin().await;
    let made = sqlx::query(
        "INSERT INTO auth_private.factors (id, user_id, project_id, kind, verified_at, key_id, sealed) \
         SELECT gen_random_uuid(), user_id, project_id, 'totp', now(), 'k', '\\x00' FROM auth.consents \
          WHERE coalesce(subject, user_id) = $1::uuid",
    )
    .bind(&id)
    .execute(&mut db)
    .await
    .unwrap();
    assert_eq!(made.rows_affected(), 2);
    db.close().await.ok();

    let r = admin(Method::DELETE, path.clone(), Some(json!({ "should_soft_delete": true }))).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &json!({})), "{}", r.text);
    for (project, left) in [(site.a_id, 0), (site.b_id, 1)] {
        let factors = format!("SELECT count(*) FROM auth_private.factors WHERE project_id = '{project}'");
        assert_eq!(site.stack.scalar(&factors).await, left);
    }
    // Visible where the id is the point.
    let r = admin(Method::GET, path.clone(), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body["deleted_at"].is_string(), "{}", r.text);
    assert!(r.body["email"].as_str().unwrap_or("").is_empty(), "{}", r.text);
    assert!(r.body["user_metadata"].get("plan").is_none(), "{}", r.text);
    // No way in: by token, by refresh; and an update finds nothing.
    assert_ne!(site.get_user(&site.a, "", &access).await.status, StatusCode::OK);
    assert_ne!(site.refresh(&site.a, "", &refresh).await.status, StatusCode::OK);
    let r = admin(Method::PUT, path.clone(), Some(json!({ "user_metadata": { "x": 1 } }))).await;
    assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::NOT_FOUND, Some("user_not_found")), "{}", r.text);
    let r = admin(Method::DELETE, path.clone(), Some(json!({ "should_soft_delete": true }))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    // B and the person, as before.
    assert_eq!(site.sign_in(&site.b, "").await.status, StatusCode::OK);
    // The address is free: the person who signs in enters A again, with a new id.
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let new_id = r.body["user"]["id"].as_str().unwrap().to_owned();
    assert_ne!(new_id, id);
    assert_eq!(admin(Method::GET, path.clone(), None).await.body["id"], json!(id), "the old one stays deleted");

    // For good: the deleted one, and the new one without a body at all.
    let r = admin(Method::DELETE, path.clone(), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = admin(Method::GET, path.clone(), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let r = admin(Method::DELETE, format!("/auth/v1/admin/users/{new_id}"), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let again = json!({ "email": EMAIL, "id": new_id });
    let r = admin(Method::POST, "/auth/v1/admin/users".to_owned(), Some(again)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "no id is given out twice: {}", r.text);
    assert_eq!(site.sign_in(&site.b, "").await.status, StatusCode::OK, "B untouched");
    site.stack.teardown().await;
}

/// `signInWithOAuth`'s door (auth.md "Phase A provider calls (A6)"): `/authorize` checks what the
/// app asks for and sends the browser to the sign-in host with a sealed flow, without a cookie
/// of its own; the start there binds the flow to the browser and sends it on to the provider.
#[tokio::test]
async fn authorize_seals_the_apps_flow_and_the_start_sends_it_to_the_provider() {
    // A provider origin of the tests: GitHub's authorization URL needs no round trip.
    let site = site_with(|vars| {
        vars.insert("AUTH_PROVIDER_ORIGIN".into(), "http://127.0.0.1:9".into());
    })
    .await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let providers = json!([
        { "key": "github", "enabled": true, "client_id": "gh-client", "client_secret": "github-secret-value-1",
          "app_scopes": ["repo"] },
        { "key": "microsoft", "enabled": true, "client_id": "ms-app", "client_secret": "ms-secret-value-1" },
    ]);
    let body = json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true },
                       "providers": providers });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    let host = api_host(&site.a);
    let (site, host) = (&site, host.as_str());
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let challenge = BASE64URL_NOPAD.encode(&[7u8; 32]);
    let authorize = |query: String| {
        let path = format!("/auth/v1/authorize?{query}");
        async move { site.call(host, Method::GET, &path, &[], None).await }
    };

    // What an app may not ask: a 400 as JSON, and no redirect anywhere.
    let ok = format!("provider=github&redirect_to={}", enc(CALLBACK));
    for (query, code, message) in [
        ("provider=gitlab".to_owned(), "validation_failed", "Unsupported provider: provider is not enabled"),
        ("provider=microsoft".to_owned(), "validation_failed", "Unsupported provider: provider is not enabled"),
        ("provider=".to_owned(), "validation_failed", "Unsupported provider: provider is not enabled"),
        (
            format!("provider=github&redirect_to={}", enc("https://evil.example/cb")),
            "validation_failed",
            "redirect_to is not one of the environment's redirect URIs",
        ),
        (
            format!("{ok}&code_challenge={challenge}&code_challenge_method=plain"),
            "validation_failed",
            "code_challenge_method must be s256",
        ),
        (
            format!("{ok}&code_challenge=short&code_challenge_method=s256"),
            "validation_failed",
            "code_challenge is not valid",
        ),
        (
            format!("{ok}&scopes=admin:org"),
            "validation_failed",
            "Scope admin:org is not allowed for this provider: a workspace admin adds it to the provider's app_scopes",
        ),
        (format!("{ok}&state=mine"), "validation_failed", "A parameter of the provider's that is ours was sent"),
        (
            format!("{ok}&Redirect_URI=https://evil.example"),
            "validation_failed",
            "A parameter of the provider's that is ours was sent",
        ),
        (format!("{ok}&login_hint={}", "a".repeat(1100)), "validation_failed", "Too many parameters for the provider"),
        (
            format!("{}&{}", ok, (0..11).map(|i| format!("p{i}=v")).collect::<Vec<_>>().join("&")),
            "validation_failed",
            "Too many parameters for the provider",
        ),
        (
            format!("provider=github&redirect_to={}", enc(&format!("{CALLBACK}?sb_flow_id=x"))),
            "validation_failed",
            "sb_flow_id is not valid",
        ),
    ] {
        let r = authorize(query.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{query}: {}", r.text);
        assert_eq!((r.body["error_code"].as_str(), r.body["msg"].as_str()), (None, None), "{query}: {}", r.text);
        assert_eq!((r.body["code"].as_str(), r.body["message"].as_str()), (Some(code), Some(message)), "{query}");
        assert!(r.headers.get("location").is_none() && r.headers.get("set-cookie").is_none(), "{query}");
    }

    // GoTrue's names: `azure` is our microsoft (not configured with a tenant here, but on).
    let r = authorize(format!("provider=azure&redirect_to={}", enc(CALLBACK))).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
    let to = r.headers["location"].to_str().unwrap();
    assert!(to.starts_with(&format!("https://{HOST}/signin/microsoft/start?flow=")), "{to}");

    // The flow: no cookie on the API host, not cached, to the sign-in host's start of this provider.
    let query = format!(
        "provider=github&redirect_to={}&scopes=repo+read:user&code_challenge={challenge}&code_challenge_method=s256\
         &prompt=select_account&allow_signup=false",
        enc(&format!("{CALLBACK}?sb_flow_id=flow-0123456789"))
    );
    let r = authorize(query).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
    assert!(r.headers.get("set-cookie").is_none());
    assert_eq!(r.headers["cache-control"], "no-store");
    let location = r.headers["location"].to_str().unwrap().to_owned();
    let start = location.strip_prefix(&format!("https://{HOST}")).expect("the sign-in host").to_owned();
    assert!(start.starts_with("/signin/github/start?flow="), "{start}");

    // The start: 303 to GitHub with the app's scope and parameters, and the state in a cookie.
    let r = site.call(HOST, Method::GET, &start, &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    assert_eq!(to.origin().ascii_serialization(), "http://127.0.0.1:9");
    assert_eq!(to.path(), "/github.com/login/oauth/authorize");
    let q: std::collections::HashMap<String, String> = to.query_pairs().into_owned().collect();
    assert_eq!(q["scope"], "read:user user:email repo", "the record's scopes, then the app's: {to}");
    assert_eq!((q["prompt"].as_str(), q["allow_signup"].as_str()), ("select_account", "false"));
    assert_eq!(q["redirect_uri"], format!("https://{HOST}/signin/github/callback"));
    assert_ne!(q["code_challenge"], challenge, "the app's challenge stays ours; GitHub gets its own");
    assert_eq!(q.keys().filter(|k| *k == "state").count(), 1);
    let cookies: Vec<&str> = r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap()).collect();
    assert!(cookies.iter().any(|c| c.starts_with("__Host-oxa_pre=")), "{cookies:?}");
    let pending = cookies.iter().find(|c| c.starts_with("__Host-oxa_g=")).expect("the state's cookie");
    assert!(pending.contains("HttpOnly") && pending.contains("Secure"), "{pending}");
    assert!(!pending.contains("select_account"), "the provider's parameters stay out of the cookie: {pending}");

    // The flow is this provider's, unchanged, and fresh.
    let flow = start.split_once("flow=").unwrap().1.to_owned();
    let r = site.call(HOST, Method::GET, &format!("/signin/microsoft/start?flow={flow}"), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "another provider's start: {}", r.text);
    let mut changed = flow.clone();
    let last = changed.pop().unwrap();
    changed.push(if last == 'A' { 'B' } else { 'A' });
    let r = site.call(HOST, Method::GET, &format!("/signin/github/start?flow={changed}"), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "a changed flow: {}", r.text);
    assert!(r.headers.get("location").is_none());

    // The project turns GitHub off: neither the door nor a flow begun before it gets through.
    let set = json!({ "disabled_methods": ["github"] });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let r = authorize(format!("provider=github&redirect_to={}", enc(CALLBACK))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = site.call(HOST, Method::GET, &start, &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(r.headers.get("location").is_none());
}

/// The provider's answer to an app's flow ends at the app (auth.md "Phase A provider calls (A6)"):
/// a code for PKCE or the tokens in the fragment, errors in our words in the query and the
/// fragment, and a page only without the browser that left. A new GitHub login whose address no
/// account of the project has is a new account at once, confirmed outside, and joins nobody.
#[tokio::test]
async fn an_apps_provider_flow_ends_at_the_app_with_a_code_tokens_or_an_error() {
    let github = common::github::GitHub::start().await;
    let (origin, host) = (github.base.clone(), github.host().to_owned());
    let site = site_with(move |vars| {
        vars.insert("AUTH_PROVIDER_ORIGIN".into(), origin);
        vars.insert("OUTBOUND_ALLOW_HOSTS".into(), host);
    })
    .await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let body = json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true },
                       "providers": [{ "key": "github", "enabled": true, "client_id": "gh-client",
                                       "client_secret": "gh-secret" }] });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    let api = api_host(&site.a);
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let back_to = format!("{CALLBACK}?sb_flow_id=flow-0123456789");

    // To GitHub and back: the authorization URL, and the cookies of the browser that left.
    struct Left {
        authorize: String,
        cookies: String,
    }
    let leave = |pkce: bool| {
        let (site, api, back_to) = (&site, api.as_str(), back_to.as_str());
        async move {
            let mut query = format!("provider=github&redirect_to={}", enc(back_to));
            if pkce {
                query.push_str(&format!("&code_challenge={challenge}&code_challenge_method=S256"));
            }
            let r = site.call(api, Method::GET, &format!("/auth/v1/authorize?{query}"), &[], None).await;
            assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
            let start = r.headers["location"].to_str().unwrap().replace(&format!("https://{HOST}"), "");
            let r = site.call(HOST, Method::GET, &start, &[], None).await;
            assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
            let cookies: Vec<String> = r
                .headers
                .get_all("set-cookie")
                .iter()
                .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
                .collect();
            Left { authorize: r.headers["location"].to_str().unwrap().to_owned(), cookies: cookies.join("; ") }
        }
    };
    let back = |left: &Left, query: String| {
        let (site, cookies) = (&site, left.cookies.clone());
        async move {
            let path = format!("/signin/github/callback?{query}");
            site.call(HOST, Method::GET, &path, &[("cookie", cookies.as_str())], None).await
        }
    };
    let state_of = |left: &Left| {
        let url = url::Url::parse(&left.authorize).unwrap();
        url.query_pairs().find(|(k, _)| k == "state").unwrap().1.into_owned()
    };
    let accounts = "SELECT count(*) FROM auth.consents";
    let before = site.stack.scalar(accounts).await;

    // Another browser than the one that left: A3's page, nothing made, no app to go to.
    let left = leave(true).await;
    let answer = github.approve(&left.authorize, 501, "new@example.test", true);
    let r = site.call(HOST, Method::GET, &format!("/signin/github/callback?{answer}"), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(r.headers.get("location").is_none());
    assert_eq!(site.stack.scalar(accounts).await, before);

    // The person says no at GitHub: `access_denied` without a code, in our words, `sb_flow_id` kept.
    let left = leave(true).await;
    let query = format!("state={}&error=access_denied&error_description=%3Cscript%3Eevil", state_of(&left));
    let r = back(&left, query).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    assert!(to.as_str().starts_with(&format!("{back_to}&error=access_denied&error_description=")), "{to}");
    assert!(!to.as_str().contains("evil") && !to.as_str().contains("error_code"), "{to}");
    let fragment: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(to.fragment().unwrap().as_bytes()).into_owned().collect();
    assert_eq!(fragment["error"], "access_denied");
    assert_eq!(fragment["error_description"], "The sign-in with GitHub was not allowed");

    // GitHub cannot redeem the code: `server_error`, `unexpected_failure`.
    let left = leave(true).await;
    let answer = github.approve(&left.authorize, 501, "new@example.test", true);
    let r = back(&left, answer.replace("code=ghcode-", "code=other-")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let to = r.headers["location"].to_str().unwrap();
    assert!(to.contains("?sb_flow_id=flow-0123456789&error=server_error&error_code=unexpected_failure"), "{to}");

    // A new GitHub login with PKCE: a code, no page and no code by mail; the session is the app's alone.
    let left = leave(true).await;
    let answer = github.approve(&left.authorize, 501, "new@example.test", true);
    let counts = || site.stack.app.state.wsdb.counts();
    let before = counts();
    let r = back(&left, answer).await;
    let after = counts();
    // The callback's cost (auth.md "Limits and cost"): five round trips, four of which must write: who
    // signs in (its identity updates find no row for a new login: it writes nothing), the new account, the
    // session, the consent and the code.
    assert_eq!((after.0 - before.0, after.1 - before.1), (5, 4), "a new account with PKCE");
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let set: Vec<&str> = r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap()).collect();
    assert!(set.iter().all(|c| c.starts_with("__Host-oxa_g=;")), "no session of the pages: {set:?}");
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    assert!(to.as_str().starts_with(&format!("{back_to}&code=")), "{to}");
    assert!(to.fragment().is_none());
    let code = to.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();
    let exchange = json!({ "auth_code": code, "code_verifier": verifier });
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["email"], "new@example.test", "{}", r.text);
    let mails = site.stack.app.state.mailer.captured();
    assert!(mails.iter().all(|m| m.to != "new@example.test"), "no mail");
    let mut admin = site.stack.admin().await;
    let (confirmed, person): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT c.confirmed_by, u.email FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND c.email = 'new@example.test'",
    )
    .bind(site.a_id)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!((confirmed.as_deref(), person), (Some("outside"), None), "an account of its own, joined to nobody");
    let identities = format!(
        "SELECT count(*) FROM auth.identities WHERE provider = 'github' AND subject = '501' AND project_id = '{}'",
        site.a_id
    );
    assert_eq!(site.stack.scalar(&identities).await, 1);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.users WHERE email = 'new@example.test'").await, 0);

    // The identity again, without PKCE: the same account, the tokens in the fragment, no `type`.
    let left = leave(false).await;
    let answer = github.approve(&left.authorize, 501, "renamed@example.test", true);
    let before = counts();
    let r = back(&left, answer).await;
    let after = counts();
    // Two round trips: who signs in, then the session. The first writes the identity's address and last
    // sign-in in its own transaction, but under a SELECT tag, which the count of commits does not see: so one
    // commit is counted, and the identity's write is checked below.
    assert_eq!((after.0 - before.0, after.1 - before.1), (2, 1), "a known identity, tokens in the fragment");
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let renamed = format!(
        "SELECT count(*) FROM auth.identities WHERE provider = 'github' AND subject = '501' AND project_id = '{}' \
            AND email = 'renamed@example.test' AND last_sign_in_at > now() - interval '1 minute'",
        site.a_id
    );
    assert_eq!(site.stack.scalar(&renamed).await, 1, "who signs in wrote the identity");
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let fragment: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(to.fragment().unwrap().as_bytes()).into_owned().collect();
    assert!(fragment.contains_key("access_token") && fragment.contains_key("refresh_token"), "{to}");
    assert!(!fragment.contains_key("type"), "{to}");
    assert_eq!(to.query(), Some("sb_flow_id=flow-0123456789"));
    let r = site.get_user(&site.a, "", &fragment["access_token"]).await;
    assert_eq!(r.body["email"], "new@example.test", "the account keeps its address: {}", r.text);
    assert_eq!(site.stack.scalar(&identities).await, 1);

    // A closed project makes no account: `signup_disabled`, and nothing is left behind.
    let set = json!({ "api_auth": { "signup": "closed" } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let before = site.stack.scalar(accounts).await;
    let left = leave(true).await;
    let answer = github.approve(&left.authorize, 502, "closed@example.test", true);
    let r = back(&left, answer).await;
    let to = r.headers["location"].to_str().unwrap();
    assert!(to.contains("error=access_denied&error_code=signup_disabled"), "{to}");
    assert_eq!(site.stack.scalar(accounts).await, before);
}

/// A GitHub login whose address has an account in the project (auth.md "Phase A provider calls (A6)", who
/// signs in 4): no session before a code mailed to the address, typed on A3's page in the browser that left,
/// which names the app and offers no password; the code is no `verifyOtp` code. Then the identity is the
/// person's and the flow ends at the app with a refresh, after the form post.
#[tokio::test]
async fn an_address_with_an_account_here_proves_itself_with_a_code_before_an_apps_github_login() {
    let github = common::github::GitHub::start().await;
    let (origin, host) = (github.base.clone(), github.host().to_owned());
    let site = site_with(move |vars| {
        vars.insert("AUTH_PROVIDER_ORIGIN".into(), origin);
        vars.insert("OUTBOUND_ALLOW_HOSTS".into(), host);
    })
    .await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let body = json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true },
                       "providers": [{ "key": "github", "enabled": true, "client_id": "gh-client",
                                       "client_secret": "gh-secret" }] });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    let api = api_host(&site.a);
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let query =
        format!("provider=github&redirect_to={}&code_challenge={challenge}&code_challenge_method=s256", enc(CALLBACK));
    let r = site.call(&api, Method::GET, &format!("/auth/v1/authorize?{query}"), &[], None).await;
    let start = r.headers["location"].to_str().unwrap().replace(&format!("https://{HOST}"), "");
    let r = site.call(HOST, Method::GET, &start, &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let cookies: Vec<String> = r
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect();
    let cookies = cookies.join("; ");
    let answer = github.approve(r.headers["location"].to_str().unwrap(), 777, EMAIL, true);
    let grants = "SELECT count(*) FROM auth_private.grants";
    let before = site.stack.scalar(grants).await;

    // The page: the address, the code, no password; no session and no code for the app yet.
    let page = site
        .call(HOST, Method::GET, &format!("/signin/github/callback?{answer}"), &[("cookie", cookies.as_str())], None)
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.text.contains("Connect your GitHub account") && page.text.contains(EMAIL), "{}", page.text);
    assert!(!page.text.contains("name=\"password\""), "an app's flow offers no password: {}", page.text);
    assert!(page.headers.get("location").is_none());
    assert_eq!(site.stack.scalar(grants).await, before);
    // Nothing is written for the login, and the account's password still opens it.
    let written = "SELECT count(*) FROM auth.identities WHERE provider = 'github' AND subject = '777'";
    assert_eq!(site.stack.scalar(written).await, 0);
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let before = site.stack.scalar(grants).await;
    let field = |html: &str, name: &str| {
        let marker = format!("name=\"{name}\" value=\"");
        let from = html.find(&marker).unwrap_or_else(|| panic!("no {name} in {html}")) + marker.len();
        html[from..from + html[from..].find('"').unwrap()].replace("&amp;", "&")
    };
    let post = |path: &'static str, form: Vec<(&'static str, String)>| {
        let (site, cookies) = (&site, cookies.clone());
        async move {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form.iter().map(|(k, v)| (*k, v.as_str())))
                .finish();
            let headers = [("cookie", cookies.as_str()), ("content-type", "application/x-www-form-urlencoded")];
            site.call_from("203.0.113.7:40000", HOST, Method::POST, path, &headers, Some(body)).await
        }
    };
    let (csrf, link) = (field(&page.text, "csrf"), field(&page.text, "link"));

    // The pages' password does not open an app's flow, even posted by hand.
    let form =
        vec![("csrf", csrf.clone()), ("flow", String::new()), ("link", link.clone()), ("password", PASSWORD.into())];
    let r = post("/signin/provider/link", form).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert_eq!(site.stack.scalar(grants).await, before);

    let sent = post("/signin/provider/link/code", vec![("csrf", csrf), ("flow", String::new()), ("link", link)]).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text);
    assert!(!sent.text.contains("view=signin"), "no way back to the pages: {}", sent.text);
    let mail = site
        .stack
        .app
        .state
        .mailer
        .captured()
        .into_iter()
        .rev()
        .find(|m| m.to == EMAIL && code_of(&m.text).is_some())
        .expect("the code's mail");
    let code = code_of(&mail.text).unwrap().to_owned();
    assert!(mail.subject.contains("Connect GitHub to your Shop account"), "{}", mail.subject);

    // Typed into the app instead, it is no code: as any wrong one, and it still works on the page.
    let verify = json!({ "email": EMAIL, "token": code, "type": "email" });
    let r = site.call(&api, Method::POST, "/auth/v1/verify", &[("apikey", site.a.as_str())], Some(verify)).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::FORBIDDEN, &json!("otp_expired")), "{}", r.text);

    let form = vec![
        ("csrf", field(&sent.text, "csrf")),
        ("flow", String::new()),
        ("link", field(&sent.text, "link")),
        ("code_id", field(&sent.text, "code_id")),
        ("code", code),
    ];
    let r = post("/signin/provider/link/verify", form).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(r.headers.contains_key("x-test-refreshed"), "a refresh after the form post, no redirect");
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    assert!(to.as_str().starts_with(&format!("{CALLBACK}?code=")), "{to}");
    let code = to.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();
    let exchange = json!({ "auth_code": code, "code_verifier": verifier });
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["email"], EMAIL, "{}", r.text);
    let person = format!(
        "SELECT count(*) FROM auth.identities i JOIN auth.users u ON u.id = i.user_id \
          WHERE i.provider = 'github' AND i.subject = '777' AND i.project_id IS NULL AND u.email = '{EMAIL}'"
    );
    assert_eq!(site.stack.scalar(&person).await, 1, "the identity is the person's");
    // The app learns which login it was from the session, for the identity is not the account's own.
    let github = json!({ "provider": "github", "providers": ["github"] });
    assert_eq!(r.body["user"]["app_metadata"], github, "{}", r.text);
    let claims = claims_of(r.body["access_token"].as_str().unwrap());
    assert_eq!(claims["app_metadata"], github);
    assert_eq!(claims["amr"], json!([{ "method": "oauth", "timestamp": claims["amr"][0]["timestamp"] }]));
}

/// A hidden field of a page.
fn field(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let from = html.find(&marker).unwrap_or_else(|| panic!("no {name} in {html}")) + marker.len();
    html[from..from + html[from..].find('"').unwrap()].replace("&amp;", "&")
}

/// A fresh browser opens the sign-in host's start at `start` (absolute): GitHub's authorization URL,
/// and that browser's cookies as a `Cookie` header.
async fn through_start(site: &Site, start: &str) -> (String, String) {
    let path = start.replace(&format!("https://{HOST}"), "");
    let r = site.call(HOST, Method::GET, &path, &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let cookies: Vec<String> = r
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect();
    (r.headers["location"].to_str().unwrap().to_owned(), cookies.join("; "))
}

impl Site {
    /// GitHub's answer at the callback, in the browser of `cookies`.
    async fn github_back(&self, cookies: &str, answer: &str) -> Answer {
        let path = format!("/signin/github/callback?{answer}");
        self.call(HOST, Method::GET, &path, &[("cookie", cookies)], None).await
    }

    /// A form post on the sign-in host in the browser of `cookies`.
    async fn form_post(&self, cookies: &str, path: &str, form: &[(&str, &str)]) -> Answer {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
        let headers = [("cookie", cookies), ("content-type", "application/x-www-form-urlencoded")];
        self.call_from("203.0.113.7:40000", HOST, Method::POST, path, &headers, Some(body)).await
    }

    /// `linkIdentity` of the account of `access` at A: the start's address (`skip_http_redirect`).
    async fn link_url(&self, access: &str, extra: &str) -> Answer {
        let bearer = format!("Bearer {access}");
        let path = format!(
            "/auth/v1/user/identities/authorize?provider=github&redirect_to={}&skip_http_redirect=true{extra}",
            url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>()
        );
        let headers = [("apikey", self.a.as_str()), ("authorization", bearer.as_str())];
        self.call(&api_host(&self.a), Method::GET, &path, &headers, None).await
    }

    /// The identities of A's account of `email`, as `provider:subject`.
    async fn account_identities(&self, email: &str) -> Vec<String> {
        let mut admin = self.stack.admin().await;
        sqlx::query_scalar(
            "SELECT i.provider || ':' || i.subject FROM auth.identities i \
               JOIN auth.consents c ON c.user_id = i.user_id AND c.project_id = i.project_id \
              WHERE c.project_id = $1 AND c.email = $2 ORDER BY 1",
        )
        .bind(self.a_id)
        .bind(email)
        .fetch_all(&mut admin)
        .await
        .unwrap()
    }
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// `linkIdentity` (auth.md "Phase A provider calls (A6)"): a way in for the account whose token asked,
/// never for its person, and nobody can be made to give their login to another account. With PKCE the
/// link is made at the exchange, which only the browser that asked can do; without PKCE a page asks
/// first and names the account.
#[tokio::test]
async fn link_identity_adds_a_way_in_to_the_asking_account_and_cannot_be_forced() {
    let (site, github) = github_site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let api = api_host(&site.a);
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let pkce = format!("&code_challenge={CHALLENGE}&code_challenge_method=s256");

    // Off unless the project allows it; at a preview never; without a token nothing.
    let r = site.link_url(&access, &pkce).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::NOT_FOUND, &json!("manual_linking_disabled")), "{}", r.text);
    let set = json!({ "api_auth": { "manual_linking": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let preview = site.sign_in(&site.a, "/preview/pr-7").await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.text);
    let bearer = format!("Bearer {}", preview.body["access_token"].as_str().unwrap());
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let path = "/preview/pr-7/auth/v1/user/identities/authorize?provider=github&skip_http_redirect=true";
    let r = site.call(&api, Method::GET, path, &headers, None).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::FORBIDDEN, &json!("not_in_preview")), "{}", r.text);
    let r = site.link_url("not-a-token", "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);

    // `{ url }` with `skip_http_redirect`, else the same address as a redirect.
    let r = site.link_url(&access, &pkce).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let start = r.body["url"].as_str().unwrap().to_owned();
    assert!(start.starts_with(&format!("https://{HOST}/signin/github/start?flow=")), "{start}");
    let bearer = format!("Bearer {access}");
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let r = site.call(&api, Method::GET, "/auth/v1/user/identities/authorize?provider=github", &headers, None).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);

    // The forced link with PKCE: B opens A's address and approves at GitHub. B's browser gets a code,
    // which without A's verifier links nothing.
    let (authorize, b) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 900, "octo@example.test", true);
    let r = site.github_back(&b, &answer).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();
    assert!(site.account_identities(EMAIL).await.iter().all(|i| !i.starts_with("github:")), "nothing before");
    let key = [("apikey", site.a.as_str())];
    for verifier in ["", "wrong-verifier-wrong-verifier-wrong-verifier-x"] {
        let exchange = json!({ "auth_code": code, "code_verifier": verifier });
        let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
        assert!(r.status.is_client_error(), "{verifier}: {}", r.text);
    }
    assert!(site.account_identities(EMAIL).await.iter().all(|i| !i.starts_with("github:")), "nothing after");

    // A's own browser, with the verifier: the account has the login, the person does not.
    let start = site.link_url(&access, &pkce).await.body["url"].as_str().unwrap().to_owned();
    let (authorize, mine) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 901, "octo@example.test", true);
    let r = site.github_back(&mine, &answer).await;
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();
    let exchange = json!({ "auth_code": code, "code_verifier": VERIFIER });
    let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["email"], EMAIL);
    assert!(site.account_identities(EMAIL).await.contains(&"github:901".to_owned()));
    let person = "SELECT count(*) FROM auth.identities WHERE provider = 'github' AND project_id IS NULL";
    assert_eq!(site.stack.scalar(person).await, 0, "never the person's");
    let providers = &r.body["user"]["app_metadata"]["providers"];
    assert!(providers.as_array().unwrap().contains(&json!("github")), "{}", r.text);

    // The same login again, for this account: `identity_already_exists`, at the app, before any page.
    let start = site.link_url(&access, "").await.body["url"].as_str().unwrap().to_owned();
    let (authorize, mine) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 901, "octo@example.test", true);
    let r = site.github_back(&mine, &answer).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let to = r.headers["location"].to_str().unwrap();
    assert!(to.contains("error=access_denied&error_code=identity_already_exists"), "{to}");

    // Without PKCE: B opens A's address; nothing is written until the page's button, and the page names
    // A's address. No gives the app `access_denied`.
    let start = site.link_url(&access, "").await.body["url"].as_str().unwrap().to_owned();
    let (authorize, b) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 902, "b@example.test", true);
    let page = site.github_back(&b, &answer).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.text.contains(EMAIL) && page.text.contains("GitHub"), "{}", page.text);
    assert!(!site.account_identities(EMAIL).await.contains(&"github:902".to_owned()));
    let form = [("csrf", field(&page.text, "csrf")), ("link", field(&page.text, "link"))];
    let no = [("csrf", form[0].1.as_str()), ("link", form[1].1.as_str()), ("answer", "no")];
    let r = site.form_post(&b, "/signin/provider/link/app", &no).await;
    let to = r.headers["location"].to_str().unwrap();
    assert!(to.contains("error=access_denied") && !to.contains("error_code"), "{to}");
    assert!(!site.account_identities(EMAIL).await.contains(&"github:902".to_owned()));
    // The page's own answer once more is spent.
    let yes = [("csrf", form[0].1.as_str()), ("link", form[1].1.as_str()), ("answer", "yes")];
    let r = site.form_post(&b, "/signin/provider/link/app", &yes).await;
    assert!(r.headers.get("location").is_none_or(|l| !l.to_str().unwrap().contains("access_token")), "{}", r.text);
    assert!(!site.account_identities(EMAIL).await.contains(&"github:902".to_owned()));

    // Yes on a fresh page: the account has the login; the browser that answers gets no tokens (it need not be
    // the one that asked), the app refreshes its own session.
    let start = site.link_url(&access, "").await.body["url"].as_str().unwrap().to_owned();
    let (authorize, mine) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 903, "c@example.test", true);
    let page = site.github_back(&mine, &answer).await;
    let yes = [("csrf", field(&page.text, "csrf")), ("link", field(&page.text, "link"))];
    let r = site
        .form_post(&mine, "/signin/provider/link/app", &[("csrf", &yes[0].1), ("link", &yes[1].1), ("answer", "yes")])
        .await;
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    assert!(!to.as_str().contains("access_token") && !to.as_str().contains("code="), "{to}");
    assert!(site.account_identities(EMAIL).await.contains(&"github:903".to_owned()));
}

/// The access token of A's session of `access` after it added an authenticator and passed it.
async fn with_a_second_step(site: &Site, access: &str) -> String {
    let bearer = format!("Bearer {access}");
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let post = async |path: &str, body: Value| -> Value {
        let r = site.call(&api_host(&site.a), Method::POST, path, &headers, Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
        r.body
    };
    let added = post("/auth/v1/factors", json!({ "factor_type": "totp" })).await;
    let factor = format!("/auth/v1/factors/{}", added["id"].as_str().unwrap());
    let secret = totp::decode_secret(added["totp"]["secret"].as_str().unwrap()).unwrap();
    let challenge = post(&format!("{factor}/challenge"), json!({})).await;
    let code = totp::generate(secret, totp::now_unix()).unwrap();
    let passed = post(&format!("{factor}/verify"), json!({ "challenge_id": challenge["id"], "code": code })).await;
    passed["access_token"].as_str().unwrap().to_owned()
}

/// The level of an access token and its methods, the newest first.
fn level(access: &str) -> Value {
    let claims = claims_of(access);
    let methods = claims["amr"].as_array().unwrap().iter().map(|method| method["method"].clone());
    std::iter::once(claims["aal"].clone()).chain(methods).collect()
}

/// Once the account has a second step, only a session that passed it links a login. One that began before that ends
/// wherever it is: at GitHub, at the page's button and at the exchange. The session of the exchange keeps the level.
#[tokio::test]
async fn a_login_is_linked_only_after_the_second_step() {
    let (site, github) = github_site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "manual_linking": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let (api, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
    let pkce = format!("&code_challenge={CHALLENGE}&code_challenge_method=s256");
    let approved = async |access: &str, subject: u64, extra: &str| -> (String, String) {
        let r = site.link_url(access, extra).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let (authorize, browser) = through_start(&site, r.body["url"].as_str().unwrap()).await;
        (browser, github.approve(&authorize, subject, "octo@example.test", true))
    };
    let location = |r: &Answer| r.headers["location"].to_str().unwrap().to_owned();
    let exchange = async |location: &str| -> Answer {
        let to = url::Url::parse(location).unwrap();
        let code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();
        let body = json!({ "auth_code": code, "code_verifier": VERIFIER });
        site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(body)).await
    };
    let access = site.sign_in(&site.a, "").await.body["access_token"].as_str().unwrap().to_owned();
    let at_github = approved(&access, 920, &pkce).await;
    let (browser, answer) = approved(&access, 921, "").await;
    let page = site.github_back(&browser, &answer).await;
    let (csrf, link) = (field(&page.text, "csrf"), field(&page.text, "link"));
    let form = [("csrf", csrf.as_str()), ("link", link.as_str()), ("answer", "yes")];
    let (other, answer) = approved(&access, 922, &pkce).await;
    let waiting = location(&site.github_back(&other, &answer).await);

    let raised = with_a_second_step(&site, &access).await;
    let refused = (StatusCode::FORBIDDEN, &json!("insufficient_aal"));
    let r = site.link_url(&access, "").await;
    assert_eq!((r.status, &r.body["code"]), refused, "the token of before: {}", r.text);
    let r = exchange(&waiting).await;
    assert_eq!((r.status, &r.body["code"]), refused, "{}", r.text);
    for r in [
        site.github_back(&at_github.0, &at_github.1).await,
        site.form_post(&browser, "/signin/provider/link/app", &form).await,
    ] {
        let to = location(&r);
        assert!(to.contains("error=access_denied&error_code=insufficient_aal"), "{to}");
    }
    assert!(site.account_identities(EMAIL).await.iter().all(|i| !i.starts_with("github:")));

    let (browser, answer) = approved(&raised, 923, &pkce).await;
    let r = exchange(&location(&site.github_back(&browser, &answer).await)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap();
    assert_eq!(level(access), json!(["aal2", "totp", "oauth"]));
    let r = site.refresh(&site.a, "", r.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(level(r.body["access_token"].as_str().unwrap()), json!(["aal2", "totp", "oauth"]));
    // And only such a session removes it.
    let linked = |i: &&Value| i["provider"] == "github";
    let identity = r.body["user"]["identities"].as_array().unwrap().iter().find(linked).unwrap();
    let path = format!("/auth/v1/user/identities/{}", identity["identity_id"].as_str().unwrap());
    let weak = site.sign_in(&site.a, "").await.body["access_token"].as_str().unwrap().to_owned();
    for (access, status) in [(weak.as_str(), StatusCode::FORBIDDEN), (access, StatusCode::OK)] {
        let bearer = format!("Bearer {access}");
        let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
        let r = site.call(&api, Method::DELETE, &path, &headers, None).await;
        assert_eq!(r.status, status, "{}", r.text);
    }
    assert!(site.account_identities(EMAIL).await.iter().all(|i| !i.starts_with("github:")));
}

/// A link whose session ends, or whose account is banned, between the callback and the exchange links
/// nothing.
#[tokio::test]
async fn a_link_whose_session_ended_before_the_exchange_links_nothing() {
    let (site, github) = github_site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "manual_linking": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let api = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let pkce = format!("&code_challenge={CHALLENGE}&code_challenge_method=s256");
    for (subject, end) in [(910, "signed out"), (911, "banned")] {
        let r = site.sign_in(&site.a, "").await;
        let access = r.body["access_token"].as_str().unwrap().to_owned();
        let start = site.link_url(&access, &pkce).await.body["url"].as_str().unwrap().to_owned();
        let (authorize, mine) = through_start(&site, &start).await;
        let answer = github.approve(&authorize, subject, "octo@example.test", true);
        let r = site.github_back(&mine, &answer).await;
        let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
        let code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();
        if end == "signed out" {
            let bearer = format!("Bearer {access}");
            let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
            let r = site.call(&api, Method::POST, "/auth/v1/logout?scope=local", &headers, None).await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
        } else {
            let mut admin = site.stack.admin().await;
            sqlx::query("UPDATE auth.consents SET banned_until = 'infinity' WHERE project_id = $1 AND email = $2")
                .bind(site.a_id)
                .bind(EMAIL)
                .execute(&mut admin)
                .await
                .unwrap();
        }
        let exchange = json!({ "auth_code": code, "code_verifier": VERIFIER });
        let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
        assert!(r.status.is_client_error(), "{end}: {}", r.text);
        let linked = site.account_identities(EMAIL).await;
        assert!(!linked.contains(&format!("github:{subject}")), "{end}: {linked:?}");
    }
}

/// An address Google owns signs in with proof at an app (auth.md "Phase A provider calls (A6)", who signs
/// in 3): an account that somebody else set up here for it and never proved goes to the person, and what
/// that somebody set (password, sessions) ends.
#[tokio::test]
async fn googles_word_at_an_app_takes_over_an_account_somebody_set_up_without_proof() {
    let google = google_stub::Google::start("cid.apps.googleusercontent.com", "google-secret-value").await;
    let (issuer, host) = (google.issuer().to_owned(), google.host().to_owned());
    let site = site_with(move |vars| {
        vars.insert("AUTH_GOOGLE_ISSUER".into(), issuer);
        vars.insert("OUTBOUND_ALLOW_HOSTS".into(), host);
    })
    .await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let body = json!({ "enabled": true, "slug": "kopi",
                       "methods": { "google": true, "email_code": true, "password": true },
                       "google": { "client_id": "cid.apps.googleusercontent.com",
                                   "client_secret": "google-secret-value" } });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    // Somebody signs up here with the address, without confirmation: a session, a password, no proof.
    let set = json!({ "api_auth": { "confirm_email": false } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let victim = "sari@gmail.com";
    let squatter = site.signup(victim, "the squatter's long password").await;
    assert_eq!(squatter.status, StatusCode::OK, "{}", squatter.text);
    let squatter_refresh = squatter.body["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(site.password_at_a(victim, "the squatter's long password").await.status, StatusCode::OK);

    // The owner of the address signs in at the app with Google.
    let api = api_host(&site.a);
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let query =
        format!("provider=google&redirect_to={}&code_challenge={CHALLENGE}&code_challenge_method=s256", enc(CALLBACK));
    let r = site.call(&api, Method::GET, &format!("/auth/v1/authorize?{query}"), &[], None).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
    let (authorize, cookies) = through_start(&site, r.headers["location"].to_str().unwrap()).await;
    let answer = google.approve(&authorize, "g-sari", victim, true);
    let path = format!("/signin/google/callback?{answer}");
    let r = site.call(HOST, Method::GET, &path, &[("cookie", cookies.as_str())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();
    let exchange = json!({ "auth_code": code, "code_verifier": VERIFIER });
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["email"], victim);

    // The account is the person's now; the squatter's password and session are gone.
    let person = format!(
        "SELECT count(*) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = '{}' AND c.email = '{victim}' AND u.email = '{victim}' AND u.email_verified",
        site.a_id
    );
    assert_eq!(site.stack.scalar(&person).await, 1);
    let r = site.password_at_a(victim, "the squatter's long password").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = site.refresh(&site.a, "", &squatter_refresh).await;
    assert!(r.status.is_client_error(), "{}", r.text);
}

/// An anonymous account that links a login becomes a permanent one with the provider's address
/// (auth.md "Phase A provider calls (A6)"); an address that has an account here is `email_exists`, and
/// nothing is linked.
#[tokio::test]
async fn an_anonymous_account_takes_the_address_of_the_login_it_links() {
    let (site, github) = github_site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "manual_linking": true, "anonymous": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let api = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let pkce = format!("&code_challenge={CHALLENGE}&code_challenge_method=s256");
    let anonymous = || async {
        let r = site.call(&api, Method::POST, "/auth/v1/signup", &key, Some(json!({}))).await;
        assert_eq!(r.body["user"]["is_anonymous"], true, "{}", r.text);
        r.body["access_token"].as_str().unwrap().to_owned()
    };

    // An address that has an account here: refused at the callback, nothing changes.
    let access = anonymous().await;
    let start = site.link_url(&access, &pkce).await.body["url"].as_str().unwrap().to_owned();
    let (authorize, mine) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 920, EMAIL, true);
    let r = site.github_back(&mine, &answer).await;
    let to = r.headers["location"].to_str().unwrap();
    assert!(to.contains("error=access_denied&error_code=email_exists"), "{to}");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.identities WHERE subject = '920'").await, 0);

    // A free address: the account takes it with the login, confirmed by the provider's word.
    let access = anonymous().await;
    let start = site.link_url(&access, &pkce).await.body["url"].as_str().unwrap().to_owned();
    let (authorize, mine) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 921, "guest@example.test", true);
    let r = site.github_back(&mine, &answer).await;
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();
    let exchange = json!({ "auth_code": code, "code_verifier": VERIFIER });
    let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        (r.body["user"]["email"].clone(), r.body["user"]["is_anonymous"].clone()),
        (json!("guest@example.test"), json!(false))
    );
    assert_eq!(site.account_identities("guest@example.test").await, vec!["github:921".to_owned()]);
    let confirmed = site.confirmed_by("guest@example.test").await;
    assert_eq!(confirmed.as_deref(), Some("outside"), "GitHub's word joins nobody");
}

/// A guest account linked without PKCE through the start's address that somebody else opened: the yes ends
/// everything the asker still holds of the account (its sessions, its waiting address change, its other waiting
/// links) in the write, and the browser that answered gets the account's new tokens.
#[tokio::test]
async fn a_guest_accounts_yes_ends_everything_the_asker_still_holds() {
    let (site, github) = github_site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "manual_linking": true, "anonymous": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let api = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&api, Method::POST, "/auth/v1/signup", &key, Some(json!({}))).await;
    assert_eq!(r.body["user"]["is_anonymous"], true, "{}", r.text);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let refresh = r.body["refresh_token"].as_str().unwrap().to_owned();

    // A: an address change that waits, and a second link that waits for its exchange.
    let bearer = format!("Bearer {access}");
    let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
    let change = json!({ "email": "asker@example.test" });
    let r = site.call(&api, Method::PUT, "/auth/v1/user", &headers, Some(change)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let pkce = format!("&code_challenge={CHALLENGE}&code_challenge_method=s256");
    let start = site.link_url(&access, &pkce).await.body["url"].as_str().unwrap().to_owned();
    let (authorize, mine) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 940, "asker.gh@example.test", true);
    let r = site.github_back(&mine, &answer).await;
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let waiting_code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();

    // B opens A's start address without PKCE and says yes.
    let start = site.link_url(&access, "").await.body["url"].as_str().unwrap().to_owned();
    let (authorize, theirs) = through_start(&site, &start).await;
    let answer = github.approve(&authorize, 941, "bee@example.test", true);
    let page = site.github_back(&theirs, &answer).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let (csrf, link) = (field(&page.text, "csrf"), field(&page.text, "link"));
    let r = site
        .form_post(&theirs, "/signin/provider/link/app", &[("csrf", &csrf), ("link", &link), ("answer", "yes")])
        .await;
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let fragment = to.fragment().unwrap_or("");
    assert!(fragment.contains("access_token="), "{to}");
    assert_eq!(site.account_identities("bee@example.test").await, vec!["github:941".to_owned()]);

    // Nothing of A's works any more.
    let r = site.get_user(&site.a, "", &access).await;
    assert!(r.status.is_client_error(), "{}", r.text);
    let r = site.refresh(&site.a, "", &refresh).await;
    assert!(r.status.is_client_error(), "{}", r.text);
    let exchange = json!({ "auth_code": waiting_code, "code_verifier": VERIFIER });
    let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert!(r.status.is_client_error(), "{}", r.text);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.identities WHERE subject = '940'").await, 0);
    // A's mailed link for the address change: its page's form gives the app nothing.
    let mail = site.stack.app.state.mailer.captured().into_iter().rev().find(|m| m.to == "asker@example.test");
    let link = mail.expect("the address change's mail").text;
    let link = link.split_whitespace().find(|w| w.starts_with("https://") && w.contains("token=")).unwrap();
    let url = url::Url::parse(link).unwrap();
    let path = format!("{}?{}", url.path(), url.query().unwrap());
    let page = site.call(&api, Method::GET, &path, &[], None).await;
    if page.status == StatusCode::OK && page.text.contains("name=\"token\"") {
        let token = field(&page.text, "token");
        let form =
            format!("csrf=&token={}", url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>());
        let headers = [("content-type", "application/x-www-form-urlencoded"), ("sec-fetch-site", "same-origin")];
        let r =
            site.call_from("203.0.113.7:40000", &api, Method::POST, "/auth/v1/verify/link", &headers, Some(form)).await;
        let location = r.headers.get("location").map(|l| l.to_str().unwrap().to_owned()).unwrap_or_default();
        assert!(!location.contains("code=") && !location.contains("access_token"), "{} {location}", r.text);
    }
    let mut admin = site.stack.admin().await;
    let email: Option<String> =
        sqlx::query_scalar("SELECT email FROM auth.consents WHERE project_id = $1 AND email = 'asker@example.test'")
            .bind(site.a_id)
            .fetch_optional(&mut admin)
            .await
            .unwrap();
    assert_eq!(email, None, "the address change never finishes");
    admin.close().await.ok();
}

/// A site whose workspace signs in with the Google stub, with an iOS app's own client id and tokens without
/// nonce allowed (auth.md "Phase A provider calls (A6)", `signInWithIdToken`).
async fn google_site() -> (Site, google_stub::Google) {
    let google = google_stub::Google::start("cid.apps.googleusercontent.com", "google-secret-value").await;
    let (issuer, host) = (google.issuer().to_owned(), google.host().to_owned());
    let site = site_with(move |vars| {
        vars.insert("AUTH_GOOGLE_ISSUER".into(), issuer);
        vars.insert("OUTBOUND_ALLOW_HOSTS".into(), host);
    })
    .await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let body = json!({ "enabled": true, "slug": "kopi",
                       "methods": { "google": true, "email_code": true, "password": true },
                       "google": { "client_id": "cid.apps.googleusercontent.com",
                                   "client_secret": "google-secret-value" },
                       "providers": [{ "key": "google", "enabled": true,
                                       "extra_client_ids": ["ios.apps.googleusercontent.com"],
                                       "id_token_without_nonce": true }] });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    (site, google)
}

/// The claims of a Google ID token for `aud`, valid for five minutes.
fn google_claims(google: &google_stub::Google, aud: &str, sub: &str, email: &str) -> Value {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    json!({ "iss": google.issuer(), "aud": aud, "sub": sub, "email": email, "email_verified": true,
            "name": "Google User", "exp": now + 300, "iat": now })
}

const IOS: &str = "ios.apps.googleusercontent.com";

/// `signInWithIdToken`: the app's own audience counts here only; the issuer, the signature and its key, and the
/// nonce are checked; a token without nonce works once, also under two calls at the same moment; where the
/// callback would show the code page, `provider_email_needs_verification` and no mail.
#[tokio::test]
async fn an_apps_own_id_token_signs_in_with_the_callbacks_rules() {
    let (site, google) = google_site().await;
    let api = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let grant = |body: Value| site.call(&api, Method::POST, "/auth/v1/token?grant_type=id_token", &key, Some(body));
    let hashed = |raw: &str| data_encoding::HEXLOWER.encode(&oxarium_backend::crypto::sha256(raw.as_bytes()));

    // The iOS app's token with a nonce (hashed in the token, raw in the body): a session.
    let mut claims = google_claims(&google, IOS, "g-1", "nadia@gmail.com");
    claims["nonce"] = json!(hashed("raw-nonce-1"));
    let token = google.sign(&claims);
    let r = grant(json!({ "provider": "google", "id_token": token, "nonce": "raw-nonce-1" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["email"], "nadia@gmail.com", "{}", r.text);
    assert!(r.body["access_token"].is_string() && r.body.get("provider_token").is_none(), "{}", r.text);

    // Wrong ones: another audience, another issuer, `alg: none`, a key the issuer does not publish.
    let refused = |r: &Answer, what: &str| {
        assert_eq!(
            (r.status, &r.body["code"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_credentials")),
            "{what}: {}",
            r.text
        );
    };
    let mut other = google_claims(&google, "android.apps.googleusercontent.com", "g-1", "nadia@gmail.com");
    other["nonce"] = json!("n");
    refused(&grant(json!({ "provider": "google", "id_token": google.sign(&other), "nonce": "n" })).await, "audience");
    let mut evil = google_claims(&google, IOS, "g-1", "nadia@gmail.com");
    evil["iss"] = json!("https://evil.example");
    evil["nonce"] = json!("n");
    refused(&grant(json!({ "provider": "google", "id_token": google.sign(&evil), "nonce": "n" })).await, "issuer");
    let b64 = |v: &Value| BASE64URL_NOPAD.encode(&serde_json::to_vec(v).unwrap());
    let mut plain = google_claims(&google, IOS, "g-1", "nadia@gmail.com");
    plain["nonce"] = json!("n");
    let none = format!("{}.{}.", b64(&json!({ "alg": "none", "typ": "JWT" })), b64(&plain));
    refused(&grant(json!({ "provider": "google", "id_token": none, "nonce": "n" })).await, "alg none");
    let signed = google.sign(&plain);
    let payload_and_sig = signed.split_once('.').unwrap().1;
    let old = format!("{}.{payload_and_sig}", b64(&json!({ "alg": "RS256", "kid": "old", "typ": "JWT" })));
    refused(&grant(json!({ "provider": "google", "id_token": old, "nonce": "n" })).await, "unknown key");

    // The nonce on one side only.
    for body in [
        json!({ "provider": "google", "id_token": google.sign(&plain) }),
        json!({ "provider": "google", "id_token": google.sign(&google_claims(&google, IOS, "g-1", "nadia@gmail.com")),
                "nonce": "n" }),
    ] {
        let r = grant(body).await;
        assert_eq!((r.status, &r.body["code"]), (StatusCode::BAD_REQUEST, &json!("invalid_nonce")), "{}", r.text);
    }

    // The token's own claim sent back as the nonce: what the holder of a stolen token could do.
    let mut stolen = google_claims(&google, IOS, "g-1", "nadia@gmail.com");
    stolen["nonce"] = json!(hashed("raw-nonce-9"));
    let claim = stolen["nonce"].as_str().unwrap().to_owned();
    let r = grant(json!({ "provider": "google", "id_token": google.sign(&stolen), "nonce": claim })).await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::BAD_REQUEST, &json!("invalid_nonce")), "{}", r.text);

    // An access token next to an ID token without `at_hash`: ignored, as at GoTrue.
    let mut android = google_claims(&google, IOS, "g-1", "nadia@gmail.com");
    android["nonce"] = json!(hashed("raw-nonce-10"));
    let body = json!({ "provider": "google", "id_token": google.sign(&android), "nonce": "raw-nonce-10",
                       "access_token": "ya29.an-access-token" });
    let r = grant(body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Without nonce (allowed for this record): once, also when two calls come at the same moment.
    let bare = google.sign(&google_claims(&google, IOS, "g-1", "nadia@gmail.com"));
    let body = json!({ "provider": "google", "id_token": bare });
    let (first, second) = tokio::join!(grant(body.clone()), grant(body.clone()));
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::BAD_REQUEST], "{} / {}", first.text, second.text);
    refused(&grant(body).await, "the same token again");

    // Where the callback asks for a code: no session, no mail, nothing written. An address with an account here
    // that Google does not own, and an address Google does not call verified.
    let mails = site.stack.app.state.mailer.captured().len();
    let mut foreign = google_claims(&google, IOS, "g-2", EMAIL);
    foreign["nonce"] = json!(hashed("n2"));
    let mut unverified = google_claims(&google, IOS, "g-3", "someone@example.test");
    unverified["email_verified"] = json!(false);
    unverified["nonce"] = json!(hashed("n2"));
    for claims in [foreign, unverified] {
        let r = grant(json!({ "provider": "google", "id_token": google.sign(&claims), "nonce": "n2" })).await;
        assert_eq!(
            (r.status, &r.body["code"]),
            (StatusCode::UNPROCESSABLE_ENTITY, &json!("provider_email_needs_verification")),
            "{}",
            r.text
        );
    }
    assert_eq!(site.stack.app.state.mailer.captured().len(), mails, "no mail");
    let written = "SELECT count(*) FROM auth.identities WHERE provider = 'google' AND subject IN ('g-2', 'g-3')";
    assert_eq!(site.stack.scalar(written).await, 0);
    let made = "SELECT count(*) FROM auth.consents WHERE email = 'someone@example.test'";
    assert_eq!(site.stack.scalar(made).await, 0);

    // At a preview signing in works.
    let mut at_preview = google_claims(&google, IOS, "g-1", "nadia@gmail.com");
    at_preview["nonce"] = json!(hashed("n3"));
    let body = json!({ "provider": "google", "id_token": google.sign(&at_preview), "nonce": "n3" });
    let path = "/preview/pr-7/auth/v1/token?grant_type=id_token";
    let r = site.call(&api, Method::POST, path, &key, Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(claims_of(r.body["access_token"].as_str().unwrap())["env"], "preview");
}

/// A login that is gone when the session is written opens nothing, also when it goes while its sign-in is under way: a
/// person's and an account's own, for tokens and for a code that the app would redeem.
#[tokio::test]
async fn a_login_that_goes_during_its_sign_in_opens_nothing() {
    let (site, google) = google_site().await;
    let api = api_host(&site.a);
    let mut admin = site.stack.admin().await;
    let back: String = url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect();
    let authorize = format!(
        "/auth/v1/authorize?provider=google&redirect_to={back}&code_challenge={CHALLENGE}&code_challenge_method=s256"
    );
    let hashed = data_encoding::HEXLOWER.encode(&oxarium_backend::crypto::sha256(b"n"));
    let sessions = || site.stack.scalar("SELECT count(*) FROM auth_private.sessions");
    // Google owns the first address, so that login is the person's. The second one is only confirmed there.
    for (sub, email, own) in [("g-1", "nadia@gmail.com", 0), ("g-2", "nadia@example.test", 1)] {
        let sign_in = async || {
            let mut claims = google_claims(&google, IOS, sub, email);
            claims["nonce"] = json!(hashed);
            let body = json!({ "provider": "google", "id_token": google.sign(&claims), "nonce": "n" });
            let key = [("apikey", site.a.as_str())];
            site.call(&api, Method::POST, "/auth/v1/token?grant_type=id_token", &key, Some(body)).await
        };
        let r = sign_in().await;
        assert_eq!(r.status, StatusCode::OK, "{email}: {}", r.text);
        let accounts = "SELECT count(*) FROM auth.identities WHERE provider = 'google' AND project_id IS NOT NULL";
        assert_eq!(site.stack.scalar(accounts).await, own, "{email}");
        let r = site.stack.meanwhile("UPDATE auth.identities SET updated_at = now()", sign_in()).await;
        assert_eq!((r.status, sessions().await), (StatusCode::OK, 2), "{email}: {}", r.text);
        let r = site.stack.meanwhile("UPDATE auth.identities SET subject = 'x' || subject", sign_in()).await;
        assert_eq!((r.status, sessions().await), (StatusCode::BAD_REQUEST, 2), "{email}: {}", r.text);
        assert_eq!(r.body["code"], "invalid_credentials", "{email}: {}", r.text);
        let again = "UPDATE auth.identities SET subject = substr(subject, 2) WHERE subject LIKE 'x%'";
        sqlx::raw_sql(again).execute(&mut admin).await.unwrap();

        let r = site.call(&api, Method::GET, &authorize, &[], None).await;
        assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
        let (to_google, cookies) = through_start(&site, r.headers["location"].to_str().unwrap()).await;
        let callback = format!("/signin/google/callback?{}", google.approve(&to_google, sub, email, true));
        let cookies = [("cookie", cookies.as_str())];
        let answer = site.call(HOST, Method::GET, &callback, &cookies, None);
        let r = site.stack.meanwhile("DELETE FROM auth.identities WHERE provider = 'google'", answer).await;
        assert_eq!((r.status, sessions().await), (StatusCode::SEE_OTHER, 2), "{email}: {}", r.text);
        let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
        let said = |name: &str| to.query_pairs().find(|(k, _)| k == name).map(|(_, value)| value.into_owned());
        assert_eq!((said("error_code").as_deref(), said("code")), (Some("unexpected_failure"), None), "{email}: {to}");
        sqlx::raw_sql("DELETE FROM auth_private.sessions").execute(&mut admin).await.unwrap();
    }
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// `linkIdentity({ token })`: the user's token names the account, the ID token the login; manual linking, never
/// at a preview, and a login that another account has is `identity_already_exists`.
#[tokio::test]
async fn an_id_token_links_a_login_to_the_account_whose_token_asks() {
    let (site, google) = google_site().await;
    let api = api_host(&site.a);
    let hashed = |raw: &str| data_encoding::HEXLOWER.encode(&oxarium_backend::crypto::sha256(raw.as_bytes()));
    let token_for = |sub: &str, nonce: &str| {
        let mut claims = google_claims(&google, IOS, sub, "linked.login@gmail.com");
        claims["nonce"] = json!(hashed(nonce));
        google.sign(&claims)
    };
    let access = site.sign_in(&site.a, "").await.body["access_token"].as_str().unwrap().to_owned();
    let link = |access: String, prefix: &'static str, token: String, nonce: &'static str| {
        let site = &site;
        let api = api.clone();
        async move {
            let bearer = format!("Bearer {access}");
            let headers = [("apikey", site.a.as_str()), ("authorization", bearer.as_str())];
            let body = json!({ "provider": "google", "id_token": token, "nonce": nonce, "link_identity": true });
            let path = format!("{prefix}/auth/v1/token?grant_type=id_token");
            site.call(&api, Method::POST, &path, &headers, Some(body)).await
        }
    };
    let r = link(access.clone(), "", token_for("g-10", "a"), "a").await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::NOT_FOUND, &json!("manual_linking_disabled")), "{}", r.text);
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let set = json!({ "api_auth": { "manual_linking": true } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, set).await.assert(StatusCode::OK, "");
    let preview = site.sign_in(&site.a, "/preview/pr-7").await.body["access_token"].as_str().unwrap().to_owned();
    let r = link(preview, "/preview/pr-7", token_for("g-10", "b"), "b").await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::FORBIDDEN, &json!("not_in_preview")), "{}", r.text);

    let r = link(access.clone(), "", token_for("g-10", "c"), "c").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["email"], EMAIL, "the account that asked, not the login's address");
    assert!(site.account_identities(EMAIL).await.contains(&"google:g-10".to_owned()));
    let r = link(access.clone(), "", token_for("g-10", "d"), "d").await;
    assert_eq!(
        (r.status, &r.body["code"]),
        (StatusCode::UNPROCESSABLE_ENTITY, &json!("identity_already_exists")),
        "{}",
        r.text
    );

    // Once the account has a second step: only for a session that passed it, whose level the new one keeps.
    let raised = with_a_second_step(&site, &access).await;
    let r = link(access, "", token_for("g-11", "e"), "e").await;
    assert_eq!((r.status, &r.body["code"]), (StatusCode::FORBIDDEN, &json!("insufficient_aal")), "{}", r.text);
    let r = link(raised, "", token_for("g-11", "f"), "f").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(level(r.body["access_token"].as_str().unwrap()), json!(["aal2", "totp", "oauth"]));
    assert!(site.account_identities(EMAIL).await.contains(&"google:g-11".to_owned()));
}

/// `app_tokens` (auth.md "Scopes and tokens of the provider"): GitHub's token comes once, with the exchange
/// (PKCE) or in the fragment, and is nowhere afterwards: no table of either database and no log line holds it
/// or its first 8 characters. A refresh does not give it again.
#[tokio::test]
async fn the_providers_token_comes_once_and_is_kept_nowhere() {
    let logs = captured_logs();
    let (site, github) = github_site().await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let body = json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true },
                       "providers": [{ "key": "github", "enabled": true, "client_id": "gh-client",
                                       "client_secret": "gh-secret", "app_tokens": true }] });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    let api = api_host(&site.a);
    let key = [("apikey", site.a.as_str())];
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let start_of = |pkce: bool| {
        let site = &site;
        let api = api.clone();
        let mut query = format!("provider=github&redirect_to={}", enc(CALLBACK));
        if pkce {
            query.push_str(&format!("&code_challenge={CHALLENGE}&code_challenge_method=s256"));
        }
        async move {
            let r = site.call(&api, Method::GET, &format!("/auth/v1/authorize?{query}"), &[], None).await;
            assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
            r.headers["location"].to_str().unwrap().to_owned()
        }
    };

    // With PKCE: in the exchange's answer.
    let (authorize, mine) = through_start(&site, &start_of(true).await).await;
    let answer = github.approve(&authorize, 950, "tokens@example.test", true);
    let r = site.github_back(&mine, &answer).await;
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    assert!(!to.as_str().contains("gho_"), "{to}");
    let code = to.query_pairs().find(|(k, _)| k == "code").expect("a code").1.into_owned();
    let exchange = json!({ "auth_code": code, "code_verifier": VERIFIER });
    let r = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let token = r.body["provider_token"].as_str().expect("provider_token").to_owned();
    assert!(token.starts_with("gho_"), "{token}");
    let refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
    let r = site.refresh(&site.a, "", &refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body.get("provider_token").is_none(), "a refresh does not give it: {}", r.text);
    let again = site.call(&api, Method::POST, "/auth/v1/token?grant_type=pkce", &key, Some(exchange)).await;
    assert!(again.status.is_client_error() && !again.text.contains("gho_"), "{}", again.text);

    // Without PKCE: in the fragment.
    let (authorize, mine) = through_start(&site, &start_of(false).await).await;
    let answer = github.approve(&authorize, 950, "tokens@example.test", true);
    let r = site.github_back(&mine, &answer).await;
    let to = url::Url::parse(r.headers["location"].to_str().unwrap()).unwrap();
    let fragment: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(to.fragment().unwrap_or("").as_bytes()).into_owned().collect();
    let second = fragment.get("provider_token").expect("provider_token in the fragment").clone();
    assert!(second.starts_with("gho_") && second != token, "{to}");

    // Nowhere afterwards.
    let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    for given in [&token, &second] {
        for needle in [given.as_str(), &given[..8]] {
            assert_eq!(site.tables_holding(&[needle]).await, Vec::<String>::new(), "{needle} in a table");
            assert!(!logged.contains(needle), "{needle} in the log");
        }
    }
}
