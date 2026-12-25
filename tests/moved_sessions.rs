//! Sessions that came along from another server (docs/auth-parity.md 7.3): each opens once with that server's refresh
//! token, and with nothing that only looks like one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/moved.rs"]
mod moved;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::net::IpAddr;

use data_encoding::HEXLOWER;
use http::Method;
use oxarium_backend::crypto::sha256;
use oxarium_backend::enduser::flow::{Macs, is_token};
use oxarium_backend::enduser::moved::Opener;
use serde_json::json;
use two_projects::{Answer, Site, claims_of, issuer, site};
use uuid::Uuid;

const KEY: [u8; 32] = [7; 32];
/// 1 March 2025, when the sessions began.
const BEGAN: i64 = 1_740_787_200;

/// Somebody who moved, with an account in project A.
struct Moved {
    site: Site,
    macs: Macs,
    user: Uuid,
}

impl Moved {
    async fn new() -> Self {
        let site = site().await;
        let macs = moved::macs(&site.stack).await;
        let user = site.stack.account(site.a_id, "budi@example.test").await;
        Self { site, macs, user }
    }

    /// What opens a session with random tokens.
    fn random(&self, newest: &str, parent: Option<&str>) -> Opener {
        let hash = |token: &str| sha256(token.as_bytes());
        let openers = moved::openers(&self.site.stack, &self.macs, self.site.a_id);
        openers.random(&hash(newest), parent.map(hash).as_ref())
    }

    /// What opens `session` of the other server with tokens that [`KEY`] signs.
    fn signed(&self, session: Uuid, counter: i64) -> Opener {
        moved::openers(&self.site.stack, &self.macs, self.site.a_id).signed(session, &KEY, counter).unwrap()
    }

    async fn session(&self, opener: &Opener, not_after: &str) -> Uuid {
        moved::session(&self.site.stack, self.site.a_id, &self.site.a, self.user, opener, not_after).await
    }

    async fn refresh(&self, token: &str) -> Answer {
        self.site.refresh(&self.site.a, "", token).await
    }

    /// How many of the sessions that came along are there.
    async fn left(&self) -> i64 {
        self.site.stack.scalar("SELECT count(*) FROM auth_private.sessions WHERE amr = '{import}'").await
    }
}

fn refused(answer: &Answer) -> bool {
    answer.status.as_u16() == 400 && answer.body["code"] == "refresh_token_not_found"
}

#[tokio::test]
async fn a_random_token_opens_its_session_once() {
    let mover = Moved::new().await;
    let site = &mover.site;
    let (newest, parent) = ("abcdefgh2345", "zyxwvuts7654");
    let session = mover.session(&mover.random(newest, Some(parent)), "NULL").await;

    for (key, prefix) in [(&site.b, ""), (&site.a, "/preview/pr-7")] {
        let answer = site.refresh(key, prefix, newest).await;
        assert!(refused(&answer), "another project's, and a preview's: {}", answer.text);
    }
    let hash = sha256(newest.as_bytes());
    for token in ["abcdefgh2346", "abcdefgh234", &HEXLOWER.encode(&hash), &data_encoding::BASE64URL_NOPAD.encode(&hash)]
    {
        let answer = mover.refresh(token).await;
        assert!(refused(&answer), "{token}: {}", answer.text);
    }

    // The one before the newest: the answer with the newest got lost.
    let first = mover.refresh(parent).await;
    assert_eq!(first.status, 200, "{}", first.text);
    let access = first.body["access_token"].as_str().unwrap();
    let claims = claims_of(access);
    assert_eq!((&claims["sub"], &claims["session_id"]), (&json!(mover.user), &json!(session)), "{claims}");
    assert_eq!((&claims["iss"], &claims["aal"]), (&json!(issuer(&site.a, "")), &json!("aal1")), "{claims}");
    assert_eq!(claims["amr"], json!([{ "method": "import", "timestamp": BEGAN }]), "{claims}");
    assert_eq!(site.get_user(&site.a, "", access).await.status, 200);

    // Several tabs come at once: all of them get the same.
    let again = mover.refresh(newest).await;
    assert_eq!(again.body["refresh_token"], first.body["refresh_token"], "{}", again.text);
    let ours = first.body["refresh_token"].as_str().unwrap();
    assert!(is_token(ours), "{ours}");
    let next = mover.refresh(ours).await;
    assert_eq!(next.status, 200, "{}", next.text);

    // Whoever comes with it later is somebody else: the session ends, as with one of ours.
    let later = "UPDATE auth_private.refresh_tokens SET rotated_at = now() - interval '31 seconds' \
                  WHERE moved IS NOT NULL";
    sqlx::query(later).execute(&mut site.stack.admin().await).await.unwrap();
    for token in [newest, next.body["refresh_token"].as_str().unwrap()] {
        let answer = mover.refresh(token).await;
        assert!(refused(&answer), "{token}: {}", answer.text);
    }
    assert_eq!(mover.left().await, 0);
    mover.site.stack.teardown().await;
}

#[tokio::test]
async fn a_signed_token_opens_its_session_once() {
    let mover = Moved::new().await;
    // The counter of the newest token when the session was read, and of the one that comes: the newest, the one before,
    // and later ones. What is older was replaced twice, so two have the session: it ends, as at that server.
    let cases = [(5, 5, true), (5, 4, true), (5, 9, true), (0, 0, true), (300, 299, true), (300, 298, false)];
    for (read, comes, passes) in cases {
        let theirs = Uuid::now_v7();
        let session = mover.session(&mover.signed(theirs, read), "NULL").await;
        let token = |key: &[u8; 32]| moved::signed(theirs, comes, key);
        // The session's id is no secret. Without its key it opens nothing and ends nothing.
        let answer = mover.refresh(&token(&[8; 32])).await;
        assert!(refused(&answer) && mover.left().await == 1, "{read} {comes}: {}", answer.text);
        let answer = mover.refresh(&token(&KEY)).await;
        if passes {
            assert_eq!(answer.status, 200, "{read} {comes}: {}", answer.text);
            assert_eq!(claims_of(answer.body["access_token"].as_str().unwrap())["session_id"], json!(session));
            // The one after it, in the same moment, gets the same answer.
            let again = mover.refresh(&moved::signed(theirs, comes + 1, &KEY)).await;
            assert_eq!(again.body["refresh_token"], answer.body["refresh_token"], "{read} {comes}: {}", again.text);
        } else {
            assert!(refused(&answer) && mover.left().await == 0, "{read} {comes}: {}", answer.text);
            assert!(refused(&mover.refresh(&moved::signed(theirs, 300, &KEY)).await));
        }
        sqlx::query("DELETE FROM auth_private.sessions").execute(&mut mover.site.stack.admin().await).await.unwrap();
    }
    mover.site.stack.teardown().await;
}

/// That server may have given the session an end. Using it here does not move that.
#[tokio::test]
async fn a_session_that_came_along_keeps_its_end() {
    let mover = Moved::new().await;
    mover.session(&mover.random("abcdefgh2345", None), "now() + interval '1 hour'").await;
    let first = mover.refresh("abcdefgh2345").await;
    assert_eq!(first.status, 200, "{}", first.text);
    let at_its_end = "SELECT count(*) FROM auth_private.sessions WHERE expires_at = not_after";
    assert_eq!(mover.site.stack.scalar(at_its_end).await, 1);
    let over = "UPDATE auth_private.sessions SET not_after = now(), expires_at = now() WHERE not_after IS NOT NULL";
    sqlx::query(over).execute(&mut mover.site.stack.admin().await).await.unwrap();
    let answer = mover.refresh(first.body["refresh_token"].as_str().unwrap()).await;
    assert!(refused(&answer), "{}", answer.text);
    mover.site.stack.teardown().await;
}

/// 60 bits: whoever tries many random tokens waits. The answer says "later", at which a browser keeps its session.
#[tokio::test]
async fn whoever_tries_random_tokens_waits() {
    let mover = Moved::new().await;
    let site = &mover.site;
    let theirs = Uuid::now_v7();
    mover.session(&mover.random("abcdefgh2345", None), "NULL").await;
    mover.session(&mover.random("ijklmnop2345", None), "NULL").await;
    mover.session(&mover.signed(theirs, 1), "NULL").await;
    let limits = &site.stack.app.state.enduser.limits;
    let address: IpAddr = "203.0.113.7".parse().unwrap();
    while !limits.moved_blocked(address) {
        limits.moved_failed(address);
    }
    let answer = mover.refresh("abcdefgh2345").await;
    assert_eq!((answer.status.as_u16(), &answer.body["code"]), (503, &json!("overloaded")), "{}", answer.text);
    assert!(answer.headers.contains_key("retry-after"));

    // Neither does it touch the tokens that nobody guesses, nor the app's own server, nor somebody else.
    let signed = mover.refresh(&moved::signed(theirs, 1, &KEY)).await;
    assert_eq!(signed.status, 200, "{}", signed.text);
    let ours = mover.refresh(signed.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(ours.status, 200, "{}", ours.text);
    let path = "/auth/v1/token?grant_type=refresh_token";
    let (server, page) = (site.a_secret.as_str(), site.a.as_str());
    for (peer, key, token) in
        [("203.0.113.7:40000", server, "abcdefgh2345"), ("198.51.100.7:40000", page, "ijklmnop2345")]
    {
        let body = json!({ "refresh_token": token }).to_string();
        let host = common::stack::api_host(&site.a);
        let answer = site.call_from(peer, &host, Method::POST, path, &[("apikey", key)], Some(body)).await;
        assert_eq!(answer.status, 200, "{peer}: {}", answer.text);
    }
    mover.site.stack.teardown().await;
}
