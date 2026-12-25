//! What the ways over the sign-in pages cost the Workspace DB, from the first proof to the app's code, of somebody who
//! has a second step.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/browser.rs"]
mod browser;
mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use browser::Browser;
use oxarium_backend::crypto::Aad;
use oxarium_backend::enduser::factors::Enrolment;
use oxarium_backend::totp;
use two_projects::{EMAIL, Site};
use uuid::Uuid;

const NONE_YET: (u64, u64) = (u64::MAX, u64::MAX);

/// Background work of the same app can only add to a run: the fewest of several counts.
fn fewest(best: (u64, u64), before: (u64, u64), after: (u64, u64)) -> (u64, u64) {
    (best.0.min(after.0 - before.0), best.1.min(after.1 - before.1))
}

/// Gives the person (or their account in `project`) an authenticator app, and says its secret.
async fn device(site: &Site, project: Option<Uuid>) -> String {
    let new = Enrolment::new().unwrap();
    let secret = new.secret();
    let aad = Aad::EndUserFactor { workspace_id: site.stack.owner.workspace_id, factor_id: new.id };
    let sealed = site.stack.app.state.keyring.seal(&totp::decode_secret(&secret).unwrap(), aad).unwrap();
    let add = "INSERT INTO auth_private.factors (id, user_id, project_id, kind, key_id, sealed, verified_at) \
               SELECT $1, id, $2, 'totp', $3, $4, now() FROM auth.users WHERE email = $5";
    let add = sqlx::query(add).bind(new.id).bind(project).bind(&sealed.key_id).bind(&sealed.blob).bind(EMAIL);
    assert_eq!(add.execute(&mut site.stack.admin().await).await.unwrap().rows_affected(), 1);
    secret
}

#[tokio::test]
async fn the_ways_over_the_pages() {
    let site = two_projects::site().await;
    let state = site.stack.app.state.clone();
    let mut admin = site.stack.admin().await;
    let mut browser = Browser::at(&site, &site.a).await;
    browser.password().await.onward().await.expect("the first sign-in");
    for (whose, project) in [("the person's", None), ("the account's", Some(site.a_id))] {
        let secret = device(&site, project).await;
        let [mut password, mut mailed, mut again, mut step] = [NONE_YET; 4];
        for _ in 0..5 {
            let fresh = "UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'; \
                         UPDATE auth_private.factors SET last_step = 0; DELETE FROM auth_private.attempts";
            sqlx::raw_sql(fresh).execute(&mut admin).await.unwrap();
            let mut browser = Browser::at(&site, &site.a).await;
            let before = state.wsdb.counts();
            browser.password().await;
            password = fewest(password, before, state.wsdb.counts());
            assert!(browser.asks("/signin/step"), "{}", browser.page.text);
            let code = totp::generate(totp::decode_secret(&secret).unwrap(), totp::now_unix()).unwrap();
            let before = state.wsdb.counts();
            browser.send("/signin/step", &[("code", &code)]).await;
            step = fewest(step, before, state.wsdb.counts());
            assert!(browser.code().is_some(), "{}", browser.page.text);

            let before = state.wsdb.counts();
            browser.enter(&site.a).await;
            again = fewest(again, before, state.wsdb.counts());
            // The account's step counts for one code, the person's for as long as they are signed in.
            assert_eq!(browser.asks("/signin/step"), project.is_some(), "{}", browser.page.text);

            let mut browser = Browser::at(&site, &site.a).await;
            browser.send("/signin/email", &[("email", EMAIL)]).await;
            let (code, _) = site.mail(EMAIL);
            let before = state.wsdb.counts();
            browser.send("/signin/code", &[("code", &code)]).await;
            mailed = fewest(mailed, before, state.wsdb.counts());
            assert!(browser.asks("/signin/step"), "{}", browser.page.text);
        }
        println!(
            "COST {whose} (round trips, commits): password {password:?}, mailed code {mailed:?}, its code {step:?}, \
             signed in {again:?}"
        );
        sqlx::query("DELETE FROM auth_private.factors").execute(&mut admin).await.unwrap();
    }
    site.stack.teardown().await;
}
