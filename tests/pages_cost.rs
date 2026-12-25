//! What the ways over the sign-in pages cost the Workspace DB, from the first proof to the app's code.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/browser.rs"]
mod browser;
mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use browser::Browser;
use two_projects::EMAIL;

const NONE_YET: (u64, u64) = (u64::MAX, u64::MAX);

/// Background work of the same app can only add to a run: the fewest of several counts.
fn fewest(best: (u64, u64), before: (u64, u64), after: (u64, u64)) -> (u64, u64) {
    (best.0.min(after.0 - before.0), best.1.min(after.1 - before.1))
}

#[tokio::test]
async fn the_ways_over_the_pages() {
    let site = two_projects::site().await;
    let state = site.stack.app.state.clone();
    let mut browser = Browser::at(&site, &site.a).await;
    browser.password().await.onward().await.expect("the first sign-in");

    let [mut password, mut mailed, mut again] = [NONE_YET; 3];
    for _ in 0..5 {
        let mut browser = Browser::at(&site, &site.a).await;
        let before = state.wsdb.counts();
        browser.password().await;
        password = fewest(password, before, state.wsdb.counts());
        assert!(browser.code().is_some(), "{}", browser.page.text);

        let before = state.wsdb.counts();
        browser.enter(&site.a).await;
        again = fewest(again, before, state.wsdb.counts());
        assert!(browser.code().is_some(), "{}", browser.page.text);

        let older = "UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'";
        sqlx::query(older).execute(&mut site.stack.admin().await).await.unwrap();
        let mut browser = Browser::at(&site, &site.a).await;
        browser.send("/signin/email", &[("email", EMAIL)]).await;
        let (code, _) = site.mail(EMAIL);
        let before = state.wsdb.counts();
        browser.send("/signin/code", &[("code", &code)]).await;
        mailed = fewest(mailed, before, state.wsdb.counts());
        assert!(browser.code().is_some(), "{}", browser.page.text);
    }
    println!("COST (round trips, commits): password {password:?}, mailed code {mailed:?}, signed in {again:?}");
    site.stack.teardown().await;
}
