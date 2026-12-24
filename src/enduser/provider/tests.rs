//! The person of each preset's answer, as the provider records read it.

use serde_json::json;

use super::*;

fn configured(key: &str) -> Configured {
    let Some(record) = providers::preset(key) else { panic!("{key}") };
    Configured { record, client_id: "cid".into(), tenant: None, source: Source::Google { key_id: None, sealed: None } }
}

fn person(key: &str, answer: Value) -> Person {
    match configured(key).person(&answer, None, None, 1_800_000_000) {
        Ok(person) => person,
        Err(err) => panic!("{key}: {err}"),
    }
}

/// (address, verified, authoritative)
fn word(p: &Person) -> (Option<&str>, bool, bool) {
    (p.email.as_deref(), p.email_verified, p.authoritative)
}

#[test]
fn google_owns_its_own_and_the_hd_domain_only() {
    let p = person("google", json!({ "sub": "1", "email": "Ana@Gmail.com", "email_verified": true, "name": "Ana" }));
    assert_eq!(word(&p), (Some("ana@gmail.com"), true, true));
    assert_eq!((p.key.as_str(), p.issuer.as_deref(), p.name.as_deref()), ("google", None, Some("Ana")));
    let p = person("google", json!({ "sub": "1", "email": "ana@shop.example", "email_verified": true }));
    assert_eq!(word(&p), (Some("ana@shop.example"), true, false), "verified, not Google's domain");
    let p = person(
        "google",
        json!({ "sub": "1", "email": "ana@shop.example", "email_verified": true, "hd": "Shop.Example" }),
    );
    assert_eq!(word(&p), (Some("ana@shop.example"), true, true), "the account's Workspace domain");
    let p = person("google", json!({ "sub": "1", "email": "ana@gmail.com", "email_verified": "false" }));
    assert_eq!(word(&p), (Some("ana@gmail.com"), false, false));
}

#[test]
fn apple_is_authoritative_and_its_name_comes_with_the_post() {
    let answer = json!({ "sub": "001.abc", "email": "x1@privaterelay.appleid.com", "email_verified": "true" });
    let Ok(p) =
        configured("apple").person(&answer, None, apple_name(r#"{"name":{"firstName":"Ana","lastName":"Lim"}}"#), 0)
    else {
        panic!("apple")
    };
    assert_eq!(word(&p), (Some("x1@privaterelay.appleid.com"), true, true));
    assert_eq!(p.name.as_deref(), Some("Ana Lim"));
    assert_eq!(apple_name("not json"), None);
    assert_eq!(apple_name(r#"{"name":{}}"#), None);
}

#[test]
fn microsoft_counts_the_address_only_with_xms_edov() {
    let p = person("microsoft", json!({ "sub": "s", "email": "ana@contoso.example", "xms_edov": true }));
    assert_eq!(word(&p), (Some("ana@contoso.example"), true, false));
    for edov in [json!("1"), json!(1), json!("true")] {
        let p = person("microsoft", json!({ "sub": "s", "email": "ana@contoso.example", "xms_edov": edov }));
        assert_eq!(word(&p), (Some("ana@contoso.example"), true, false), "xms_edov {edov}");
    }
    for edov in [json!("0"), json!(0), json!(2), json!("yes"), json!(false)] {
        let p = person("microsoft", json!({ "sub": "s", "email": "ana@contoso.example", "xms_edov": edov }));
        assert_eq!(word(&p), (Some("ana@contoso.example"), false, false), "xms_edov {edov}");
    }
    let p = person("microsoft", json!({ "sub": "s", "email": "ana@contoso.example", "email_verified": true }));
    assert_eq!(word(&p), (Some("ana@contoso.example"), false, false), "no xms_edov");
}

#[test]
fn github_reads_its_primary_verified_address_and_a_numeric_id() {
    let user = json!({ "id": 583231, "login": "octo", "name": null, "avatar_url": "https://avatars.example/u/1" });
    let configured = configured("github");
    let Ok(p) = configured.person(&user, Some(("Octo@Example.test".into(), true)), None, 0) else { panic!("github") };
    assert_eq!(word(&p), (Some("octo@example.test"), true, false));
    assert_eq!((p.subject.as_str(), p.name.as_deref()), ("583231", Some("octo")), "the login when the name is null");
    assert_eq!(p.picture.as_deref(), Some("https://avatars.example/u/1"));
    let Ok(p) = configured.person(&user, Some(("octo@example.test".into(), false)), None, 0) else { panic!("github") };
    assert_eq!(word(&p), (Some("octo@example.test"), false, false), "not verified");
    let Ok(p) = configured.person(&user, None, None, 0) else { panic!("github") };
    assert_eq!(word(&p), (None, false, false), "no primary address");
}

#[test]
fn facebook_discord_linkedin_and_x() {
    let p = person(
        "facebook",
        json!({ "id": "10", "name": "Ana", "email": "ana@example.test",
                                       "picture": { "data": { "url": "https://fb.example/p.jpg" } } }),
    );
    assert_eq!(word(&p), (Some("ana@example.test"), true, false), "Facebook gives verified addresses only");
    assert_eq!(p.picture.as_deref(), Some("https://fb.example/p.jpg"));
    let p = person(
        "discord",
        json!({ "id": "80", "username": "ana", "global_name": null, "email": "ana@example.test",
                                      "verified": false }),
    );
    assert_eq!(word(&p), (Some("ana@example.test"), false, false));
    assert_eq!(p.name.as_deref(), Some("ana"));
    let p = person("linkedin", json!({ "sub": "li-1", "email": "ana@example.test", "email_verified": true }));
    assert_eq!(word(&p), (Some("ana@example.test"), true, false));
    let p = person(
        "x",
        json!({ "data": { "id": "2244994945", "name": "Ana", "profile_image_url": "http://x.example/a" } }),
    );
    assert_eq!(word(&p), (None, false, false), "X gives no address");
    assert_eq!(p.picture, None, "a picture must be https");
}

#[test]
fn a_custom_record_is_stored_with_its_issuer_and_never_above_verified() {
    let row = ProviderRow {
        key: "custom-acme".into(),
        enabled: true,
        client_id: Some("cid".into()),
        custom: Some(json!({
            "name": "Acme", "kind": "oidc", "issuer": "https://id.acme.example", "scopes": ["openid", "email"],
            "claims": { "sub": "/sub", "email": "/email", "email_verified": "/email_verified" },
            "email_trust": "never",
        })),
        ..ProviderRow::default()
    };
    let Some(custom) = custom_of(&row) else { panic!("the stored record") };
    let Ok(record) = custom.record() else { panic!("a valid record") };
    let configured =
        Configured { record: owned(record), client_id: "cid".into(), tenant: None, source: Source::Row(Box::new(row)) };
    let answer = json!({ "sub": "u1", "email": "ana@example.test", "email_verified": true });
    let Ok(p) = configured.person(&answer, None, None, 0) else { panic!("custom") };
    assert_eq!(word(&p), (Some("ana@example.test"), false, false), "trust never");
    assert_eq!(p.issuer.as_deref(), Some("https://id.acme.example"));
    assert!(!configured.form_post());
}

#[test]
fn a_subject_is_required() {
    for answer in [json!({ "email": "ana@example.test" }), json!({ "sub": "" }), json!({ "sub": "a".repeat(256) })] {
        assert!(configured("google").person(&answer, None, None, 0).is_err(), "{answer}");
    }
}
