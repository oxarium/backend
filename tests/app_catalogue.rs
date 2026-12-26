//! The catalogue of apps (`src/apps/catalogue.rs`, apps.md "Catalogue"): what people see of it, how a newer one comes,
//! and what an archive can do that a stranger has made. `TEST_APPS_CATALOG` names the newest `catalog.tar.gz` of the
//! public repository `oxarium/apps`; without it the test that reads it says so and passes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use common::web::{Answer, FakeWeb};
use common::{Auth, TestApp};
use flate2::write::GzEncoder;
use flate2::{Compress, Compression, FlushCompress};
use oxarium_backend::apps::catalogue::{self, Catalogue};
use oxarium_backend::password::PasswordService;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const LOGO: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="8" height="8"/></svg>"#;
const COMPOSE: &str = "
services:
  notes:
    image: ghcr.io/example/notes:1.2.0
    environment:
      DATABASE_URL: postgresql://notes:${DB_PASSWORD}@db:5432/notes
      ADMIN: ${ADMIN_EMAIL}
    depends_on: [db]
  worker:
    image: ghcr.io/example/notes:1.2.0
    command: [work]
  db:
    image: postgres:18.7-alpine
    environment: { POSTGRES_USER: notes, POSTGRES_PASSWORD: '${DB_PASSWORD}' }
    volumes: [db:/var/lib/postgresql]
volumes:
  db:
";

fn notes(slug: &str) -> Value {
    json!({
        "slug": slug,
        "revision": "0123456789ab",
        "updated_at": "2026-12-20T08:00:00+07:00",
        "settings": {
            "name": "Notes",
            "description": "Notes for everybody",
            "category": "documents",
            "tags": ["notes", "wiki"],
            "website": "https://notes.example.com",
            "source": "https://github.com/example/notes",
            "memory": 200,
            "web": [{ "service": "notes", "port": 3000 }],
            "managed": { "db": "postgres" },
            "values": {
                "DB_PASSWORD": { "generate": "password" },
                "ADMIN_EMAIL": { "ask": "Your email address", "type": "email" },
            },
            "translations": {
                "id": { "description": "Catatan untuk semua orang", "ask": { "ADMIN_EMAIL": "Alamat email Anda" } },
            },
        },
        "compose": COMPOSE,
        "logo": format!("logos/{slug}.svg"),
        "images": {
            "ghcr.io/example/notes:1.2.0": { "digest": format!("sha256:{}", "a".repeat(64)), "bytes": 50_000_000 },
            "postgres:18.7-alpine": { "digest": format!("sha256:{}", "b".repeat(64)), "bytes": 100_000_000 },
        },
    })
}

fn made(at: OffsetDateTime, apps: &[Value]) -> Value {
    json!({ "format": 1, "generated_at": at.format(&Rfc3339).unwrap(), "apps": apps })
}

/// One entry of a tar, as it says itself, and what stands behind it.
fn entry(name: &str, kind: u8, size: &str, content: &[u8]) -> Vec<u8> {
    let mut entry = vec![0; 512];
    entry[..name.len()].copy_from_slice(name.as_bytes());
    entry[100..108].copy_from_slice(b"0000644\0");
    entry[124..124 + size.len()].copy_from_slice(size.as_bytes());
    entry[148..156].fill(b' ');
    entry[156] = kind;
    entry[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u32 = entry.iter().map(|b| u32::from(*b)).sum();
    entry[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    entry.extend_from_slice(content);
    entry.resize(entry.len().next_multiple_of(512), 0);
    entry
}

fn file(name: &str, content: &[u8]) -> Vec<u8> {
    entry(name, b'0', &format!("{:011o}", content.len()), content)
}

fn packed(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut packing = GzEncoder::new(Vec::new(), Compression::fast());
    packing.write_all(&entries.concat()).unwrap();
    packing.write_all(&[0; 1024]).unwrap();
    packing.finish().unwrap()
}

/// `catalogue` as its makers pack it, with a logo for each of its apps.
fn archive(catalogue: &Value) -> Vec<u8> {
    let mut entries = vec![file("catalog.json", catalogue.to_string().as_bytes())];
    let logos = catalogue["apps"].as_array().unwrap().iter().filter_map(|app| app["logo"].as_str());
    entries.extend(logos.map(|name| file(name, LOGO.as_bytes())));
    packed(&entries)
}

fn slugs(list: &[u8]) -> Vec<String> {
    let list: Value = serde_json::from_slice(list).unwrap();
    list["data"].as_array().unwrap().iter().map(|app| app["slug"].as_str().unwrap().to_owned()).collect()
}

/// Why an archive is not used at all.
fn refused(packed: &[u8]) -> String {
    match Catalogue::read(packed) {
        Ok((catalogue, _)) => panic!("it was read, with {} apps", catalogue.len()),
        Err(why) => why,
    }
}

#[test]
fn the_newest_catalogue_can_be_read() {
    let Some(file) = std::env::var_os("TEST_APPS_CATALOG").filter(|file| !file.is_empty()) else {
        eprintln!("skipped: no catalogue (TEST_APPS_CATALOG; see .github/workflows/ci.yml)");
        return;
    };
    let (catalogue, left_out) = Catalogue::read(&std::fs::read(file).unwrap()).unwrap();
    assert!(left_out.is_empty(), "{left_out:#?}");
    assert!(catalogue.len() >= 30, "{}", catalogue.len());
    for slug in slugs(&catalogue.list) {
        let app = catalogue.get(&slug).unwrap();
        assert!(catalogue::page(app).unwrap().len() > app.compose.len(), "{slug}");
        assert!(app.download_bytes > 0, "{slug}");
    }
}

#[test]
fn an_archive_holds_plain_files_only() {
    let with = |other: Vec<u8>| {
        let catalogue = made(OffsetDateTime::now_utc(), &[notes("notes")]).to_string();
        packed(&[file("catalog.json", catalogue.as_bytes()), other, file("logos/notes.svg", LOGO.as_bytes())])
    };
    // What nobody asked for is passed over, as long as it is a plain file.
    let (catalogue, left_out) = Catalogue::read(&with(file("docs/README.md", b"hello"))).unwrap();
    assert!(catalogue.len() == 1 && left_out.is_empty(), "{left_out:?}");

    let plain = "it holds something else than plain files";
    let name = "a file in it has a name that is none";
    let size = "00000000005";
    for (what, other, why) in [
        ("a path that leads out", file("logos/../../notes.svg", LOGO.as_bytes()), name),
        ("a path from the top", file("/etc/passwd", b"hello"), name),
        ("no name", file("", b"hello"), name),
        ("a name with more than letters in it", file("logos/a b\n.svg", b"hello"), name),
        ("a link", entry("logos/notes.svg", b'2', "00000000000", b""), plain),
        ("a hard link", entry("logos/notes.svg", b'1', "00000000000", b""), plain),
        ("a device", entry("logos/null", b'3', "00000000000", b""), plain),
        ("a folder", entry("logos/", b'5', "00000000000", b""), plain),
        ("the name of the next file", entry("././@LongLink", b'L', size, b"hello"), plain),
        ("more about the next file", entry("x", b'x', size, b"hello"), plain),
        ("more than there is", entry("x", b'0', "77777777777", b"hello"), "it ends too early"),
        ("less than there is", entry("x", b'0', size, &[b'x'; 2000]), "something else where a file should begin"),
        ("a size in another writing", entry("x", b'0', "5 bytes", b"hello"), "a file in it has no size"),
        ("no size", entry("x", b'0', "", b"hello"), "a file in it has no size"),
    ] {
        let said = refused(&with(other));
        assert!(said.contains(why), "{what}: {said}");
    }

    let good = with(file("x", b"hello"));
    let mut changed = good.clone();
    let sum = changed.len() - 8;
    changed[sum] ^= 1;
    let others: [(&str, &[u8]); 5] = [
        ("nothing", b""),
        ("another file", b"<!DOCTYPE html><title>Sign in</title>"),
        ("half of it", &good[..good.len() / 2]),
        ("another sum", &changed),
        ("no catalogue", &packed(&[file("logos/notes.svg", LOGO.as_bytes())])),
    ];
    for (what, packed) in others {
        assert!(!refused(packed).is_empty(), "{what}");
    }
}

/// A file of 1 GiB, packed into about 1 MiB.
fn one_gibibyte(name: &str) -> Vec<u8> {
    let mut packing = Compress::new(Compression::fast(), false);
    // Each piece ends at a whole byte and looks back at nothing before it, so it can be there again and again.
    let mut piece = |bytes: &[u8]| {
        let mut packed = Vec::with_capacity(64 * 1024);
        let before = packing.total_in();
        packing.compress_vec(bytes, &mut packed, FlushCompress::Full).unwrap();
        assert_eq!(packing.total_in() - before, bytes.len() as u64);
        packed
    };
    let mut packed = b"\x1f\x8b\x08\0\0\0\0\0\0\xff".to_vec();
    packed.extend(piece(&entry(name, b'0', "10000000000", b"")));
    packed.extend(piece(&vec![b' '; 1 << 20]).repeat(1024));
    packed
}

#[test]
fn a_small_archive_does_not_become_a_large_one() {
    for name in ["catalog.json", "logos/notes.svg"] {
        let packed = one_gibibyte(name);
        assert!(packed.len() < catalogue::PACKED_MAX, "{}", packed.len());
        let said = refused(&packed);
        assert!(said.ends_with("it is too large unpacked"), "{said}");
    }
}

#[test]
fn what_is_newer_than_this_version() {
    let now = OffsetDateTime::now_utc();
    let mut newer = notes("newer");
    newer["settings"]["oxarium"] = json!("99.0.0");
    newer["settings"]["values"] = json!("in a form that nobody here knows");
    let mut ours = notes("ours");
    ours["settings"]["oxarium"] = json!(env!("CARGO_PKG_VERSION"));
    ours["stars"] = json!([5]);
    ours["settings"]["mood"] = json!({ "good": true });
    ours["settings"]["web"][0]["color"] = json!("red");
    ours["settings"]["category"] = json!("gardening");
    let mut all = made(now, &[newer, ours]);
    all["news"] = json!({ "a": [1, 2] });
    let (catalogue, left_out) = Catalogue::read(&archive(&all)).unwrap();
    assert!(left_out.is_empty(), "{left_out:?}");
    assert_eq!(slugs(&catalogue.list), ["ours"]);
    let list: Value = serde_json::from_slice(&catalogue.list).unwrap();
    assert_eq!(list["data"][0]["category"], "other", "the API has no such word");

    all["format"] = json!(2);
    assert!(refused(&archive(&all)).contains("its format is 2"));
    all["apps"] = json!({ "notes": { "secret": "S3CRET" } });
    let said = refused(&packed(&[file("catalog.json", all.to_string().as_bytes())]));
    assert!(said.contains("cannot read it at line 1") && !said.contains("S3CRET"), "{said}");
}

#[test]
fn an_app_that_cannot_be_read_does_not_hide_the_others() {
    let long = "x".repeat(70 * 1024);
    let changes: [(&str, Value, &str); 17] = [
        ("/revision", json!({ "S3CRET": 1 }), "cannot read it"),
        ("/revision", json!("../S3CRET"), "its revision is none"),
        ("/updated_at", json!("S3CRET"), "cannot read it"),
        ("/images", json!("S3CRET"), "cannot read it"),
        ("/images", json!({}), "the digest of an image is missing"),
        ("/images/ghcr.io~1example~1notes:1.2.0/digest", json!("sha256:S3CRET"), "the digest of an image is missing"),
        ("/images/ghcr.io~1example~1notes:1.2.0/bytes", json!(-1), "the digest of an image is missing"),
        ("/compose", json!(format!("{COMPOSE}# {long}")), "longer than 64 KiB"),
        ("/compose", json!("services: [S3CRET"), "line "),
        ("/compose", json!(COMPOSE.replace("command: [work]", "privileged: true")), "worker, privileged"),
        ("/settings", json!("S3CRET"), "settings: "),
        ("/settings/website", json!("http://S3CRET"), "settings.website: "),
        ("/settings/name", Value::Null, "settings.name: "),
        ("/settings/tags/0", json!(long), "settings"),
        ("/settings/web/0/service", json!("nobody"), "settings.web[0].service: "),
        ("/logo", json!("logos/S3CRET.png"), "its logo is missing"),
        ("/slug", json!("../S3CRET"), "its slug is none"),
    ];
    for (key, value, why) in changes {
        let mut broken = notes("broken");
        *broken.pointer_mut(key).unwrap() = value;
        let known = if key == "/slug" { "no. 2" } else { "broken" };
        let mut all = made(OffsetDateTime::now_utc(), &[notes("first"), broken, notes("last")]);
        let logos = [file("logos/first.svg", LOGO.as_bytes()), file("logos/last.svg", LOGO.as_bytes())];
        let broken = file("logos/broken.svg", LOGO.as_bytes());
        let read = |all: &Value| {
            let catalogue = file("catalog.json", all.to_string().as_bytes());
            Catalogue::read(&packed(&[catalogue, broken.clone(), logos.concat()]))
        };
        let (catalogue, left_out) = read(&all).unwrap();
        assert_eq!(slugs(&catalogue.list), ["first", "last"], "{key}");
        let [(app, said)] = &left_out[..] else { panic!("{key}: {left_out:?}") };
        assert!(app == known && said.contains(why) && !said.contains("S3CRET"), "{key}, {app}: {said}");
        // Without any app that can be read it is no catalogue.
        all["apps"].as_array_mut().unwrap().retain(|app| app["slug"] != "first" && app["slug"] != "last");
        let Err(said) = read(&all) else { panic!("{key}: an empty one was read") };
        assert!(said.contains("no app in it can be read") && !said.contains("S3CRET"), "{key}: {said}");
    }

    let now = OffsetDateTime::now_utc();
    let (catalogue, left_out) = Catalogue::read(&archive(&made(now, &[notes("notes"), notes("notes")]))).unwrap();
    assert_eq!((catalogue.len(), left_out[0].0.as_str()), (1, "notes"));
    assert!(refused(&archive(&made(now, &[]))).contains("no app"));
    let mut many = made(now, &[]);
    many["apps"] = vec![0; 1001].into();
    assert!(refused(&archive(&many)).contains("more than 1000 apps"));
}

#[test]
fn a_logo_is_a_picture() {
    let png = |width: u32, height: u32| {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend([width.to_be_bytes(), height.to_be_bytes()].concat());
        png
    };
    let long = format!("{LOGO}{}", " ".repeat(128 * 1024));
    let logos: [(&str, &[u8], Option<&str>); 8] = [
        ("an SVG", LOGO.as_bytes(), Some("image/svg+xml")),
        ("a PNG, whatever its name is", &png(512, 512), Some("image/png")),
        ("a page", b"<!DOCTYPE html><script>alert(1)</script>", None),
        ("a PNG that is as large as a wall", &png(60_000, 60_000), None),
        ("a PNG that ends early", &png(512, 512)[..18], None),
        ("an SVG that grows", br#"<!DOCTYPE svg [<!ENTITY a "aaaaaaaa">]><svg>&a;&a;</svg>"#, None),
        ("another writing", b"\xff\xfe<\0s\0v\0g\0>\0", None),
        ("a long one", long.as_bytes(), None),
    ];
    for (what, logo, media_type) in logos {
        let all = made(OffsetDateTime::now_utc(), &[notes("notes")]).to_string();
        let read = Catalogue::read(&packed(&[file("catalog.json", all.as_bytes()), file("logos/notes.svg", logo)]));
        let found = read.ok().and_then(|(catalogue, _)| Some(catalogue.get("notes")?.logo.media_type));
        assert_eq!(found, media_type, "{what}");
    }
}

/// A console that asks `web` for its catalogue.
async fn console(web: &FakeWeb) -> TestApp {
    let (host, url) = (web.host.clone(), web.url("/catalog.tar.gz"));
    TestApp::spawn_with(move |env| {
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host);
        env.insert("APPS_CATALOG_URL".to_owned(), url);
    })
    .await
}

fn serve(web: &FakeWeb, packed: Vec<u8>) {
    web.on(move |_| Answer { body: packed.clone(), ..Answer::empty(200) });
}

async fn ask(state: &AppState) {
    catalogue::ask(state, state.config.apps_catalog_url.as_deref().unwrap()).await.unwrap();
}

/// So many hours until a console asks again.
async fn hours_left(app: &TestApp) -> f64 {
    sqlx::query_scalar("SELECT extract(epoch FROM ask_at - now())::float8 / 3600 FROM app_catalogue")
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
}

/// The next day.
async fn it_is_time(app: &TestApp) {
    sqlx::query("UPDATE app_catalogue SET ask_at = now()").execute(&app.owner_db).await.unwrap();
}

#[tokio::test]
async fn people_see_the_apps_and_their_logos() {
    let web = FakeWeb::start().await;
    let app = console(&web).await;
    let owner = app.setup_owner().await;
    // This build carries none.
    let none = app.get("/v1/apps", &owner.auth).await;
    none.assert(StatusCode::OK, "");
    assert_eq!(none.body, json!({ "data": [], "generated_at": null }));

    serve(&web, archive(&made(OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000), &[notes("notes")])));
    ask(&app.state).await;
    let list = app.get("/v1/apps", &owner.auth).await;
    list.assert(StatusCode::OK, "");
    assert_eq!(list.headers["content-type"], "application/json");
    assert_eq!(list.body["generated_at"], "2026-09-21T14:13:20Z");
    let logo_url = list.body["data"][0]["logo_url"].as_str().unwrap().to_owned();
    let summary = json!({
        "slug": "notes",
        "name": "Notes",
        "description": "Notes for everybody",
        "category": "documents",
        "tags": ["notes", "wiki"],
        "memory_mb": 200,
        "managed": ["postgres"],
        "logo_url": logo_url,
        "revision": "0123456789ab",
        "translations": {
            "id": { "description": "Catatan untuk semua orang", "ask": { "ADMIN_EMAIL": "Alamat email Anda" } },
        },
    });
    assert_eq!(list.body["data"], json!([summary]));

    // Whoever has it already does not get it again.
    let etag = list.headers["etag"].to_str().unwrap().to_owned();
    for (known, status) in [
        (etag.clone(), StatusCode::NOT_MODIFIED),
        (format!("\"another\", W/{etag}"), StatusCode::NOT_MODIFIED),
        ("\"another\"".to_owned(), StatusCode::OK),
    ] {
        let mut request = common::build(Method::GET, "/v1/apps", &owner.auth, None);
        request.headers_mut().insert("if-none-match", known.parse().unwrap());
        let answer = app.send(request).await;
        assert_eq!((answer.status, answer.headers["etag"].to_str().unwrap()), (status, etag.as_str()), "{known}");
        assert_eq!(answer.headers["cache-control"], "private, no-cache");
        assert_eq!(answer.text.is_empty(), status == StatusCode::NOT_MODIFIED);
    }

    let page = app.get("/v1/apps/notes", &owner.auth).await;
    page.assert(StatusCode::OK, "");
    let mut whole = summary;
    let more = json!({
        "website": "https://notes.example.com",
        "docs": null,
        "source": "https://github.com/example/notes",
        "updated_at": "2026-12-20T01:00:00Z",
        "compose": COMPOSE,
        "settings": notes("notes")["settings"],
        // Two services have the same image, and Oxarium has the database.
        "download_bytes": 50_000_000,
        "questions": [{
            "name": "ADMIN_EMAIL",
            "label": "Your email address",
            "type": "email",
            "choices": [],
            "default": null,
            "optional": false,
            "generated": false,
        }],
    });
    whole.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    assert_eq!(page.body, whole);

    let lasting = "private, max-age=31536000, immutable";
    for (url, cached) in [
        (logo_url.as_str(), lasting),
        ("/v1/apps/notes/logo", "private, no-cache"),
        ("/v1/apps/notes/logo?v=000000000000", "private, no-cache"),
    ] {
        let logo = app.get(url, &owner.auth).await;
        logo.assert(StatusCode::OK, "");
        assert_eq!(logo.text, LOGO);
        for (name, value) in [
            ("content-type", "image/svg+xml"),
            ("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox"),
            ("x-content-type-options", "nosniff"),
            ("cache-control", cached),
        ] {
            assert_eq!(logo.headers[name], value, "{url}");
        }
    }

    for url in ["/v1/apps/nothing", "/v1/apps/nothing/logo", "/v1/apps/..%2Fnotes"] {
        app.get(url, &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    }
    for url in ["/v1/apps", "/v1/apps/notes", &logo_url] {
        app.get(url, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
}

#[tokio::test]
async fn only_a_newer_catalogue_takes_the_place_of_another() {
    let web = FakeWeb::start().await;
    let app = console(&web).await;
    let now = OffsetDateTime::now_utc();
    let hours = |n: i64| time::Duration::hours(n);
    let listed = async || {
        app.state.apps.catalogue.forget_unused(Duration::ZERO);
        slugs(&catalogue::list(&app.state).await.unwrap().list)
    };

    serve(&web, archive(&made(now - hours(5), &[notes("one")])));
    ask(&app.state).await;
    assert_eq!(listed().await, ["one"]);
    let left = hours_left(&app).await;
    assert!((23.9..=25.0).contains(&left), "{left}");
    ask(&app.state).await;
    assert_eq!(web.requests().len(), 1, "it asks once a day");

    let newest = archive(&made(now, &[notes("newest")]));
    for (what, packed, wait) in [
        ("an older one", archive(&made(now - hours(6), &[notes("older")])), 23.9),
        ("the same one", archive(&made(now - hours(5), &[notes("same")])), 23.9),
        ("one of the day after tomorrow", archive(&made(now + hours(48), &[notes("future")])), 23.9),
        ("one that is not all there", newest[..newest.len() - 9].to_vec(), 23.9),
        ("one that is too large", vec![0; catalogue::PACKED_MAX + 1], 0.9),
    ] {
        serve(&web, packed);
        it_is_time(&app).await;
        ask(&app.state).await;
        assert_eq!(listed().await, ["one"], "{what}");
        let left = hours_left(&app).await;
        assert!((wait..=wait + 1.1).contains(&left), "{what}: {left}");
    }
    web.on(|_| Answer::empty(503));
    it_is_time(&app).await;
    ask(&app.state).await;
    let left = hours_left(&app).await;
    assert!((0.9..=1.0).contains(&left), "it tries again soon: {left}");

    serve(&web, newest);
    it_is_time(&app).await;
    ask(&app.state).await;
    assert_eq!(listed().await, ["newest"]);
}

#[tokio::test]
async fn an_address_may_lead_on_five_times() {
    let web = FakeWeb::start().await;
    let packed = archive(&made(OffsetDateTime::now_utc(), &[notes("notes")]));
    web.on(move |seen| match seen.path.trim_start_matches('/').parse::<u32>() {
        Ok(more @ 1..) => Answer::empty(302).header("location", format!("/{}", more - 1)),
        _ => Answer { body: packed.clone(), ..Answer::empty(200) },
    });
    let app = console(&web).await;
    catalogue::ask(&app.state, &web.url("/6")).await.unwrap();
    assert_eq!(web.requests().len(), 6);
    assert!(catalogue::list(&app.state).await.unwrap().is_empty());
    it_is_time(&app).await;
    catalogue::ask(&app.state, &web.url("/5")).await.unwrap();
    assert!(catalogue::get(&app.state, "notes").await.unwrap().is_some());
}

#[tokio::test]
async fn of_two_consoles_one_asks_for_both() {
    let web = FakeWeb::start().await;
    serve(&web, archive(&made(OffsetDateTime::now_utc(), &[notes("notes")])));
    let app = console(&web).await;
    let passwords = PasswordService::with_params(1, 64, 1, 1).await.unwrap();
    let other = AppState::new(app.state.config.clone(), app.db.clone(), passwords).await.unwrap();
    // Both have looked before there was one.
    let both = [app.state.clone(), other];
    for state in &both {
        assert!(catalogue::list(state).await.unwrap().is_empty());
    }
    let asking = both.clone().map(|state| tokio::spawn(async move { ask(&state).await }));
    for asked in asking {
        asked.await.unwrap();
    }
    assert_eq!(web.requests().len(), 1);
    tokio::time::sleep(catalogue::LOOK_AGAIN).await;
    for state in &both {
        assert_eq!(slugs(&catalogue::list(state).await.unwrap().list), ["notes"]);
    }
}

#[tokio::test]
async fn it_is_read_once_for_all_and_forgotten() {
    let web = FakeWeb::start().await;
    serve(&web, archive(&made(OffsetDateTime::now_utc(), &[notes("notes")])));
    let app = console(&web).await;
    ask(&app.state).await;
    let first = catalogue::list(&app.state).await.unwrap();
    let kept = Arc::downgrade(&first);
    drop(first);
    let keeper = &app.state.apps.catalogue;
    keeper.forget_unused(catalogue::UNUSED);
    assert!(kept.upgrade().is_some(), "somebody has just looked at it");
    keeper.forget_unused(Duration::ZERO);
    assert!(kept.upgrade().is_none(), "nothing of it stays in memory");

    let many: Vec<_> = (0..20)
        .map(|_| {
            let state = app.state.clone();
            tokio::spawn(async move { catalogue::list(&state).await.unwrap() })
        })
        .collect();
    let mut all = Vec::new();
    for one in many {
        all.push(one.await.unwrap());
    }
    assert!(all.iter().all(|one| Arc::ptr_eq(one, &all[0])));
}
