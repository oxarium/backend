//! Images of other registries, as compose files name them (`compute::image_lookup`), at registries
//! of the test's own: one that gives out tokens and keeps its files elsewhere, and one that refuses
//! in all the ways that registries do.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::TestApp;
use common::web::{Answer, FakeWeb, Seen};
use oxarium_backend::compute::image_lookup::{ImageConfig, ImageRef, LookupError, resolve};
use oxarium_backend::crypto::sha256;
use serde_json::{Value, json};

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", data_encoding::HEXLOWER.encode(&sha256(bytes)))
}

/// The files of a registry, by their paths behind `/v2/`.
#[derive(Clone, Default)]
struct Files(BTreeMap<String, Vec<u8>>);

impl Files {
    /// Puts a file under its digest, and says which one that is.
    fn put(&mut self, folder: &str, file: &Value) -> String {
        let bytes = file.to_string().into_bytes();
        let digest = digest(&bytes);
        self.0.insert(format!("{folder}/{digest}"), bytes);
        digest
    }

    fn tag(&mut self, folder: &str, tag: &str, digest: &str) {
        let file = self.0[&format!("{folder}/{digest}")].clone();
        self.0.insert(format!("{folder}/{tag}"), file);
    }

    /// An image with one layer, and the digest of its manifest.
    fn image(&mut self, repository: &str, config: &Value) -> String {
        let config = self.put(&format!("{repository}/blobs"), config);
        let manifest = json!({
            "schemaVersion": 2,
            "config": { "digest": config, "size": 100 },
            "layers": [{ "digest": digest(b"a layer"), "size": 32_000 }]
        });
        self.put(&format!("{repository}/manifests"), &manifest)
    }

    fn answer(&self, seen: &Seen) -> Answer {
        let Some(file) = seen.path.strip_prefix("/v2/").and_then(|path| self.0.get(path)) else {
            return Answer::empty(404);
        };
        Answer { status: 200, headers: vec![("docker-content-digest", digest(file))], body: file.clone() }
    }
}

async fn app(webs: &[&FakeWeb]) -> TestApp {
    let hosts: Vec<&str> = webs.iter().map(|web| web.host.as_str()).collect();
    TestApp::spawn_with(|env| {
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), hosts.join(","));
    })
    .await
}

fn asked(web: &FakeWeb) -> Vec<String> {
    web.requests().iter().map(|seen| format!("{} {}", seen.method, seen.path)).collect()
}

#[tokio::test]
async fn a_tag_leads_to_its_version_for_this_platform() {
    let (web, elsewhere) = (FakeWeb::start().await, FakeWeb::start().await);
    let mut files = Files::default();
    let config = |architecture: &str| {
        json!({
            "os": "linux",
            "architecture": architecture,
            "config": { "Cmd": ["web"], "Volumes": { "/data": {} }, "ExposedPorts": { "8080/tcp": {} } }
        })
    };
    let [arm, amd] = ["arm64", "amd64"].map(|architecture| files.image("acme/web", &config(architecture)));
    let version = |digest: &str, architecture: &str| {
        let platform = json!({ "os": "linux", "architecture": architecture });
        json!({ "digest": digest, "platform": platform })
    };
    let list = json!({ "schemaVersion": 2, "manifests": [version(&arm, "arm64"), version(&amd, "amd64")] });
    let list = files.put("acme/web/manifests", &list);
    for tag in ["v1", "latest"] {
        files.tag("acme/web/manifests", tag, &list);
    }

    let (own, other, kept) = (web.host.clone(), elsewhere.host.clone(), files.clone());
    web.on(move |seen| {
        if seen.path == "/token" {
            assert_eq!(seen.param("service").as_deref(), Some("a registry"));
            assert_eq!(seen.param("scope").as_deref(), Some("repository:acme/web:pull,push"));
            return Answer::json(200, json!({ "token": "for-everybody" }));
        }
        if seen.header("authorization") != Some("Bearer for-everybody") {
            let wanted = "service=\"a registry\",scope=\"repository:acme/web:pull,push\"";
            return Answer::json(401, json!({ "errors": [] }))
                .header("www-authenticate", format!("Bearer realm=\"http://{own}/token\",{wanted}"));
        }
        if seen.path.starts_with("/v2/acme/web/blobs/") {
            return Answer::empty(307).header("location", format!("http://{other}{}?signed=1", seen.path));
        }
        assert!(seen.header("accept").is_some_and(|types| types.contains("image.index.v1+json")));
        kept.answer(seen)
    });
    elsewhere.on(move |seen| {
        assert_eq!(seen.header("authorization"), None, "the token is for the registry alone");
        files.answer(seen)
    });

    let app = app(&[&web, &elsewhere]).await;
    let image = |text: &str| ImageRef::parse(&format!("{}/{text}", web.host)).unwrap();
    let all = [image("acme/web:v1"), image("acme/web:none"), image("acme/web:v1")];
    let found = resolve(&app.state, &all).await;
    let first = found[0].clone().unwrap();
    assert_eq!((&first.digest, first.bytes), (&amd, 32_100));
    let config = ImageConfig {
        volumes: vec!["/data".to_owned()],
        ports: vec![8080],
        command: vec!["web".to_owned()],
        health: None,
    };
    assert_eq!(first.config, config);
    assert_eq!(found[1..], [Err(LookupError::NotFound), Ok(first.clone())]);
    let manifests =
        |list: &[String]| list.iter().filter(|line| line.starts_with("GET /v2/acme/web/manifests/")).count();
    assert_eq!(manifests(&asked(&web)), 2, "the list and the version, once");

    // Another tag of the same image: Docker Hub counts whoever reads a manifest, so it is not read again.
    web.clear();
    elsewhere.clear();
    assert_eq!(resolve(&app.state, &[image("acme/web")]).await, [Ok(first.clone())]);
    let head = "HEAD /v2/acme/web/manifests/latest";
    assert_eq!(asked(&web), [head, "GET /token", head]);
    assert!(asked(&elsewhere).is_empty());

    // What a deployment keeps is an image as well.
    let kept = all[0].at(&first.digest);
    assert_eq!(kept, format!("{}/acme/web:v1@{amd}", web.host));
    assert_eq!(resolve(&app.state, &[ImageRef::parse(&kept).unwrap()]).await, [Ok(first)]);
}

#[tokio::test]
async fn an_image_that_cannot_be_had_says_why() {
    // Each of the two that take no more requests is left alone then.
    let (web, busy, mirror) = (FakeWeb::start().await, FakeWeb::start().await, FakeWeb::start().await);
    busy.on(|_| Answer::empty(429));
    mirror.on(|_| Answer::empty(429).header("docker-ratelimit-source", "203.0.113.7"));
    let mut files = Files::default();
    let arm = files.image("arm/x", &json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }));
    files.tag("arm/x/manifests", "latest", &arm);
    let chart = files.image("chart/x", &json!({ "name": "a chart", "version": "1.0.0" }));
    files.tag("chart/x/manifests", "latest", &chart);
    let old = files.put("old/x/manifests", &json!({ "schemaVersion": 1, "fsLayers": [] }));
    files.tag("old/x/manifests", "latest", &old);
    let own = web.host.clone();
    web.on(move |seen| match seen.path.split('/').nth(2).unwrap_or_default() {
        "private" => Answer::empty(401)
            .header("www-authenticate", format!("Bearer realm=\"http://{own}/token/none/\",service=\"x\"")),
        "none" => Answer::json(403, json!({ "errors": [{ "code": "DENIED" }] })),
        "basic" => Answer::empty(401).header("www-authenticate", "Basic realm=\"x\""),
        "changed" => Answer::json(200, json!({ "manifests": [] })),
        "page" => Answer { status: 200, headers: Vec::new(), body: b"<html></html>".to_vec() },
        "around" => Answer::empty(307).header("location", seen.path.clone()),
        "broken" => Answer::empty(500),
        "long" => Answer { status: 200, headers: Vec::new(), body: vec![b' '; (1 << 20) + 1] },
        _ => files.answer(seen),
    });
    let app = app(&[&web, &busy, &mirror]).await;
    let changed = format!("changed/x@{}", digest(b"what was there"));
    let cases = [
        ("private/x", LookupError::NotFound),
        ("basic/x", LookupError::NotFound),
        ("nothing/x", LookupError::NotFound),
        ("arm/x", LookupError::WrongPlatform(vec!["linux/arm64/v8".to_owned()])),
        ("chart/x", LookupError::NotAnImage),
        ("old/x", LookupError::NotAnImage),
        ("page/x", LookupError::NotAnImage),
        ("busy/x", LookupError::TooMany { docker_hub: false }),
        ("mirror/x", LookupError::TooMany { docker_hub: true }),
        (changed.as_str(), LookupError::Unreachable("it sent something else than it was asked for")),
        ("around/x", LookupError::Unreachable("it leads from one server to the next")),
        ("broken/x", LookupError::Unreachable("it has a problem of its own")),
        ("long/x", LookupError::Unreachable("its answer is too long")),
    ];
    let host_of = |text: &str| match text {
        "busy/x" => &busy.host,
        "mirror/x" => &mirror.host,
        _ => &web.host,
    };
    let mut images: Vec<ImageRef> =
        cases.iter().map(|(text, _)| ImageRef::parse(&format!("{}/{text}", host_of(text))).unwrap()).collect();
    // Nobody may send this server into its own network.
    images.push(ImageRef::parse("10.1.2.3/acme/x").unwrap());
    let mut why: Vec<LookupError> = cases.into_iter().map(|(_, why)| why).collect();
    why.push(LookupError::Unreachable("its address is not a public one"));

    let found = resolve(&app.state, &images).await;
    for ((image, found), why) in images.iter().zip(found).zip(why) {
        let error = found.unwrap_err();
        assert_eq!(error, why, "{image:?}");
        let code =
            if matches!(why, LookupError::WrongPlatform(_)) { "image_wrong_platform" } else { "image_not_found" };
        assert_eq!(error.code(), code);
        let sentence = error.to_string();
        assert!(!sentence.contains("127.0.0.1") && !sentence.contains("/x"), "no word of the file: {sentence}");
    }
}

#[tokio::test]
async fn a_registry_that_takes_no_more_is_left_alone() {
    let (web, other) = (FakeWeb::start().await, FakeWeb::start().await);
    let mut files = Files::default();
    let digest = files.image("acme/x", &json!({ "os": "linux", "architecture": "amd64" }));
    files.tag("acme/x/manifests", "latest", &digest);
    for web in [&web, &other] {
        let files = files.clone();
        web.on(move |seen| files.answer(seen));
    }
    let app = app(&[&web, &other]).await;
    let image = |web: &FakeWeb, rest: &str| ImageRef::parse(&format!("{}/acme/x{rest}", web.host)).unwrap();
    let (tagged, known) = (image(&web, ":latest"), image(&web, &format!("@{digest}")));
    assert!(resolve(&app.state, std::slice::from_ref(&known)).await[0].is_ok());

    web.on(|_| Answer::empty(429));
    let before = asked(&web).len();
    let too_many = LookupError::TooMany { docker_hub: false };
    for _ in 0..3 {
        let found = resolve(&app.state, &[tagged.clone(), known.clone(), image(&other, ":latest")]).await;
        assert_eq!(found[0], Err(too_many.clone()));
        assert!(found[1].is_ok() && found[2].is_ok(), "one that needs no request, and one of another registry");
    }
    assert_eq!(asked(&web).len(), before + 1, "it is asked once, and then no more");
    let refused = |image: &ImageRef| app.state.compute.images.refused(image);
    assert_eq!((refused(&tagged), refused(&known)), (Some(too_many), None));
}

/// Asks the public registries themselves.
#[tokio::test]
#[ignore = "needs the internet, and uses up a little of what Docker Hub allows"]
async fn the_public_registries_answer() {
    let app = app(&[]).await;
    let names = [
        "postgres:17",
        "n8nio/n8n",
        "louislam/uptime-kuma:2",
        "ghcr.io/immich-app/immich-server:release",
        "lscr.io/linuxserver/sonarr",
        "quay.io/prometheus/busybox",
        "registry.k8s.io/pause:3.9",
        "mcr.microsoft.com/playwright",
        "public.ecr.aws/docker/library/busybox",
        "docker.elastic.co/elasticsearch/elasticsearch:8.13.0",
        "codeberg.org/forgejo/forgejo:9",
        "docker.n8n.io/n8nio/n8n",
        "registry.gitlab.com/gitlab-org/gitlab-runner",
    ];
    let images = names.map(|name| ImageRef::parse(name).unwrap());
    let began = std::time::Instant::now();
    let found = resolve(&app.state, &images).await;
    println!("{} images after {} ms", names.len(), began.elapsed().as_millis());
    for (name, found) in names.iter().zip(&found) {
        println!("{name}: {found:?}");
    }
    let nothing = ["postgres:no-such-tag", "ghcr.io/no-such-owner-here/nothing", "no-such-owner-here/nothing"];
    for (name, found) in nothing.iter().zip(resolve(&app.state, &nothing.map(|n| ImageRef::parse(n).unwrap())).await) {
        assert_eq!(found, Err(LookupError::NotFound), "{name}");
    }
    let began = std::time::Instant::now();
    assert_eq!(resolve(&app.state, &images).await, found);
    println!("again after {} ms", began.elapsed().as_millis());
    assert!(found.iter().all(Result::is_ok));
}
