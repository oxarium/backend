//! What is made of compose files that build their services, with what lies beside them in their repositories.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::{
    Fault, Finding, FromDockerfile, Given, Image, ImageHealth, Kind, Plan, Repository, RepositoryFile, Service, Unfit,
    Until, Wants, Wrong,
};

fn plan(given: &Given<'_>) -> Plan {
    let text = given.repository.map_or("", |repository| repository.compose.as_str());
    Plan::of(text, given).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

fn wants(repository: &Repository) -> Wants {
    let given = Given { repository: Some(repository), ..Given::default() };
    Wants::of(&repository.compose, &given).unwrap_or_else(|e| panic!("{e}"))
}

fn repository(compose: &str, files: &[(&str, &str)]) -> Repository {
    let file = |(path, text): &(&str, &str)| {
        ((*path).to_owned(), RepositoryFile { executable: path.ends_with(".sh"), text: (*text).to_owned() })
    };
    Repository {
        file: "compose.yaml".into(),
        compose: compose.into(),
        files: files.iter().map(file).collect(),
        ..Repository::default()
    }
}

fn from(image: &str, ports: &[u16]) -> FromDockerfile {
    FromDockerfile { image: image.into(), ports: ports.to_vec(), ..FromDockerfile::default() }
}

fn values(all: &[(&str, &str)]) -> BTreeMap<String, Arc<str>> {
    all.iter().map(|(name, value)| ((*name).to_owned(), Arc::from(*value))).collect()
}

fn names(all: &[(&str, &str)]) -> BTreeMap<String, String> {
    all.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
}

/// `service key code`, without the message.
fn said(all: &[Finding]) -> Vec<String> {
    let word = |text: &Option<String>| text.clone().unwrap_or_else(|| "-".into());
    all.iter().map(|f| format!("{} {} {}", word(&f.service), word(&f.key), f.code.as_str())).collect()
}

fn service<'p>(plan: &'p Plan, name: &str) -> &'p Service {
    plan.services.iter().find(|s| s.compose_name == name).unwrap_or_else(|| panic!("no {name}"))
}

fn environment<'p>(plan: &'p Plan, name: &str) -> BTreeMap<&'p str, &'p str> {
    service(plan, name).inside.environment.iter().map(|(name, value)| (&**name, &**value)).collect()
}

fn doors(all: &[crate::Web]) -> Vec<(&str, u16)> {
    all.iter().map(|w| (w.service.as_str(), w.port)).collect()
}

/// Names that are made, in the order of the alphabet.
fn made(plan: &Plan) -> Vec<&str> {
    plan.make.iter().map(|(name, _)| name.as_str()).collect::<BTreeSet<_>>().into_iter().collect()
}

/// A page to vote, one with the result, a program between them, and scripts that say whether the databases are there.
const VOTES: &str = "
services:
  vote:
    build:
      context: ./vote
      target: dev
    depends_on: { redis: { condition: service_healthy } }
    healthcheck: { test: [CMD, curl, -f, 'http://localhost'] }
    volumes: ['./vote:/usr/local/app']
    ports: ['8080:80']
  result:
    build: ./result
    entrypoint: nodemon --inspect=0.0.0.0 server.js
    environment: { NODE_ENV: development, LOG: info }
    depends_on: { db: { condition: service_healthy } }
    volumes: ['./result:/usr/local/app', '/usr/local/app/node_modules']
    ports: ['8081:80', '127.0.0.1:9229:9229']
  worker:
    build: { context: ./worker }
    depends_on: { redis: { condition: service_healthy }, db: { condition: service_healthy } }
  redis:
    image: redis:alpine
    volumes: ['./healthchecks:/healthchecks']
    healthcheck: { test: /healthchecks/redis.sh, interval: 5s }
  db:
    image: postgres:15-alpine
    environment: { POSTGRES_USER: postgres, POSTGRES_PASSWORD: postgres }
    volumes: ['db-data:/var/lib/postgresql/data', './healthchecks:/healthchecks']
    healthcheck: { test: /healthchecks/postgres.sh, interval: 5s }
  seed:
    build: ./seed-data
    profiles: [seed]
    depends_on: { vote: { condition: service_healthy } }
volumes:
  db-data:
";

#[test]
fn several_services_that_are_set_up_for_developing() {
    let mut repository = repository(VOTES, &[]);
    // First somebody has to know what to look for.
    let wants = wants(&repository);
    let built: Vec<_> = wants.built.iter().map(|b| (&*b.service, &*b.context, &*b.dockerfile, b.has_ports)).collect();
    assert_eq!(
        built,
        [
            ("vote", "vote", "vote/Dockerfile", true),
            ("result", "result", "result/Dockerfile", true),
            ("worker", "worker", "worker/Dockerfile", false),
        ]
    );
    assert_eq!(wants.built[0].target.as_deref(), Some("dev"));
    assert_eq!(wants.built[1].entrypoint.as_ref().map(Vec::len), Some(3));
    let mounted: Vec<_> = wants.mounted.iter().map(|m| (&*m.service, &*m.path, m.target.as_deref())).collect();
    assert_eq!(
        mounted,
        [
            ("vote", "vote", Some("/usr/local/app")),
            ("result", "result", Some("/usr/local/app")),
            ("redis", "healthchecks", Some("/healthchecks")),
            ("db", "healthchecks", Some("/healthchecks")),
        ]
    );
    assert!(wants.env_files.is_empty());
    let listed: Vec<_> = wants.services.iter().map(|s| (&*s.name, s.built, s.image.as_deref(), s.started)).collect();
    assert_eq!(
        listed,
        [
            ("vote", true, None, true),
            ("result", true, None, true),
            ("worker", true, None, true),
            ("redis", false, Some("redis:alpine"), true),
            ("db", false, Some("postgres:15-alpine"), true),
            ("seed", false, None, false),
        ]
    );

    let app = || vec!["/usr/local/app".to_owned()];
    let developing = |image: &str| FromDockerfile { as_built: true, left_out: app(), ..from(image, &[80]) };
    repository.builds = BTreeMap::from([
        ("vote".into(), FromDockerfile { as_built: false, stage: Some("final".into()), ..developing("vote") }),
        ("result".into(), developing("result")),
        ("worker".into(), from("worker", &[])),
    ]);
    for name in ["redis.sh", "postgres.sh"] {
        let file = RepositoryFile { executable: true, text: "#!/bin/sh\n".into() };
        repository.files.insert(format!("healthchecks/{name}"), file);
    }
    let addresses = names(&[("vote", "https://vote.example.com"), ("result", "https://result.example.com")]);
    let given = Given { repository: Some(&repository), addresses: &addresses, ..Given::default() };
    let plan = plan(&given);
    assert_eq!(said(&plan.errors), [""; 0]);
    assert_eq!(
        said(&plan.notes),
        [
            "vote build.target for_developing",
            "vote volumes[0] for_developing",
            "result entrypoint for_developing",
            "result environment.NODE_ENV for_developing",
            "result volumes[0] for_developing",
            "result volumes[1] for_developing",
            "seed profiles not_started",
        ]
    );
    assert_eq!(doors(&plan.web), [("vote", 80), ("result", 80)]);
    assert!(plan.web_choices.is_empty() && plan.questions.is_empty() && plan.make.is_empty());
    let started: Vec<_> = plan.services.iter().map(|s| (&*s.compose_name, s.built.as_deref())).collect();
    assert_eq!(
        started,
        [("vote", Some("vote")), ("result", Some("result")), ("worker", Some("worker")), ("redis", None)]
    );
    assert_eq!(environment(&plan, "result"), BTreeMap::from([("LOG", "info")]));
    let result = service(&plan, "result");
    assert!(result.inside.command.is_none() && result.inside.mounts.is_empty() && result.inside.files.is_empty());
    assert!(service(&plan, "vote").inside.health.is_some());
    // The scripts of the repository, which have to run.
    let [folder] = &service(&plan, "redis").inside.folders[..] else { panic!("no folder") };
    let files: Vec<_> = folder.files.iter().map(|file| (&*file.path, file.mode)).collect();
    assert_eq!((&*folder.path, &files[..]), ("/healthchecks", &[("postgres.sh", 0o555), ("redis.sh", 0o555)][..]));
    assert_eq!(plan.databases[0].reason, None);
    assert!(plan.ready().is_ok());
}

/// When the image is there it says more than its Dockerfile, and all of it counts.
#[test]
fn what_a_finished_image_says() {
    let text = "
services:
  web:
    build: { context: ., dockerfile: Dockerfile.dev, target: dev }
    command: npm run dev
    volumes: ['.:/app', '/app/node_modules']
    ports: ['3000:3000']
  jobs: { build: ./jobs, depends_on: { web: { condition: service_healthy } } }
";
    let mut repository = repository(text, &[]);
    let web = FromDockerfile {
        as_built: true,
        left_out: vec!["/app".into()],
        dockerfile: Some("Dockerfile".into()),
        stage: Some(String::new()),
        ..from("web", &[])
    };
    repository.builds = BTreeMap::from([("web".into(), web), ("jobs".into(), from("jobs", &[]))]);
    let before = plan(&Given { repository: Some(&repository), ..Given::default() });
    assert_eq!(doors(&before.web), [("web", 3000)]);
    let notes: Vec<_> = before.notes.iter().take(2).map(|note| note.message.as_str()).collect();
    assert_eq!(
        notes,
        [
            "This is for developing, and here `Dockerfile` is built in its place",
            "This is for developing, and here the last stage is built in its place",
        ]
    );

    let test = ["CMD-SHELL", "wget -q localhost"].map(str::to_owned).to_vec();
    let config = Image {
        volumes: vec!["/data".into()],
        ports: vec![80],
        command: vec!["nginx".into()],
        health: Some(ImageHealth { test, ..ImageHealth::default() }),
    };
    repository.builds.entry("web".into()).and_modify(|web| web.config = Some(config));
    let again = Repository::read(&repository.to_json()).unwrap_or_else(|e| panic!("{e}"));
    let after = plan(&Given { repository: Some(&again), ..Given::default() });
    assert_eq!(doors(&after.web), [("web", 80)]);
    assert_eq!(after.volumes.iter().map(|volume| &*volume.key).collect::<Vec<_>>(), ["web:/data"]);
    assert!(before.volumes.is_empty() && service(&after, "web").inside.health.is_some());
}

/// An API and a page behind a proxy that finds them by their labels, with a `.env` that somebody has committed.
const TEMPLATE: &str = "
services:
  proxy:
    image: traefik:3.6
    volumes: ['/var/run/docker.sock:/var/run/docker.sock:ro']
    command: [--providers.docker]
  db:
    image: postgres:18
    healthcheck: { test: [CMD-SHELL, pg_isready] }
    volumes: ['app-db-data:/var/lib/postgresql']
    environment: ['POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?Variable not set}', POSTGRES_DB=app]
  adminer:
    image: adminer
    labels:
      - traefik.enable=true
      - traefik.http.routers.adminer-http.rule=Host(`adminer.${DOMAIN:-localhost}`)
      - traefik.http.services.adminer.loadbalancer.server.port=8080
  prestart:
    image: 'backend:latest'
    command: bash scripts/prestart.sh
    depends_on: { db: { condition: service_healthy } }
    environment: { POSTGRES_PASSWORD: '${POSTGRES_PASSWORD}' }
  backend:
    image: 'backend:latest'
    depends_on: { prestart: { condition: service_completed_successfully } }
    env_file: [.env]
    environment:
      SECRET_KEY: ${SECRET_KEY:?Variable not set}
      DATABASE_URL: postgresql://postgres:${POSTGRES_PASSWORD}@db:5432/app
    build: { context: ., dockerfile: backend/Dockerfile }
    labels:
      - traefik.http.services.backend.loadbalancer.server.port=8000
      - traefik.http.routers.backend-http.rule=Host(`api.${DOMAIN:-localhost}`)
  frontend:
    build:
      context: ./frontend
      args: ['VITE_API_URL=https://api.${DOMAIN:-localhost}', NODE_ENV=production]
    labels:
      - traefik.http.services.frontend.loadbalancer.server.port=80
      - traefik.http.routers.frontend-http.rule=Host(`dashboard.${DOMAIN:-localhost}`)
volumes:
  app-db-data:
";

const COMMITTED: &str = "
DOMAIN=localhost
FRONTEND_HOST=http://localhost:5173
BACKEND_CORS_ORIGINS=\"http://localhost,https://localhost:5173\"
SECRET_KEY=changethis
FIRST_SUPERUSER=admin@example.com
FIRST_SUPERUSER_PASSWORD=changethis
POSTGRES_PASSWORD=changethis
SMTP_HOST=
";

#[test]
fn a_proxy_that_is_led_by_labels_and_a_committed_env() {
    let mut repository = repository(TEMPLATE, &[(".env", COMMITTED)]);
    let wants = wants(&repository);
    let built: Vec<_> = wants.built.iter().map(|b| (&*b.service, &*b.context, &*b.dockerfile)).collect();
    assert_eq!(
        built,
        [
            ("prestart", "", "backend/Dockerfile"),
            ("backend", "", "backend/Dockerfile"),
            ("frontend", "frontend", "frontend/Dockerfile"),
        ]
    );
    assert_eq!(wants.env_files, [".env"]);
    assert!(wants.mounted.is_empty());

    repository.builds = BTreeMap::from([
        ("prestart".into(), from("prestart", &[])),
        ("backend".into(), from("prestart", &[])),
        ("frontend".into(), from("frontend", &[80])),
    ]);
    let given = Given { repository: Some(&repository), ..Given::default() };
    let first = plan(&given);
    assert_eq!(said(&first.errors), [""; 0]);
    // What everybody can read in the repository signs nobody in here.
    assert_eq!(made(&first), ["FIRST_SUPERUSER_PASSWORD", "POSTGRES_PASSWORD", "SECRET_KEY"]);
    assert!(first.questions.iter().all(|question| question.generated));
    let shown: BTreeMap<_, _> = first.variables.iter().map(|(name, text)| (&**name, &**text)).collect();
    assert_eq!((shown["FIRST_SUPERUSER"], shown["DOMAIN"], shown["SMTP_HOST"]), ("admin@example.com", "localhost", ""));
    assert!(first.keep.is_empty(), "the file is there the next time as well");
    // The page is the app's, and the page for the database is only an offer.
    assert_eq!(doors(&first.web), [("frontend", 80), ("backend", 8000)]);
    assert_eq!(doors(&first.web_choices), [("adminer", 8080), ("backend", 8000), ("frontend", 80)]);
    assert!(said(&first.notes).contains(&"proxy - replaced".to_owned()), "{:?}", said(&first.notes));

    let kept = values(&[("FIRST_SUPERUSER_PASSWORD", "one"), ("POSTGRES_PASSWORD", "two"), ("SECRET_KEY", "three")]);
    let addresses = names(&[("frontend", "https://shop.example.com"), ("backend", "https://backend-shop.example.com")]);
    let then = plan(&Given { kept: &kept, addresses: &addresses, ..given });
    let backend = environment(&then, "backend");
    assert_eq!(backend["DATABASE_URL"], "postgresql://postgres:two@db:5432/app");
    assert_eq!((backend["SECRET_KEY"], backend["FIRST_SUPERUSER_PASSWORD"]), ("three", "one"));
    assert_eq!(backend["FRONTEND_HOST"], "https://shop.example.com");
    assert_eq!(backend["BACKEND_CORS_ORIGINS"], "https://shop.example.com,https://shop.example.com");
    assert_eq!(environment(&then, "prestart"), BTreeMap::from([("POSTGRES_PASSWORD", "two")]));
    let build = |name: &str| service(&then, name).build.clone().unwrap_or_else(|| panic!("{name} is not built"));
    let args: Vec<_> = build("frontend").args.iter().map(|(name, value)| format!("{name}={value}")).collect();
    assert_eq!(args, ["VITE_API_URL=https://backend-shop.example.com", "NODE_ENV=production"]);
    assert!(build("prestart") == build("backend"), "one image for both");
    assert_eq!(service(&then, "backend").built.as_deref(), Some("prestart"));
    let waits = &service(&then, "backend").waits_for[0];
    assert_eq!((&*waits.service, waits.until), ("prestart", Until::Completed));
    assert!(then.ready().is_ok());
}

/// Each service with a file of variables that is not committed, and an example of it that is.
const SHOP: &str = "
services:
  web:
    build: { context: ./app, dockerfile: Dockerfile.prod }
    command: gunicorn shop.wsgi:application --bind 0.0.0.0:8000
    volumes: ['static:/home/app/web/staticfiles']
    expose: [8000]
    env_file: [./.env.prod]
    depends_on: [db]
  db:
    image: postgres:15
    volumes: ['data:/var/lib/postgresql/data/']
    env_file: [./.env.prod.db]
  nginx:
    build: ./nginx
    volumes: ['static:/home/app/web/staticfiles']
    ports: ['1337:80']
    depends_on: [web]
volumes: { data: , static: }
";

#[test]
fn examples_of_files_that_are_not_committed() {
    let web = "DEBUG=0\nSECRET_KEY=change_me\nDJANGO_ALLOWED_HOSTS=localhost 127.0.0.1 [::1]\n\
               SQL_DATABASE=shop\nSQL_USER=shop_user\nSQL_PASSWORD=shop_user\nSQL_HOST=db\nSMTP_PASSWORD=";
    let db = "POSTGRES_USER=shop_user\nPOSTGRES_PASSWORD=shop_user\nPOSTGRES_DB=shop";
    let mut repository = repository(SHOP, &[(".env.prod-sample", web), (".env.prod.db-sample", db)]);
    assert_eq!(wants(&repository).env_files, [".env.prod", ".env.prod.db"]);
    repository.builds = BTreeMap::from([("web".into(), from("web", &[])), ("nginx".into(), from("nginx", &[80]))]);
    let given = Given { repository: Some(&repository), ..Given::default() };
    let first = plan(&given);
    assert_eq!(said(&first.errors), [""; 0]);
    // The password of the database has two names, and one value.
    assert_eq!(made(&first), ["POSTGRES_PASSWORD", "SECRET_KEY"]);
    let kept: BTreeMap<_, _> = first.keep.iter().map(|(name, text)| (&**name, &**text)).collect();
    let wanted = [
        ("DEBUG", "0"),
        ("DJANGO_ALLOWED_HOSTS", "localhost 127.0.0.1 [::1]"),
        ("POSTGRES_DB", "shop"),
        ("POSTGRES_USER", "shop_user"),
        ("SQL_DATABASE", "shop"),
        ("SQL_HOST", "db"),
        ("SQL_USER", "shop_user"),
    ];
    assert_eq!(kept, BTreeMap::from(wanted));
    // Nobody can guess what another server wants, and it may stay empty.
    let asked: Vec<_> = first.questions.iter().filter(|q| !q.generated).map(|q| (&*q.name, q.optional)).collect();
    assert_eq!(asked, [("SMTP_PASSWORD", true)]);
    assert_eq!(doors(&first.web), [("nginx", 80)]);

    let mut kept = values(&wanted);
    kept.extend(values(&[("POSTGRES_PASSWORD", "one"), ("SECRET_KEY", "two")]));
    let addresses = names(&[("nginx", "https://shop.example.com")]);
    let then = plan(&Given { kept: &kept, addresses: &addresses, ..given });
    let web = environment(&then, "web");
    assert_eq!((web["SQL_PASSWORD"], web["SECRET_KEY"], web["SQL_USER"]), ("one", "two", "shop_user"));
    assert_eq!(web["DJANGO_ALLOWED_HOSTS"], "localhost 127.0.0.1 [::1] shop.example.com");
    let access = then.databases[0].access.as_ref().unwrap_or_else(|| panic!("not provided"));
    assert_eq!((&*access.user, &*access.password, &*access.database), ("shop_user", "one", "shop"));
    assert!(then.ready().is_ok());
}

#[test]
fn files_and_folders_of_a_repository() {
    let text = "
services:
  web:
    build: .
    ports: ['80:8080']
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - ./conf:/etc/app
      - ./uploads:/srv/uploads
      - ./data:/srv/data
      - ./missing.conf:/etc/missing.conf
      - ../elsewhere:/srv/elsewhere
      - ./large:/srv/large
      - type: bind
        source: scripts
        target: /srv/scripts
    configs: [banner]
    secrets: [password]
configs:
  banner: { file: ./banner.txt }
secrets:
  password: { file: ./password.txt }
";
    let files = [
        ("nginx.conf", "events {}"),
        ("conf/a.toml", "a = 1"),
        ("conf/more/b.toml", "b = 1"),
        ("uploads/.gitkeep", ""),
        ("data/countries.json", "[]"),
        ("scripts/run.sh", "#!/bin/sh"),
        ("banner.txt", "Hello"),
        ("password.txt", "secret"),
    ];
    let mut repository = repository(text, &files);
    repository.unfit.insert("large".into(), Unfit::TooLarge);
    repository.builds.insert("web".into(), from("web", &[8080]));
    let plan = plan(&Given { repository: Some(&repository), ..Given::default() });
    assert_eq!(
        said(&plan.errors),
        ["web volumes[4] file_missing", "web volumes[5] outside_repository", "web volumes[6] file_unfit"]
    );
    let inside = &service(&plan, "web").inside;
    let files: Vec<_> = inside.files.iter().map(|file| (&*file.path, &*file.content)).collect();
    assert_eq!(
        files,
        [
            ("/etc/nginx/nginx.conf", "events {}"),
            ("/srv/data/countries.json", "[]"),
            ("/banner", "Hello"),
            ("/run/secrets/password", "secret"),
        ]
    );
    let folders: Vec<_> = inside.folders.iter().map(|folder| (&*folder.path, folder.files.len())).collect();
    assert_eq!(folders, [("/etc/app", 2), ("/srv/scripts", 1)]);
    let disks: Vec<_> = plan.volumes.iter().map(|volume| &*volume.key).collect();
    assert_eq!(disks, ["./uploads", "./data"]);
}

#[test]
fn what_stands_in_the_way_of_a_build() {
    let text = "
services:
  a: { build: 'https://github.com/someone/something.git' }
  b: { build: ../b }
  c: { build: { context: ., ssh: [default] } }
  d: { build: ./d }
  e: { build: ./e, volumes: ['./e:/app'] }
";
    let mut repository = repository(text, &[]);
    let fault = |fault| FromDockerfile { fault: Some(fault), ..FromDockerfile::default() };
    repository.builds = BTreeMap::from([
        ("d".into(), fault(Fault::NoDockerfile)),
        ("e".into(), FromDockerfile { left_out: vec!["/app".into()], ..fault(Fault::NoCode) }),
    ]);
    let plan = plan(&Given { repository: Some(&repository), ..Given::default() });
    assert_eq!(
        said(&plan.errors),
        [
            "a build outside_repository",
            "b build outside_repository",
            "c build.ssh not_allowed",
            "d build dockerfile_missing",
            "e build code_missing",
        ]
    );
    // Its folder is left out with the error, and nothing else has to be said about that.
    assert!(!said(&plan.notes).iter().any(|note| note.starts_with("e ")));
}

#[test]
fn values_that_only_somebody_else_knows() {
    let text = "
services:
  web:
    image: ${IMAGE}
    build: { context: ., args: { API_KEY: '${API_KEY}', PUBLIC_URL: '${PUBLIC_URL}', PLAIN: '1' } }
    environment: { API_KEY: '${API_KEY:?needed}', JWT_SECRET: '${JWT_SECRET}' }
    ports: ['3000:3000']
";
    let mut repository = repository(text, &[]);
    repository.builds.insert("web".into(), from("web", &[3000]));
    let hidden = BTreeSet::from(["API_KEY".to_owned(), "IMAGE".to_owned()]);
    let given = Given { repository: Some(&repository), hidden: &hidden, ..Given::default() };
    let known = plan(&given);
    assert_eq!((said(&known.errors), made(&known)), (vec![], vec!["JWT_SECRET"]));
    assert!(known.questions.iter().all(|question| question.name == "JWT_SECRET"));
    let build = service(&known, "web").build.clone().unwrap_or_else(|| panic!("not built"));
    assert_eq!(build.open, ["API_KEY"]);
    // Without them somebody has to say it before anything is built.
    let open = plan(&Given { hidden: &BTreeSet::new(), ..given });
    assert_eq!(open.wrong, [("API_KEY".to_owned(), Wrong::Missing)]);
}

#[test]
fn a_secret_that_nobody_puts_into_a_repository() {
    let text = "
services:
  web:
    build: .
    ports: ['80:8080']
    secrets: [db_password, mail.user, { source: token, target: /etc/token }, 2fa, key, kept]
secrets:
  db_password: { file: ./secrets/db_password.txt }
  mail.user: { file: ~/shop/mail }
  token: { external: true }
  2fa: { file: '${FOLDER}/2fa' }
  key: { environment: SHOP }
  kept: { file: './${NAMED:-kept}.txt' }
  unused: { file: ./unused }
";
    let mut repository = repository(text, &[("kept.txt", "here")]);
    repository.builds.insert("web".into(), from("web", &[8080]));
    let mounted: Vec<_> = wants(&repository).mounted.into_iter().map(|one| one.path).collect();
    assert_eq!(mounted, ["secrets/db_password.txt", "kept.txt"], "they are looked for all the same");
    let given = Given { repository: Some(&repository), ..Given::default() };
    let open = plan(&given);
    let missing = ["MAIL_USER", "TOKEN", "SECRET_2FA", "SHOP"].map(|name| (name.to_owned(), Wrong::Missing));
    assert_eq!((open.errors.len(), &*open.wrong), (4, &missing[..]), "{:?}", said(&open.errors));
    let asked: Vec<_> = open.questions.iter().map(|q| (&*q.name, q.kind, q.generated)).collect();
    let one = |name, made| (name, Kind::Secret, made);
    let wanted =
        [("DB_PASSWORD", true), ("MAIL_USER", false), ("TOKEN", false), ("SECRET_2FA", false), ("SHOP", false)];
    assert_eq!(asked, wanted.map(|(name, made)| one(name, made)));
    assert_eq!(open.variables, [("NAMED".to_owned(), "kept".to_owned())], "the others are of no use");
    let answers =
        values(&[("DB_PASSWORD", "one"), ("MAIL_USER", "two"), ("TOKEN", "three"), ("SECRET_2FA", "4"), ("SHOP", "5")]);
    let then = plan(&Given { answers: &answers, ..given });
    assert_eq!(said(&then.errors), [""; 0]);
    let files: Vec<_> = service(&then, "web").inside.files.iter().map(|file| (&*file.path, &*file.content)).collect();
    let folder = [("db_password", "one"), ("mail.user", "two"), ("2fa", "4"), ("key", "5"), ("kept", "here")];
    let mut wanted = folder.map(|(name, text)| (format!("/run/secrets/{name}"), text)).to_vec();
    wanted.insert(2, ("/etc/token".into(), "three"));
    assert_eq!(files, wanted.iter().map(|(path, text)| (&**path, *text)).collect::<Vec<_>>());
}

#[test]
fn a_file_in_which_nothing_starts_by_itself() {
    let text = "
services:
  web: { build: ., profiles: [prod], ports: ['80:80'] }
  dev: { build: ., profiles: [dev, prod], ports: ['3000:3000'] }
";
    let mut repository = repository(text, &[]);
    repository.builds = BTreeMap::from([("web".into(), from("web", &[])), ("dev".into(), from("web", &[]))]);
    let given = Given { repository: Some(&repository), ..Given::default() };
    let open = plan(&given);
    assert_eq!(open.wrong, [("COMPOSE_PROFILES".to_owned(), Wrong::Missing)]);
    assert_eq!(open.questions[0].choices, ["prod", "dev"]);
    assert_eq!(said(&open.errors), ["- values.COMPOSE_PROFILES needs_answer"]);
    let answers = values(&[("COMPOSE_PROFILES", "dev")]);
    let then = plan(&Given { answers: &answers, ..given });
    assert_eq!((said(&then.errors), doors(&then.web)), (vec![], vec![("dev", 3000)]));
    assert!(then.questions.is_empty());
    let answers = values(&[("COMPOSE_PROFILES", "other")]);
    let wrong = plan(&Given { answers: &answers, ..given });
    assert_eq!(wrong.wrong, [("COMPOSE_PROFILES".to_owned(), Wrong::Unfit)]);
}

#[test]
fn which_page_is_the_app() {
    let web = |text: &str| {
        let text = format!("services:\n{text}");
        let mut repository = repository(&text, &[]);
        for name in ["api", "client", "tool"] {
            repository.builds.insert(name.into(), from(name, &[4000]));
        }
        let plan = plan(&Given { repository: Some(&repository), ..Given::default() });
        let word = |all: &[crate::Web]| {
            doors(all).iter().map(|(name, port)| format!("{name}:{port}")).collect::<Vec<_>>().join(" ")
        };
        (word(&plan.web), word(&plan.web_choices))
    };
    let of = |web: &str, choices: &str| (web.to_owned(), choices.to_owned());
    let api = "  api: { build: ./api, ports: ['5000:5000'] }\n";
    let client = "  client: { build: ./client, ports: ['3000:3000'] }\n";
    // Everything that is built and has an open port, and the page before the rest.
    assert_eq!(web(&format!("{api}{client}")), of("client:3000 api:5000", ""));
    let database =
        "  mongo: { image: mongo, ports: ['27017:27017'] }\n  ui: { image: mongo-express, ports: ['8081:8081'] }\n";
    assert_eq!(web(&format!("{api}{client}{database}")), of("client:3000 api:5000", "api:5000 client:3000 ui:8081"));
    // Whoever has the server's own port is the page, built or not.
    let front = "  front: { image: nginx, ports: ['80:80', '443:443'] }\n";
    assert_eq!(web(&format!("{api}{front}")), of("front:80 api:5000", ""));
    // One that only this computer reaches is the page when nothing else is.
    let tool = "  tool: { build: ./tool, ports: ['127.0.0.1:7000:7000'] }\n";
    assert_eq!(web(tool), of("tool:7000", ""));
    assert_eq!(web(&format!("{tool}{api}")), of("api:5000", "tool:7000 api:5000"));
    // Nobody opened anything: what the images say.
    assert_eq!(web("  api: { build: ./api }\n"), of("api:4000", ""));
}

/// A project whose documents have people migrate its database by hand.
const BY_HAND: &str = "
services:
  db:
    image: postgres:18
    environment: [POSTGRES_PASSWORD=x]
    volumes: ['db:/var/lib/postgresql']
    healthcheck: { test: [CMD, pg_isready] }
  search:
    image: opensearchproject/opensearch
    volumes: ['search:/data']
  web:
    build: .
    command: gunicorn shop.wsgi
    hostname: shop
    ports: ['80:8000']
    depends_on: [db]
    volumes: ['media:/app/media', '/app/tmp']
    environment: { DATABASE_URL: 'postgres://postgres:x@db/postgres' }
    healthcheck: { test: [CMD, curl, 'http://localhost:8000'] }
  worker:
    build: .
    command: celery -A shop worker
    volumes: ['queue:/queue']
    depends_on: [web]
  mail: { image: axllent/mailpit, ports: ['8025:8025'] }
volumes: { db: , search: , media: , queue: }
";

#[test]
fn what_people_would_run_by_hand_runs_before_a_service_starts() {
    let mut repository = repository(BY_HAND, &[]);
    repository.builds = BTreeMap::from([("web".into(), from("web", &[8000])), ("worker".into(), from("web", &[8000]))]);
    let without = plan(&Given { repository: Some(&repository), ..Given::default() });
    repository.release = names(&[("nobody", "make migrate"), ("web", "python manage.py migrate --noinput")]);
    let given = Given { repository: Some(&repository), ..Given::default() };
    let wants = wants(&repository);
    assert_eq!(wants.built.len(), 2, "nothing more is built for it");
    let listed: Vec<_> = wants.services.iter().map(|s| (&*s.name, s.keeps, s.starts.join(" "))).collect();
    let worker = ("worker", true, "celery -A shop worker".to_owned());
    assert_eq!((&listed[3], &listed[4]), (&worker, &("mail", false, String::new())));
    let plan = plan(&given);
    assert_eq!((said(&plan.errors), said(&plan.notes)), (vec![], said(&without.notes)));
    let runs: Vec<_> = plan.release.iter().map(|one| (&*one.service, &*one.command)).collect();
    assert_eq!(runs, [("web", "python manage.py migrate --noinput")]);
    let all: Vec<&str> = plan.services.iter().map(|service| service.name.as_str()).collect();
    assert_eq!(all, ["search", "web", "web-release", "worker", "mail"]);

    // As its service, without all by which somebody could reach it.
    let (web, job) = (service(&plan, "web"), service(&plan, "web-release"));
    assert!(job.job && job.port.is_none() && job.inside.health.is_none() && !web.job);
    let command: Vec<&str> = job.inside.command.iter().flatten().map(|word| &**word).collect();
    assert_eq!((command, job.inside.args.is_none()), (vec!["python", "manage.py", "migrate", "--noinput"], true));
    assert!(job.built.as_deref() == Some("web") && job.build == web.build);
    assert_eq!(environment(&plan, "web-release"), environment(&plan, "web"));
    assert_eq!(
        (&*web.inside.hostname, &*job.inside.hostname, job.names.join(" ")),
        ("shop", "web-release", "web-release".into())
    );
    // The disks are the same ones, also the one without a name.
    let mounts = |of: &Service| of.inside.mounts.iter().map(|m| (m.volume, m.path.clone())).collect::<Vec<_>>();
    assert_eq!((mounts(job).len(), mounts(job)), (2, mounts(web)));
    let disks = |plan: &Plan| plan.volumes.iter().map(|v| (v.key.clone(), v.services.join(" "))).collect::<Vec<_>>();
    assert_eq!(disks(&plan), disks(&without));

    // The service waits for its end. It waits itself for what keeps data here, until that is well where the file says
    // how to see it. The other one may not be there yet, so it has more than one try.
    let waits = |of: &Service| of.waits_for.iter().map(|w| (w.service.clone(), w.until)).collect::<Vec<_>>();
    assert_eq!(waits(web), [("db".to_owned(), Until::Started), ("web-release".to_owned(), Until::Completed)]);
    assert_eq!(waits(job), [("db".to_owned(), Until::Healthy), ("search".to_owned(), Until::Started)]);
    assert!(job.on_failure && job.wave < web.wave);
    // So does all that runs the same image.
    let worker = service(&plan, "worker");
    assert_eq!(waits(worker), [("web".to_owned(), Until::Started), ("web-release".to_owned(), Until::Completed)]);
}

#[test]
fn who_waits_for_what_runs_before_a_service_starts() {
    const TEXT: &str = "
x-app: &app { build: . }
services:
  db: { image: 'postgres:18', environment: [POSTGRES_PASSWORD=x], volumes: ['db:/var/lib/postgresql'] }
  secrets: { <<: *app, command: make-keys, restart: 'no' }
  bus: { <<: *app, command: bus, healthcheck: { test: [CMD, 'true'] } }
  worker: { <<: *app, command: work, depends_on: [db, pages] }
  pages: { image: nginx, depends_on: { secrets: { condition: service_completed_successfully } } }
  web:
    <<: *app
    ports: ['80:80']
    depends_on: { worker: { condition: service_started }, bus: { condition: service_healthy } }
  beat: { <<: *app, command: beat }
  other: { build: ./other }
volumes: { db: }
";
    let mut repository = repository(TEXT, &[]);
    let built = ["secrets", "bus", "worker", "web", "beat", "other"];
    repository.builds = built.map(|name| (name.to_owned(), from("web", &[]))).into();
    repository.release = names(&[("web", "migrate up")]);
    let plan = plan(&Given { repository: Some(&repository), ..Given::default() });
    assert_eq!(said(&plan.errors), Vec::<String>::new());
    let waits = |name: &str| {
        let mut all: Vec<_> = service(&plan, name).waits_for.iter().map(|one| one.service.as_str()).collect();
        all.sort_unstable();
        all.join(" ")
    };
    // Its workers wait for it, and what they wait for themselves is there before it.
    assert_eq!(waits("web-release"), "bus db pages");
    assert_eq!((waits("web"), waits("worker")), ("bus web-release worker".into(), "db pages web-release".into()));
    // What has to be done or well before the service cannot wait for it, and what has nothing to do with it does not.
    assert_eq!((waits("beat"), waits("secrets"), waits("bus")), ("web-release".into(), String::new(), String::new()));
    assert_eq!((waits("pages"), waits("other")), ("secrets".into(), String::new()));
}

#[test]
fn who_ends_before_what_runs_before_a_service_starts() {
    const TEXT: &str = "
services:
  web: { build: ., ports: ['80:80'], volumes: ['data:/data', 'files:/files'] }
  worker: { build: ., command: work, volumes: ['data:/data'] }
  proxy: { image: nginx, volumes: ['files:/files:ro'] }
  mail: { image: axllent/mailpit, volumes: ['mail:/data'] }
  tidy: { build: ., command: tidy, restart: 'no', volumes: ['files:/files'] }
volumes: { data: , files: , mail: }
";
    let ends = |text: &str| {
        let mut repository = repository(text, &[]);
        repository.builds = ["web", "worker", "tidy"].map(|name| (name.to_owned(), from("web", &[80]))).into();
        repository.release = names(&[("web", "migrate up")]);
        let plan = plan(&Given { repository: Some(&repository), ..Given::default() });
        assert_eq!(said(&plan.errors), Vec::<String>::new());
        assert_eq!(service(&plan, "web-release").before.as_deref(), Some("web"));
        let of = plan.services.iter().filter(|service| !service.ends.is_empty());
        of.map(|service| format!("{}: {}", service.compose_name, service.ends.join(" "))).collect::<Vec<_>>()
    };
    // Whoever writes to its disks. Its database is a file on one of them.
    assert_eq!(ends(TEXT), ["web-release: web worker", "tidy: web"]);
    // With a server for databases both versions may work with that at the same time.
    for server in ["store: { image: 'mysql:9' }", "db: { build: ./db }", "shop-db: { image: a/b }"] {
        assert_eq!(ends(&TEXT.replace("  proxy:", &format!("  {server}\n  proxy:"))), Vec::<String>::new(), "{server}");
    }
}

#[test]
fn what_the_settings_say_runs_in_place_of_what_the_documents_do() {
    let mut repository = repository(BY_HAND, &[]);
    repository.builds = BTreeMap::from([("web".into(), from("web", &[8000])), ("worker".into(), from("web", &[8000]))]);
    repository.release = names(&[("web", "python manage.py migrate")]);
    let with = |text: &str| {
        let settings = crate::Settings::read(text).unwrap_or_else(|_| panic!("{text}"));
        let plan = plan(&Given { repository: Some(&repository), settings: Some(&settings), ..Given::default() });
        let runs: Vec<_> = plan.release.iter().map(|one| format!("{}: {}", one.service, one.command)).collect();
        (runs, said(&plan.errors))
    };
    let none: Vec<String> = Vec::new();
    assert_eq!(with(r#"{ "memory": 900 }"#).0, ["web: python manage.py migrate"]);
    assert_eq!(with(r#"{ "release": {} }"#), (none.clone(), none.clone()));
    let text = r#"{ "release": { "worker": "a && b", "db": "x", "nobody": "y" } }"#;
    let wrong = ["- settings.release.db invalid", "- settings.release.nobody invalid"];
    assert_eq!(with(text), (vec!["worker: a && b".to_owned()], wrong.map(String::from).to_vec()));
}
