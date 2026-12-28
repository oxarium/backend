//! What is made of whole files.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::{Code, Finding, Given, Image, Plan, Reason, Role, Secret, Service, Settings, Until, Wrong};

fn plan(text: &str, given: &Given<'_>) -> Plan {
    Plan::of(text, given).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

fn settings(text: &str) -> Settings {
    Settings::read(text).unwrap_or_else(|e| panic!("{e:?}"))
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

fn environment<'p>(plan: &'p Plan, service: &str) -> BTreeMap<&'p str, &'p str> {
    let service = plan.services.iter().find(|s| s.compose_name == service).unwrap_or_else(|| panic!("no {service}"));
    service.inside.environment.iter().map(|(name, value)| (&**name, &**value)).collect()
}

fn web(plan: &Plan) -> Vec<(&str, u16)> {
    plan.web.iter().map(|w| (w.service.as_str(), w.port)).collect()
}

fn choices(plan: &Plan) -> Vec<(&str, u16)> {
    plan.web_choices.iter().map(|w| (w.service.as_str(), w.port)).collect()
}

const UMAMI: &str = "
services:
  umami:
    image: ghcr.io/umami-software/umami:3.0.0
    environment:
      DATABASE_URL: postgresql://umami:${DB_PASSWORD}@db:5432/umami
      APP_SECRET: ${APP_SECRET}
      PUBLIC: ${PUBLIC_URL}/x
      TZ: ${TIMEZONE:-UTC}
      LOG: ${LOG:-info}
    depends_on:
      db: { condition: service_healthy }
    expose: [3000]
  db:
    image: postgres:18.7-alpine
    environment: { POSTGRES_USER: umami, POSTGRES_PASSWORD: '${DB_PASSWORD}' }
    volumes: [db:/var/lib/postgresql]
    healthcheck: { test: [CMD, pg_isready] }
volumes:
  db:
";

const UMAMI_SETTINGS: &str = r#"{
  "name": "Umami", "web": [{ "service": "umami", "port": 3000 }], "managed": { "db": "postgres" },
  "values": {
    "DB_PASSWORD": { "generate": "password" }, "APP_SECRET": { "generate": "hex" },
    "TIMEZONE": { "ask": "Your time zone" }, "PUBLIC_URL": { "value": "${url}" }
  },
  "login": { "user": "admin", "password": "${APP_SECRET}", "note": "Change it." }
}"#;

#[test]
fn an_app_of_the_catalogue() {
    let settings = settings(UMAMI_SETTINGS);
    let given = Given { settings: Some(&settings), catalogue: true, ..Given::default() };
    let first = plan(UMAMI, &given);
    assert!(first.errors.is_empty() && first.notes.is_empty() && first.wrong.is_empty(), "{:?}", first.errors);
    assert_eq!(
        first.make,
        [("DB_PASSWORD".to_owned(), Secret::Password(32)), ("APP_SECRET".to_owned(), Secret::Hex(64))]
    );
    assert!(first.keep.is_empty());
    // The label comes from the settings, the default from the file.
    let [question] = &first.questions[..] else { panic!("{:?}", first.questions) };
    assert_eq!((question.label.as_str(), question.default.as_deref()), ("Your time zone", Some("UTC")));
    assert_eq!(first.variables, [("LOG".to_owned(), "info".to_owned())]);
    // The database is provided: one container, no disk.
    assert_eq!(first.services.len(), 1);
    assert!(first.volumes.is_empty());
    let umami = &first.services[0];
    assert!(umami.role == Role::Web && umami.port == Some(3000) && umami.wave == 0 && !umami.job);
    assert_eq!((umami.waits_for[0].service.as_str(), umami.waits_for[0].until), ("db", Until::Healthy));
    assert_eq!((umami.cpu_millis, umami.memory_bytes, umami.inside.hostname.as_str()), (250, 256 << 20, "umami"));

    // Once the project has its values.
    let kept = values(&[("DB_PASSWORD", "s3"), ("APP_SECRET", "abc"), ("LOG", "debug")]);
    let addresses = names(&[("umami", "https://umami-x.example.com")]);
    let then = plan(UMAMI, &Given { kept: &kept, addresses: &addresses, ..given });
    assert!(then.make.is_empty() && then.variables.is_empty(), "{:?}", then.variables);
    let environment = environment(&then, "umami");
    assert_eq!(environment["DATABASE_URL"], "postgresql://umami:s3@db:5432/umami");
    assert_eq!(environment["PUBLIC"], "https://umami-x.example.com/x");
    assert_eq!((environment["TZ"], environment["LOG"]), ("UTC", "debug"));
    let access = then.databases[0].access.as_ref().unwrap_or_else(|| panic!("not provided"));
    assert_eq!((&*access.user, &*access.password, &*access.database), ("umami", "s3", "umami"));
    assert_eq!((&access.names[..], access.extensions), (&["db".to_owned()][..], &[][..]));
    let login = then.login.unwrap_or_else(|| panic!("no login"));
    assert_eq!((login.user.as_deref(), login.password.as_deref()), (Some("admin"), Some("abc")));

    // Its own container, because somebody wants it, or because there are no databases here.
    let own = BTreeMap::from([("db".to_owned(), false)]);
    for (given, reason) in [
        (Given { managed: &own, ..given }, Reason::Chosen),
        (Given { databases: false, ..given }, Reason::DatabasesOff),
    ] {
        let plan = plan(UMAMI, &given);
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);
        assert_eq!(plan.databases[0].reason, Some(reason));
        assert_eq!(plan.services.iter().map(|s| s.wave).collect::<Vec<_>>(), [1, 0]);
        assert_eq!(plan.volumes[0].services, ["db"]);
        let health = plan.services[1].inside.health.as_ref().unwrap_or_else(|| panic!("no check"));
        assert_eq!((health.interval_s, health.timeout_s, health.retries, health.start_timeout_s), (30, 30, 3, 300));
    }
}

/// Added to a project, nobody reaches it from outside, and the project's services are told where it is.
#[test]
fn what_is_added_to_a_project() {
    let file = "
services:
  broker:
    image: a
    environment: { PASSWORD: '${BROKER_PASSWORD}', ROOM: '${ROOM:-64mb}', URL: '${PUBLIC_URL}' }
    ports: ['8080:80']
    depends_on: [Keeper]
  Keeper: { image: a }
";
    let settings = settings(
        r#"{
            "web": [{ "service": "broker", "port": 80 }],
            "values": {
                "BROKER_PASSWORD": { "generate": "password" }, "PUBLIC_URL": { "value": "${url}" },
                "ROOM": { "ask": "How much room?", "choices": ["64mb", "1gb"] }
            },
            "gives": {
                "BROKER_URL": "amqp://app:${BROKER_PASSWORD}@${name}:5672/${ROOM}", "KEEPER": "${name.Keeper}:80"
            }
        }"#,
    );
    let given = Given { settings: Some(&settings), catalogue: true, addon: Some("queue"), ..Given::default() };
    let first = plan(file, &given);
    assert!(first.errors.is_empty() && first.web.is_empty(), "{:?}", first.errors);
    let names = |plan: &Plan| plan.services.iter().map(|s| (s.name.clone(), s.names.join(" "))).collect::<Vec<_>>();
    let own = |name: &str, names: &str| (name.to_owned(), names.to_owned());
    assert_eq!(names(&first), [own("queue", "queue broker"), own("queue-keeper", "queue-keeper Keeper")]);
    let shown: Vec<_> = first.gives.iter().map(|gift| format!("{}={}", gift.name, gift.shown)).collect();
    assert_eq!(shown, ["BROKER_URL=amqp://app:••••••••@queue:5672/64mb", "KEEPER=queue-keeper:80"]);
    assert!(first.ready().is_err(), "its password is still to be made");

    let kept = values(&[("BROKER_PASSWORD", "s3"), ("ROOM", "1gb")]);
    let Ok(ready) = plan(file, &Given { kept: &kept, ..given }).ready() else { panic!("it is not ready") };
    let gives: Vec<_> = ready.gives().map(|(name, value)| (name, &**value)).collect();
    assert_eq!(gives, [("BROKER_URL", "amqp://app:s3@queue:5672/1gb"), ("KEEPER", "queue-keeper:80")]);
    assert_eq!(environment(&ready, "broker")["URL"], "");

    // The same app as a project of its own.
    let alone = plan(file, &Given { addon: None, ..given });
    assert_eq!((web(&alone), &names(&alone)[0]), (vec![("broker", 80)], &own("broker", "broker")));

    let wrong = r#"{ "gives": { "A": "${NOBODY}", "B": "${name.db}", "C": "${host}" } }"#;
    let wrong = Settings::read(wrong).unwrap_or_else(|e| panic!("{e:?}"));
    let plan = plan(file, &Given { settings: Some(&wrong), ..Given::default() });
    let of = ["- settings.gives.A invalid", "- settings.gives.B invalid", "- settings.gives.C invalid"];
    assert_eq!(said(&plan.errors), of);
}

/// Whatever is installed has the app's own values in it, and nothing that only stands for one.
#[test]
fn what_can_be_installed() {
    let settings = settings(UMAMI_SETTINGS);
    let given = Given { settings: Some(&settings), catalogue: true, ..Given::default() };
    let first = plan(UMAMI, &given);
    assert!(first.errors.is_empty() && first.make.len() == 2);
    // A password that nobody has made yet is not shown either.
    let login = first.login.as_ref().unwrap_or_else(|| panic!("no login"));
    assert_eq!((login.user.as_deref(), login.password.as_deref()), (Some("admin"), None));
    let stand_in = |text: &str| text.contains("AAAAAAAAAAAAAAAA") || text.contains("app.example");
    assert!(environment(&first, "umami").values().any(|text| stand_in(text)));
    assert!(first.ready().is_err());

    let kept = values(&[("DB_PASSWORD", "s3"), ("APP_SECRET", "abc")]);
    let addresses = names(&[("umami", "https://umami.example.com")]);
    assert!(plan(UMAMI, &Given { kept: &kept, ..given }).ready().is_err(), "it has no address yet");
    let given = Given { kept: &kept, addresses: &addresses, ..given };
    let Ok(ready) = plan(UMAMI, &given).ready() else { panic!("it is not ready") };
    let started: Vec<_> = ready.containers().map(|(service, inside)| (&*service.name, inside)).collect();
    assert!(matches!(started[..], [("umami", inside)] if !inside.environment.iter().any(|(_, text)| stand_in(text))));
    let provided: Vec<_> = ready.provided().map(|(service, access)| (service, &*access.password)).collect();
    assert_eq!(provided, [("db", "s3")]);

    // Nor one with an error, or with an answer that nothing asks for.
    let refused = UMAMI.replace("expose: [3000]", "privileged: true");
    assert!(plan(&refused, &given).ready().is_err());
    let answers = values(&[("OTHER", "x")]);
    assert!(plan(UMAMI, &Given { answers: &answers, ..given }).ready().is_err());

    // An app without a web page has no address, and nothing in it says that it had one.
    let none = self::settings(r#"{"web": [], "values": {"U": {"value": "${url}"}}}"#);
    let given = Given { settings: Some(&none), ..Given::default() };
    let Ok(ready) = plan("services: {a: {image: x, environment: ['U=<${U}>']}}", &given).ready() else {
        panic!("it is not ready")
    };
    assert_eq!(environment(&ready, "a")["U"], "<>");
}

const OWN: &str = "
services:
  web:
    image: example/app:1
    ports: ['8080:3000']
    environment:
      DATABASE_URL: postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@db/${POSTGRES_DB}
      APP_URL: ${APP_URL}
      SMTP_HOST: ${SMTP_HOST}
      SMTP_PASSWORD: ${SMTP_PASSWORD:?The password of your mail server}
      LOG: ${LOG_LEVEL:-info}
      REGION: ${REGION:-eu}
      ZONE: ${REGION}
    env_file: .env
    depends_on: [db, cache]
    volumes: ['./data:/data']
  db:
    image: postgres:16
    ports: ['5432:5432']
    environment:
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
      POSTGRES_DB: ${POSTGRES_DB}
    volumes: ['./pg:/var/lib/postgresql/data']
  cache:
    image: redis:8
    volumes: ['/data']
";

#[test]
fn a_file_of_ones_own() {
    let first = plan(OWN, &Given::default());
    assert_eq!(web(&first), [("web", 3000)]);
    let questions: Vec<_> = first.questions.iter().map(|q| (q.name.as_str(), q.optional, q.generated)).collect();
    assert_eq!(
        questions,
        [
            ("POSTGRES_PASSWORD", true, true),
            ("SMTP_HOST", true, false),
            ("SMTP_PASSWORD", false, false),
            ("REGION", true, false)
        ]
    );
    assert_eq!(first.questions[2].label, "The password of your mail server");
    assert_eq!(first.questions[3].default.as_deref(), Some("eu"));
    let variable = |name: &str, text: &str| (name.to_owned(), text.to_owned());
    assert_eq!(
        first.variables,
        [
            variable("POSTGRES_USER", "app"),
            variable("POSTGRES_DB", "app"),
            variable("APP_URL", "${url}"),
            variable("LOG_LEVEL", "info")
        ]
    );
    assert_eq!(first.make, [("POSTGRES_PASSWORD".to_owned(), Secret::Password(32))]);
    // What only its name says is kept, the default of the file is not.
    let keep: Vec<_> = first.keep.iter().map(|(name, text)| (name.as_str(), &**text)).collect();
    assert_eq!(keep, [("POSTGRES_USER", "app"), ("POSTGRES_DB", "app"), ("APP_URL", "${url}")]);
    assert_eq!(said(&first.errors), ["- values.SMTP_PASSWORD needs_answer"]);
    assert_eq!(first.wrong, [("SMTP_PASSWORD".to_owned(), Wrong::Missing)]);
    assert_eq!(said(&first.notes), ["web env_file env_file", "web volumes[0] folder_to_disk"]);
    // The default of one place counts at the other ones too.
    assert_eq!(environment(&first, "web")["ZONE"], "eu");
    let disks: Vec<_> = first.volumes.iter().map(|v| (v.key.as_str(), v.name.as_str())).collect();
    assert_eq!(disks, [("./data", "./data"), ("cache:/data", "cache-data")]);
    assert!(!first.services[0].inside.mounts[0].copy && first.services[1].inside.mounts[0].copy);

    // Answered: they are kept, and what is left as it was is not.
    let answers =
        values(&[("SMTP_PASSWORD", "x"), ("SMTP_HOST", ""), ("REGION", "eu"), ("LOG_LEVEL", "debug"), ("OTHER", "1")]);
    let addresses = names(&[("web", "https://a.example.com/")]);
    let then = plan(OWN, &Given { answers: &answers, addresses: &addresses, ..Given::default() });
    assert!(then.errors.is_empty() && then.wrong.is_empty(), "{:?} {:?}", then.errors, then.wrong);
    let keep: Vec<_> = then.keep.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(keep, ["POSTGRES_USER", "POSTGRES_DB", "APP_URL", "LOG_LEVEL", "OTHER", "SMTP_PASSWORD"]);
    assert_eq!(then.questions, first.questions, "the form stays the same while it is filled in");
    let environment = environment(&then, "web");
    // `env_file`: also a name that the file does not mention.
    assert_eq!((environment["OTHER"], environment["LOG"]), ("1", "debug"));
    assert_eq!(environment["APP_URL"], "https://a.example.com");
    assert_eq!(environment["SMTP_HOST"], "");
}

#[test]
fn answers_that_cannot_be_taken() {
    let file = "services: {a: {image: x, ports: [80], environment: ['A=${ADMIN_EMAIL:?}', 'N=${N}', 'L=${L:-x}']}}";
    let settings = settings(r#"{"values": {"N": {"ask": "How many?", "type": "number"}}}"#);
    let wrong = |answers: &[(&str, &str)]| {
        let answers = values(answers);
        let given = Given { settings: Some(&settings), answers: &answers, ..Given::default() };
        plan(file, &given).wrong
    };
    let is = |name: &str, wrong| (name.to_owned(), wrong);
    assert_eq!(wrong(&[]), [is("N", Wrong::Missing), is("ADMIN_EMAIL", Wrong::Missing)]);
    assert_eq!(wrong(&[("N", "1"), ("ADMIN_EMAIL", "a@b.c")]), []);
    assert_eq!(
        wrong(&[("N", "one"), ("ADMIN_EMAIL", "a"), ("X", "")]),
        [is("N", Wrong::Unfit), is("ADMIN_EMAIL", Wrong::Unfit), is("X", Wrong::Unknown)]
    );
    assert_eq!(
        wrong(&[("N", ""), ("ADMIN_EMAIL", "a@b"), ("L", "a\0")]),
        [is("N", Wrong::Missing), is("L", Wrong::Unfit)]
    );
    // Both are said among the errors as well, for whoever looks before the install.
    let answers = values(&[("N", "one"), ("X", "")]);
    let errors = plan(file, &Given { settings: Some(&settings), answers: &answers, ..Given::default() }).errors;
    assert_eq!(said(&errors), ["- values.N needs_answer", "- values.ADMIN_EMAIL needs_answer"]);
    // An answer that breaks the file is said where it stands, and without it.
    let file = "services: {a: {image: x, ports: ['${P:-80}:80'], cpus: '${CPUS:-1}'}}";
    let answers = values(&[("CPUS", "many-hunter2")]);
    let plan = plan(file, &Given { answers: &answers, ..Given::default() });
    assert_eq!(said(&plan.errors), ["a cpus invalid"]);
    assert!(!plan.errors[0].to_string().contains("hunter2"));
}

#[test]
fn the_web_page() {
    let given = Given::default();
    // Others do not count: databases, and ports that are not for TCP.
    let one = plan(
        "services: {a: {image: x, ports: ['1:80', '2:443', '3:53/udp']}, r: {image: redis, ports: [6379]}}",
        &given,
    );
    assert_eq!((web(&one), choices(&one)), (vec![("a", 80)], vec![]));
    assert_eq!(said(&one.notes), ["a ports port_not_opened", "r ports port_not_opened"]);
    let several = plan("services: {a: {image: x, ports: [9000, 9001]}}", &given);
    assert_eq!((web(&several), choices(&several)), (vec![("a", 9000)], vec![("a", 9000), ("a", 9001)]));
    assert!(several.errors.is_empty());

    let two = "services: {a: {image: x, ports: [80]}, b: {image: x, ports: [3000]}, c: {image: x, expose: [1]}}";
    let unclear = plan(two, &given);
    assert_eq!((web(&unclear), choices(&unclear)), (vec![], vec![("a", 80), ("b", 3000)]));
    assert_eq!(said(&unclear.errors), ["- web needs_answer"]);
    let chosen = settings(r#"{"web": [{"service": "b", "port": 3000}, {"service": "a", "port": 80}]}"#);
    let clear = plan(two, &Given { settings: Some(&chosen), ..given });
    assert_eq!((web(&clear), choices(&clear)), (vec![("b", 3000), ("a", 80)], vec![("a", 80), ("b", 3000)]));
    assert_eq!(clear.services.iter().map(|s| s.role).collect::<Vec<_>>(), [Role::Api, Role::Web, Role::Worker]);
    let none = settings(r#"{"web": []}"#);
    assert!(plan(two, &Given { settings: Some(&none), ..given }).errors.is_empty());

    // `expose` counts when nobody publishes anything, and then what the images say.
    assert_eq!(web(&plan("services: {a: {image: x}, b: {image: x, expose: [3000]}}", &given)), [("b", 3000)]);
    let images = BTreeMap::from([("x".to_owned(), Image { ports: vec![5432, 8080], ..Image::default() })]);
    assert_eq!(
        web(&plan("services: {a: {image: x}, b: {image: y}}", &Given { images: &images, ..given })),
        [("a", 8080)]
    );

    for (settings, wanted) in [
        (r#"{"web": [{"service": "x", "port": 1}]}"#, "- settings.web[0].service invalid"),
        (r#"{"web": [{"service": "a", "port": 1}, {"service": "a", "port": 2}]}"#, "- settings.web[1].service invalid"),
        (r#"{"managed": {"a": "postgres"}, "web": []}"#, "- settings.managed.a not_manageable"),
        (r#"{"web": [], "values": {"X": {"value": "${url.a}"}}}"#, "- settings.values.X.value invalid"),
    ] {
        let settings = self::settings(settings);
        assert_eq!(said(&plan(two, &Given { settings: Some(&settings), ..given }).errors), [wanted]);
    }
}

#[test]
fn memory_and_cpus() {
    let file = "
services:
  a: { image: x, ports: [80] }
  b: { image: x, mem_limit: 128m, cpus: 0.1 }
  c: { image: x, mem_limit: 4g, mem_reservation: 1g, cpus: 2 }
  d: { image: x, deploy: { resources: { limits: { memory: 8m }, reservations: { memory: 1m } } } }
";
    let memory = |plan: &Plan| -> Vec<_> {
        plan.services.iter().map(|s| (s.memory_bytes >> 20, s.memory_max_bytes.map(|n| n >> 20))).collect()
    };
    let cpus = |plan: &Plan| -> Vec<_> { plan.services.iter().map(|s| (s.cpu_millis, s.cpu_max_millis)).collect() };
    let own = plan(file, &Given::default());
    // Without a limit there is none, and with one it never counts more than that.
    assert_eq!(memory(&own), [(256, None), (128, Some(128)), (1024, Some(4096)), (16, Some(16))]);
    assert_eq!(cpus(&own), [(250, None), (100, Some(100)), (250, Some(2000)), (250, None)]);
    assert_eq!((own.memory_bytes, said(&own.notes)), (Some(1025 << 20), vec![]));
    assert_eq!(plan(UMAMI, &Given::default()).memory_bytes, None);
    // What the settings say is for all containers together.
    let settings = settings(r#"{"memory": 800}"#);
    let settled = plan(file, &Given { settings: Some(&settings), ..Given::default() });
    assert_eq!(memory(&settled), [(200, None), (128, Some(128)), (1024, Some(4096)), (16, Some(16))]);
    assert_eq!(settled.memory_bytes, Some(800 << 20));
}

#[test]
fn jobs_and_waves() {
    let file = "
services:
  app:
    image: a
    ports: [80]
    depends_on: { migrate: { condition: service_completed_successfully }, db: { condition: service_healthy } }
  worker: { image: a, depends_on: [app] }
  migrate: { image: a, command: migrate, depends_on: { db: { condition: service_healthy } } }
  db: { image: mysql }
  once: { image: a, restart: 'no' }
  quiet: { image: a }
  profile: { image: a, profiles: [tools] }
  none: { image: a, scale: 0 }
";
    let plan = plan(file, &Given::default());
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    let services: Vec<_> = plan.services.iter().map(|s| (s.name.as_str(), s.wave, s.job)).collect();
    assert_eq!(
        services,
        [
            ("app", 2, false),
            ("worker", 3, false),
            ("migrate", 1, true),
            ("db", 0, false),
            ("once", 0, true),
            ("quiet", 0, false)
        ]
    );
    assert_eq!(said(&plan.notes), ["profile profiles not_started", "none scale not_started"]);
}

/// What Docker does not start again after a good end is not started again here either.
#[test]
fn what_comes_to_an_end() {
    let file = "
services:
  page: { image: a, ports: [80], restart: on-failure }
  other: { image: a, ports: [81], restart: 'no' }
  lasts: { image: a, ports: [82] }
  checked: { image: a, healthcheck: { test: 'true' } }
  cache: { image: a }
  first:
    image: a
    depends_on:
      cache: { condition: service_healthy }
      migrate: { condition: service_completed_successfully }
      setup: { condition: service_completed_successfully }
  seeds: { image: a }
  always: { image: a, restart: always }
  stopped: { image: a, restart: unless-stopped }
  migrate: { image: a, restart: 'on-failure:5' }
  setup: { image: a, restart: 'on-failure:0' }
  swarm: { image: a, deploy: { restart_policy: { condition: on-failure, max_attempts: 3 } } }
  once: { image: a, restart: 'no' }
";
    let settings = settings(r#"{ "web": [{ "service": "page", "port": 80 }] }"#);
    let plan = plan(file, &Given { settings: Some(&settings), ..Given::default() });
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    let of = |s: &Service| match (s.job, s.on_failure) {
        (true, false) => "one try",
        (true, true) => "a job until it ends well",
        (false, true) => "until it ends well",
        (false, false) => "always",
    };
    let services: Vec<_> = plan.services.iter().map(|s| (s.name.as_str(), of(s))).collect();
    assert_eq!(
        services,
        [
            ("page", "until it ends well"),
            ("other", "until it ends well"),
            ("lasts", "always"),
            ("checked", "always"),
            ("cache", "always"),
            ("first", "until it ends well"),
            ("seeds", "until it ends well"),
            ("always", "always"),
            ("stopped", "always"),
            ("migrate", "a job until it ends well"),
            ("setup", "a job until it ends well"),
            ("swarm", "until it ends well"),
            ("once", "one try"),
        ]
    );
    assert_eq!(
        said(&plan.notes),
        [
            "other ports port_not_opened",
            "lasts ports port_not_opened",
            "migrate restart not_followed",
            "swarm deploy.restart_policy.max_attempts not_followed"
        ]
    );
}

#[test]
fn which_postgres_is_provided() {
    let fits = "environment: {POSTGRES_PASSWORD: x}";
    for (more, wanted) in [
        (fits, None),
        ("environment: {POSTGRES_PASSWORD: '${ANY_PASSWORD:?}'}", None),
        // What only a container would need is not looked at.
        ("environment: {POSTGRES_PASSWORD: x}, volumes: ['/srv/pg:/var/lib/postgresql/data'], privileged: true", None),
        ("", Some("It has no password")),
        ("environment: {POSTGRES_PASSWORD: ''}", Some("It has no password")),
        ("environment: {POSTGRES_PASSWORD: x}, command: postgres -c a=b", Some("a `command` of its own")),
        ("environment: {POSTGRES_PASSWORD: x, POSTGRES_INITDB_ARGS: --locale=C}", Some("options of its own")),
        ("environment: {POSTGRES_PASSWORD_FILE: /run/x}", Some("comes from a file")),
        ("environment: {POSTGRES_PASSWORD: x}, volumes: ['shared:/a']", Some("has its disk as well")),
        ("environment: {POSTGRES_PASSWORD: x, POSTGRES_USER: app.abcdefghij0123}", Some("named like the logins")),
        (
            "environment: {POSTGRES_PASSWORD: x}, volumes: ['./init.sql:/docker-entrypoint-initdb.d/init.sql']",
            Some("filled by scripts"),
        ),
    ] {
        let file = format!(
            "services: {{db: {{image: 'pgvector/pgvector:pg17', {more}}}, o: {{image: x, volumes: ['shared:/b']}}}}\n\
             volumes: {{shared: }}"
        );
        // Proposed, it runs as its container by itself, and says why.
        let proposed = plan(&file, &Given::default());
        let reason = proposed.databases[0].reason;
        assert_eq!(reason, wanted.map(|_| Reason::NotManageable), "{more}");
        let why = |all: &[Finding]| all.iter().find(|f| f.code == Code::NotManageable).map(|f| f.message.clone());
        assert_eq!(why(&proposed.notes).is_some_and(|m| m.contains(wanted.unwrap_or_default())), wanted.is_some());
        // Asked for, it is an error.
        let yes = BTreeMap::from([("db".to_owned(), true)]);
        let asked = plan(&file, &Given { managed: &yes, ..Given::default() });
        assert_eq!(why(&asked.errors).is_some(), wanted.is_some(), "{more}");
        if let Some(access) = &asked.databases[0].access {
            assert_eq!(
                (&*access.user, &*access.database, access.extensions),
                ("postgres", "postgres", &["vector"][..])
            );
        }
    }
}

/// Whatever the name is: a database that begins with the app has a password.
#[test]
fn passwords_of_databases() {
    let file = "
services:
  app: { image: x, ports: [80], environment: { URL: 'postgres://postgres:${MAILDB}@db/postgres' } }
  db: { image: postgres, environment: { POSTGRES_PASSWORD: '${MAILDB}' } }
  other: { image: mysql, environment: { MYSQL_ROOT_PASSWORD: '${ROOT:?}', MYSQL_PASSWORD: 'my-${USER}' } }
";
    let first = plan(file, &Given::default());
    let made: Vec<_> = first.make.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!((made, said(&first.errors)), (vec!["MAILDB", "ROOT"], vec![]));
    let asked =
        |plan: &Plan| -> Vec<_> { plan.questions.iter().map(|q| (q.name.clone(), q.optional, q.generated)).collect() };
    let is = |name: &str, optional, generated| (name.to_owned(), optional, generated);
    assert_eq!(asked(&first), [is("MAILDB", true, true), is("ROOT", true, true), is("USER", true, false)]);

    // Settings that let it be empty: not while Oxarium provides the database.
    let settings = settings(r#"{"values": {"MAILDB": {"ask": "Password", "optional": true}}}"#);
    let given = Given { settings: Some(&settings), ..Given::default() };
    let open = plan(file, &given);
    assert_eq!(said(&open.errors), ["- values.MAILDB needs_answer"]);
    assert!(!asked(&open)[0].1);
    let answers = values(&[("MAILDB", "x")]);
    let answered = plan(file, &Given { answers: &answers, ..given });
    assert_eq!((said(&answered.errors), asked(&answered)), (vec![], asked(&open)));
    let own = BTreeMap::from([("db".to_owned(), false)]);
    let container = plan(file, &Given { managed: &own, ..given });
    assert_eq!((said(&container.errors), asked(&container)[0].1), (vec![], true));

    // An app of the catalogue has to say it, and a password in two pieces is asked for as well.
    let apart = file.replace("POSTGRES_PASSWORD: '${MAILDB}'", "POSTGRES_PASSWORD: '${A}${B}'");
    for (file, catalogue, wanted) in [(file, true, "- values.MAILDB"), (&apart, false, "- values.A")] {
        let managed = BTreeMap::from([("db".to_owned(), true)]);
        let errors = plan(file, &Given { catalogue, managed: &managed, ..Given::default() }).errors;
        assert!(said(&errors).contains(&format!("{wanted} needs_answer")), "{:?}", said(&errors));
    }
}

#[test]
fn two_of_the_same_postgres() {
    let file = |user: &str| {
        format!(
            "services: {{a: {{image: postgres, environment: {{POSTGRES_PASSWORD: x}}}}, \
             b: {{image: postgres, environment: {{POSTGRES_PASSWORD: y, POSTGRES_USER: {user}}}}}}}"
        )
    };
    let reasons = |plan: &Plan| plan.databases.iter().map(|d| d.reason).collect::<Vec<_>>();
    assert_eq!(reasons(&plan(&file("other"), &Given::default())), [None, None]);
    // One address, one user, one database: nobody could tell which of the two is meant.
    let same = plan(&file("postgres"), &Given::default());
    assert_eq!(reasons(&same), [None, Some(Reason::SameLogin)]);
    assert_eq!(said(&same.notes), ["b - not_manageable"]);
    let yes = BTreeMap::from([("a".to_owned(), true), ("b".to_owned(), true)]);
    let asked = plan(&file("postgres"), &Given { managed: &yes, ..Given::default() });
    assert_eq!(said(&asked.errors), ["b - not_manageable"]);
    // The one that is there already stays, wherever it stands in the file.
    let placed = BTreeMap::from([("b".to_owned(), None)]);
    let updated = plan(&file("postgres"), &Given { placed: &placed, ..Given::default() });
    assert_eq!(reasons(&updated), [Some(Reason::SameLogin), None]);
    assert_eq!(said(&updated.notes), ["a - not_manageable"]);
}

#[test]
fn an_update_leaves_a_database_where_it_is() {
    let file = |more: &str| format!("services: {{db: {{{more}, environment: {{POSTGRES_PASSWORD: x}}}}}}");
    let plain = file("image: postgres");
    let no = BTreeMap::from([("db".to_owned(), false)]);
    let yes = BTreeMap::from([("db".to_owned(), true)]);
    let shared = BTreeMap::from([("db".to_owned(), None)]);
    let nothing = BTreeMap::new();
    // Provided: also when databases have been turned off since, and when the app's settings no longer
    // say so.
    let settings = settings("{}");
    let mut given =
        Given { placed: &shared, databases: false, catalogue: true, settings: Some(&settings), ..Given::default() };
    let updated = plan(&plain, &given);
    assert!(updated.databases[0].access.is_some() && updated.services.is_empty());
    assert_eq!((said(&updated.notes), said(&updated.errors)), (vec![], vec![]));
    // What cannot be provided any more is an error, and not an empty container.
    let other = plan(&file("image: postgres, command: postgres -c a=b"), &given);
    assert_eq!(said(&other.errors), ["db - not_manageable"]);
    assert_eq!(said(&plan(&file("image: mysql"), &given).errors), ["db - not_manageable"]);
    given.managed = &no;
    assert_eq!(said(&plan(&plain, &given).errors), ["- managed.db not_allowed"]);

    for reason in [Reason::Chosen, Reason::NotManageable, Reason::SameLogin, Reason::DatabasesOff] {
        assert_eq!(Reason::read(reason.as_str()), Some(reason));
        let own = BTreeMap::from([("db".to_owned(), Some(reason))]);
        for (managed, errors) in [(&nothing, vec![]), (&no, vec![]), (&yes, vec!["- managed.db not_allowed"])] {
            let updated = plan(&plain, &Given { placed: &own, managed, ..Given::default() });
            assert_eq!((updated.databases[0].reason, updated.services.len()), (Some(reason), 1));
            assert_eq!(said(&updated.errors), errors);
        }
    }
}

#[test]
fn a_file_from_coolify() {
    let file = "# documentation: https://example.com
# port: 8000
services:
  app-server:
    image: example/app
    environment:
      - SERVICE_URL_APP_3000
      - URL=$SERVICE_URL_APP
      - HOST=${SERVICE_FQDN_APP}
      - PASSWORD=${SERVICE_PASSWORD_ADMIN}
      - KEY=${SERVICE_REALBASE64_64_KEY}
      - DB=${SERVICE_NAME_MY_DB}
    volumes:
      - data:/data
      - type: bind
        source: ./start.sh
        target: /start.sh
        content: |
          #!/bin/sh
          echo ${NOT_OURS} $(date)
  docs:
    image: example/docs
    environment: [SERVICE_FQDN_DOCS]
  my-db:
    image: mysql
    exclude_from_hc: true
    environment: ['MYSQL_USER=${SERVICE_USER_DB}']
";
    let addresses = names(&[("app-server", "https://app.example.com"), ("docs", "https://docs.example.com")]);
    let kept = values(&[("SERVICE_PASSWORD_ADMIN", "p")]);
    let plan = plan(file, &Given { addresses: &addresses, kept: &kept, ..Given::default() });
    assert!(plan.errors.is_empty() && plan.questions.is_empty() && plan.variables.is_empty(), "{:?}", plan.errors);
    assert_eq!(web(&plan), [("app-server", 3000), ("docs", 8000)]);
    let environment = environment(&plan, "app-server");
    assert_eq!(environment["SERVICE_URL_APP_3000"], "https://app.example.com");
    assert_eq!((environment["URL"], environment["HOST"]), ("https://app.example.com", "app.example.com"));
    assert_eq!((environment["PASSWORD"], environment["DB"]), ("p", "my-db"));
    assert_eq!(
        plan.make,
        [
            ("SERVICE_REALBASE64_64_KEY".to_owned(), Secret::Base64(64)),
            ("SERVICE_USER_DB".to_owned(), Secret::Login { small: false })
        ]
    );
    assert_eq!(said(&plan.notes), ["app-server volumes[0] disk_added"]);
    let file = &plan.services[0].inside.files[0];
    assert_eq!((file.path.as_str(), file.mode), ("/start.sh", 0o555));
    assert!(file.content.contains("${NOT_OURS} $(date)"));
}

#[test]
fn disks() {
    let file = "
services:
  a: { image: x, volumes: ['named:/n', './up/data/:/d', '/anonymous', './up/data:/again', 'named:/x:ro'] }
  b: { image: x, volumes: ['./up:/up', 'named:/n:nocopy'], tmpfs: ['/tmp:size=1m', '/dev/shm'], shm_size: 64m }
  job: { image: x, restart: 'no' }
volumes: { named: { name: other } }
";
    let image =
        Image { volumes: vec!["/n/".into(), "/tmp".into(), "/own/data".into(), "/".into()], ..Image::default() };
    let images = BTreeMap::from([("x".to_owned(), image)]);
    let plan = plan(file, &Given { images: &images, ..Given::default() });
    let disks: Vec<_> = plan.volumes.iter().map(|v| (v.key.as_str(), v.services.join(" "))).collect();
    let is = |key, services: &str| (key, services.to_owned());
    assert_eq!(
        disks,
        [
            is("named", "a b"),
            is("./up/data", "a"),
            is("a:/anonymous", "a"),
            is("a:/tmp", "a"),
            is("a:/own/data", "a"),
            is("./up", "b"),
            is("b:/own/data", "b")
        ]
    );
    assert_eq!(plan.volumes[4].name, "a-own-data");
    assert_eq!(said(&plan.errors), ["a volumes not_allowed", "a volumes not_allowed"]);
    let shared: Vec<_> = plan.notes.iter().filter(|n| n.code == Code::SharedDisk).collect();
    assert!(shared.len() == 1 && shared[0].service.as_deref() == Some("b"), "{shared:?}");
    let b = &plan.services[1].inside;
    assert_eq!((b.shm_bytes, b.tmpfs.len(), b.tmpfs[0].bytes), (Some(64 << 20), 1, Some(1 << 20)));
    assert!(plan.services[2].job && plan.services[2].inside.mounts.is_empty());
}

/// What a service has already goes before what the file would call it today.
#[test]
fn images_of_services() {
    let of = |volume: &str| Image { volumes: vec![volume.into()], ..Image::default() };
    let images = BTreeMap::from([("x:2".to_owned(), of("/new"))]);
    let images_of = BTreeMap::from([("a".to_owned(), of("/old"))]);
    let given = Given { images: &images, images_of: &images_of, ..Given::default() };
    let plan = plan("services: {a: {image: 'x:${V:-2}'}, b: {image: 'x:${V:-2}'}}", &given);
    assert_eq!(plan.volumes.iter().map(|v| v.key.as_str()).collect::<Vec<_>>(), ["a:/old", "b:/new"]);
}

#[test]
fn no_value_is_ever_repeated() {
    let file = "
services:
  a:
    image: hunter2
    user: hunter2 hunter2
    working_dir: hunter2
    stop_signal: hunter2
    hostname: hunter2/
    group_add: ['hunter2 x']
    network_mode: container:hunter2
    pid: hunter2
    ports: ['8080:80', '81:81/udp']
    environment: { A: hunter2, 'B C': hunter2 }
    networks: { default: { aliases: ['hunter2!'] } }
    env_file: hunter2
    command: hunter2 | hunter2
    cap_add: [hunter2]
    security_opt: ['hunter2:hunter2']
    volumes:
      ['/hunter2:/x', './hunter2.conf:/y', './a:/hunter2', '${NAME}:/v', './${NAME}:/w', './${NAME}/b:/u']
    secrets: [s]
    logging: { driver: hunter2 }
    deploy: { replicas: 2 }
    labels: { hunter2: hunter2 }
    platform: hunter2
secrets: { s: { file: hunter2 } }
";
    let answers = values(&[("NAME", "hunter2"), ("A", "hunter2")]);
    let plan = plan(file, &Given { answers: &answers, ..Given::default() });
    assert!(plan.errors.len() >= 14, "{:?}", said(&plan.errors));
    for finding in plan.notes.iter().chain(&plan.errors) {
        assert!(!finding.to_string().contains("hunter2"), "{finding}");
    }
    // And in none of the refusals. What only an answer makes wrong is an error of the plan.
    for file in [
        "services: {a: {image: x, ports: [hunter2]}}",
        "services: {a: {image: x, volumes: ['hunter2:']}}",
        "services: {a: {image: x, stop_grace_period: hunter2}}",
        "services: {a: {image: x, restart: [hunter2]}}",
        "services: {a: {image: x, environment: hunter2}}",
        "services: {a: {image: '${hunter2'}}",
        "services: {a: {image: x, depends_on: {a: {condition: hunter2}}}}",
        "services: {a: {image: x, depends_on: ['${NAME}']}}",
        "services: {a: {image: x, volumes: ['${NAME}/x:/y']}}",
        "services: {a: {image: x, volumes: [{type: volume, source: '${NAME}/x', target: /y}]}}",
        "services: {a: {image: x, networks: ['${NAME}']}}",
        "services: {a: {image: x, secrets: ['${NAME}']}}",
        "services: {a: {image: x, environment: ['${NAME} =1']}}",
        "services: hunter2",
        "hunter2",
        "a: [hunter2\nb: hunter2",
    ] {
        let errors = match Plan::of(file, &Given { answers: &answers, ..Given::default() }) {
            Ok(plan) => plan.errors,
            Err(refused) => vec![refused],
        };
        assert!(errors.iter().any(|e| e.code == Code::Invalid), "{file}: {:?}", said(&errors));
        assert!(errors.iter().all(|e| !e.to_string().contains("hunter2")), "{:?}", said(&errors));
    }
}

#[test]
fn the_text_of_a_secret_is_asked_for_where_it_is_not_here() {
    let file = "
services:
  app: { image: 'shop/app:1', secrets: [db-password, mail], configs: [rules] }
secrets:
  db-password: { file: ./secrets/db.txt }
  mail: { file: '${FOLDER}/mail' }
configs:
  rules: { file: ./rules.conf }
";
    let first = plan(file, &Given::default());
    assert_eq!(said(&first.errors), ["- configs.rules.file file_not_here", "- values.MAIL needs_answer"]);
    assert_eq!(first.make, [("DB_PASSWORD".to_owned(), Secret::Password(32))]);
    assert_eq!(first.questions.iter().map(|q| &*q.name).collect::<Vec<_>>(), ["DB_PASSWORD", "MAIL"]);
}

#[test]
fn a_name_is_one_that_a_variable_can_have() {
    let file = |name: &str| {
        format!(
            "services:\n  app:\n    image: nginx:1\n    environment:\n      A: x-${{{name}}}\n      \
             my.key:\n      {}:\n      B:\n",
            "H".repeat(129)
        )
    };
    let (longest, longer) = ("N".repeat(128), "N".repeat(129));
    let one = plan(&file(&longest), &Given::default());
    assert!(one.errors.is_empty(), "{:?}", one.errors);
    let asked: Vec<&str> = one.questions.iter().map(|q| q.name.as_str()).collect();
    assert_eq!(asked, [longest.as_str(), "B"], "what cannot be answered is not asked");
    assert_eq!(environment(&one, "app").keys().copied().collect::<Vec<_>>(), ["A"]);
    let one = plan(&file(&longer), &Given::default());
    assert_eq!(said(&one.errors), ["- - not_allowed"]);
    assert_eq!(one.errors[0].place.map(|place| place.line), Some(5));
}

#[test]
fn what_a_server_would_refuse_is_said_before() {
    let check = |test: &str| format!("services:\n  app:\n    image: nginx:1\n    healthcheck: {{ test: {test} }}\n");
    assert_eq!(said(&plan(&check(r#"[CMD, "a", "b"]"#), &Given::default()).errors), [""; 0]);
    let many = format!("[CMD{}]", ", a".repeat(257));
    for test in [r#"[CMD, "a\0b"]"#, &many] {
        assert_eq!(said(&plan(&check(test), &Given::default()).errors), ["app healthcheck.test not_allowed"]);
    }
    let aliases = |first: char, n: usize| (0..n).map(|n| format!("{first}{n}")).collect::<Vec<_>>().join(", ");
    let databases = |n: usize| {
        let one = |name: char| {
            let login = format!("{{ POSTGRES_USER: {name}{name}, POSTGRES_PASSWORD: x }}");
            let networks = format!("{{ default: {{ aliases: [{}] }} }}", aliases(name, n));
            format!("  {name}:\n    image: postgres:18\n    environment: {login}\n    networks: {networks}\n")
        };
        format!("services:\n  app: {{ image: 'nginx:1' }}\n{}{}", one('a'), one('b'))
    };
    let given = Given { databases: true, ..Given::default() };
    assert_eq!(said(&plan(&databases(15), &given).errors), [""; 0], "with their own names these are 32");
    assert_eq!(said(&plan(&databases(16), &given).errors), ["- services not_allowed"]);
}
