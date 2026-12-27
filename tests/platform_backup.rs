//! The platform's own backup (self-host.md "The platform's own backup, and a lost server"):
//! the two lists of tables, a run against a fake bucket, the epoch, the retention, and one test
//! per left-out table with a secret or a salt in it (its rows are not in the dump).
//!
//! The runs need `pg_dump` and `pg_restore` 18: `PG_DUMP` names `pg_dump` (CI sets it; then it
//! must be there); without it the default path is tried, and when that is missing too, the
//! tests that dump say so and pass.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::TestApp;
use common::s3::{BUCKET, FakeS3};
use oxarium_backend::apps::backups;
use oxarium_backend::platform_backup::run::{self, Options, Outcome, Trigger};
use oxarium_backend::platform_backup::{Reader, RecoveryKey, Refused, bundle, recover, retention, tables};
use oxarium_backend::repo::app_backups::{self, Place};
use serde_json::json;
use uuid::Uuid;

const ENV_FILE: &[u8] = b"DATABASE_URL=postgres://example\nENCRYPTION_KEY=not-a-real-key\n";

fn pg_dump() -> Option<PathBuf> {
    if let Some(named) = std::env::var_os("PG_DUMP").filter(|v| !v.is_empty()) {
        let named = PathBuf::from(named);
        assert!(named.is_file(), "PG_DUMP={} does not exist", named.display());
        return Some(named);
    }
    let default = PathBuf::from("/usr/lib/postgresql/18/bin/pg_dump");
    if default.is_file() {
        return Some(default);
    }
    eprintln!("skipped: no pg_dump 18 (set PG_DUMP)");
    None
}

/// A directory of the test's own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("oxarium-pb-test-{}", Uuid::now_v7().simple()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("backend.env"), ENV_FILE).unwrap();
        Self(dir)
    }

    fn options(&self, pg_dump: &Path, key: &RecoveryKey, trigger: Trigger) -> Options {
        Options {
            trigger,
            key: key.clone(),
            backend_env: self.0.join("backend.env"),
            work_dir: self.0.clone(),
            pg_dump: pg_dump.to_owned(),
            release: "0.1.0-test".to_owned(),
            drop_older: false,
            disk_reserve: None,
            turn_within: Duration::from_secs(20),
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn with_bucket(s3: &FakeS3) -> TestApp {
    with_endpoint(s3.endpoint.clone()).await
}

async fn with_endpoint(endpoint: String) -> TestApp {
    TestApp::spawn_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await
}

/// The entries of an object, opened with `key`.
fn open(object: &[u8], key: &RecoveryKey) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut entries = bundle::BundleReader::new(Reader::new(object, key)?);
    let mut out = Vec::new();
    while let Some((name, _)) = entries.next_entry()? {
        let mut content = Vec::new();
        entries.content().read_to_end(&mut content)?;
        out.push((name.to_owned(), content));
    }
    Ok(out)
}

/// The rows of a dump as SQL text (`pg_restore --data-only`).
fn rows_of(pg_dump: &Path, dump: &[u8], dir: &Path) -> String {
    let file = dir.join("check.dump");
    std::fs::write(&file, dump).unwrap();
    let out = std::process::Command::new(pg_dump.with_file_name("pg_restore"))
        .arg("--data-only")
        .arg("--file=-")
        .arg(&file)
        .output()
        .unwrap();
    assert!(out.status.success(), "pg_restore: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test]
async fn every_table_is_on_one_of_the_two_lists() {
    let app = TestApp::spawn().await;
    let found: Vec<String> =
        sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    let listed: Vec<&str> = tables::SAVED.iter().copied().chain(tables::LEFT_OUT.iter().map(|(t, _)| *t)).collect();
    let neither: Vec<&String> = found.iter().filter(|t| !listed.contains(&t.as_str())).collect();
    assert!(
        neither.is_empty(),
        "tables on neither list in platform_backup/tables.rs (saved, or left out with a reason): {neither:?}"
    );
    let gone: Vec<&&str> = listed.iter().filter(|t| !found.iter().any(|f| f == *t)).collect();
    assert!(gone.is_empty(), "listed tables that do not exist: {gone:?}");
}

#[tokio::test]
async fn no_saved_table_points_at_a_left_out_one() {
    let app = TestApp::spawn().await;
    let keys: Vec<(String, String)> = sqlx::query_as(
        "SELECT conrelid::regclass::text, confrelid::regclass::text FROM pg_constraint \
         WHERE contype = 'f' AND connamespace = 'public'::regnamespace",
    )
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    let left_out = |t: &str| tables::LEFT_OUT.iter().any(|(l, _)| *l == t);
    let bad: Vec<&(String, String)> = keys.iter().filter(|(from, to)| !left_out(from) && left_out(to)).collect();
    assert!(bad.is_empty(), "saved rows would point at rows that are not restored: {bad:?}");
}

#[tokio::test]
async fn a_backup_goes_to_the_bucket_once_and_opens_with_its_key_only() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let config = &app.state.config;

    let first = run::run(config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Timer)).await.unwrap();
    let Outcome::Written { object, bytes, deleted: 0 } = first else { panic!("{first:?}") };
    assert!(retention::time_of(&object).is_some(), "{object}");
    let body = s3.bodies.lock().unwrap().get(&object).cloned().unwrap();
    assert_eq!(body.len() as u64, bytes);
    let owner: run::Owner = serde_json::from_slice(&s3.bodies.lock().unwrap()[run::OWNER]).unwrap();
    let (installation, epoch): (Uuid, i64) =
        sqlx::query_as("SELECT id, epoch FROM platform_installation").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(owner, run::Owner { installation, epoch, restore_id: None });

    let entries = open(&body, &key).unwrap();
    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, [bundle::META, bundle::BACKEND_ENV, bundle::DB_DUMP]);
    let meta: serde_json::Value = serde_json::from_slice(&entries[0].1).unwrap();
    assert_eq!(meta["installation"], installation.to_string());
    assert_eq!(meta["key_id"], key.id_hex());
    assert_eq!(meta["release"], "0.1.0-test");
    assert_eq!(entries[1].1, ENV_FILE);
    assert!(entries[2].1.starts_with(b"PGDMP"), "a pg_dump custom archive");
    // The dump leaves nothing behind: the private directory is gone.
    let left: Vec<_> = std::fs::read_dir(&scratch.0).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(left, [std::ffi::OsString::from("backend.env")]);

    let other = RecoveryKey::generate().unwrap();
    let refused = open(&body, &other).unwrap_err();
    assert!(matches!(Refused::of(&refused), Some(Refused::WrongKey { .. })), "{refused}");

    let (row_key, row_bytes, row_key_id, error): (Option<String>, Option<i64>, Option<String>, Option<String>) =
        sqlx::query_as("SELECT object_key, bytes, key_id, error FROM platform_backups")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(
        (row_key.as_deref(), row_bytes, row_key_id, error),
        (Some(object.as_str()), Some(bytes as i64), Some(key.id_hex()), None)
    );

    // Nothing changed and the last one is young: the timer ends at once.
    let again = run::run(config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Timer)).await.unwrap();
    assert_eq!(again, Outcome::Unchanged);
    // `--now` writes one all the same. Names are never used twice: where this second and the next have one, it waits.
    let this_second = time::OffsetDateTime::now_utc();
    let taken = [0, 1].map(|later| retention::object_key(this_second + time::Duration::seconds(later)));
    for name in &taken {
        s3.put(name);
        s3.bodies.lock().unwrap().insert(name.clone(), vec![0]);
    }
    let now = run::run(config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Now)).await.unwrap();
    let Outcome::Written { object: second, .. } = now else { panic!("{now:?}") };
    assert!(second != object && !taken.contains(&second), "{second}");
    // Another key is a change worth a backup.
    let rotated = run::run(config, &app.db, &scratch.options(&pg_dump, &other, Trigger::Timer)).await.unwrap();
    assert!(matches!(rotated, Outcome::Written { .. }), "{rotated:?}");
}

/// The disks of apps are backed up with keys that only this database has. Should the server be lost, nobody
/// could read what the bucket holds, unless a backup of the platform has them too.
#[tokio::test]
async fn the_key_of_an_apps_backups_is_safe_when_the_bucket_has_it() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let node = app.ready_node(&fleet, &owner.auth, "system", "server-1").await.node_id.unwrap();
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Notes").await;
    let installed = "INSERT INTO project_apps (project_id, installed_by_type, installed_by_name) \
                     VALUES ($1, 'system', 'system')";
    sqlx::query(installed).bind(project).execute(&app.owner_db).await.unwrap();
    let path = format!("/v1/projects/{project}/app/backups");
    let is_safe = async || app.get(&path, &owner.auth).await.body["key_saved"].clone();
    let (scratch, key) = (Scratch::new(), RecoveryKey::generate().unwrap());
    let run = async |trigger| {
        // Names are never used twice, and have whole seconds.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, trigger)).await
    };

    assert!(matches!(run(Trigger::Timer).await.unwrap(), Outcome::Written { .. }));
    assert_eq!(run(Trigger::Timer).await.unwrap(), Outcome::Unchanged);
    assert_eq!(is_safe().await, serde_json::Value::Null, "there is no key yet");
    let mut tx = app.db.begin().await.unwrap();
    let of = app_backups::app(&mut *tx, environment).await.unwrap().unwrap();
    let place = Place::of(app.state.config.databases.backup.as_ref().unwrap());
    let set = backups::set_for(&mut tx, &app.state, &of, node, &place).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(is_safe().await, false, "the last backup of the platform is from before");

    // A file lies wherever somebody put it, and one that did not arrive is none.
    run(Trigger::File(scratch.0.join("by-hand"))).await.unwrap();
    s3.cut_uploads.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(run(Trigger::Timer).await.is_err());
    s3.cut_uploads.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(is_safe().await, false);

    // The next one is due because of it.
    let Outcome::Written { object, .. } = run(Trigger::Timer).await.unwrap() else { panic!("nothing has changed") };
    let body = s3.bodies.lock().unwrap()[&object].clone();
    let rows = rows_of(&pg_dump, &open(&body, &key).unwrap()[2].1, &scratch.0);
    let sealed = data_encoding::HEXLOWER.encode(&set.sealed);
    assert!(rows.lines().any(|row| row.contains(&set.id.to_string()) && row.contains(&sealed)), "it has the key");
    assert_eq!(is_safe().await, true);
    assert_eq!(run(Trigger::Timer).await.unwrap(), Outcome::Unchanged, "that alone is no change");
}

#[tokio::test]
async fn a_later_epoch_or_another_installation_in_the_bucket_stops_backups() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let (installation, epoch): (Uuid, i64) =
        sqlx::query_as("SELECT id, epoch FROM platform_installation").fetch_one(&app.owner_db).await.unwrap();
    for (theirs, says) in [
        (run::Owner { installation, epoch: epoch + 1, restore_id: None }, "recovered on another server"),
        (run::Owner { installation: Uuid::now_v7(), epoch, restore_id: None }, "another installation"),
    ] {
        s3.put(run::OWNER);
        s3.bodies.lock().unwrap().insert(run::OWNER.to_owned(), serde_json::to_vec(&theirs).unwrap());
        let err =
            run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Now)).await.unwrap_err();
        assert!(err.contains(says), "{err}");
        assert!(s3.keys().iter().all(|k| retention::time_of(k).is_none()), "no object written: {:?}", s3.keys());
        let error: Option<String> =
            sqlx::query_scalar("SELECT error FROM platform_backups ORDER BY started_at DESC LIMIT 1")
                .fetch_one(&app.owner_db)
                .await
                .unwrap();
        assert!(error.is_some_and(|e| e.contains(says)));
        // A later epoch marks this installation superseded, once; another installation does not.
        let (superseded, events): (Option<i64>, i64) = sqlx::query_as(
            "SELECT superseded_epoch, (SELECT count(*) FROM audit_events WHERE action = 'platform.superseded') \
             FROM platform_installation",
        )
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        assert_eq!((superseded, events), (Some(epoch + 1), 1));
        let mut conn = app.db.acquire().await.unwrap();
        assert!(oxarium_backend::platform_backup::epoch::superseded(&mut conn).await.unwrap());
    }
}

#[tokio::test]
async fn old_objects_go_only_after_a_new_one_was_written() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let now = time::OffsetDateTime::now_utc();
    let old = |hours: i64| retention::object_key(now - time::Duration::hours(hours));
    let (recent, day_old_a, day_old_b, ancient) = (old(2), old(49), old(50), old(24 * 9));
    for k in [&recent, &day_old_a, &day_old_b, &ancient, &"platform/owner-notes.txt".to_owned()] {
        s3.put(k);
    }
    // A failed run deletes nothing.
    let broken = Options { pg_dump: scratch.0.join("no-pg-dump"), ..scratch.options(&pg_dump, &key, Trigger::Now) };
    assert!(run::run(&app.state.config, &app.db, &broken).await.is_err());
    assert!(s3.keys().contains(&ancient));

    let done = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Now)).await.unwrap();
    let Outcome::Written { object, deleted, .. } = done else { panic!("{done:?}") };
    let keys = s3.keys();
    assert!(keys.contains(&object) && keys.contains(&recent), "{keys:?}");
    assert!(!keys.contains(&ancient), "{keys:?}");
    // Of the two objects 49 and 50 hours old the later one stays if they share a day.
    let same_day = retention::time_of(&day_old_a).map(|t| t.date()) == retention::time_of(&day_old_b).map(|t| t.date());
    assert!(keys.contains(&day_old_a));
    assert_eq!(keys.contains(&day_old_b), !same_day, "{keys:?}");
    assert_eq!(deleted, if same_day { 2 } else { 1 });
    assert!(keys.contains(&"platform/owner-notes.txt".to_owned()), "what is not a backup stays");
}

#[tokio::test]
async fn without_a_bucket_only_a_file_is_written_and_never_over_another() {
    let Some(pg_dump) = pg_dump() else { return };
    let app = TestApp::spawn().await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    // The timer without a bucket: nothing to do, no failure (the bucket may come later).
    let quiet = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Timer)).await.unwrap();
    assert_eq!(quiet, Outcome::NoBucket);
    let err = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Now)).await.unwrap_err();
    assert!(err.contains("--to"), "{err}");
    let target = scratch.0.join("platform.oxp");
    let done = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::File(target.clone())))
        .await
        .unwrap();
    assert!(matches!(done, Outcome::Written { .. }), "{done:?}");
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(open(&std::fs::read(&target).unwrap(), &key).is_ok());
    let again =
        run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::File(target.clone()))).await;
    assert!(again.unwrap_err().contains("exists"));
}

/// The last attempt's error.
async fn last_error(app: &TestApp) -> Option<String> {
    sqlx::query_scalar("SELECT error FROM platform_backups ORDER BY started_at DESC LIMIT 1")
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_bucket_that_cannot_be_reached_is_a_failed_attempt() {
    let Some(pg_dump) = pg_dump() else { return };
    // Nothing listens on port 9 of the loopback.
    let app = with_endpoint("http://127.0.0.1:9".to_owned()).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    for _ in 0..3 {
        let err =
            run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Timer)).await.unwrap_err();
        assert!(err.starts_with("bucket:"), "{err}");
    }
    let failed: Vec<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT error, key_id FROM platform_backups").fetch_all(&app.owner_db).await.unwrap();
    assert_eq!(failed.len(), 3, "three failures in a row can be counted");
    assert!(failed.iter().all(|(e, k)| e.as_deref().is_some_and(|e| e.starts_with("bucket:")) && k.is_some()));
}

#[tokio::test]
async fn no_dump_without_room_on_the_disk() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let full = Options { disk_reserve: Some(u64::MAX / 2), ..scratch.options(&pg_dump, &key, Trigger::Now) };
    let err = run::run(&app.state.config, &app.db, &full).await.unwrap_err();
    assert!(err.contains("not enough room on the disk"), "{err}");
    assert!(last_error(&app).await.is_some_and(|e| e.contains("not enough room")));
    assert!(s3.keys().iter().all(|k| retention::time_of(k).is_none()), "nothing uploaded: {:?}", s3.keys());
    let left: Vec<_> = std::fs::read_dir(&scratch.0).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(left, [std::ffi::OsString::from("backend.env")], "the private directory is gone");
}

#[tokio::test]
async fn an_object_without_its_whole_length_in_the_bucket_fails_and_deletes_nothing() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let ancient = retention::object_key(time::OffsetDateTime::now_utc() - time::Duration::days(30));
    s3.put(&ancient);
    s3.cut_uploads.store(true, std::sync::atomic::Ordering::Relaxed);
    let err = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Now)).await.unwrap_err();
    assert!(err.contains("were sent"), "{err}");
    assert!(last_error(&app).await.is_some_and(|e| e.contains("were sent")));
    assert_eq!(
        s3.keys().iter().filter(|k| retention::time_of(k).is_some()).collect::<Vec<_>>(),
        [&ancient],
        "nothing deleted but the damaged one"
    );
    // Not a good backup either: the timer does not skip after it.
    s3.cut_uploads.store(false, std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let next = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Timer)).await.unwrap();
    assert!(matches!(next, Outcome::Written { deleted: 1, .. }), "{next:?}");
}

#[tokio::test]
async fn attempts_older_than_90_days_go_but_the_last_good_one_stays() {
    let app = TestApp::spawn().await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let good = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO platform_backups (id, started_at, finished_at, trigger, object_key, bytes) \
         VALUES ($1, now() - interval '100 days', now() - interval '100 days', 'timer', 'platform/x.oxp', 1)",
    )
    .bind(good)
    .execute(&app.owner_db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO platform_backups (started_at, finished_at, trigger, error) \
         VALUES (now() - interval '95 days', now() - interval '95 days', 'timer', 'old failure')",
    )
    .execute(&app.owner_db)
    .await
    .unwrap();
    // A run that fails at once (no bucket) still tidies up.
    let opts = scratch.options(Path::new("/nonexistent/pg_dump"), &key, Trigger::Now);
    assert!(run::run(&app.state.config, &app.db, &opts).await.is_err());
    let left: Vec<(Uuid, Option<String>)> =
        sqlx::query_as("SELECT id, error FROM platform_backups ORDER BY started_at")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
    assert_eq!(left[0].0, good);
    assert!(left[1].1.as_deref().is_some_and(|e| e.contains("--to")));
}

/// Writes a row into `table` (`insert`, run with foreign keys off) and a marker row into a saved
/// table, backs up to a file and checks the dump: the saved marker is there, `secret` is not.
async fn left_out(table: &str, insert: &str, secret: &str) {
    let Some(pg_dump) = pg_dump() else { return };
    assert!(tables::LEFT_OUT.iter().any(|(t, _)| *t == table), "{table} is not left out");
    let app = TestApp::spawn().await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let mut tx = app.owner_db.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica").execute(&mut *tx).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(insert.to_owned())).execute(&mut *tx).await.unwrap();
    sqlx::query(
        "INSERT INTO audit_events (actor_type, actor_name, action) VALUES ('system', 'test', 'saved.marker.7f3a')",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(count, 1, "the row is in {table} before the backup");

    let target = scratch.0.join("platform.oxp");
    run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::File(target.clone())))
        .await
        .unwrap();
    let entries = open(&std::fs::read(&target).unwrap(), &key).unwrap();
    let dump = &entries.iter().find(|(n, _)| n == bundle::DB_DUMP).unwrap().1;
    let rows = rows_of(&pg_dump, dump, &scratch.0);
    assert!(rows.contains("saved.marker.7f3a"), "the saved table's row is in the dump");
    assert!(!rows.contains(secret), "{table}'s row is in the dump");
    assert!(!rows.contains(&format!("COPY public.{table} ")), "{table} has rows in the dump");
}

/// 32 bytes no other row has, as SQL and as `pg_restore` writes them.
const SECRET_SQL: &str = "decode(repeat('5ec2e75a', 8), 'hex')";
const SECRET_HEX: &str = "5ec2e75a5ec2e75a5ec2e75a5ec2e75a";

#[tokio::test]
async fn console_sessions_are_left_out() {
    left_out(
        "sessions",
        &format!(
            "INSERT INTO sessions (id, account_id, token_hash, expires_at) \
             VALUES (uuidv7(), uuidv7(), {SECRET_SQL}, now() + interval '1 day')"
        ),
        SECRET_HEX,
    )
    .await;
}

#[tokio::test]
async fn second_factor_tickets_are_left_out() {
    left_out(
        "mfa_tickets",
        &format!(
            "INSERT INTO mfa_tickets (id, account_id, ticket_hash, expires_at) \
             VALUES (uuidv7(), uuidv7(), {SECRET_SQL}, now() + interval '5 minutes')"
        ),
        SECRET_HEX,
    )
    .await;
}

#[tokio::test]
async fn emailed_sign_in_links_are_left_out() {
    left_out(
        "console_email_links",
        &format!(
            "INSERT INTO console_email_links (token_hash, email, return_to, expires_at) \
             VALUES ({SECRET_SQL}, 'someone@example.com', '/', now() + interval '15 minutes')"
        ),
        SECRET_HEX,
    )
    .await;
}

#[tokio::test]
async fn oauth_flows_are_left_out() {
    left_out(
        "console_oauth_flows",
        &format!(
            "INSERT INTO console_oauth_flows (state_hash, provider, sealed_key_id, sealed, return_to, expires_at) \
             VALUES (decode(repeat('00', 32), 'hex'), 'github', 'k1', {SECRET_SQL}, '/', now() + interval '10 minutes')"
        ),
        SECRET_HEX,
    )
    .await;
}

#[tokio::test]
async fn github_state_nonces_are_left_out() {
    left_out(
        "github_states",
        "INSERT INTO github_states (nonce, purpose, account_id, expires_at) \
         VALUES ('nonce-5ec2e75a-secret', 'app', uuidv7(), now() + interval '10 minutes')",
        "nonce-5ec2e75a-secret",
    )
    .await;
}

#[tokio::test]
async fn temporary_database_logins_are_left_out() {
    left_out(
        "database_sessions",
        &format!(
            "INSERT INTO database_sessions (id, database_id, login, role, iterations, salt, stored_key, server_key, \
             created_by_type, created_by_name, expires_at) \
             VALUES (uuidv7(), uuidv7(), 's_abcdefgh', 'app', 4096, {SECRET_SQL}, {SECRET_SQL}, {SECRET_SQL}, \
             'system', 'test', now() + interval '1 hour')"
        ),
        SECRET_HEX,
    )
    .await;
}

#[tokio::test]
async fn join_tokens_are_left_out() {
    left_out(
        "join_tokens",
        &format!(
            "INSERT INTO join_tokens (id, secret_hash, pool, expires_at, created_by_type, created_by_name) \
             VALUES (uuidv7(), {SECRET_SQL}, 'system', now() + interval '30 minutes', 'system', 'test')"
        ),
        SECRET_HEX,
    )
    .await;
}

#[tokio::test]
async fn visitor_salts_are_left_out() {
    left_out(
        "analytics_salts",
        &format!("INSERT INTO analytics_salts (day, salt) VALUES (current_date, {SECRET_SQL})"),
        SECRET_HEX,
    )
    .await;
}

#[tokio::test]
async fn visitor_hashes_of_the_day_are_left_out() {
    left_out(
        "analytics_seen",
        "INSERT INTO analytics_seen (environment_id, day, hash, last_at) \
         VALUES (uuidv7(), current_date, 6838726495713094234, now())",
        "6838726495713094234",
    )
    .await;
}

async fn insert_node(app: &TestApp, hostname: &str, index: i32) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO nodes (id, hostname, pool, status, health, cpu_millis, memory_bytes, disk_bytes, \
         advertise_address, wg_public_key, wg_listen_port, ipam_index, overlay_address, instance_subnet) \
         VALUES ($1, $2, 'system', 'ready', 'healthy', 2000, 2147483648, 42949672960, '192.0.2.' || $3::int, \
         'key' || $3::int, 51820, $3, '10.90.0.' || $3::int, '10.91.' || $3::int || '.0/24')",
    )
    .bind(id)
    .bind(hostname)
    .bind(index)
    .execute(&app.owner_db)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn recover_fences_the_old_server_and_raises_the_epoch_once() {
    let s3 = FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let app = TestApp::spawn_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
            ("REGISTRY_HOST", "registry.example.com".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let old = insert_node(&app, "old-server", 1).await;
    let gone = insert_node(&app, "gone-before", 2).await;
    sqlx::query("UPDATE nodes SET status = 'removed' WHERE id = $1").bind(gone).execute(&app.owner_db).await.unwrap();
    // As a backup taken while somebody was signed in could not hold, but recover makes sure.
    let mut tx = app.owner_db.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica").execute(&mut *tx).await.unwrap();
    sqlx::query(
        "INSERT INTO sessions (id, account_id, token_hash, expires_at) \
         VALUES (uuidv7(), uuidv7(), '\\x01', now() + interval '1 day')",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    for image in ["registry.example.com/p/web@sha256:aa", "ghcr.io/someone/web:1", "203.0.113.5/p/web@sha256:bb"] {
        sqlx::query(
            "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, image, \
                                           label) \
             VALUES (uuidv7(), uuidv7(), uuidv7(), uuidv7(), 250, 268435456, $1, uuidv7()::text)",
        )
        .bind(image)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE platform_installation SET superseded_at = now(), superseded_epoch = 9")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let backup_time =
        time::OffsetDateTime::parse("2026-12-24T06:00:00Z", &time::format_description::well_known::Rfc3339).unwrap();
    let (installation, epoch): (Uuid, i64) =
        sqlx::query_as("SELECT id, epoch FROM platform_installation").fetch_one(&app.owner_db).await.unwrap();

    let done = recover::recover(&app.state.config, &app.db, backup_time, Some("203.0.113.5")).await.unwrap();
    assert_eq!((done.epoch, done.again, done.image_lost, done.owner_error.as_deref()), (epoch + 1, false, 2, None));
    assert_eq!(done.nodes, ["old-server"]);
    let status: String =
        sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1").bind(old).fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(status, "removed");
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(sessions, 0);
    let messages: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT image, status_message FROM service_runtimes ORDER BY image")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    // The old server's registry was at its address, this one's has a name: both are gone.
    assert_eq!(messages.iter().filter(|(_, message)| message.is_none()).count(), 1, "{messages:?}");
    for (image, message) in &messages {
        assert_eq!(message.as_deref(), (!image.starts_with("ghcr.io/")).then_some("image_lost"), "{messages:?}");
    }
    let (recovered_from, superseded): (Option<time::OffsetDateTime>, Option<time::OffsetDateTime>) =
        sqlx::query_as("SELECT recovered_from, superseded_at FROM platform_installation")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!((recovered_from, superseded), (Some(backup_time), None));
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'platform.recovered'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(events, 1);
    let owner: run::Owner = serde_json::from_slice(&s3.bodies.lock().unwrap()[run::OWNER]).unwrap();
    assert_eq!((owner.installation, owner.epoch), (installation, epoch + 1));
    assert!(owner.restore_id.is_some(), "a restore id of its own");

    // Again for the same backup (a restore that was started twice): nothing changes.
    let again = recover::recover(&app.state.config, &app.db, backup_time, None).await.unwrap();
    assert!(again.again && again.epoch == epoch + 1, "{again:?}");
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'platform.recovered'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(events, 1);
}

/// A restore under other names: an app comes back with the addresses that its sign-in has now,
/// its other variables as they were, and nothing asks for a restart on that account.
#[tokio::test]
async fn a_restore_under_other_names_gives_apps_the_new_sign_in_address() {
    use oxarium_backend::crypto::Aad;
    use oxarium_backend::{compute::spec, repo};
    let app = TestApp::spawn_with(|env| {
        env.insert("AUTH_DOMAIN".to_owned(), "auth.example.com".to_owned());
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.com".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "shop").await;
    let (project_ref, slug): (String, String) = sqlx::query_as(
        "SELECT p.ref, w.slug FROM projects p JOIN workspaces w ON w.id = p.workspace_id WHERE p.id = $1",
    )
    .bind(project)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    let addresses = |domain: &str| -> BTreeMap<String, String> {
        [
            ("OXARIUM_API_URL", format!("https://{project_ref}.apps.{domain}")),
            ("OXARIUM_AUTH_ISSUER", format!("https://{project_ref}.apps.{domain}/auth/v1")),
            ("OXARIUM_SIGN_IN_URL", format!("https://{slug}.auth.{domain}")),
        ]
        .map(|(key, value)| (key.to_owned(), value))
        .into()
    };
    let keyring = &app.state.keyring;
    let mut taken = addresses("203-0-113-5.nip.io");
    for (key, value) in &taken {
        let sealed = keyring.seal(value.as_bytes(), Aad::Variable { environment_id: prod, key }).unwrap();
        repo::variables::upsert_managed(&app.owner_db, prod, key, &sealed).await.unwrap();
    }
    let release = Uuid::now_v7();
    taken.insert("GREETING".to_owned(), "hello".to_owned());
    let mut tx = app.owner_db.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica").execute(&mut *tx).await.unwrap();
    repo::compute::put_deployment_env(&mut *tx, release, &spec::seal_env(keyring, release, &taken).unwrap())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, label, \
                                       deployment_id, variables_version) \
         SELECT uuidv7(), uuidv7(), environment_id, uuidv7(), 250, 268435456, 'web', $2, variables \
           FROM environment_versions WHERE environment_id = $1",
    )
    .bind(prod)
    .bind(release)
    .execute(&mut *tx)
    .await
    .unwrap();
    // One from a compose file has its address among the values of the file.
    let of_a_file = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, label, \
                                       deployment_id, config) \
         VALUES (uuidv7(), uuidv7(), $1, uuidv7(), 250, 268435456, 'notes', uuidv7(), '{\"compose\":{}}')",
    )
    .bind(of_a_file)
    .execute(&mut *tx)
    .await
    .unwrap();
    let was = json!({
        "console": "203.0.113.5", "apps": "apps.203-0-113-5.nip.io", "auth": "auth.203-0-113-5.nip.io",
        "registry": null, "port": 443,
    });
    sqlx::query("UPDATE platform_installation SET names = $1").bind(was).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let at = time::OffsetDateTime::from_unix_timestamp(1_798_092_000).unwrap();
    let mut config = app.state.config.clone();
    config.public_dashboard_url = "https://console.example.com".to_owned();
    config.console_upstreams = vec!["127.0.0.1:8080".parse().unwrap()];
    recover::recover(&config, &app.db, at, None).await.unwrap();
    let again: Vec<Uuid> =
        sqlx::query_scalar("SELECT unnest(names_restart) FROM platform_installation").fetch_all(&app.db).await.unwrap();
    assert_eq!(again, [of_a_file], "its containers are made again with the address of now");

    let now = addresses("example.com");
    let stored = repo::compute::sealed_managed_variables(&app.owner_db, prod).await.unwrap();
    assert_eq!(spec::open_variables(&app.state, prod, stored).unwrap(), now);
    let (_, key_id, blob) = repo::compute::running_envs(&app.owner_db, prod).await.unwrap().remove(0);
    let plain = keyring.open(&key_id, &blob, Aad::DeploymentEnv { deployment_id: release }).unwrap();
    taken.extend(now);
    assert_eq!(serde_json::from_slice::<BTreeMap<String, String>>(&plain).unwrap(), taken);
    let behind: bool = sqlx::query_scalar(
        "SELECT v.variables > r.variables_version FROM service_runtimes r JOIN environment_versions v USING (environment_id)",
    )
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert!(!behind, "the console asks for no restart");
}

#[tokio::test]
async fn a_backup_is_read_whole_before_it_is_extracted_and_extracted_only_whole() {
    use oxarium_backend::platform_backup::open;
    let Some(pg_dump) = pg_dump() else { return };
    let app = TestApp::spawn().await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let object = scratch.0.join("platform.oxp");
    run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::File(object.clone())))
        .await
        .unwrap();

    let checked = open::check(&object, &key, None).unwrap();
    assert_eq!(checked.meta["release"], "0.1.0-test");
    let names: Vec<&str> = checked.entries.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, [bundle::META, bundle::BACKEND_ENV, bundle::DB_DUMP]);
    let dir = scratch.0.join("out");
    open::extract(&object, &key, &dir).unwrap();
    assert_eq!(std::fs::read(dir.join(bundle::BACKEND_ENV)).unwrap(), ENV_FILE);
    assert!(std::fs::read(dir.join(bundle::DB_DUMP)).unwrap().starts_with(b"PGDMP"));
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(dir.join(bundle::DB_DUMP)).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // The same as an object, read from the disk of the storage that holds it.
    let store = oxarium_backend::objects::store::Store::open(&scratch.0, &["b"]).unwrap();
    let mut writer = store.writer(None, false).unwrap();
    writer.write(&std::fs::read(&object).unwrap()).unwrap();
    store.commit("b", "platform/x.oxp", writer, None, false).unwrap();
    let on_disk = scratch.0.join("objects/b/platform~/x.oxp");
    assert_eq!(open::check(&on_disk, &key, None).unwrap().entries, checked.entries);
    let again = scratch.0.join("again");
    open::extract(&on_disk, &key, &again).unwrap();
    assert_eq!(std::fs::read(again.join(bundle::DB_DUMP)).unwrap(), std::fs::read(dir.join(bundle::DB_DUMP)).unwrap());

    // One changed byte in the middle of the dump: refused by the check, and nothing extracted.
    let mut bytes = std::fs::read(&object).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    let changed = scratch.0.join("changed.oxp");
    std::fs::write(&changed, &bytes).unwrap();
    assert!(open::check(&changed, &key, None).unwrap_err().contains("refused"));
    let none = scratch.0.join("none");
    assert!(open::extract(&changed, &key, &none).is_err());
    assert!(!none.exists(), "a dump is there whole or not at all");
    // Cut off at the end: the same.
    let cut = scratch.0.join("cut.oxp");
    std::fs::write(&cut, &std::fs::read(&object).unwrap()[..middle]).unwrap();
    assert!(open::check(&cut, &key, None).is_err());
    assert!(open::extract(&cut, &key, &none).is_err() && !none.exists());
    let other = RecoveryKey::generate().unwrap();
    assert!(open::check(&object, &other, None).unwrap_err().contains("another recovery key"));
}

#[tokio::test]
async fn restore_takes_the_newest_backup_or_the_one_at_a_time_and_checks_its_name() {
    use oxarium_backend::platform_backup::open;
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let mut written = Vec::new();
    for _ in 0..2 {
        let done = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Now)).await.unwrap();
        let Outcome::Written { object, .. } = done else { panic!("{done:?}") };
        written.push(object);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }
    let client = oxarium_backend::db::s3::S3Client::new(
        app.state.config.databases.backup.as_ref().unwrap(),
        oxarium_backend::fleet::tls::provider(),
    )
    .unwrap();
    assert_eq!(open::pick(&client, None).await.unwrap(), written[1]);
    let first_time = retention::time_of(&written[0]).unwrap();
    assert_eq!(open::pick(&client, Some(first_time)).await.unwrap(), written[0]);
    assert!(open::pick(&client, Some(first_time - time::Duration::days(1))).await.is_err());

    let target = scratch.0.join("fetched.oxp");
    let len = open::fetch(&client, &written[0], &target).await.unwrap();
    assert_eq!(len as usize, s3.bodies.lock().unwrap()[&written[0]].len());
    assert!(open::check(&target, &key, Some(&written[0])).is_ok());
    // An object under another time's name (moved by somebody who can write to the bucket).
    assert!(open::check(&target, &key, Some(&written[1])).unwrap_err().contains("does not fit"));
    assert!(open::fetch(&client, &written[0], &target).await.is_err(), "never over a file");
}

#[tokio::test]
async fn a_backup_that_was_asked_for_waits_for_the_one_under_way() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let mut under_way = app.owner_db.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock($1)").bind(run::LOCK).execute(&mut *under_way).await.unwrap();

    let timer = scratch.options(&pg_dump, &key, Trigger::Timer);
    assert_eq!(run::run(&app.state.config, &app.db, &timer).await.unwrap(), Outcome::Busy);
    let late = Options { turn_within: Duration::ZERO, ..scratch.options(&pg_dump, &key, Trigger::Now) };
    let refused = run::run(&app.state.config, &app.db, &late).await.unwrap_err();
    assert!(refused.contains("none was made"), "{refused}");
    assert!(s3.keys().iter().all(|k| retention::time_of(k).is_none()));

    let file = scratch.0.join("asked.oxp");
    let asked = scratch.options(&pg_dump, &key, Trigger::File(file.clone()));
    let (done, ()) = tokio::join!(run::run(&app.state.config, &app.db, &asked), async {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!file.exists(), "beside the one under way");
        sqlx::query("SELECT pg_advisory_unlock($1)").bind(run::LOCK).execute(&mut *under_way).await.unwrap();
    });
    assert!(matches!(done.unwrap(), Outcome::Written { .. }));
    assert!(file.is_file());
}

#[tokio::test]
async fn a_new_key_drops_every_older_object_after_its_backup() {
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let scratch = Scratch::new();
    let (old, new) = (RecoveryKey::generate().unwrap(), RecoveryKey::generate().unwrap());
    let recent = retention::object_key(time::OffsetDateTime::now_utc() - time::Duration::minutes(30));
    s3.put(&recent);
    run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &old, Trigger::Now)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let opts = Options { drop_older: true, ..scratch.options(&pg_dump, &new, Trigger::Now) };
    let done = run::run(&app.state.config, &app.db, &opts).await.unwrap();
    let Outcome::Written { object, deleted, .. } = done else { panic!("{done:?}") };
    assert_eq!(deleted, 2);
    let left: Vec<String> = s3.keys().into_iter().filter(|k| retention::time_of(k).is_some()).collect();
    assert_eq!(left, [object]);
}

#[tokio::test]
async fn the_console_shows_the_backups_and_takes_the_word_for_the_key_in_use_only() {
    use common::Auth;
    use http::StatusCode;
    let Some(pg_dump) = pg_dump() else { return };
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let owner = app.setup_owner().await;
    let member = app.add_member(&owner.auth, owner.workspace_id, "admin@example.com", "admin").await;
    const PATH: &str = "/v1/instance/backups";
    const CONFIRM: &str = "/v1/instance/backups/recovery-key/confirm";
    for auth in [&Auth::None, &member.auth] {
        let r = app.get(PATH, auth).await;
        assert!(matches!(r.status, StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND), "{}", r.text);
    }
    let r = app.get(PATH, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        (r.body["state"].as_str(), &r.body["last_good"], &r.body["recovery_key"]["id"]),
        (Some("none"), &json!(null), &json!(null))
    );

    let scratch = Scratch::new();
    let key = RecoveryKey::generate().unwrap();
    let done = run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &key, Trigger::Now)).await.unwrap();
    let Outcome::Written { object, .. } = done else { panic!("{done:?}") };
    let r = app.get(PATH, &owner.auth).await;
    assert_eq!(r.body["state"], "ok", "{}", r.text);
    assert_eq!(r.body["last_good"]["object"], object.as_str());
    assert_eq!(r.body["recovery_key"]["id"], key.id_hex().as_str());
    assert_eq!(r.body["data"].as_array().unwrap().len(), 1);
    assert!(!r.text.contains(&key.to_text()), "never the key");

    // Another key's id: 409; the key in use: noted, audited.
    let other = RecoveryKey::generate().unwrap();
    let r = app.post(CONFIRM, &owner.auth, json!({ "key_id": other.id_hex() })).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "conflict"), "{}", r.text);
    let r = app.post(CONFIRM, &owner.auth, json!({ "key_id": "not-hex" })).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = app.post(CONFIRM, &member.auth, json!({ "key_id": key.id_hex() })).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let r = app.post(CONFIRM, &owner.auth, json!({ "key_id": key.id_hex() })).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let r = app.get(PATH, &owner.auth).await;
    assert_eq!(r.body["recovery_key"]["confirmed_by"], "owner@example.com");
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'platform.recovery_key_confirmed'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(audited, 1);
    // A new key asks again.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    run::run(&app.state.config, &app.db, &scratch.options(&pg_dump, &other, Trigger::Now)).await.unwrap();
    let r = app.get(PATH, &owner.auth).await;
    assert_eq!(
        (&r.body["recovery_key"]["id"], &r.body["recovery_key"]["confirmed_at"]),
        (&json!(other.id_hex()), &json!(null))
    );
}

#[tokio::test]
async fn late_backups_are_told_once_and_the_next_good_one_too() {
    use oxarium_backend::platform_backup::console;
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let events = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT action FROM audit_events WHERE action LIKE 'platform.backup_%' ORDER BY id",
        )
        .fetch_all(&app.owner_db)
        .await
        .unwrap()
    };
    let fail = || async {
        sqlx::query(
            "INSERT INTO platform_backups (trigger, finished_at, error) VALUES ('timer', now(), 'bucket: down')",
        )
        .execute(&app.owner_db)
        .await
        .unwrap();
    };
    fail().await;
    fail().await;
    console::alert(&app.db).await.unwrap();
    assert!(events().await.is_empty(), "two failures are not late yet");
    fail().await;
    console::alert(&app.db).await.unwrap();
    console::alert(&app.db).await.unwrap();
    assert_eq!(events().await, ["platform.backup_late"], "once per lapse");
    let r = {
        let owner = app.setup_owner().await;
        app.get("/v1/instance/backups", &owner.auth).await
    };
    assert_eq!(r.body["state"], "late", "{}", r.text);
    sqlx::query(
        "INSERT INTO platform_backups (trigger, finished_at, object_key, bytes) \
         VALUES ('timer', now(), 'platform/20261224T070000Z.oxp', 1)",
    )
    .execute(&app.owner_db)
    .await
    .unwrap();
    console::alert(&app.db).await.unwrap();
    assert_eq!(events().await, ["platform.backup_late", "platform.backup_ok"]);
}

#[tokio::test]
async fn the_control_plane_tells_when_no_run_ever_came_but_not_for_a_bucket_added_now() {
    use oxarium_backend::platform_backup::console;
    let s3 = FakeS3::start().await;
    let app = with_bucket(&s3).await;
    let late = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE action = 'platform.backup_late'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };
    // A bucket added now: quiet, and the moment is kept.
    console::sweep(&app.state).await;
    let since: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT bucket_since FROM platform_installation").fetch_one(&app.owner_db).await.unwrap();
    assert!(since.is_some());
    assert_eq!(late().await, 0);
    // 25 hours later, and the timer never ran (no attempt at all): told once.
    sqlx::query("UPDATE platform_installation SET bucket_since = now() - interval '25 hours'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    console::sweep(&app.state).await;
    console::sweep(&app.state).await;
    assert_eq!(late().await, 1);
    // Without a bucket the moment goes (a bucket added a year later counts from then).
    let none = TestApp::spawn().await;
    sqlx::query("UPDATE platform_installation SET bucket_since = now() - interval '400 days'")
        .execute(&none.owner_db)
        .await
        .unwrap();
    console::sweep(&none.state).await;
    let since: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT bucket_since FROM platform_installation").fetch_one(&none.owner_db).await.unwrap();
    assert_eq!(since, None);
}
