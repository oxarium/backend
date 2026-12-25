//! A measurement, not a check: what the statements of `getUser` and of a refresh cost Postgres, in
//! several forms against each other, on one connection with the runtime's role; and that every form
//! gives the same answer for every kind of account.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use http::StatusCode;
use oxarium_backend::db::pgwire::Statement;
use oxarium_backend::enduser::store;
use oxarium_backend::wsdb::Conn;
use serde_json::Value;
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use two_projects::{claims_of, site};
use uuid::Uuid;

const ID: &str = "coalesce(c.subject, c.user_id)";
const STATUS: &str = "CASE WHEN u.status = 'banned' AND u.banned_until <= now() THEN 'active' ELSE u.status END";

// ---------------------------------------------------------------- rc.3's text

fn rc3_account(project: &str, preview: &str) -> String {
    let open = "(c.user_id IS NULL OR c.withdrawn_at IS NULL)";
    format!(
        "(SELECT jsonb_build_object('id', coalesce(c.subject, u.id), \
           'email', CASE WHEN {open} THEN coalesce(c.email, u.email) ELSE '' END, \
           'email_confirmed_at', c.email_confirmed_at, 'confirmed_at', c.email_confirmed_at, \
           'created_at', c.granted_at, 'last_sign_in_at', c.last_seen_at, 'updated_at', c.updated_at, \
           'phone', coalesce(c.phone, ''), 'is_anonymous', coalesce(c.is_anonymous, false), \
           'user_metadata', CASE WHEN c.email IS NOT NULL AND {open} \
                                 THEN jsonb_build_object('sub', coalesce(c.subject, u.id)::text, 'email', c.email, \
                                          'email_verified', c.email_confirmed_at IS NOT NULL, 'phone_verified', false) \
                                 ELSE '{{}}'::jsonb END \
                            || jsonb_strip_nulls(jsonb_build_object('name', CASE WHEN {open} THEN u.name END, \
                                'picture', CASE WHEN {open} THEN u.picture_url END)) \
                            || coalesce(c.user_metadata, '{{}}'::jsonb) \
                            || CASE WHEN {preview} THEN coalesce(c.preview_user_metadata, '{{}}'::jsonb) ELSE '{{}}'::jsonb END, \
           'app_metadata', coalesce(c.app_metadata, '{{}}'::jsonb) || {providers}) \
         || coalesce((SELECT jsonb_build_object('new_email', ch.email, 'email_change_sent_at', ch.created_at) \
                        FROM auth_private.challenges ch \
                       WHERE ch.user_id = c.user_id AND ch.project_id = {project} AND ch.kind = 'email_change_new' \
                         AND ch.consumed_at IS NULL AND ch.expires_at > now() \
                       ORDER BY ch.created_at DESC LIMIT 1), '{{}}'::jsonb) \
          FROM (SELECT 1) one LEFT JOIN auth.consents c ON c.user_id = u.id AND c.project_id = {project})",
        providers = providers(project),
    )
}

fn providers(project: &str) -> String {
    format!(
        "(SELECT jsonb_build_object('provider', coalesce(w.ways -> 0, '\"email\"'::jsonb), \
                                    'providers', coalesce(w.ways, '[\"email\"]'::jsonb)) \
            FROM (SELECT jsonb_agg(p ORDER BY o) AS ways \
                    FROM (SELECT p, min(o) AS o \
                            FROM (SELECT CASE WHEN i.provider = 'password' THEN 'email' ELSE i.provider END, i.created_at \
                                    FROM auth.identities i WHERE i.user_id = u.id AND i.project_id = {project} \
                                  UNION ALL \
                                  SELECT CASE WHEN 'fed' = ANY(s.amr) THEN 'google' ELSE 'email' END, s.auth_time \
                                   WHERE s.id IS NOT NULL) a(p, o) \
                           GROUP BY p) b) w)"
    )
}

fn rc3_identities(project: &str) -> String {
    format!(
        "(SELECT coalesce(jsonb_agg(x ORDER BY x ->> 'provider' <> 'email', x ->> 'created_at'), '[]'::jsonb) \
            FROM (SELECT jsonb_build_object('identity_id', md5('email:' || {ID}::text)::uuid, 'id', {ID}, 'user_id', {ID}, \
                           'provider', 'email', 'email', c.email, \
                           'identity_data', coalesce(c.user_metadata, '{{}}'::jsonb) \
                                            || jsonb_build_object('sub', {ID}::text, 'email', c.email, \
                                                  'email_verified', c.email_confirmed_at IS NOT NULL, 'phone_verified', false), \
                           'last_sign_in_at', c.last_seen_at, 'created_at', c.granted_at, 'updated_at', c.updated_at) \
                    FROM auth.consents c \
                   WHERE c.user_id = u.id AND c.project_id = {project} AND c.email IS NOT NULL AND c.withdrawn_at IS NULL \
                  UNION ALL \
                  SELECT jsonb_build_object('identity_id', i.id, 'id', i.subject, 'user_id', {ID}, 'provider', i.provider, \
                           'email', i.email, \
                           'identity_data', i.data || jsonb_build_object('sub', i.subject, 'email', i.email), \
                           'last_sign_in_at', i.last_sign_in_at, 'created_at', i.created_at, 'updated_at', i.updated_at) \
                    FROM auth.identities i \
                    JOIN auth.consents c ON c.user_id = i.user_id AND c.project_id = {project} AND c.withdrawn_at IS NULL \
                   WHERE i.user_id = u.id AND i.project_id = {project} \
                     AND i.provider NOT IN ('email', 'password')) ids(x))"
    )
}

fn get_user(user: &str, deleted: bool) -> String {
    let deleted = if deleted { " AND c.deleted_at IS NULL" } else { "" };
    format!(
        "SELECT jsonb_build_object('user', {user}, 'banned', {STATUS} = 'banned' OR NOT (c.withdrawn_at IS NULL \
                  AND (c.banned_until IS NULL OR c.banned_until <= now()){deleted} AND {ID} = $1)) \
           FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
           JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $3 AND {ID} = $1 \
          WHERE s.id = $2 AND s.expires_at > now() AND {STATUS} <> 'deleted' AND c.withdrawn_at IS NULL"
    )
}

// ---------------------------------------------------------------- one reading of the account

/// The account object over the row `c`.
fn account(project: &str, preview: &str, providers: &str) -> String {
    let open = "c.withdrawn_at IS NULL";
    format!(
        "jsonb_build_object('id', coalesce(c.subject, u.id), \
           'email', CASE WHEN {open} THEN coalesce(c.email, u.email) ELSE '' END, \
           'email_confirmed_at', c.email_confirmed_at, 'confirmed_at', c.email_confirmed_at, \
           'created_at', c.granted_at, 'last_sign_in_at', c.last_seen_at, 'updated_at', c.updated_at, \
           'phone', coalesce(c.phone, ''), 'is_anonymous', coalesce(c.is_anonymous, false), \
           'user_metadata', CASE WHEN c.made_by IN ('key', 'admin') \
                                 THEN CASE WHEN c.invited_at IS NOT NULL AND c.email_confirmed_at IS NULL THEN '{{}}'::jsonb \
                                           ELSE jsonb_build_object('email_verified', c.email_confirmed_at IS NOT NULL) END \
                                 WHEN c.email IS NOT NULL AND {open} \
                                 THEN jsonb_build_object('sub', coalesce(c.subject, u.id)::text, 'email', c.email, \
                                          'email_verified', c.email_confirmed_at IS NOT NULL, 'phone_verified', false) \
                                 ELSE '{{}}'::jsonb END \
                            || jsonb_strip_nulls(jsonb_build_object('name', CASE WHEN {open} THEN u.name END, \
                                'picture', CASE WHEN {open} THEN u.picture_url END)) \
                            || coalesce(c.user_metadata, '{{}}'::jsonb) \
                            || CASE WHEN {preview} THEN coalesce(c.preview_user_metadata, '{{}}'::jsonb) ELSE '{{}}'::jsonb END, \
           'app_metadata', coalesce(c.app_metadata, '{{}}'::jsonb) || {providers}) \
         || coalesce((SELECT jsonb_build_object('new_email', ch.email, 'email_change_sent_at', ch.created_at) \
                        FROM auth_private.challenges ch \
                       WHERE ch.user_id = c.user_id AND ch.project_id = {project} AND ch.kind = 'email_change_new' \
                         AND ch.consumed_at IS NULL AND ch.expires_at > now() \
                       ORDER BY ch.created_at DESC LIMIT 1), '{{}}'::jsonb)"
    )
}

/// The `email` identity, and the account's own ones from `own` (an SQL array or null).
fn identities(own: &str) -> String {
    format!(
        "CASE WHEN c.email IS NOT NULL AND c.withdrawn_at IS NULL THEN jsonb_build_array(jsonb_build_object( \
                'identity_id', md5('email:' || {ID}::text)::uuid, 'id', {ID}, 'user_id', {ID}, \
                'provider', 'email', 'email', c.email, \
                'identity_data', coalesce(c.user_metadata, '{{}}'::jsonb) \
                                 || jsonb_build_object('sub', {ID}::text, 'email', c.email, \
                                       'email_verified', c.email_confirmed_at IS NOT NULL, 'phone_verified', false), \
                'last_sign_in_at', c.last_seen_at, 'created_at', c.granted_at, 'updated_at', c.updated_at)) \
              ELSE '[]'::jsonb END || coalesce({own}, '[]'::jsonb)"
    )
}

const IDENTITY: &str = "jsonb_build_object('identity_id', i.id, 'id', i.subject, \
    'user_id', coalesce(c.subject, c.user_id), 'provider', i.provider, 'email', i.email, \
    'identity_data', i.data || jsonb_build_object('sub', i.subject, 'email', i.email), \
    'last_sign_in_at', i.last_sign_in_at, 'created_at', i.created_at, 'updated_at', i.updated_at)";

fn own_identities(project: &str) -> String {
    format!(
        "(SELECT jsonb_agg({IDENTITY} ORDER BY i.created_at) FROM auth.identities i \
           WHERE i.user_id = c.user_id AND i.project_id = {project} AND i.provider NOT IN ('email', 'password') \
             AND c.withdrawn_at IS NULL)"
    )
}

/// The ways of an account with rows of its own, only planned as a lateral
/// of the same scan: `i.own` its identities, `i.ways` `{provider: since}`.
fn lateral(project: &str) -> String {
    format!(
        " CROSS JOIN LATERAL (SELECT jsonb_agg({IDENTITY} ORDER BY i.created_at) \
                                       FILTER (WHERE i.provider NOT IN ('email', 'password') AND c.withdrawn_at IS NULL) AS own, \
                                     array_agg(CASE WHEN i.provider = 'password' THEN 'email' ELSE i.provider END \
                                               ORDER BY i.created_at) AS ways, \
                                     array_agg(i.created_at ORDER BY i.created_at) AS since \
                                FROM auth.identities i WHERE i.user_id = u.id AND i.project_id = {project}) i"
    )
}

/// `provider` and `providers` from [`lateral`]'s arrays: without rows of its own the session's way alone.
const WAYS_OF_ARRAYS: &str = "CASE WHEN i.ways IS NULL THEN CASE WHEN 'fed' = ANY(s.amr) \
          THEN '{\"provider\": \"google\", \"providers\": [\"google\"]}'::jsonb \
          ELSE '{\"provider\": \"email\", \"providers\": [\"email\"]}'::jsonb END \
        ELSE (SELECT jsonb_build_object('provider', w.ways -> 0, 'providers', w.ways) \
                FROM (SELECT jsonb_agg(p ORDER BY o) AS ways \
                        FROM (SELECT p, min(o) AS o \
                                FROM (SELECT * FROM unnest(i.ways, i.since) \
                                      UNION ALL SELECT CASE WHEN 'fed' = ANY(s.amr) THEN 'google' ELSE 'email' END, s.auth_time \
                                                 WHERE s.id IS NOT NULL) a(p, o) \
                               GROUP BY p) b) w) END";

fn user_of(identities: &str, account: &str) -> String {
    format!(
        "jsonb_build_object('aud', 'authenticated', 'role', 'authenticated', 'identities', {identities}) || {account}"
    )
}

const NEVER_CAME: &str =
    " - CASE WHEN c.made_by IN ('key', 'admin') AND c.last_seen_at = c.granted_at THEN 'last_sign_in_at' ELSE '' END";

fn one_row() -> String {
    let p = "$3::uuid";
    let user = user_of(&identities(&own_identities(p)), &account(p, "$4::boolean", &providers(p)));
    get_user(&user, true)
}

fn one_scan() -> String {
    let p = "$3::uuid";
    let user = user_of(&identities("i.own"), &account(p, "$4::boolean", WAYS_OF_ARRAYS));
    let sql = get_user(&user, true);
    assert_eq!(sql.matches(" WHERE s.id = $2").count(), 1);
    sql.replace(" WHERE s.id = $2", &format!("{} WHERE s.id = $2", lateral(p)))
}

/// Columns, no object: the least a statement can do that brings everything.
fn flat() -> String {
    format!(
        "SELECT ROW(c.subject, c.user_id, c.email, u.email, c.email_confirmed_at, c.granted_at, c.last_seen_at, c.updated_at, \
                c.phone, c.is_anonymous, c.made_by, c.invited_at, u.name, u.picture_url, c.user_metadata, c.app_metadata, \
                CASE WHEN $4 THEN c.preview_user_metadata END, s.amr, s.auth_time, c.withdrawn_at, \
                {STATUS} = 'banned' OR c.banned_until > now() OR c.deleted_at IS NOT NULL, \
                (SELECT jsonb_agg(jsonb_build_array(i.id, i.subject, i.provider, i.email, i.data, i.last_sign_in_at, \
                                                    i.created_at, i.updated_at) ORDER BY i.created_at) \
                   FROM auth.identities i WHERE i.user_id = c.user_id AND i.project_id = $3), \
                (SELECT jsonb_build_object('new_email', ch.email, 'email_change_sent_at', ch.created_at) \
                   FROM auth_private.challenges ch \
                  WHERE ch.user_id = c.user_id AND ch.project_id = $3 AND ch.kind = 'email_change_new' \
                    AND ch.consumed_at IS NULL AND ch.expires_at > now() \
                  ORDER BY ch.created_at DESC LIMIT 1)) \
           FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
           JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $3 AND {ID} = $1 \
          WHERE s.id = $2 AND s.expires_at > now() AND {STATUS} <> 'deleted' AND c.withdrawn_at IS NULL"
    )
}

fn floor() -> String {
    get_user("NULL::jsonb", true)
}

// ---------------------------------------------------------------- the harness

async fn text(conn: &mut Conn, sql: &str, params: Vec<Option<String>>) -> Option<String> {
    let results = conn.run(&[Statement { sql, params }]).await.unwrap_or_else(|e| panic!("{e:?}: {sql}"));
    results.last().unwrap().rows.first().and_then(|row| row[0].clone())
}

fn args(sub: Uuid, session: Uuid, project: Uuid, preview: bool) -> Vec<Option<String>> {
    vec![Some(sub.to_string()), Some(session.to_string()), Some(project.to_string()), Some(preview.to_string())]
}

async fn exec(admin: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(admin).await.unwrap_or_else(|e| panic!("{e}: {sql}"));
}

/// Microseconds per execution of each form, the median of `rounds`, in turns and in changing order.
async fn race(
    conn: &mut Conn,
    names: &[&str],
    prefix: &str,
    params: &[Option<String>],
    n: u32,
    rounds: usize,
) -> Vec<f64> {
    let calls: Vec<String> = (0..names.len())
        .map(|i| {
            let list: Vec<String> = (1..=params.len()).map(|p| format!("${p}")).collect();
            format!("SELECT public.{prefix}_{i}({}, {n})", list.join(", "))
        })
        .collect();
    let mut times = vec![Vec::new(); names.len()];
    for round in 0..rounds {
        for k in 0..names.len() {
            let i = if round % 2 == 0 { k } else { names.len() - 1 - k };
            let us: f64 = text(conn, &calls[i], params.to_vec()).await.unwrap().parse().unwrap();
            times[i].push(us);
        }
    }
    times
        .into_iter()
        .map(|mut t| {
            t.sort_by(f64::total_cmp);
            t[t.len() / 2]
        })
        .collect()
}

async fn functions(admin: &mut PgConnection, prefix: &str, signature: &str, forms: &[(&str, String)]) {
    for (i, (name, sql)) in forms.iter().enumerate() {
        exec(
            admin,
            &format!(
                "CREATE FUNCTION public.{prefix}_{i}({signature}, n int) RETURNS float8 LANGUAGE plpgsql AS $m$ \
                 DECLARE t timestamptz := clock_timestamp(); r text; \
                 BEGIN FOR k IN 1..n LOOP SELECT q.x::text INTO r FROM ({sql}) q(x); END LOOP; \
                 IF r IS NULL THEN RAISE EXCEPTION 'no answer from {name}'; END IF; \
                 RETURN extract(epoch FROM clock_timestamp() - t) * 1e6 / n; END $m$"
            ),
        )
        .await;
    }
    exec(admin, "GRANT USAGE ON SCHEMA public TO PUBLIC; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO PUBLIC")
        .await;
}

#[tokio::test]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn what_get_user_costs() {
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let claims = claims_of(r.body["access_token"].as_str().unwrap());
    let sub: Uuid = claims["sub"].as_str().unwrap().parse().unwrap();
    let session: Uuid = claims["session_id"].as_str().unwrap().parse().unwrap();
    let project = site.a_id;
    let mut admin = site.stack.admin().await;
    let state = site.stack.app.state.clone();
    let mut conn = oxarium_backend::enduser::connect(&state, site.stack.owner.workspace_id).await.unwrap();

    let p = "$3::uuid";
    let forms: Vec<(&str, String)> = vec![
        ("joins only", floor()),
        ("rc.3", get_user(&user_of(&rc3_identities(p), &rc3_account(p, "$4::boolean")), false)),
        ("rc.4", store::gotrue_user_sql().to_owned()),
        ("one row", one_row()),
        ("one row, one scan", one_scan()),
        ("columns", flat()),
        (
            "one row, no providers",
            get_user(&user_of(&identities(&own_identities(p)), &account(p, "$4::boolean", "'{}'::jsonb")), true),
        ),
        ("one row, no identities", get_user(&user_of("'[]'::jsonb", &account(p, "$4::boolean", &providers(p))), true)),
    ];
    functions(&mut admin, "get_user", "uuid, uuid, uuid, boolean", &forms).await;
    let names: Vec<&str> = forms.iter().map(|(name, _)| *name).collect();
    for (what, prepare) in [
        ("an address alone", None),
        (
            "with Google beside it",
            Some(format!(
                "INSERT INTO auth.identities (user_id, provider, subject, project_id, email, data, last_sign_in_at) \
                 SELECT user_id, 'google', 'g-1', project_id, email, '{{\"name\": \"Ana\"}}', now() \
                   FROM auth.consents WHERE project_id = '{project}'"
            )),
        ),
    ] {
        if let Some(sql) = prepare {
            exec(&mut admin, &sql).await;
        }
        exec(&mut admin, "ANALYZE").await;
        let times = race(&mut conn, &names, "get_user", &args(sub, session, project, false), 400, 40).await;
        println!("== getUser, {what} (µs per execution)");
        for (name, us) in names.iter().zip(&times) {
            println!("{us:8.1}  {name}");
        }
    }
    admin.close().await.ok();
    site.stack.teardown().await;
}

/// Every form that is meant to replace rc.4's gives its answer, for accounts of every kind.
#[tokio::test]
#[ignore = "with the measurement"]
async fn the_forms_agree() {
    let site = site().await;
    let mut admin = site.stack.admin().await;
    let state = site.stack.app.state.clone();
    let mut conn = oxarium_backend::enduser::connect(&state, site.stack.owner.workspace_id).await.unwrap();
    let project = site.a_id;
    // (what, on users, on consents, identities (provider, since hours), session's amr, session's age, a pending change)
    type Kind<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, i32)], &'a str, i32, bool);
    let kinds: &[Kind] = &[
        ("plain", "name = NULL", "email_confirmed_at = now()", &[], "pwd", 1, false),
        ("named", "name = 'Ana', picture_url = 'https://x.test/a.png'", "phone = '628123456789'", &[], "otp", 1, false),
        (
            "metadata",
            "name = 'Ana'",
            "user_metadata = '{\"name\": \"B\", \"k\": [1]}', app_metadata = '{\"plan\": 1}'",
            &[],
            "pwd",
            1,
            false,
        ),
        ("subject", "name = NULL", "subject = gen_random_uuid()", &[], "pwd", 1, false),
        ("google alone", "name = NULL", "email_confirmed_at = now()", &[("google", 5)], "fed", 1, false),
        ("google later", "name = NULL", "email_confirmed_at = now()", &[("google", 1)], "pwd", 5, false),
        (
            "many",
            "name = NULL",
            "email_confirmed_at = now()",
            &[("google", 9), ("github", 7), ("password", 6), ("email", 5), ("github", 2)],
            "pwd",
            3,
            false,
        ),
        ("anonymous", "email = NULL", "email = NULL, is_anonymous = true", &[], "anonymous", 1, false),
        ("pending", "name = NULL", "email_confirmed_at = now()", &[], "pwd", 1, true),
        ("withdrawn", "name = 'Ana'", "withdrawn_at = now()", &[("google", 5)], "pwd", 1, false),
        ("by key", "name = NULL", "made_by = 'key', user_metadata = '{\"a\": 1}'", &[], "pwd", 1, false),
        ("by key, never came", "name = NULL", "made_by = 'key', last_seen_at = granted_at", &[], "pwd", 1, false),
        (
            "invited",
            "name = NULL",
            "made_by = 'admin', invited_at = now(), email_confirmed_at = NULL, confirmed_by = NULL",
            &[],
            "pwd",
            1,
            false,
        ),
        ("banned here", "name = NULL", "banned_until = now() + interval '1 day'", &[], "pwd", 1, false),
        ("banned", "status = 'banned'", "email_confirmed_at = now()", &[], "pwd", 1, false),
        ("deleted here", "name = NULL", "deleted_at = now()", &[], "pwd", 1, false),
        ("preview's data", "name = NULL", "preview_user_metadata = '{\"name\": \"P\"}'", &[], "pwd", 1, false),
    ];
    let p = "$3::uuid";
    let with_never = |sql: String| sql.replace(", 'banned', CASE", &format!("{NEVER_CAME}, 'banned', CASE"));
    let rc4 = store::gotrue_user_sql().to_owned();
    let forms = [("one row", with_never(one_row())), ("one row, one scan", with_never(one_scan()))];
    let mut wrong = 0;
    for (i, (what, users, consents, identities, amr, age, pending)) in kinds.iter().enumerate() {
        let email = format!("k{i}@example.test");
        let person = site.stack.account(project, &email).await;
        exec(&mut admin, &format!("UPDATE auth.consents SET {consents} WHERE user_id = '{person}'")).await;
        exec(&mut admin, &format!("UPDATE auth.users SET {users} WHERE id = '{person}'")).await;
        for (k, (provider, since)) in identities.iter().enumerate() {
            exec(
                &mut admin,
                &format!(
                    "INSERT INTO auth.identities (user_id, provider, subject, project_id, email, created_at) \
                     VALUES ('{person}', '{provider}', 's-{i}-{k}', '{project}', '{email}', now() - interval '{since} hours')"
                ),
            )
            .await;
        }
        let session = Uuid::now_v7();
        exec(
            &mut admin,
            &format!(
                "INSERT INTO auth_private.sessions (id, user_id, token_hash, amr, auth_time, expires_at, project_id) \
                 VALUES ('{session}', '{person}', decode(md5('{session}'), 'hex'), '{{{amr}}}', now() - interval '{age} hours', \
                         now() + interval '1 day', '{project}')"
            ),
        )
        .await;
        if *pending {
            exec(
                &mut admin,
                &format!(
                    "INSERT INTO auth_private.challenges (id, kind, project_id, user_id, email, expires_at) \
                     VALUES (gen_random_uuid(), 'email_change_new', '{project}', '{person}', 'new@example.test', now() + interval '1 hour')"
                ),
            )
            .await;
        }
        let sub: Uuid = sqlx::query_scalar("SELECT coalesce(subject, user_id) FROM auth.consents WHERE user_id = $1")
            .bind(person)
            .fetch_one(&mut admin)
            .await
            .unwrap();
        for preview in [false, true] {
            let want = text(&mut conn, &rc4, args(sub, session, project, preview)).await;
            for (name, sql) in &forms {
                let got = text(&mut conn, sql, args(sub, session, project, preview)).await;
                let same = want.as_deref().map(|t| serde_json::from_str::<Value>(t).unwrap())
                    == got.as_deref().map(|t| serde_json::from_str::<Value>(t).unwrap());
                if !same {
                    wrong += 1;
                    println!("DIFFERENT {what} (preview {preview}), {name}\n  want {want:?}\n  got  {got:?}");
                }
            }
        }
        println!("compared: {what}");
    }
    let _ = p;
    admin.close().await.ok();
    site.stack.teardown().await;
    assert_eq!(wrong, 0);
}
