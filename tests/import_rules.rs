//! What visitors may do after an import (migration.md "Rules for visitors"): a source shaped as Supabase, and
//! a target as the agent sets one up for the Data API, both in the test Postgres. The same people then ask for the same
//! things on both sides: nobody gets more here than there, and whoever gets less finds it in the report.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use common::data_api;
use common::router::PgTarget;
use oxarium_backend::db::pgwire::PgConn;
use oxarium_backend::db::scram::ClientSecret;
use oxarium_backend::imports::access::{self, Api};
use oxarium_backend::imports::catalog::View;
use oxarium_backend::imports::report::DatabaseReport;
use oxarium_backend::imports::restore::{self, Restorer};
use oxarium_backend::imports::source::{Patient, SESSION_SETTINGS, SILENCE_MAX, SourceConn, Stream};
use oxarium_backend::imports::{JobError, catalog};
use sqlx::{Connection, PgConnection, Row};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use uuid::Uuid;

const PASSWORD: &str = "import-rules";
const ADA: &str = "0a0a0a0a-0000-4000-8000-000000000001";
const BOB: &str = "0b0b0b0b-0000-4000-8000-000000000002";

/// The test Postgres, shared by the tests here. Whoever fills it has it alone.
static SERVER: RwLock<()> = RwLock::const_new(());

/// Two databases of the test Postgres, each with its owner: `{name}_src` and `{name}_dst`.
struct Sides {
    name: String,
    pg: PgTarget,
    /// Its turn at [`SERVER`].
    _turn: Box<dyn Any>,
}

impl Sides {
    /// `seed` runs at the source as its owner, whose objects are granted to all visitors by default, as Supabase does it.
    async fn start(seed: &str) -> Self {
        Self::with(Box::new(SERVER.read().await), seed).await
    }

    async fn with(turn: Box<dyn Any>, seed: &str) -> Self {
        let pg = PgTarget::from_env();
        let name = format!("oxrules_{}", &Uuid::now_v7().simple().to_string()[20..]);
        let sides = Self { name, pg, _turn: turn };
        let name = &sides.name;
        let mut admin = PgConnection::connect(&sides.pg.admin_url).await.unwrap();
        data_api::roles(&mut admin).await;
        for (side, more) in [("src", "BYPASSRLS"), ("dst", "")] {
            run(&mut admin, "SET password_encryption = 'scram-sha-256'").await;
            run(&mut admin, &format!("CREATE ROLE {name}_{side} LOGIN {more} PASSWORD '{PASSWORD}'")).await;
            run(&mut admin, &format!("CREATE DATABASE {name}_{side}")).await;
            run(&mut admin, &format!("GRANT CREATE ON DATABASE {name}_{side} TO {name}_{side}")).await;
        }
        // A group that `authenticated` belongs to, and one that nobody here belongs to.
        run(
            &mut admin,
            &format!(
                "CREATE ROLE {name}_editors; CREATE ROLE {name}_staff; \
                 GRANT {name}_editors TO authenticated WITH INHERIT TRUE"
            ),
        )
        .await;
        admin.close().await.ok();

        let mut src = sides.superuser("src").await;
        run(
            &mut src,
            &format!(
                "CREATE SCHEMA auth; CREATE SCHEMA storage; CREATE SCHEMA extensions; \
                 CREATE TABLE auth.users (id uuid PRIMARY KEY, email text); \
                 CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE \
                     AS $$ SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid $$; \
                 CREATE FUNCTION storage.shared(name text) RETURNS boolean LANGUAGE sql IMMUTABLE \
                     AS $$ SELECT name LIKE 'shared/%' $$; \
                 GRANT USAGE ON SCHEMA auth, storage, extensions TO PUBLIC; GRANT ALL ON auth.users TO {name}_src; \
                 ALTER SCHEMA public OWNER TO {name}_src; SET ROLE {name}_src; \
                 GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role; \
                 ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role; \
                 ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated, service_role; \
                 ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO anon, authenticated, service_role;"
            ),
        )
        .await;
        run(&mut src, &seed.replace("{name}", name)).await;
        src.close().await.ok();

        let mut dst = sides.superuser("dst").await;
        data_api::switch_on(&mut dst, &format!("{name}_dst"), &["public"]).await;
        dst.close().await.ok();
        sides
    }

    async fn superuser(&self, side: &str) -> PgConnection {
        PgConnection::connect(&self.pg.url_for(&format!("{}_{side}", self.name))).await.unwrap()
    }

    /// The wire client of the importer, as the owner of one side.
    async fn owner(&self, side: &str) -> SourceConn {
        let stream: Box<dyn Stream> = Box::new(TcpStream::connect(&self.pg.addr).await.unwrap());
        let mut conn = PgConn::new(Patient::new(stream, SILENCE_MAX));
        let name = format!("{}_{side}", self.name);
        let params = [("user", name.as_str()), ("database", name.as_str())];
        conn.startup(&params, Some(ClientSecret::Password(PASSWORD))).await.unwrap();
        conn.simple(SESSION_SETTINGS).await.unwrap();
        conn
    }

    /// The restore as the import's job runs it, and the time that the rules took.
    async fn import(&self) -> Result<(DatabaseReport, Duration), JobError> {
        self.import_into(&public()).await
    }

    async fn import_into(&self, api: &Api) -> Result<(DatabaseReport, Duration), JobError> {
        let (mut src, mut dst) = (self.owner("src").await, self.owner("dst").await);
        let cat = catalog::read(&mut src).await?;
        assert!(access::installed(&mut dst).await?);
        restore::fits(&mut dst, &cat).await?;
        let mut installed = restore::installed_extensions(&mut dst).await?;
        restore::begin(&mut dst).await?;
        restore::trusted_extensions(&mut dst, &cat, &mut installed).await?;
        let mut restorer = Restorer::new(&mut src, &mut dst, restore::describe(&cat, &installed, api));
        restorer.run(&cat).await?;
        restorer.unmet(&cat).await?;
        let began = Instant::now();
        restorer.rules(&cat, api).await?;
        let took = began.elapsed();
        restorer.realtime(&cat, api).await?;
        let report = restorer.report;
        let (held, counted) = (locks_held(&mut dst).await, restore::locks(&cat));
        println!("a restore of {} tables holds {held} locks, {counted} were counted before", cat.tables.len());
        assert!(held <= counted, "{held} locks, {counted} were counted before");
        if report.failed.is_empty() {
            assert!(counted - held <= 110, "{held} locks, {counted} were counted before");
        }
        restore::commit(&mut dst).await?;
        Ok((report, took))
    }

    async fn drop(self) {
        let mut admin = PgConnection::connect(&self.pg.admin_url).await.unwrap();
        let name = &self.name;
        for side in ["src", "dst"] {
            run(&mut admin, &format!("DROP DATABASE {name}_{side} WITH (FORCE)")).await;
            run(&mut admin, &format!("DROP ROLE {name}_{side}")).await;
        }
        run(&mut admin, &format!("DROP ROLE {name}_editors, {name}_staff")).await;
        admin.close().await.ok();
    }
}

/// A project's Data API that is on for `public`, with the time limits of one that has set none.
fn public() -> Api {
    Api { enabled: true, schemas: vec!["public".to_owned()], ..Api::default() }
}

/// What a connection has in the server's lock table.
async fn locks_held(conn: &mut SourceConn) -> usize {
    let sql = "SELECT count(DISTINCT (locktype, database, relation, virtualxid, transactionid::text, classid, objid, \
                                      objsubid))::text \
               FROM pg_locks WHERE pid = pg_backend_pid() AND NOT fastpath";
    let found = conn.run(&[sql], 0, 1, 1024).await.unwrap();
    found.rows[0][0].as_deref().unwrap().parse().unwrap()
}

async fn run(db: &mut PgConnection, sql: &str) {
    if let Err(err) = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(db).await {
        panic!("{err}\n{}", sql.chars().take(400).collect::<String>());
    }
}

/// The rows of a statement (its first column), or the SQLSTATE of its error.
type Outcome = Result<Vec<String>, String>;

/// What `who` gets for a statement; nothing of it stays.
async fn ask(db: &mut PgConnection, who: (&str, Option<&str>), sql: &str) -> Outcome {
    let (role, user) = who;
    let claims = user.map_or_else(|| "{}".to_owned(), |id| format!("{{\"sub\": \"{id}\"}}"));
    let mut tx = db.begin().await.unwrap();
    run(&mut tx, &format!("SET LOCAL ROLE {role}; SET LOCAL \"request.jwt.claims\" = '{claims}'")).await;
    let found = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned())).fetch_all(&mut *tx).await;
    let outcome = match found {
        Ok(rows) => {
            let mut rows: Vec<String> =
                rows.iter().map(|r| r.get::<Option<String>, _>(0).unwrap_or_default()).collect();
            rows.sort();
            Ok(rows)
        }
        Err(err) => Err(err.as_database_error().and_then(|e| e.code()).expect("a server's error").into_owned()),
    };
    tx.rollback().await.unwrap();
    outcome
}

/// The project: one table for each thing that a rule can depend on.
const PROJECT: &str = r#"
-- Everybody reads the names, nobody the addresses; each changes what is their own.
CREATE TABLE public.profiles (id uuid PRIMARY KEY, name text NOT NULL, email text);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "names for all" ON public.profiles FOR SELECT USING (true);
CREATE POLICY own ON public.profiles FOR UPDATE TO authenticated USING (auth.uid() = id) WITH CHECK (auth.uid() = id);
REVOKE SELECT ON public.profiles FROM anon, authenticated;
GRANT SELECT (id, name) ON public.profiles TO anon, authenticated;

-- Policies that ask a function, for a table that asks more of them.
CREATE TABLE public.teams (id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, name text NOT NULL);
CREATE TABLE public.members (team bigint REFERENCES public.teams, who uuid, banned boolean NOT NULL DEFAULT false,
    PRIMARY KEY (team, who));
CREATE FUNCTION public.is_member(t bigint) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
    AS $$ SELECT EXISTS (SELECT 1 FROM public.members m WHERE m.team = t AND m.who = auth.uid()) $$;
CREATE FUNCTION public.is_banned() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
    AS $$ SELECT EXISTS (SELECT 1 FROM public.members m WHERE m.who = auth.uid() AND m.banned) $$;
CREATE FUNCTION public.slug(body text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT lower(replace(body, ' ', '-')) $$;
CREATE FUNCTION public.clean(body text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN RETURN body <> ''; END $$;
CREATE FUNCTION public.touch() RETURNS trigger LANGUAGE plpgsql
    AS $$ BEGIN NEW.body := trim(NEW.body); RETURN NEW; END $$;
ALTER TABLE public.teams ENABLE ROW LEVEL SECURITY;
CREATE POLICY mine ON public.teams TO authenticated USING (public.is_member(id));
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_row ON public.members FOR SELECT TO authenticated USING (who = auth.uid());
CREATE SEQUENCE public.numbers START 100;
CREATE TABLE public.posts (id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    number bigint NOT NULL DEFAULT nextval('public.numbers'), team bigint NOT NULL REFERENCES public.teams,
    author uuid DEFAULT auth.uid(), body text NOT NULL CHECK (public.clean(body)), published boolean NOT NULL DEFAULT false,
    slug text GENERATED ALWAYS AS (public.slug(body)) STORED);
CREATE TRIGGER touched BEFORE INSERT OR UPDATE ON public.posts FOR EACH ROW EXECUTE FUNCTION public.touch();
ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;
CREATE POLICY published ON public.posts FOR SELECT USING (published);
CREATE POLICY team ON public.posts TO authenticated USING (public.is_member(team))
    WITH CHECK (author = auth.uid() AND public.is_member(team));
CREATE POLICY not_banned ON public.posts AS RESTRICTIVE FOR INSERT TO authenticated WITH CHECK (NOT public.is_banned());

-- Asks a function that runs as its owner with the names of its caller.
CREATE FUNCTION public.may_vote() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
    AS $$ SELECT auth.uid() IS NOT NULL $$;
CREATE TABLE public.votes (post bigint, who uuid DEFAULT auth.uid());
ALTER TABLE public.votes ENABLE ROW LEVEL SECURITY;
CREATE POLICY votes ON public.votes TO authenticated USING (public.may_vote());

-- The policy that narrows it cannot come; the one that opens it can.
CREATE TABLE public.files (name text PRIMARY KEY);
ALTER TABLE public.files ENABLE ROW LEVEL SECURITY;
CREATE POLICY everything ON public.files FOR SELECT USING (true);
CREATE POLICY only_shared ON public.files AS RESTRICTIVE FOR SELECT USING (storage.shared(name));

-- No rules, so everybody's; and one that only the app's own server may use.
CREATE TABLE public.audit (id bigint GENERATED ALWAYS AS IDENTITY, line text);
CREATE TABLE public.secrets (id int PRIMARY KEY, value text);
REVOKE ALL ON public.secrets FROM anon, authenticated;

-- For a group that signed-in visitors belong to, and for one that nobody here belongs to.
CREATE TABLE public.drafts (id int PRIMARY KEY, title text);
ALTER TABLE public.drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.drafts FORCE ROW LEVEL SECURITY;
CREATE POLICY editors ON public.drafts TO {name}_editors USING (true);
CREATE TABLE public.salaries (id int PRIMARY KEY, amount int);
ALTER TABLE public.salaries ENABLE ROW LEVEL SECURITY;
CREATE POLICY staff ON public.salaries TO {name}_staff USING (true);

-- The whole table, and columns of it by themselves.
CREATE TABLE public.prices (id int PRIMARY KEY, amount int, cost int);
ALTER TABLE public.prices ENABLE ROW LEVEL SECURITY;
CREATE POLICY everybody ON public.prices FOR SELECT USING (true);
GRANT SELECT (id, amount) ON public.prices TO authenticated;

-- Views: with the rights of their owner, with those of the caller, and one that is stored.
CREATE VIEW public.board AS SELECT author, count(*) AS posts FROM public.posts GROUP BY author;
CREATE VIEW public.news WITH (security_invoker = 1) AS SELECT id, body FROM public.posts WHERE published;
CREATE MATERIALIZED VIEW public.totals AS SELECT count(*) AS posts FROM public.posts;

-- What a policy reads elsewhere: with rules of its own, and without any.
CREATE SCHEMA private;
GRANT USAGE ON SCHEMA private TO authenticated;
CREATE TABLE private.roles (who uuid PRIMARY KEY, role text NOT NULL);
ALTER TABLE private.roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_role ON private.roles FOR SELECT TO authenticated USING (who = auth.uid());
CREATE TABLE private.flags (name text PRIMARY KEY, on_for uuid);
GRANT SELECT ON private.roles, private.flags TO authenticated;
CREATE FUNCTION private.internal() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
REVOKE EXECUTE ON FUNCTION private.internal() FROM PUBLIC;
CREATE TABLE public.reports (id int PRIMARY KEY, body text);
ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
CREATE POLICY admins ON public.reports FOR SELECT TO authenticated
    USING (EXISTS (SELECT 1 FROM private.roles r WHERE r.who = auth.uid() AND r.role = 'admin'));
CREATE TABLE public.previews (id int PRIMARY KEY, body text);
ALTER TABLE public.previews ENABLE ROW LEVEL SECURITY;
CREATE POLICY flagged ON public.previews FOR SELECT TO authenticated
    USING (EXISTS (SELECT 1 FROM private.flags f WHERE f.on_for = auth.uid()));

-- Called by name only, by everybody and by the app's own server.
CREATE FUNCTION public.search(word text) RETURNS SETOF text LANGUAGE sql STABLE
    AS $$ SELECT body FROM public.posts WHERE body ILIKE '%' || word || '%' $$;
CREATE FUNCTION public.purge() RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$ SELECT 'purged' $$;
REVOKE EXECUTE ON FUNCTION public.purge() FROM PUBLIC, anon, authenticated;

INSERT INTO public.profiles VALUES ('{ada}', 'Ada', 'ada@example.com'), ('{bob}', 'Bob', 'bob@example.com');
INSERT INTO public.teams (name) VALUES ('One'), ('Two');
INSERT INTO public.members VALUES (1, '{ada}', false), (1, '{bob}', true), (2, '{bob}', true);
INSERT INTO public.posts (team, author, body, published) VALUES (1, '{ada}', 'First Post', true), (1, '{ada}', 'A draft', false),
    (2, '{bob}', 'Second Post', false);
INSERT INTO public.votes VALUES (1, '{ada}');
INSERT INTO public.files VALUES ('shared/a.txt'), ('secret.txt');
INSERT INTO public.audit (line) VALUES ('one'), ('two'); INSERT INTO public.secrets VALUES (1, 'a key');
INSERT INTO public.drafts VALUES (1, 'A title'); INSERT INTO public.salaries VALUES (1, 100);
INSERT INTO public.prices VALUES (1, 10, 5);
INSERT INTO private.roles VALUES ('{ada}', 'admin'); INSERT INTO private.flags VALUES ('new', '{bob}');
INSERT INTO public.reports VALUES (1, 'for admins'); INSERT INTO public.previews VALUES (1, 'for the flagged');
REFRESH MATERIALIZED VIEW public.totals;
"#;

/// By the object that they are about: what everybody asks for on both sides.
const STATEMENTS: &[(&str, &[&str])] = &[
    (
        "public.profiles",
        &[
            "SELECT name FROM public.profiles",
            "SELECT id::text FROM public.profiles",
            "SELECT email FROM public.profiles",
            "SELECT p::text FROM public.profiles p",
            "UPDATE public.profiles SET name = 'New' RETURNING 'row'",
            "UPDATE public.profiles SET email = 'new' WHERE id = '{bob}' RETURNING 'row'",
            "INSERT INTO public.profiles VALUES (gen_random_uuid(), 'New') RETURNING 'row'",
            "DELETE FROM public.profiles RETURNING 'row'",
        ],
    ),
    (
        "public.teams",
        &[
            "SELECT name FROM public.teams",
            "UPDATE public.teams SET name = 'New' RETURNING 'row'",
            "INSERT INTO public.teams (name) VALUES ('Three') RETURNING 'row'",
        ],
    ),
    ("public.members", &["SELECT m::text FROM public.members m", "DELETE FROM public.members RETURNING 'row'"]),
    (
        "public.posts",
        &[
            "SELECT p::text FROM public.posts p",
            "INSERT INTO public.posts (team, body) VALUES (1, ' New Post ') RETURNING 'row'",
            "INSERT INTO public.posts (team, body) VALUES (2, 'Other team') RETURNING 'row'",
            "INSERT INTO public.posts (team, author, body) VALUES (1, '{bob}', 'As Bob') RETURNING 'row'",
            "INSERT INTO public.posts (team, body) VALUES (1, '') RETURNING 'row'",
            "UPDATE public.posts SET body = 'Changed' RETURNING slug",
            "DELETE FROM public.posts RETURNING 'row'",
        ],
    ),
    ("public.numbers", &["SELECT nextval('public.numbers')::text"]),
    (
        "public.votes",
        &["SELECT post::text FROM public.votes", "INSERT INTO public.votes (post) VALUES (2) RETURNING 'row'"],
    ),
    ("public.files", &["SELECT name FROM public.files", "DELETE FROM public.files RETURNING 'row'"]),
    (
        "public.audit",
        &["SELECT line FROM public.audit", "INSERT INTO public.audit (line) VALUES ('x') RETURNING 'row'"],
    ),
    ("public.secrets", &["SELECT value FROM public.secrets", "DELETE FROM public.secrets RETURNING 'row'"]),
    ("public.drafts", &["SELECT title FROM public.drafts", "UPDATE public.drafts SET title = 'New' RETURNING 'row'"]),
    ("public.salaries", &["SELECT amount::text FROM public.salaries"]),
    (
        "public.prices",
        &[
            "SELECT amount::text FROM public.prices",
            "SELECT cost::text FROM public.prices",
            "SELECT p::text FROM public.prices p",
        ],
    ),
    ("public.board", &["SELECT b::text FROM public.board b"]),
    ("public.news", &["SELECT n::text FROM public.news n"]),
    ("public.totals", &["SELECT posts::text FROM public.totals"]),
    ("public.reports", &["SELECT body FROM public.reports"]),
    ("public.previews", &["SELECT body FROM public.previews"]),
    ("private.roles", &["SELECT role FROM private.roles", "DELETE FROM private.roles RETURNING 'row'"]),
    ("private.flags", &["SELECT name FROM private.flags"]),
    ("private.internal()", &["SELECT private.internal()::text"]),
    ("public.search(text)", &["SELECT public.search('post')"]),
    ("public.may_vote()", &["SELECT public.may_vote()::text"]),
    ("public.is_member(bigint)", &["SELECT public.is_member(1)::text"]),
    ("public.is_banned()", &["SELECT public.is_banned()::text"]),
    ("public.slug(text)", &["SELECT public.slug('A B')"]),
    ("public.purge()", &["SELECT public.purge()"]),
];

const PEOPLE: [(&str, Option<&str>); 4] =
    [("anon", None), ("authenticated", Some(ADA)), ("authenticated", Some(BOB)), ("service_role", None)];

fn seed() -> String {
    PROJECT.replace("{ada}", ADA).replace("{bob}", BOB)
}

#[tokio::test]
async fn nobody_gets_more_and_whoever_gets_less_is_told() {
    let sides = Sides::start(&seed()).await;
    let (report, _) = sides.import().await.unwrap();
    let rls = &report.rls;
    assert!(rls.carried);

    // Everything that everybody may do, on both sides. What differs is less, and stands in the report.
    let listed: BTreeSet<String> = rls
        .closed
        .iter()
        .map(|c| format!("{}.{}", c.schema, c.name))
        .chain(rls.waiting.iter().map(|w| format!("{}.{}", w.schema, w.name)))
        .collect();
    // A function in part: for `anon` it is on only where something that is open to `anon` calls it.
    let switched: BTreeSet<String> = rls
        .functions
        .iter()
        .filter(|f| f.open_with.is_some() || f.state == "off")
        .map(|f| format!("{}.{}({})", f.schema, f.name, f.signature))
        .collect();
    let (mut there, mut here) = (sides.superuser("src").await, sides.superuser("dst").await);
    let mut less: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut same = 0;
    for who in PEOPLE {
        for (object, statements) in STATEMENTS {
            for sql in *statements {
                let sql = sql.replace("{bob}", BOB);
                let (was, is) = (ask(&mut there, who, &sql).await, ask(&mut here, who, &sql).await);
                if was == is {
                    same += 1;
                    continue;
                }
                assert!(was.is_ok() && is.is_err(), "{who:?} {sql}: {was:?} at the source, {is:?} here");
                less.entry(*object).or_default().insert(who.0);
            }
        }
    }
    println!("{same} of the statements answer the same; less: {less:?}");
    for (object, who) in &less {
        // Only the policies of `public.previews` read it, and it is named there.
        let named = listed.contains(*object) || switched.contains(*object) || *object == "private.flags";
        assert!(named, "{who:?} may do less with {object}, and the report does not say it");
        let told = rls.server.iter().any(|s| s.name == *object);
        assert_eq!(told, who.contains("service_role"), "the app's own server and {object}: {:?}", rls.server);
    }
    // Everybody had it at the source, where no request of the API could use it.
    for who in PEOPLE {
        assert_eq!(ask(&mut here, who, "TRUNCATE public.posts").await, Err("42501".to_owned()));
    }
    let expected = [
        "private.flags",
        "public.audit",
        "public.board",
        "public.files",
        "public.is_banned()",
        "public.is_member(bigint)",
        "public.may_vote()",
        "public.previews",
        "public.prices",
        "public.search(text)",
        "public.totals",
        "public.votes",
    ];
    assert_eq!(less.keys().copied().collect::<Vec<_>>(), expected, "{less:?}");

    // The report, in full.
    let closed: Vec<String> = rls
        .closed
        .iter()
        .map(|c| format!("{} {} {}: {} | {}", c.reason, c.kind, c.name, c.anon.join(","), c.authenticated.join(",")))
        .collect();
    let all = "select,insert,update,delete";
    assert_eq!(
        closed,
        [
            format!("rls_off table audit: {all} | {all}"),
            format!("policy_failed table files: {all} | {all}"),
            format!("not_security_invoker view board: {all} | {all}"),
            format!("kind_not_supported materialized_view totals: {all} | {all}"),
            format!("narrower_wins table prices: {all} | {all}"),
        ]
    );
    let waiting: Vec<String> = rls.waiting.iter().map(|w| format!("{}: {}", w.name, w.needs.join(", "))).collect();
    assert_eq!(waiting, ["previews: private.flags", "votes: public.may_vote()"]);
    let functions: Vec<String> = rls
        .functions
        .iter()
        .map(|f| {
            let reason = f.reason.as_deref().unwrap_or("-");
            format!("{} {} {reason} {}", f.state, f.name, f.used_by.join(","))
        })
        .collect();
    assert_eq!(
        functions,
        [
            "off may_vote search_path_not_fixed public.votes",
            "off search not_switched_on ",
            "on clean - public.posts",
            "on is_banned - public.posts",
            "on is_member - public.posts,public.teams",
            "on slug - public.posts",
        ]
    );
    let server: Vec<String> =
        rls.server.iter().map(|s| format!("{} {} {}: {}", s.reason, s.kind, s.name, s.privileges.join(","))).collect();
    assert_eq!(
        server,
        [
            format!("kind_not_supported materialized_view public.totals: {all}"),
            "search_path_not_fixed function public.may_vote(): execute".to_owned(),
        ]
    );
    assert_eq!((rls.lost.tables, rls.lost.functions, rls.lost.server), (7, 2, 2));
    let counts = rls.policy_counts;
    assert_eq!((counts.total, counts.created, counts.failed, counts.not_needed), (16, 14, 1, 1), "{:?}", rls.policies);
    assert_eq!(rls.forced, ["public.drafts"]);
    assert_eq!(rls.schemas_closed, ["private"]);
    let failed: Vec<&str> = report.failed.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(failed, ["public.files.only_shared"], "{:?}", report.failed);
    let (status, detail) = rls.check();
    let said = "7 tables and 2 functions that visitors reached at the source are closed here; closed to the app's own \
                server: 2; 14 of 15 policies";
    assert_eq!((status, detail.as_str()), ("warning", said));

    // The SQL of the report opens what it names, and no more than there was.
    let mut owner = sides.owner("dst").await;
    let sql = rls.closed.iter().filter_map(|c| c.open_with.clone());
    for sql in sql.chain(rls.functions.iter().filter_map(|f| f.open_with.clone())) {
        owner.simple(&sql).await.unwrap_or_else(|err| panic!("{sql}: {err}"));
    }
    for (object, sql) in [
        ("public.board", "SELECT b::text FROM public.board b"),
        ("public.prices", "SELECT p::text FROM public.prices p"),
        ("public.search(text)", "SELECT public.search('post')"),
        ("public.is_member(bigint)", "SELECT public.is_member(1)::text"),
    ] {
        for who in PEOPLE {
            let (was, is) = (ask(&mut there, who, sql).await, ask(&mut here, who, sql).await);
            assert!(is.is_ok(), "{who:?} {object}: {is:?}");
            // With the rights of the caller, `board` counts only what that person sees.
            assert!(object == "public.board" || was == is, "{who:?} {object}: {was:?}, {is:?}");
        }
    }
    // `audit` has row level security now and visitors have what they had, but no policy shows them a row. What only the
    // app's own server could use stays with it, whatever the project does next with the platform's defaults on.
    let on_secrets =
        "ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY; CREATE POLICY all_of_it ON public.secrets USING (true)";
    owner.simple(on_secrets).await.unwrap();
    for (who, audit, secrets) in [
        (("anon", None), Ok(vec![]), Err("42501".to_owned())),
        (("authenticated", Some(ADA)), Ok(vec![]), Err("42501".to_owned())),
        (("service_role", None), Ok(vec!["one".to_owned(), "two".to_owned()]), Ok(vec!["a key".to_owned()])),
    ] {
        assert_eq!(ask(&mut here, who, "SELECT line FROM public.audit").await, audit, "{who:?}");
        assert_eq!(ask(&mut here, who, "SELECT value FROM public.secrets").await, secrets, "{who:?}");
    }
    for db in [there, here] {
        db.close().await.ok();
    }
    owner.close().await;
    sides.drop().await;
}

/// The tables whose changes the source's Realtime tells are told here too, once the project has it on.
#[tokio::test]
async fn the_tables_of_realtime_come_along() {
    let seed = "CREATE TABLE public.messages (id int PRIMARY KEY); CREATE TABLE public.\"Rooms\" (id int PRIMARY KEY); \
                CREATE TABLE public.quiet (id int PRIMARY KEY); \
                CREATE TABLE public.parts (id int PRIMARY KEY) PARTITION BY RANGE (id); \
                CREATE PUBLICATION supabase_realtime FOR TABLE public.messages, public.\"Rooms\", public.parts; \
                CREATE PUBLICATION supabase_realtime_messages_publication; CREATE PUBLICATION other FOR TABLE public.quiet";
    let tables = ["public.Rooms", "public.messages"];
    for (realtime, publication) in [(false, true), (true, true), (true, false)] {
        let sides = Sides::start(seed).await;
        let mut here = sides.superuser("dst").await;
        if publication {
            let owner = format!("{}_dst", sides.name);
            run(
                &mut here,
                &format!("CREATE PUBLICATION supabase_realtime; ALTER PUBLICATION supabase_realtime OWNER TO {owner}"),
            )
            .await;
        }
        let (report, _) = sides.import_into(&Api { realtime, ..public() }).await.unwrap();
        assert_eq!(report.failed.len(), 0, "{:?}", report.failed);
        let told = "SELECT n.nspname || '.' || c.relname FROM pg_publication_rel r JOIN pg_class c ON c.oid = r.prrelid \
                    JOIN pg_namespace n ON n.oid = c.relnamespace ORDER BY c.relname COLLATE \"C\"";
        let told: Vec<String> = sqlx::query_scalar(told).fetch_all(&mut here).await.unwrap();
        let unmet: Vec<_> = report.unmet.iter().map(|u| (u.kind.as_str(), u.names.clone())).collect();
        let skipped = report.skipped.iter().filter(|s| s.kind == "publication").map(|s| s.name.as_str());
        let skipped: Vec<&str> = skipped.collect();
        let come = if publication { &tables[..] } else { &[] };
        assert_eq!((told, report.objects.get("realtime_tables").copied()), (texts(come), publication.then_some(2)));
        assert_eq!(unmet, if realtime { vec![] } else { vec![("realtime_off", texts(&tables))] });
        assert_eq!(skipped, if publication { vec!["other"] } else { vec!["other", "supabase_realtime"] });
        here.close().await.ok();
        sides.drop().await;
    }
}

/// The channels of a project as Supabase's guide writes their policies: who is a member hears and is seen, who may
/// write sends, and a trigger tells of each letter.
const CHANNELS: &str = r#"
CREATE SCHEMA realtime; GRANT USAGE ON SCHEMA realtime TO PUBLIC;
CREATE FUNCTION realtime.topic() RETURNS text LANGUAGE sql STABLE
    AS $$ SELECT nullif(current_setting('realtime.topic', true), '') $$;
CREATE FUNCTION realtime.broadcast_changes(topic_name text, event_name text, operation text, table_name text,
    table_schema text, new record, old record, level text DEFAULT 'ROW') RETURNS void LANGUAGE plpgsql AS 'BEGIN END';
CREATE TABLE realtime.messages (topic text NOT NULL, extension text NOT NULL, payload jsonb, event text,
    private boolean DEFAULT false, inserted_at timestamp NOT NULL DEFAULT now()) PARTITION BY RANGE (inserted_at);
ALTER TABLE realtime.messages ENABLE ROW LEVEL SECURITY;
CREATE TABLE public.members (room text, who uuid, writes boolean NOT NULL, PRIMARY KEY (room, who));
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON public.members FOR SELECT TO authenticated USING (who = auth.uid());
CREATE FUNCTION public.writes(room text) RETURNS boolean LANGUAGE sql STABLE SET search_path = ''
    AS $$ SELECT EXISTS (SELECT 1 FROM public.members m WHERE m.room = writes.room AND m.who = auth.uid() AND m.writes) $$;
CREATE FUNCTION public.unasked() RETURNS int LANGUAGE sql STABLE AS 'SELECT 1';
CREATE POLICY "members read" ON realtime.messages FOR SELECT TO authenticated
    USING (extension IN ('broadcast', 'presence') AND EXISTS (SELECT 1 FROM public.members m
           WHERE m.room = (SELECT realtime.topic()) AND m.who = (SELECT auth.uid())));
CREATE POLICY "writers write" ON realtime.messages FOR INSERT TO authenticated
    WITH CHECK (extension = 'broadcast' AND public.writes((SELECT realtime.topic())));
CREATE TABLE public.letters (id int PRIMARY KEY);
CREATE FUNCTION public.told() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    PERFORM realtime.broadcast_changes('hall', TG_OP, TG_OP, TG_TABLE_NAME, TG_TABLE_SCHEMA, NEW, OLD);
    RETURN NULL;
END $$;
CREATE TRIGGER told AFTER INSERT ON public.letters FOR EACH ROW EXECUTE FUNCTION public.told();
"#;

#[tokio::test]
async fn the_policies_of_private_channels_come_along() {
    let members = format!(
        "{CHANNELS} INSERT INTO public.members VALUES ('hall', '{ADA}', true), ('hall', '{BOB}', false), ('desk', '{ADA}', false);"
    );
    let sides = Sides::start(&members).await;
    let mut here = sides.superuser("dst").await;
    let owner = format!("{}_dst", sides.name);
    assert!(!access::has_channels(&mut sides.owner("dst").await).await.unwrap(), "an import waits for them");
    data_api::messages(&mut here, &owner).await;
    assert!(access::has_channels(&mut sides.owner("dst").await).await.unwrap());
    // One of an earlier import.
    let earlier = "CREATE POLICY \"members read\" ON realtime.messages FOR SELECT USING (true)";
    run(&mut here, &format!("SET ROLE {owner}; {earlier}; RESET ROLE")).await;

    let (report, _) = sides.import().await.unwrap();
    assert_eq!(report.failed.len(), 0, "{:?}", report.failed);
    assert_eq!(report.rls.policies.iter().filter(|p| p.status.as_deref() == Some("created")).count(), 3);
    let unmet: Vec<_> = report.unmet.iter().map(|u| (u.kind.as_str(), u.name.as_str())).collect();
    assert_eq!(unmet, [("realtime_off", "realtime.messages")], "what the trigger calls is here");
    let asked = |topic: &str| {
        let kinds = "ARRAY['broadcast', 'presence']";
        format!("SELECT realtime.authorize('{topic}', {kinds}, {kinds})::text")
    };
    for (who, topic, may) in [
        (ADA, "hall", r#"{"read":["broadcast","presence"],"write":["broadcast"]}"#),
        (BOB, "hall", r#"{"read":["broadcast","presence"],"write":[]}"#),
        (ADA, "desk", r#"{"read":["broadcast","presence"],"write":[]}"#),
        (BOB, "desk", r#"{"read":[],"write":[]}"#),
    ] {
        let said = ask(&mut here, ("authenticated", Some(who)), &asked(topic)).await.unwrap();
        let plain = said[0].replace(' ', "");
        assert_eq!(plain, may, "{who} in {topic}");
    }
    let nobody = ask(&mut here, ("anon", None), &asked("hall")).await.unwrap();
    assert_eq!(nobody[0].replace(' ', ""), r#"{"read":[],"write":[]}"#);
    // The function that a policy asks is open to those whom the policy names, and no other.
    let on: Vec<_> = report.rls.functions.iter().filter(|f| f.state == "on").collect();
    let on: Vec<_> = on.iter().map(|f| (f.name.as_str(), f.used_by.clone())).collect();
    assert_eq!(on, [("writes", texts(&["realtime.messages"]))]);
    here.close().await.ok();
    sides.drop().await;
}

#[tokio::test]
async fn a_policy_that_is_missing_opens_no_channel() {
    // One that cannot come lets nobody in, or keeps somebody out.
    let missing = |kind: &str| {
        format!(
            "{CHANNELS} CREATE POLICY lost ON realtime.messages AS {kind} FOR SELECT TO authenticated \
             USING (storage.shared((SELECT realtime.topic())));"
        )
    };
    let may = "SELECT has_table_privilege('authenticated', 'realtime.messages', 'SELECT')::text";
    for (kind, open) in [("PERMISSIVE", "true"), ("RESTRICTIVE", "false")] {
        let sides = Sides::start(&missing(kind)).await;
        let mut here = sides.superuser("dst").await;
        data_api::messages(&mut here, &format!("{}_dst", sides.name)).await;
        let (report, _) = sides.import().await.unwrap();
        let failed: Vec<_> = report.failed.iter().map(|f| (f.kind.as_str(), f.name.as_str())).collect();
        assert_eq!(failed, [("policy", "realtime.messages.lost")]);
        let says = report.failed[0].error.contains("then GRANT SELECT, INSERT, UPDATE ON realtime.messages");
        assert_eq!(says, open == "false", "{}", report.failed[0].error);
        let who: String = sqlx::query_scalar(may).fetch_one(&mut here).await.unwrap();
        assert_eq!(who, open, "{kind}");
        here.close().await.ok();
        sides.drop().await;
    }
    // An agent that does not know private channels yet.
    let sides = Sides::start(CHANNELS).await;
    let (report, _) = sides.import().await.unwrap();
    let failed: Vec<_> = report.failed.iter().map(|f| (f.name.as_str(), f.error.as_str())).collect();
    let why = "its table is not here";
    assert_eq!(failed, [("realtime.messages.members read", why), ("realtime.messages.writers write", why)]);
    assert!(report.unmet.iter().all(|u| u.kind == "function"), "{:?}", report.unmet);
    sides.drop().await;
}

fn texts(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// The platform gives nothing by itself, but the project may have told Postgres to: that ends the restore too.
#[tokio::test]
async fn one_right_too_many_ends_the_restore() {
    let seed = "CREATE SCHEMA private; CREATE FUNCTION private.key() RETURNS text LANGUAGE sql AS $$ SELECT 'k' $$; \
                REVOKE EXECUTE ON FUNCTION private.key() FROM PUBLIC; CREATE TABLE public.notes (id int);";
    let sides = Sides::start(seed).await;
    let mut dst = sides.superuser("dst").await;
    let owner = format!("{}_dst", sides.name);
    run(&mut dst, &format!("ALTER DEFAULT PRIVILEGES FOR ROLE {owner} GRANT EXECUTE ON FUNCTIONS TO anon")).await;
    let err = sides.import().await.unwrap_err();
    assert_eq!(err.code, "restore_failed");
    assert!(err.message.contains("anon may call private.key()"), "{}", err.message);
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_class WHERE relname = 'notes'").fetch_one(&mut dst).await.unwrap();
    assert_eq!(left, 0, "nothing of the restore was kept");

    run(&mut dst, &format!("ALTER DEFAULT PRIVILEGES FOR ROLE {owner} REVOKE EXECUTE ON FUNCTIONS FROM anon")).await;
    sides.import().await.unwrap();
    dst.close().await.ok();
    sides.drop().await;
}

/// Everything that a restore makes stays locked until its commit, and a server has room for so many locks only. What is too
/// large is refused before its first table.
#[tokio::test]
async fn what_the_target_cannot_hold_is_refused_before_the_restore() {
    let seed = "CREATE TYPE public.mood AS ENUM ('good'); \
                CREATE TABLE public.notes (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, body text UNIQUE); \
                CREATE TABLE public.points (x int, y int, note bigint REFERENCES public.notes, felt public.mood); \
                CREATE INDEX ON public.points (x); \
                CREATE SEQUENCE public.numbers; CREATE VIEW public.titles AS SELECT id FROM public.notes; \
                CREATE MATERIALIZED VIEW public.bodies AS SELECT body FROM public.notes; \
                CREATE INDEX ON public.bodies (body); \
                CREATE FUNCTION public.two() RETURNS int LANGUAGE sql AS $$ SELECT 2 $$;";
    let sides = Sides::with(Box::new(SERVER.write().await), seed).await;
    let (mut src, mut dst) = (sides.owner("src").await, sides.owner("dst").await);
    let mut cat = catalog::read(&mut src).await.unwrap();
    // `notes` with its long values, two keys and a sequence; `points` with an index and a reference; the other sequence;
    // the two views, one with long values and an index; the type; the function; the schema.
    assert_eq!(restore::locks(&cat) - 100, (4 + 4 + 1) + (2 + 1 + 1) + 1 + 2 + (4 + 1) + 1 + 1 + 1);
    restore::fits(&mut dst, &cat).await.unwrap();

    let own = cat.views.len();
    cat.views.extend((0..200_000).map(|n| View {
        schema: "public".to_owned(),
        name: format!("view_{n}"),
        materialized: false,
        toast: false,
        def: "SELECT 1".to_owned(),
        options: None,
    }));
    let err = restore::fits(&mut dst, &cat).await.unwrap_err();
    assert_eq!(err.code, "target_too_small");
    assert!(err.message.contains("with 2 tables") && err.message.ends_with("then import again."), "{}", err.message);
    // It has kept nothing, and the connection goes on.
    assert_eq!(locks_held(&mut dst).await, 0);
    cat.views.truncate(own);
    restore::fits(&mut dst, &cat).await.unwrap();
    drop((src, dst));
    sides.import().await.unwrap();
    sides.drop().await;
}

/// A role's settings do not come over, so the report says where a request may take longer at the source: PostgREST gives it
/// the limit of its role, else that of the login's connection. A function brings its own, which counts up to a minute.
#[tokio::test]
async fn a_request_that_may_take_longer_at_the_source_is_told() {
    let seed = "CREATE FUNCTION public.slow() RETURNS int LANGUAGE sql SET statement_timeout = '2min' AS $$ SELECT 1 $$; \
                CREATE FUNCTION public.quick() RETURNS int LANGUAGE sql SET statement_timeout = '30s' AS $$ SELECT 1 $$;";
    // The roles belong to the whole server.
    let sides = Sides::with(Box::new(SERVER.write().await), seed).await;
    let mut admin = sides.superuser("src").await;
    let told = async || {
        let mut src = sides.owner("src").await;
        let cat = catalog::read(&mut src).await.unwrap();
        let report = restore::describe(&cat, &[], &public());
        let off = restore::describe(&cat, &[], &Api { enabled: false, ..public() });
        assert!(off.time_limits.is_empty(), "nobody asks anything over a Data API that is off");
        let limits = report.time_limits.into_iter().map(|l| (l.name, l.source_ms, l.here_ms));
        limits.collect::<Vec<_>>()
    };
    let slow = || ("public.slow()".to_owned(), Some(120_000), 60_000);
    let role = |name: &str, source, here| (name.to_owned(), source, here);

    // The server's own limit is none.
    let none = [role("anon", None, 3000), role("authenticated", None, 8000), role("service_role", None, 8000), slow()];
    assert_eq!(told().await, none);

    let database = format!("{}_src", sides.name);
    run(&mut admin, &format!("ALTER DATABASE {database} SET statement_timeout = '4s'")).await;
    run(&mut admin, "ALTER ROLE authenticated SET statement_timeout = '7500ms'").await;
    let first = told().await;
    run(&mut admin, "ALTER ROLE anon SET statement_timeout = 2500").await;
    run(&mut admin, &format!("ALTER ROLE authenticator IN DATABASE {database} SET statement_timeout = '20s'")).await;
    let then = told().await;
    for role in ["anon", "authenticated", &format!("authenticator IN DATABASE {database}")] {
        run(&mut admin, &format!("ALTER ROLE {role} RESET statement_timeout")).await;
    }
    assert_eq!(first, [role("anon", Some(4000), 3000), slow()], "the database's, where the role has none");
    assert_eq!(then, [role("service_role", Some(20_000), 8000), slow()], "the login's before the database's");
    admin.close().await.ok();
    sides.drop().await;
}

/// `CREATE EXTENSION` puts its objects into `public` when nobody says otherwise, and many projects have them there. Here
/// they are in `extensions`: whatever uses them comes all the same, and is recognized. What cannot be put right is told.
#[tokio::test]
async fn extensions_in_public_are_found_where_they_are_here() {
    let seed = "CREATE EXTENSION citext SCHEMA public; CREATE EXTENSION pg_trgm SCHEMA public; \
                CREATE EXTENSION hstore SCHEMA public; \
                RESET ROLE; CREATE EXTENSION earthdistance SCHEMA public CASCADE; SET ROLE {name}_src; \
                CREATE TYPE public.mood AS ENUM ('good', 'bad'); \
                CREATE FUNCTION public.like_it(a public.citext, b public.mood) RETURNS boolean LANGUAGE sql STABLE \
                    AS $$ SELECT a::text <> '' AND b = 'good' $$; \
                CREATE TABLE public.people (id int PRIMARY KEY, name public.citext NOT NULL DEFAULT 'x'::public.citext, \
                    mood public.mood NOT NULL DEFAULT 'good', marks public.hstore DEFAULT 'a=>1'::public.hstore, \
                    CHECK (public.similarity(name::text, 'x') >= 0)); \
                CREATE INDEX people_name ON public.people USING gin ((name::text) public.gin_trgm_ops); \
                ALTER TABLE public.people ENABLE ROW LEVEL SECURITY; \
                CREATE POLICY liked ON public.people FOR SELECT USING (public.like_it(name, mood) AND name <> 'bob'::public.citext); \
                CREATE FUNCTION public.near(word text) RETURNS bigint LANGUAGE sql STABLE SET search_path = '' \
                    AS $$ SELECT count(*) FROM public.people WHERE public.similarity(name::text, word) > 0.3 $$; \
                CREATE FUNCTION public.same(a public.citext, b public.citext) RETURNS boolean LANGUAGE sql IMMUTABLE \
                    SET search_path = public AS $$ SELECT a = b $$; \
                CREATE FUNCTION public.like_ada(word text) RETURNS boolean LANGUAGE sql STABLE \
                    BEGIN ATOMIC SELECT word % 'ada'; END; \
                CREATE FUNCTION public.tag(word text) RETURNS text LANGUAGE sql IMMUTABLE \
                    AS $$ SELECT public.hstore(word, '1')::text $$; \
                CREATE FUNCTION public.far(km float8) RETURNS boolean LANGUAGE sql IMMUTABLE \
                    AS $$ SELECT km * 1000 > public.earth() $$; \
                CREATE FUNCTION public.show_trgm(n int) RETURNS int LANGUAGE sql IMMUTABLE AS $$ SELECT n $$; \
                CREATE VIEW public.own WITH (security_invoker) AS SELECT public.show_trgm(7) AS n; \
                CREATE VIEW public.adas WITH (security_invoker) AS SELECT id FROM public.people WHERE name = 'ada'::public.citext; \
                INSERT INTO public.people VALUES (1, 'Ada', 'good'), (2, 'Bob', 'good'), (3, 'Eve', 'bad');";
    let sides = Sides::start(seed).await;
    let (mut there, mut here) = (sides.superuser("src").await, sides.superuser("dst").await);
    run(&mut here, "CREATE EXTENSION citext SCHEMA extensions; CREATE EXTENSION pg_trgm SCHEMA extensions").await;
    let (report, _) = sides.import().await.unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let functions: Vec<String> =
        report.rls.functions.iter().map(|f| format!("{} {}({})", f.state, f.name, f.signature)).collect();
    let off = [
        "off far(double precision)",
        "off like_ada(text)",
        "off near(text)",
        "off same(citext, citext)",
        "off tag(text)",
    ];
    // The project's own function has the name of one of the extension.
    let on = ["on like_it(citext, public.mood)", "on show_trgm(integer)"];
    assert_eq!(functions, [&off[..], &on[..]].concat());
    assert_eq!((report.rls.lost.tables, report.rls.lost.server), (0, 0), "{:?}", report.rls);
    // The text of a function stays as it is, so one looks for `similarity` where it is not, and one for an extension that
    // Postgres does not trust the owner of a database with.
    let mut unmet: Vec<String> = report.unmet.iter().map(|u| format!("{}: {}", u.name, u.names.join(", "))).collect();
    unmet.sort();
    let far = "public.far(double precision): public.earth";
    assert_eq!(unmet, [far, "public.near(text): public.similarity", "public.tag(text): public.hstore"]);
    let status: Vec<String> = report.extensions.iter().map(|e| format!("{} {}", e.name, e.status)).collect();
    let told = ["citext installed", "cube installed", "earthdistance not_allowed", "hstore installed"];
    assert_eq!(status, [&told[..], &["pg_trgm installed", "plpgsql builtin"]].concat());
    // Where only the names of `text` were found, the first would say no.
    let marked = "SELECT bool_and(marks -> 'a' = '1')::text FROM public.people";
    for sql in ["SELECT public.same('Ada', 'ADA')::text", "SELECT public.like_ada('adam')::text", marked] {
        for db in [&mut there, &mut here] {
            assert_eq!(ask(db, ("service_role", None), sql).await.unwrap(), ["true"], "{sql}");
        }
    }
    let visitor = ("anon", None);
    assert_eq!(ask(&mut here, visitor, "SELECT name::text FROM public.people").await.unwrap(), ["Ada"]);
    assert_eq!(ask(&mut here, visitor, "SELECT id::text FROM public.adas").await.unwrap(), ["1"]);
    assert_eq!(ask(&mut here, visitor, "SELECT n::text FROM public.own").await.unwrap(), ["7"]);
    for db in [there, here] {
        db.close().await.ok();
    }
    sides.drop().await;
}

/// A project of a thousand tables: the triggers read the catalogue for each command, so there must not be one for each
/// grant.
#[tokio::test]
async fn a_thousand_tables_with_three_thousand_policies() {
    let seed = "DO $$ BEGIN FOR i IN 1..1000 LOOP \
                    EXECUTE format('CREATE TABLE public.t%s (id int PRIMARY KEY, who uuid, body text)', i); \
                    EXECUTE format('ALTER TABLE public.t%s ENABLE ROW LEVEL SECURITY', i); \
                    EXECUTE format('CREATE POLICY a ON public.t%s FOR SELECT USING (true)', i); \
                    EXECUTE format('CREATE POLICY b ON public.t%s FOR UPDATE TO authenticated USING (who = auth.uid())', i); \
                    EXECUTE format('CREATE POLICY c ON public.t%s FOR INSERT TO authenticated WITH CHECK (true)', i); \
                    IF i % 100 = 0 THEN COMMIT; END IF; \
                END LOOP; END $$;";
    let sides = Sides::start(seed).await;
    let (report, took) = sides.import().await.unwrap();
    println!("the rules of 1,000 tables with 3,000 policies took {took:.1?}");
    assert_eq!(report.rls.policy_counts.created, 3_000);
    assert_eq!((report.rls.lost.tables, report.rls.closed.len(), report.failed.len()), (0, 0, 0));
    assert!(took < Duration::from_secs(120), "{took:?}");
    let mut dst = sides.superuser("dst").await;
    let who = ("authenticated", Some(ADA));
    assert_eq!(ask(&mut dst, who, "INSERT INTO public.t1000 (id) VALUES (1) RETURNING 'row'").await.unwrap(), ["row"]);
    dst.close().await.ok();
    sides.drop().await;
}
