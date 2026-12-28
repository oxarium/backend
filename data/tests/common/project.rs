//! A server for a project with a database of its own, which is set up as the node agent sets it up.

use tokio::net::TcpStream;
use tokio::sync::Mutex;

use super::sockets::{Client, LIMITS, Server};
use super::{SECRET, admin, admin_of, pg, platform, run_sql, straight_to};
use oxa_data::conn::Conn;
use serde_json::{Value, json};

pub const ALICE: &str = "11111111-1111-4111-8111-111111111111";
pub const BOB: &str = "22222222-2222-4222-8222-222222222222";

/// Roles belong to all databases, so they are made by one test at a time.
pub static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

pub struct Project {
    pub server: Server,
    /// Changes tables as the project's own programs do.
    pub sql: Conn<TcpStream>,
}

impl Project {
    /// `sql`: what a migration of the project's has made. The tables are in the publication after it.
    pub async fn start(name: &str, sql: &str) -> Option<Self> {
        let addr = pg()?;
        let database = format!("changes_{name}");
        let mut su = {
            let _one = ONE_AT_A_TIME.lock().await;
            let mut su = admin(&addr).await;
            run_sql(&mut su, &format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)")).await;
            run_sql(&mut su, &format!("CREATE DATABASE {database}")).await;
            let mut su = admin_of(&addr, &database).await;
            platform(&mut su).await;
            for sql in [include_str!("../agent.sql"), include_str!("../changes.sql"), include_str!("../messages.sql")] {
                run_sql(&mut su, sql).await;
            }
            su
        };
        run_sql(&mut su, sql).await;
        run_sql(
            &mut su,
            "DO $$ DECLARE t regclass; BEGIN FOR t IN SELECT oid FROM pg_class WHERE relkind IN ('r', 'p') \
                          AND NOT relispartition AND relnamespace = 'public'::regnamespace LOOP \
                          EXECUTE format('ALTER PUBLICATION supabase_realtime ADD TABLE %s', t); END LOOP; END $$",
        )
        .await;
        let server = Server::of(straight_to(&addr, &database), LIMITS).await;
        Some(Self { server, sql: su })
    }

    pub async fn does(&mut self, sql: &str) {
        run_sql(&mut self.sql, sql).await;
    }

    /// The number of a value that a query answers.
    pub async fn counts(&mut self, sql: &str) -> i64 {
        let value = self.sql.query_value(sql).await.unwrap().unwrap().unwrap();
        std::str::from_utf8(&value).unwrap().parse().unwrap()
    }

    /// A socket of `who`, and what they join a channel with to be told of these changes. `who`: a person's id, `anon`,
    /// or `server` for one who has the secret key.
    pub async fn comes(&self, who: &str, vsn: &str, config: Value) -> (Client, Value) {
        let key = if who == "server" { SECRET } else { "pka" };
        let asked = self.server.asks(&format!("?apikey={key}&vsn={vsn}"), "sec-websocket-version: 13\r\n").await;
        let client = asked.unwrap_or_else(|(status, why)| panic!("{status} {why}"));
        let mut join = json!({ "config": config });
        if let Some(token) = self.token(who) {
            join["access_token"] = json!(token);
        }
        (client, join)
    }

    pub fn token(&self, who: &str) -> Option<String> {
        (!matches!(who, "server" | "anon")).then(|| self.server.signer.token_of("a", who, "{}"))
    }
}
