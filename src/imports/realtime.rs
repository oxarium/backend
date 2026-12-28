//! The tables whose changes the source's Realtime tells (migration.md): those of the publication `supabase_realtime`. Here
//! the platform makes it with the Data API, and tells of them once the project has Realtime on.

use super::JobError;
use super::access::{self, Api};
use super::catalog::{Catalog, qualified};
use super::report::{NAMES_MAX, Unmet, push};
use super::restore::Restorer;
use super::source::Stream;

/// Its name, there and here.
const PUBLICATION: &str = "supabase_realtime";

impl<S: Stream, T: Stream> Restorer<'_, S, T> {
    /// After the tables and the rules came. Nobody gets more by it: only who may read a row hears of it.
    pub async fn realtime(&mut self, cat: &Catalog, api: &Api) -> Result<(), JobError> {
        let tables: Vec<_> = cat.realtime.iter().filter(|(schema, name)| self.table_exists(schema, name)).collect();
        if tables.is_empty() {
            return Ok(());
        }
        let here = format!("SELECT to_jsonb(p.pubname) FROM pg_publication p WHERE p.pubname = '{PUBLICATION}'");
        if access::ask::<_, String>(self.dst, &here).await?.is_empty() {
            let why = if api.enabled { "it needs agent 0.11.0 on this server" } else { "the Data API is off" };
            self.report.skip("publication", PUBLICATION, why);
            return Ok(());
        }
        let mut names = Vec::new();
        for (schema, name) in tables {
            let label = format!("{schema}.{name}");
            let sql = format!("ALTER PUBLICATION {PUBLICATION} ADD TABLE {}", qualified(schema, name));
            if self.step("realtime_tables", &label, &sql).await? {
                names.push(label);
            }
        }
        if !api.realtime && !names.is_empty() {
            self.report.truncated |= names.len() > NAMES_MAX;
            names.truncate(NAMES_MAX);
            let item = Unmet { kind: "realtime_off".to_owned(), name: PUBLICATION.to_owned(), calls: None, names };
            push(&mut self.report.unmet, &mut self.report.truncated, item);
        }
        Ok(())
    }
}
