//! What an app of the source hears over its Realtime (migration.md): changes in the tables of the publication
//! `supabase_realtime`, and what is sent in private channels, whose policies came with the others ([`super::access`]). Here
//! the platform makes the publication with the Data API, and tells of its tables once the project has Realtime on.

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
        let mut names = self.published(cat, api).await?;
        if api.realtime {
            return Ok(());
        }
        self.report.truncated |= names.len() > NAMES_MAX;
        names.truncate(NAMES_MAX);
        let tables = (!names.is_empty()).then_some((PUBLICATION, names));
        let channels = self.channels.then(|| ("realtime.messages", Vec::new()));
        for (name, names) in tables.into_iter().chain(channels) {
            let item = Unmet { kind: "realtime_off".to_owned(), name: name.to_owned(), calls: None, names };
            push(&mut self.report.unmet, &mut self.report.truncated, item);
        }
        Ok(())
    }

    /// The source's tables that are in the publication here now.
    async fn published(&mut self, cat: &Catalog, api: &Api) -> Result<Vec<String>, JobError> {
        let tables: Vec<_> = cat.realtime.iter().filter(|(schema, name)| self.table_exists(schema, name)).collect();
        if tables.is_empty() {
            return Ok(Vec::new());
        }
        let here = format!("SELECT to_jsonb(p.pubname) FROM pg_publication p WHERE p.pubname = '{PUBLICATION}'");
        if access::ask::<_, String>(self.dst, &here).await?.is_empty() {
            let why = if api.enabled { "it needs agent 0.11.0 on this server" } else { "the Data API is off" };
            self.report.skip("publication", PUBLICATION, why);
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for (schema, name) in tables {
            let label = format!("{schema}.{name}");
            let sql = format!("ALTER PUBLICATION {PUBLICATION} ADD TABLE {}", qualified(schema, name));
            if self.step("realtime_tables", &label, &sql).await? {
                names.push(label);
            }
        }
        Ok(names)
    }
}
