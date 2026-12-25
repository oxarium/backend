//! What comes and does not work here without a change, although no statement fails for it (migration.md): a trigger on
//! the source's `auth.users`, which nothing would call, and a function whose text names something of the source's
//! platform, or of an extension, that is not there here. Names that a function puts together itself are not seen.

use std::collections::HashSet;

use super::JobError;
use super::access;
use super::catalog::{Catalog, platform_question};
use super::names::named_in;
use super::report::{NAMES_MAX, Unmet, push};
use super::restore::Restorer;
use super::source::Stream;

impl<S: Stream, T: Stream> Restorer<'_, S, T> {
    /// After the functions came.
    pub async fn unmet(&mut self, cat: &Catalog) -> Result<(), JobError> {
        for t in &cat.auth_triggers {
            let item = Unmet {
                kind: "auth_trigger".to_owned(),
                name: t.name.clone(),
                calls: Some(t.calls.clone()),
                names: vec!["auth.users".to_owned()],
            };
            push(&mut self.report.unmet, &mut self.report.truncated, item);
        }
        let here: Vec<(String, String)> = access::ask(self.dst, &platform_question()).await?;
        let here: HashSet<(String, String)> = here.into_iter().collect();
        let missing: HashSet<(&str, &str)> = cat
            .platform
            .iter()
            .filter(|named| !here.contains(named))
            .map(|(schema, name)| (schema.as_str(), name.as_str()))
            .chain(self.moved.names())
            .collect();
        for f in cat.functions.iter().filter(|f| self.functions.contains(&f.oid)) {
            // As the restore wrote it.
            let def = self.moved.written(f.def.as_deref().unwrap_or_default());
            let names = named_in(&def, &missing);
            if names.is_empty() {
                continue;
            }
            self.report.truncated |= names.len() > NAMES_MAX;
            let signature = cat.access.routines.iter().find(|r| r.oid == f.oid).map_or("", |r| r.signature.as_str());
            let item = Unmet {
                kind: "function".to_owned(),
                name: format!("{}.{}({signature})", f.schema, f.name),
                calls: None,
                names: names.into_iter().take(NAMES_MAX).collect(),
            };
            push(&mut self.report.unmet, &mut self.report.truncated, item);
        }
        Ok(())
    }
}
