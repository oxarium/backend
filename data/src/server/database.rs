//! The database of a project as realtime asks it ([`crate::realtime`]): over the pools that serve its requests.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use tokio::time::Instant;

use super::Db;
use crate::budget::{Charge, Room};
use crate::cache::loader_settings;
use crate::conn::Reads;
use crate::pipeline::{Read, Settings};
use crate::pool::Dial;
use crate::realtime::{Failed, Later};
use crate::run::{self, Cancel, Failure, Request};
use crate::wire::data_row;

pub struct Database<D: Dial, C> {
    db: Arc<Db<D>>,
    cancel: Arc<C>,
    /// The schema's version that a new connection read last.
    version: Mutex<Option<Bytes>>,
}

impl<D: Dial, C: Cancel> Database<D, C> {
    pub fn new(db: Arc<Db<D>>, cancel: Arc<C>) -> Self {
        Self { db, cancel, version: Mutex::new(None) }
    }

    /// Notes what an exchange says of the schema: [`Db::mark`] goes up when it may have changed.
    fn notes(&self, version: Option<Bytes>, schema_changed: bool) {
        let mut last = self.version.lock().unwrap_or_else(PoisonError::into_inner);
        let other = version.is_some_and(|version| last.replace(version.clone()) != Some(version));
        if other || schema_changed {
            self.db.mark.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl<D: Dial, C: Cancel + 'static> crate::realtime::Database for Database<D, C> {
    fn id(&self) -> usize {
        Arc::as_ptr(&self.db) as usize
    }

    fn mark(&self) -> u64 {
        if self.db.user.take_stale() | self.db.service.take_stale() {
            self.db.mark.fetch_add(1, Ordering::AcqRel);
        }
        self.db.mark.load(Ordering::Acquire)
    }

    fn call<'a>(
        &'a self,
        visitor: Option<Settings<'a>>,
        sql: &'static str,
        types: &'static [u32],
        params: &'a [&'a str],
        room: Room<'a>,
    ) -> Later<'a, Result<Option<(Bytes, Charge)>, Failed>> {
        Box::pin(async move {
            let params: Vec<Option<&[u8]>> = params.iter().map(|param| Some(param.as_bytes())).collect();
            // Nothing of what a visitor calls stays, so it may be sent again.
            let write = visitor.is_none();
            let pool = if write { &self.db.service } else { &self.db.user };
            let request = Request {
                settings: visitor.unwrap_or(Settings { read_only: false, ..loader_settings() }),
                sql,
                types,
                params: &params,
                write,
                queue: room.by,
                deadline: room.by,
                rows: Some(room),
            };
            let ran = run::run(pool, &*self.cancel, &request).await.map_err(failed)?;
            self.notes(ran.version, false);
            let outcome = ran.outcome;
            outcome.answered.map_err(Failed::Refused)?;
            if outcome.dropped.is_some() {
                return Err(Failed::TooLarge);
            }
            let value = outcome.rows.first().and_then(|row| data_row(row).ok()?.into_iter().next()?);
            Ok(value.map(|value| (value, outcome.charge)))
        })
    }

    fn reads<'a>(
        &'a self,
        server: bool,
        reads: &'a [Read<'a>],
        room: Room<'a>,
        by: Instant,
    ) -> Later<'a, Result<Reads, Failed>> {
        Box::pin(async move {
            let pool = if server { &self.db.service } else { &self.db.user };
            let (came, version) = run::reads(pool, &*self.cancel, reads, room, by).await.map_err(failed)?;
            self.notes(version, came.schema_changed);
            Ok(came)
        })
    }
}

fn failed(why: Failure) -> Failed {
    match why {
        Failure::Unavailable(_) => Failed::Away,
        Failure::Lost(_) => Failed::Lost,
        Failure::Deadline => Failed::Slow,
    }
}
