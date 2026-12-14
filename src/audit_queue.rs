//! Audit events recorded after a request has done its work (console query
//! audits, database.md "Audit"): queued and written in batches off the
//! request's path, so a request never waits for a pool connection (or a
//! commit's fsync) after it has acted. Mutations still audit in their own
//! transaction (`repo::audit::insert`).
//!
//! The writer is started on demand and stops when the queue is empty. Reads
//! of the audit log wait for the queue first (briefly), so a client sees
//! what it just caused; shutdown drains it ([`AuditQueue::flushed`]).

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::domain::Actor;
use crate::repo::audit::{NewEvent, Resource};
use crate::state::AppState;

/// Events queued at most; beyond, a request writes its own event at once.
const CAPACITY: usize = 10_000;
/// Events per transaction.
const BATCH: usize = 200;
/// Attempts per batch before it is dropped (logged as an error).
const ATTEMPTS: u32 = 8;
/// How long a read of the audit log waits for queued events.
pub const READ_WAIT: Duration = Duration::from_secs(2);

/// An audit event that owns its fields.
pub struct OwnedEvent {
    workspace_id: Option<Uuid>,
    actor: Actor,
    action: &'static str,
    resource: Option<(&'static str, Option<String>, String)>,
    project_id: Option<Uuid>,
    ip: Option<String>,
    metadata: Value,
    reason: Option<Arc<str>>,
}

impl OwnedEvent {
    pub fn of(e: &NewEvent<'_>) -> Self {
        Self {
            workspace_id: e.workspace_id,
            actor: e.actor.clone(),
            action: e.action,
            resource: e.resource.as_ref().map(|r| (r.kind, r.id.clone(), r.name.to_owned())),
            project_id: e.project_id,
            ip: e.ip.map(str::to_owned),
            metadata: e.metadata.clone(),
            reason: e.reason.map(Arc::from),
        }
    }

    fn as_new(&self) -> NewEvent<'_> {
        NewEvent {
            workspace_id: self.workspace_id,
            actor: &self.actor,
            action: self.action,
            resource: self.resource.as_ref().map(|&(kind, ref id, ref name)| Resource { kind, id: id.clone(), name }),
            project_id: self.project_id,
            ip: self.ip.as_deref(),
            metadata: self.metadata.clone(),
            reason: self.reason.as_deref(),
        }
    }
}

#[derive(Default)]
pub struct AuditQueue {
    queue: Mutex<Vec<OwnedEvent>>,
    writing: AtomicBool,
    idle: Notify,
}

impl AuditQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<OwnedEvent>> {
        match self.queue.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn queued(&self) -> usize {
        self.lock().len()
    }

    /// Waits until every queued event is written (or dropped).
    pub async fn flushed(&self) {
        loop {
            let idle = self.idle.notified();
            if self.queued() == 0 && !self.writing.load(Ordering::Acquire) {
                return;
            }
            let _ = tokio::time::timeout(Duration::from_millis(50), idle).await;
        }
    }

    /// [`Self::flushed`], waiting at most `wait`.
    pub async fn flushed_within(&self, wait: Duration) {
        let _ = tokio::time::timeout(wait, self.flushed()).await;
    }
}

/// Records `event` after the request's work: queued, or written at once
/// when the queue is full.
pub async fn record(state: &AppState, event: &NewEvent<'_>) -> Result<(), sqlx::Error> {
    let queued = {
        let mut queue = state.audit_queue.lock();
        let room = queue.len() < CAPACITY;
        if room {
            queue.push(OwnedEvent::of(event));
        }
        room
    };
    if !queued {
        return crate::repo::audit::insert(&state.db, event).await;
    }
    if !state.audit_queue.writing.swap(true, Ordering::AcqRel) {
        tokio::spawn(drain(state.clone()));
    }
    Ok(())
}

async fn drain(state: AppState) {
    let queue = &state.audit_queue;
    loop {
        let batch: Vec<OwnedEvent> = {
            let mut q = queue.lock();
            let n = q.len().min(BATCH);
            q.drain(..n).collect()
        };
        if batch.is_empty() {
            queue.writing.store(false, Ordering::Release);
            queue.idle.notify_waiters();
            // An event pushed after the take: go on unless another writer started.
            if queue.queued() == 0 || queue.writing.swap(true, Ordering::AcqRel) {
                return;
            }
            continue;
        }
        write_with_retries(&state.db, &batch).await;
    }
}

async fn write_with_retries(db: &PgPool, batch: &[OwnedEvent]) {
    let mut delay = Duration::from_millis(100);
    for attempt in 1..=ATTEMPTS {
        match write(db, batch).await {
            Ok(()) => return,
            Err(err) if attempt == ATTEMPTS => {
                tracing::error!(error = %err, events = batch.len(), "audit events could not be written; dropped");
            }
            Err(err) => {
                tracing::warn!(error = %err, events = batch.len(), attempt, "audit events not written yet; retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        }
    }
}

async fn write(db: &PgPool, batch: &[OwnedEvent]) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    // Audits of reads: a crash may lose the last fraction of a second of
    // them, but no batch waits for an fsync on a busy disk.
    sqlx::query("SET LOCAL synchronous_commit TO off").execute(&mut *tx).await?;
    for event in batch {
        crate::repo::audit::insert(&mut *tx, &event.as_new()).await?;
    }
    tx.commit().await
}
