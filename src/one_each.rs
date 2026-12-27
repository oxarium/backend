//! A task holds one connection of a pool at a time.
//!
//! Whoever holds one and asks the same pool for another waits for those who do just that. Once there are as many of
//! them as the pool has connections, none gets on until the wait is over, and everybody else waits with them. So what
//! needs the database while a connection is held is given that one, or runs before it is taken or after it went back.
//! Whoever needs both, the control plane's and a workspace's, takes the workspace's first: what opens one asks the
//! control plane for the way.
//!
//! Debug builds panic where a task does otherwise (tests find it); release builds neither look nor count. The few that
//! keep a connection on purpose while others are used say so ([`Held::apart`]) and take turns for it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use tokio::task::Id;

/// A pool, by its address: a process of tests has many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool {
    ControlPlane(usize),
    Workspace(usize),
}

/// What each task holds.
static HELD: Mutex<Option<HashMap<Id, Vec<Pool>>>> = Mutex::new(None);

fn held<T>(f: impl FnOnce(&mut HashMap<Id, Vec<Pool>>) -> T) -> T {
    let mut guard = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    f(guard.get_or_insert_with(HashMap::new))
}

/// Before the current task waits for a connection of `pool`.
pub fn asks(pool: Pool) {
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(task) = tokio::task::try_id() else { return };
    let has = held(|held| held.get(&task).cloned()).unwrap_or_default();
    if has.contains(&pool) {
        panic!("a second connection of one pool in one task, it would wait for itself: {}", places());
    }
    if matches!(pool, Pool::Workspace(_)) && has.iter().any(|one| matches!(one, Pool::ControlPlane(_))) {
        panic!("a workspace's connection while the control plane's is held, it is taken first: {}", places());
    }
}

/// Who asked, as `service/x.rs:12 < http/handlers/x.rs:34`: a panic itself names only the line in here.
fn places() -> String {
    let trace = std::backtrace::Backtrace::force_capture().to_string();
    let ours = trace.lines().filter_map(|line| line.trim().strip_prefix("at ./src/"));
    let mut places: Vec<&str> = ours
        .skip(2) // this function and the one above
        .filter(|place| !["pool.rs", "wsdb.rs", "http/mod.rs", "http/to_end.rs"].iter().any(|f| place.starts_with(f)))
        .filter_map(|place| Some(place.rsplit_once(':')?.0))
        .collect();
    places.dedup();
    places.truncate(6);
    places.join(" < ")
}

/// One connection that is out, for the task that asked for it.
#[derive(Default)]
pub struct Held(Option<(Id, Pool)>);

impl Held {
    pub fn new(pool: Pool) -> Self {
        if !cfg!(debug_assertions) {
            return Self(None);
        }
        let Some(task) = tokio::task::try_id() else { return Self(None) };
        held(|held| held.entry(task).or_default().push(pool));
        Self(Some((task, pool)))
    }

    /// It is kept on purpose while its task asks for others.
    pub fn apart(&mut self) {
        let Some((task, pool)) = self.0.take() else { return };
        held(|held| {
            let Some(has) = held.get_mut(&task) else { return };
            if let Some(at) = has.iter().position(|one| *one == pool) {
                has.swap_remove(at);
            }
            if has.is_empty() {
                held.remove(&task);
            }
        });
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.apart();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: Pool = Pool::ControlPlane(1);
    const THERE: Pool = Pool::Workspace(1);

    /// What it panics with.
    async fn refused(work: impl FnOnce() + Send + 'static) -> Option<String> {
        let refused = tokio::spawn(async move { work() }).await.err()?;
        Some(*refused.into_panic().downcast::<String>().expect("a text"))
    }

    #[tokio::test]
    async fn one_of_each_and_the_workspaces_first() {
        let one_after_the_other = refused(|| {
            asks(HERE);
            drop(Held::new(HERE));
            asks(HERE);
        });
        assert_eq!(one_after_the_other.await, None);
        let the_workspaces_first = refused(|| {
            let _there = Held::new(THERE);
            asks(HERE);
            asks(Pool::Workspace(2));
        });
        assert_eq!(the_workspaces_first.await, None);
        let kept_on_purpose = refused(|| {
            let mut here = Held::new(HERE);
            here.apart();
            asks(HERE);
            asks(THERE);
        });
        assert_eq!(kept_on_purpose.await, None);

        let two_of_one_pool = refused(|| {
            let _here = Held::new(HERE);
            asks(HERE);
        });
        let the_workspaces_last = refused(|| {
            let _here = Held::new(HERE);
            asks(THERE);
        });
        for (refused, why) in
            [(two_of_one_pool.await, "a second connection"), (the_workspaces_last.await, "taken first")]
        {
            let text = refused.expect(why);
            assert!(text.contains(why) && text.contains(": one_each.rs:"), "it names who asked: {text}");
        }
    }
}
