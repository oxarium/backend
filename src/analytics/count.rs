//! Counts one batch of events into the rollups (insights.md "Storage").
//!
//! The batch is reduced in memory first; the database only sees arrays:
//!
//! 1. custom event names: which are known, admit new ones up to the cap;
//! 2. the day rows: is the day still counted exactly, sampled, or closed;
//! 3. one upsert of the batch's visitors into `analytics_seen`, returning
//!    each one's previous event time: that tells new visitors of the day,
//!    new visits (30 minutes of silence) and new visitors of the hour;
//! 4. which keys already have a daily row, and how many keys the others'
//!    dimensions hold: keys over the cap count as `(other)`;
//! 5. one insert of (visitor, dimension, key) marks: the new ones are the
//!    visitors of that key today;
//! 6. one statement adds everything to the hourly and the daily rollup,
//!    one updates the day rows.
//!
//! All in one transaction, so a failed batch leaves nothing half counted
//! and can be retried.
//!
//! Rules: page views drive `total` (visitors, visits) and `path`; referrer
//! and UTM values count once per visit, taken from the visit's first page
//! view; custom events count in `event` only.

use std::collections::{HashMap, HashSet};

use sqlx::PgPool;
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use super::Caps;
use super::event::{Chunk, Dimension, Event, OTHER, seen_hash};
use crate::repo;
use crate::repo::analytics::Increments;

/// A visitor's first event after this many seconds of silence starts a visit.
const VISIT_GAP_S: i64 = 30 * 60;
/// Past the exact cap, one visitor in 2^4 is tracked and counts 16 times.
const SAMPLE_SHIFT: u32 = 4;
/// Julian day of 1970-01-01.
const UNIX_EPOCH_JULIAN_DAY: i64 = 2_440_588;

pub struct Applied {
    /// Projects that counted their first event with this batch.
    pub first_events: Vec<Uuid>,
    /// Every project of the batch.
    pub projects: Vec<Uuid>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Every visitor is tracked.
    Exact,
    /// One visitor in 16 is tracked.
    Sampled,
    /// The day holds its maximum of rows: page views only.
    Closed,
}

struct Bucket {
    environment_id: Uuid,
    day: Date,
    mode: Mode,
    new_seen: i32,
    estimated: bool,
    dropped: i64,
}

impl Bucket {
    /// The weight of a tracked visitor, `None` when this one is not tracked.
    fn visitor_weight(&self, visitor: u64) -> Option<i64> {
        match self.mode {
            Mode::Exact => Some(1),
            Mode::Sampled if visitor & ((1 << SAMPLE_SHIFT) - 1) == 0 => Some(1 << SAMPLE_SHIFT),
            Mode::Sampled | Mode::Closed => None,
        }
    }
}

/// Where an event falls: its bucket and the start of its hour (unix seconds).
#[derive(Clone, Copy)]
struct Place {
    bucket: u32,
    hour: i64,
}

struct Visitor<'a> {
    bucket: u32,
    id: u64,
    hash: i64,
    first_at: i64,
    last_at: i64,
    /// The first page view of the batch: its hour and what it carries.
    hour: i64,
    chunk: &'a Chunk,
    first: &'a Event,
    weight: i64,
    new_today: bool,
    new_visit: bool,
    new_hour: bool,
}

#[derive(Default, Clone, Copy)]
struct Inc {
    pageviews: i64,
    visits: i64,
    visitors: i64,
    active: i64,
}

type KeyId<'a> = (u32, Dimension, &'a str);

fn date_of(day_number: i64) -> Date {
    Date::from_julian_day((UNIX_EPOCH_JULIAN_DAY + day_number) as i32).unwrap_or(Date::MIN)
}

fn timestamp(unix: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(unix).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Counts `chunks`. On an error nothing was counted.
pub async fn apply<'a>(db: &PgPool, caps: &Caps, chunks: &'a [Chunk]) -> Result<Applied, sqlx::Error> {
    // ---- pass 1: buckets, places, visitors of page views, custom names.
    let mut buckets: Vec<Bucket> = Vec::new();
    let mut bucket_of: HashMap<(Uuid, Date), u32> = HashMap::new();
    let total: usize = chunks.iter().map(Chunk::len).sum();
    let mut places: Vec<Place> = Vec::with_capacity(total);
    let mut visitors: Vec<Visitor<'a>> = Vec::new();
    let mut visitor_of: HashMap<(u32, u64), usize> = HashMap::new();
    let mut names: HashMap<Uuid, HashSet<&'a str>> = HashMap::new();
    let mut first_events: HashSet<Uuid> = HashSet::new();
    let mut projects: HashSet<Uuid> = HashSet::new();

    for chunk in chunks {
        for event in &chunk.events {
            let target = chunk.target(event);
            let local = event.at + target.offset_s;
            let day = date_of(local.div_euclid(86_400));
            let bucket = *bucket_of.entry((target.environment_id, day)).or_insert_with(|| {
                buckets.push(Bucket {
                    environment_id: target.environment_id,
                    day,
                    mode: Mode::Exact,
                    new_seen: 0,
                    estimated: false,
                    dropped: 0,
                });
                (buckets.len() - 1) as u32
            });
            let hour = local.div_euclid(3_600) * 3_600 - target.offset_s;
            places.push(Place { bucket, hour });
            projects.insert(target.project_id);
            if !target.receiving {
                first_events.insert(target.project_id);
            }
            if event.weight > 1 {
                buckets[bucket as usize].estimated = true;
            }
            if !event.is_pageview() {
                names.entry(target.project_id).or_default().insert(chunk.text(event.name));
                continue;
            }
            let Some(id) = event.visitor else { continue };
            match visitor_of.get(&(bucket, id)) {
                Some(&i) => {
                    let seen = &mut visitors[i];
                    seen.last_at = seen.last_at.max(event.at);
                    if event.at < seen.first_at {
                        (seen.first_at, seen.hour, seen.chunk, seen.first) = (event.at, hour, chunk, event);
                    }
                }
                None => {
                    visitor_of.insert((bucket, id), visitors.len());
                    visitors.push(Visitor {
                        bucket,
                        id,
                        hash: seen_hash(id, Dimension::Total, ""),
                        first_at: event.at,
                        last_at: event.at,
                        hour,
                        chunk,
                        first: event,
                        weight: 0,
                        new_today: false,
                        new_visit: false,
                        new_hour: false,
                    });
                }
            }
        }
    }
    if places.is_empty() {
        return Ok(Applied { first_events: Vec::new(), projects: Vec::new() });
    }

    let mut tx = db.begin().await?;

    // ---- 1. custom event names.
    let mut allowed: HashMap<Uuid, HashSet<String>> = HashMap::new();
    if !names.is_empty() {
        let projects: Vec<Uuid> = names.keys().copied().collect();
        for (project_id, name) in repo::analytics::event_names(&mut *tx, &projects).await? {
            allowed.entry(project_id).or_default().insert(name);
        }
        for (project_id, used) in &names {
            let known = allowed.entry(*project_id).or_default();
            let mut unknown: Vec<&str> = used.iter().copied().filter(|name| !known.contains(*name)).collect();
            if unknown.is_empty() {
                continue;
            }
            unknown.sort_unstable();
            let admitted =
                repo::analytics::admit_event_names(&mut tx, *project_id, &unknown, caps.event_names as i64).await?;
            known.extend(admitted);
        }
    }

    // ---- 2. the day rows.
    let environments: Vec<Uuid> = buckets.iter().map(|b| b.environment_id).collect();
    let days: Vec<Date> = buckets.iter().map(|b| b.day).collect();
    for (environment_id, day, seen_rows) in repo::analytics::day_rows(&mut *tx, &environments, &days).await? {
        if let Some(&i) = bucket_of.get(&(environment_id, day)) {
            let bucket = &mut buckets[i as usize];
            bucket.mode = match seen_rows {
                rows if rows >= caps.seen_max => Mode::Closed,
                rows if rows >= caps.seen_exact => Mode::Sampled,
                _ => Mode::Exact,
            };
            bucket.estimated |= bucket.mode != Mode::Exact;
        }
    }

    // ---- 3. visitors.
    visitors.retain_mut(|v| match buckets[v.bucket as usize].visitor_weight(v.id) {
        Some(weight) => {
            v.weight = weight;
            true
        }
        None => false,
    });
    if !visitors.is_empty() {
        let by_hash: HashMap<(u32, i64), usize> =
            visitors.iter().enumerate().map(|(i, v)| ((v.bucket, v.hash), i)).collect();
        let rows = repo::analytics::touch_visitors(
            &mut *tx,
            &visitors.iter().map(|v| buckets[v.bucket as usize].environment_id).collect::<Vec<_>>(),
            &visitors.iter().map(|v| buckets[v.bucket as usize].day).collect::<Vec<_>>(),
            &visitors.iter().map(|v| v.hash).collect::<Vec<_>>(),
            &visitors.iter().map(|v| timestamp(v.last_at)).collect::<Vec<_>>(),
        )
        .await?;
        for (environment_id, day, hash, previous) in rows {
            let Some(&bucket) = bucket_of.get(&(environment_id, day)) else { continue };
            let Some(&i) = by_hash.get(&(bucket, hash)) else { continue };
            let visitor = &mut visitors[i];
            let previous = previous.map(OffsetDateTime::unix_timestamp);
            visitor.new_today = previous.is_none();
            visitor.new_visit = previous.is_none_or(|at| at < visitor.first_at - VISIT_GAP_S);
            visitor.new_hour = previous.is_none_or(|at| at < visitor.hour);
            if visitor.new_today {
                buckets[bucket as usize].new_seen += 1;
            }
        }
    }

    // ---- 4. the keys of this batch and the cap per dimension.
    // Every key in order of first use; `true`: it counts as `(other)`.
    let mut keys: Vec<(KeyId<'a>, bool)> = Vec::new();
    let mut key_of: HashMap<KeyId<'a>, usize> = HashMap::new();
    let mut use_key = |id: KeyId<'a>| {
        if !id.2.is_empty() && !key_of.contains_key(&id) {
            key_of.insert(id, keys.len());
            keys.push((id, false));
        }
    };
    let mut flat = 0;
    for chunk in chunks {
        for event in &chunk.events {
            let bucket = places[flat].bucket;
            flat += 1;
            if event.is_pageview() {
                use_key((bucket, Dimension::Path, chunk.text(event.path)));
            } else {
                let name = chunk.text(event.name);
                if allowed.get(&chunk.target(event).project_id).is_some_and(|known| known.contains(name)) {
                    use_key((bucket, Dimension::Event, name));
                }
            }
        }
    }
    for visitor in visitors.iter().filter(|v| v.new_visit) {
        let (chunk, first) = (visitor.chunk, visitor.first);
        use_key((visitor.bucket, Dimension::Referrer, chunk.text(first.referrer)));
        use_key((visitor.bucket, Dimension::UtmSource, chunk.text(first.utm_source)));
        use_key((visitor.bucket, Dimension::UtmCampaign, chunk.text(first.utm_campaign)));
    }
    if !keys.is_empty() {
        let existing = repo::analytics::existing_keys(
            &mut *tx,
            &keys.iter().map(|(k, _)| buckets[k.0 as usize].environment_id).collect::<Vec<_>>(),
            &keys.iter().map(|(k, _)| buckets[k.0 as usize].day).collect::<Vec<_>>(),
            &keys.iter().map(|(k, _)| k.1 as i16).collect::<Vec<_>>(),
            &keys.iter().map(|(k, _)| k.2).collect::<Vec<_>>(),
        )
        .await?;
        let mut is_new = vec![true; keys.len()];
        for position in existing {
            if let Some(slot) = usize::try_from(position).ok().and_then(|i| is_new.get_mut(i)) {
                *slot = false;
            }
        }
        // Dimensions that would gain keys: how many do they hold?
        let mut groups: Vec<(u32, Dimension)> = Vec::new();
        let mut group_of: HashMap<(u32, Dimension), usize> = HashMap::new();
        for ((id, _), _) in keys.iter().zip(&is_new).filter(|(_, new)| **new) {
            group_of.entry((id.0, id.1)).or_insert_with(|| {
                groups.push((id.0, id.1));
                groups.len() - 1
            });
        }
        if !groups.is_empty() {
            let mut room = vec![0usize; groups.len()];
            let counts = repo::analytics::key_counts(
                &mut *tx,
                &groups.iter().map(|g| buckets[g.0 as usize].environment_id).collect::<Vec<_>>(),
                &groups.iter().map(|g| buckets[g.0 as usize].day).collect::<Vec<_>>(),
                &groups.iter().map(|g| g.1 as i16).collect::<Vec<_>>(),
            )
            .await?;
            for (position, held) in counts {
                if let Some(slot) = usize::try_from(position).ok().and_then(|i| room.get_mut(i)) {
                    *slot = caps.keys_per_dimension.saturating_sub(usize::try_from(held).unwrap_or(usize::MAX));
                }
            }
            for ((id, other), _) in keys.iter_mut().zip(&is_new).filter(|(_, new)| **new) {
                if id.2 == OTHER {
                    continue;
                }
                let left = &mut room[group_of[&(id.0, id.1)]];
                if *left == 0 {
                    *other = true;
                } else {
                    *left -= 1;
                }
            }
        }
    }
    // The key a value counts under.
    let resolve = |bucket: u32, dimension: Dimension, key: &str| -> Option<&'a str> {
        let &i = key_of.get(&(bucket, dimension, key))?;
        Some(if keys[i].1 { OTHER } else { keys[i].0.2 })
    };

    // ---- increments of page views and events, and the marks to insert.
    let mut incs: HashMap<(u32, i64, Dimension, &'a str), Inc> = HashMap::new();
    // (bucket, hash) -> where a new mark adds a visitor.
    let mut marks: HashMap<(u32, i64), (i64, Dimension, &'a str, i64)> = HashMap::new();
    let mut flat = 0;
    for chunk in chunks {
        for event in &chunk.events {
            let Place { bucket, hour } = places[flat];
            flat += 1;
            let weight = i64::from(event.weight);
            let (dimension, raw) = if event.is_pageview() {
                incs.entry((bucket, hour, Dimension::Total, "")).or_default().pageviews += weight;
                (Dimension::Path, chunk.text(event.path))
            } else {
                (Dimension::Event, chunk.text(event.name))
            };
            let Some(key) = resolve(bucket, dimension, raw) else {
                // A custom event over the project's cap of names.
                buckets[bucket as usize].dropped += weight;
                continue;
            };
            incs.entry((bucket, hour, dimension, key)).or_default().pageviews += weight;
            if let Some(id) = event.visitor
                && let Some(visitor_weight) = buckets[bucket as usize].visitor_weight(id)
            {
                marks.entry((bucket, seen_hash(id, dimension, key))).or_insert((hour, dimension, key, visitor_weight));
            }
        }
    }
    for visitor in &visitors {
        let (bucket, hour, weight) = (visitor.bucket, visitor.hour, visitor.weight);
        let total = incs.entry((bucket, hour, Dimension::Total, "")).or_default();
        total.visitors += if visitor.new_today { weight } else { 0 };
        total.active += if visitor.new_hour { weight } else { 0 };
        if !visitor.new_visit {
            continue;
        }
        total.visits += weight;
        let (chunk, first) = (visitor.chunk, visitor.first);
        if let Some(key) = resolve(bucket, Dimension::Path, chunk.text(first.path)) {
            incs.entry((bucket, hour, Dimension::Path, key)).or_default().visits += weight;
        }
        for (dimension, span) in [
            (Dimension::Referrer, first.referrer),
            (Dimension::UtmSource, first.utm_source),
            (Dimension::UtmCampaign, first.utm_campaign),
        ] {
            let Some(key) = resolve(bucket, dimension, chunk.text(span)) else { continue };
            let inc = incs.entry((bucket, hour, dimension, key)).or_default();
            inc.pageviews += weight;
            inc.visits += weight;
            marks.entry((bucket, seen_hash(visitor.id, dimension, key))).or_insert((hour, dimension, key, weight));
        }
    }

    // ---- 5. marks: the new ones are today's visitors of their key.
    if !marks.is_empty() {
        let rows = repo::analytics::mark_seen(
            &mut *tx,
            &marks.keys().map(|(bucket, _)| buckets[*bucket as usize].environment_id).collect::<Vec<_>>(),
            &marks.keys().map(|(bucket, _)| buckets[*bucket as usize].day).collect::<Vec<_>>(),
            &marks.keys().map(|(_, hash)| *hash).collect::<Vec<_>>(),
        )
        .await?;
        for (environment_id, day, hash) in rows {
            let Some(&bucket) = bucket_of.get(&(environment_id, day)) else { continue };
            let Some(&(hour, dimension, key, weight)) = marks.get(&(bucket, hash)) else { continue };
            incs.entry((bucket, hour, dimension, key)).or_default().visitors += weight;
            buckets[bucket as usize].new_seen += 1;
        }
    }

    // ---- 6. the rollups and the day rows.
    let mut out = Increments::default();
    for ((bucket, hour, dimension, key), inc) in &incs {
        let bucket = &buckets[*bucket as usize];
        out.environments.push(bucket.environment_id);
        out.hours.push(timestamp(*hour));
        out.days.push(bucket.day);
        out.dimensions.push(*dimension as i16);
        out.keys.push(*key);
        out.pageviews.push(inc.pageviews);
        out.visits.push(inc.visits);
        out.visitors.push(inc.visitors);
        out.active_visitors.push(inc.active);
    }
    repo::analytics::add(&mut *tx, &out).await?;
    repo::analytics::add_days(
        &mut *tx,
        &environments,
        &days,
        &buckets.iter().map(|b| b.new_seen).collect::<Vec<_>>(),
        &buckets.iter().map(|b| b.estimated).collect::<Vec<_>>(),
        &buckets.iter().map(|b| b.dropped).collect::<Vec<_>>(),
    )
    .await?;
    let first_events: Vec<Uuid> = first_events.into_iter().collect();
    if !first_events.is_empty() {
        repo::analytics::mark_receiving(&mut *tx, &first_events).await?;
    }
    tx.commit().await?;
    Ok(Applied { first_events, projects: projects.into_iter().collect() })
}
