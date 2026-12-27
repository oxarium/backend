//! The variables that an add-on gives to the environment that it was added to (addons.md "Model"): what they are called
//! there, and their values. The add-on owns them: nobody else writes them, and it touches nobody else's.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::PgConnection;
use uuid::Uuid;

use crate::compute::spec;
use crate::crypto::Aad;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::repo;
use crate::repo::addons::AddonRow;
use crate::repo::compute::EnvRow;
use crate::state::AppState;
use crate::validation::is_variable_key;

/// What the variables are called in the environment, by their names in the catalogue. Kept are those of older versions
/// as well: one that comes back finds its names again.
pub type Keys = BTreeMap<String, String>;

/// Values by the names of the variables in the environment, or in the catalogue.
type Texts = BTreeMap<String, String>;

/// Whether the platform gives this one to a service itself, now or as soon as the project has a database.
pub fn is_ours(key: &str) -> bool {
    key.starts_with("OXARIUM_")
        || matches!(key, "PORT" | "DATABASE_URL" | "DATABASE_MIGRATION_URL" | "WORKSPACE_DATABASE_URL")
}

/// What the variables `gives` of the add-on `name` are called: as somebody `wished`, else as they were before (`had`),
/// else as in the catalogue, and with the add-on's name in front when somebody has that. `taken`: what others have.
pub fn choose(
    gives: &[&str],
    name: &str,
    had: &Keys,
    wished: &Keys,
    taken: &BTreeSet<String>,
) -> Result<Keys, Vec<FieldError>> {
    let mut used = taken.clone();
    let mut keys = Keys::new();
    let mut new = Vec::new();
    for &gift in gives.iter().filter(|gift| !wished.contains_key(**gift)) {
        match had.get(gift).filter(|key| used.insert((*key).clone())) {
            Some(key) => {
                keys.insert(gift.to_owned(), key.clone());
            }
            None => new.push(gift),
        }
    }
    let mut errors = Vec::new();
    for (gift, key) in wished {
        let code = if !gives.contains(&gift.as_str()) {
            "unknown"
        } else if !is_variable_key(key) {
            "invalid_format"
        } else if is_ours(key) || !used.insert(key.clone()) {
            "taken"
        } else {
            keys.insert(gift.clone(), key.clone());
            continue;
        };
        errors.push(FieldError::new(format!("variables.{gift}"), code));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let front = name.to_ascii_uppercase().replace('-', "_");
    for gift in new {
        let mut key = gift.to_owned();
        for number in 1_usize.. {
            if !is_ours(&key) && used.insert(key.clone()) {
                break;
            }
            key = if number == 1 { format!("{front}_{gift}") } else { format!("{front}_{gift}_{number}") };
        }
        keys.insert(gift.to_owned(), key);
    }
    Ok(keys)
}

/// The variables of an environment that others have than the add-on `id`. None: all of them.
pub async fn taken(
    conn: &mut PgConnection,
    environment_id: Uuid,
    id: Option<Uuid>,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let all = repo::variables::list(&mut *conn, environment_id).await?;
    let others = all.into_iter().filter(|v| v.addon.as_ref().is_none_or(|addon| Some(addon.id) != id));
    Ok(others.map(|variable| variable.key).collect())
}

fn taken_meanwhile() -> AppError {
    AppError::conflict(ErrorCode::Conflict, "Somebody took the name of one of its variables a moment ago. Try again.")
}

/// What it has given, by the names there. No line of a log may have it.
async fn given(conn: &mut PgConnection, state: &AppState, addon: &AddonRow) -> AppResult<Texts> {
    let sealed = repo::addons::given(&mut *conn, addon.id).await?;
    spec::open_variables(state, addon.environment_id, sealed)
}

/// What it gives, as `(name in the catalogue, name there, value)`.
pub async fn open(
    conn: &mut PgConnection,
    state: &AppState,
    addon: &AddonRow,
) -> AppResult<Vec<(String, String, String)>> {
    let mut given = given(conn, state, addon).await?;
    let of = |(name, key): (&String, &String)| Some((name.clone(), key.clone(), given.remove(key)?));
    Ok(addon.variables.iter().filter_map(of).collect())
}

/// Writes the variables of a version that serves from now on: its file or its values may be others than before. The
/// caller holds the environment that the add-on runs in, and no server yet: whoever writes other variables there may
/// wait for one while it holds these.
pub async fn write(
    conn: &mut PgConnection,
    state: &AppState,
    inside: &EnvRow,
    gives: &[(String, String)],
) -> AppResult<()> {
    let Some(addon) = repo::addons::get(&mut *conn, inside.project_id).await? else { return Ok(()) };
    if addon.removed_at.is_some() {
        return Ok(());
    }
    let names: Vec<&str> = gives.iter().map(|(name, _)| name.as_str()).collect();
    let taken = taken(conn, addon.environment_id, Some(addon.id)).await?;
    // Nobody wishes anything here, so nothing can be wrong with it.
    let keys = choose(&names, &addon.name, &addon.variables, &Keys::new(), &taken).map_err(AppError::validation)?;
    put(conn, state, &addon, &keys, &gives.iter().cloned().collect()).await
}

/// Calls them by other names; their values stay. The caller holds the environment that the add-on runs in.
pub async fn rename(conn: &mut PgConnection, state: &AppState, addon: &AddonRow, keys: &Keys) -> AppResult<()> {
    let values = open(conn, state, addon).await?.into_iter().map(|(name, _, value)| (name, value)).collect();
    put(conn, state, addon, keys, &values).await
}

/// Only what differs is written: with every write the services there learn that their variables have changed.
async fn put(
    conn: &mut PgConnection,
    state: &AppState,
    addon: &AddonRow,
    keys: &Keys,
    values: &Texts,
) -> AppResult<()> {
    let given = given(conn, state, addon).await?;
    let wanted: Vec<(&str, &str)> =
        values.iter().filter_map(|(name, value)| Some((keys.get(name)?.as_str(), value.as_str()))).collect();
    let stay: Vec<&str> = wanted.iter().map(|(key, _)| *key).collect();
    if given.keys().any(|key| !stay.contains(&key.as_str())) {
        repo::addons::take_back(&mut *conn, addon.id, &stay).await?;
    }
    let environment_id = addon.environment_id;
    let mut new = Vec::new();
    for (key, value) in wanted.into_iter().filter(|(key, value)| given.get(*key).map(String::as_str) != Some(*value)) {
        new.push((key, state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id, key })?));
    }
    if !new.is_empty() && !repo::addons::give(conn, environment_id, addon.id, &new).await? {
        return Err(taken_meanwhile());
    }
    let mut all = addon.variables.clone();
    all.extend(keys.iter().map(|(name, key)| (name.clone(), key.clone())));
    if all != addon.variables {
        repo::addons::set(&mut *conn, addon.id, &all, addon.previews).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIVES: [&str; 3] = ["REDIS_URL", "REDIS_HOST", "PORT"];

    fn keys(pairs: &[(&str, &str)]) -> Keys {
        pairs.iter().map(|(name, key)| ((*name).to_owned(), (*key).to_owned())).collect()
    }

    fn chosen(name: &str, had: &[(&str, &str)], wished: &[(&str, &str)], taken: &[&str]) -> Vec<String> {
        let taken = taken.iter().map(|key| (*key).to_owned()).collect();
        let keys = choose(&GIVES, name, &keys(had), &keys(wished), &taken).unwrap_or_else(|e| panic!("{e:?}"));
        GIVES.iter().map(|name| keys[*name].clone()).collect()
    }

    fn refused(had: &[(&str, &str)], wished: &[(&str, &str)], taken: &[&str]) -> Vec<(String, &'static str)> {
        let taken = taken.iter().map(|key| (*key).to_owned()).collect();
        let errors = choose(&GIVES, "redis", &keys(had), &keys(wished), &taken).err().unwrap_or_default();
        errors.into_iter().map(|error| (error.field, error.code)).collect()
    }

    #[test]
    fn a_name_that_is_free() {
        assert_eq!(chosen("redis", &[], &[], &[]), ["REDIS_URL", "REDIS_HOST", "REDIS_PORT"]);
        assert_eq!(
            chosen("redis-2", &[], &[], &["REDIS_URL", "REDIS_2_REDIS_HOST"]),
            ["REDIS_2_REDIS_URL", "REDIS_HOST", "REDIS_2_PORT"]
        );
        let taken = ["REDIS_URL", "REDIS_REDIS_URL", "REDIS_REDIS_URL_2"];
        assert_eq!(chosen("redis", &[], &[], &taken)[0], "REDIS_REDIS_URL_3");
    }

    #[test]
    fn a_name_that_somebody_wants() {
        let wished = [("REDIS_URL", "CACHE_URL"), ("PORT", "REDIS_URL")];
        assert_eq!(chosen("redis", &[], &wished, &[]), ["CACHE_URL", "REDIS_HOST", "REDIS_URL"]);
        // The others stay as they are, whatever is free by now.
        let had = [("REDIS_URL", "A"), ("REDIS_HOST", "B"), ("PORT", "C"), ("OLD", "D")];
        assert_eq!(chosen("redis", &had, &[("PORT", "E")], &[]), ["A", "B", "E"]);
        assert_eq!(chosen("redis", &had, &[("REDIS_URL", "B"), ("REDIS_HOST", "A")], &[]), ["B", "A", "C"]);
        // One that has not changed is not taken, and what somebody has got meanwhile is.
        assert_eq!(chosen("redis", &had, &[("PORT", "C")], &["B"]), ["A", "REDIS_HOST", "C"]);
    }

    #[test]
    fn a_name_that_nobody_can_have() {
        let of = |name: &str, code: &'static str| (format!("variables.{name}"), code);
        for (key, code) in [
            ("A", "taken"),
            ("DATABASE_URL", "taken"),
            ("OXARIUM_URL", "taken"),
            ("PORT", "taken"),
            ("", "invalid_format"),
            ("A-B", "invalid_format"),
            ("1A", "invalid_format"),
        ] {
            assert_eq!(refused(&[], &[("REDIS_URL", key)], &["A"]), [of("REDIS_URL", code)], "{key}");
        }
        assert_eq!(refused(&[], &[("REDIS", "B")], &[]), [of("REDIS", "unknown")]);
        assert_eq!(refused(&[], &[("REDIS_URL", "B"), ("REDIS_HOST", "B")], &[]), [of("REDIS_URL", "taken")]);
        // Another one of its own has it, and nobody has said that this one is to give it up.
        let had = [("REDIS_URL", "A"), ("REDIS_HOST", "B")];
        assert_eq!(refused(&had, &[("REDIS_URL", "B")], &[]), [of("REDIS_URL", "taken")]);
    }
}
