//! The variables that an add-on gives to the environment that it was added to (addons.md "Model"): what they are called
//! there, and their values. The add-on owns them: nobody else writes them, and it touches nobody else's. Those of the
//! catalogue are its own; the others are names that the project has for parts of its address ([`super::addon_names`]).

use std::collections::{BTreeMap, BTreeSet};

use sqlx::PgConnection;
use uuid::Uuid;

use crate::compute::needs::{Names, is_name};
use crate::compute::spec;
use crate::crypto::Aad;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::repo;
use crate::repo::addons::AddonRow;
use crate::repo::compute::EnvRow;
use crate::service::addon_names::{self, Given};
use crate::state::AppState;
use crate::validation::is_variable_key;

/// What the variables are called in the environment, by their names in the catalogue. Kept are those of older versions
/// as well: one that comes back finds its names again.
pub type Keys = BTreeMap<String, String>;

/// Values by the names of the variables in the environment, or in the catalogue.
pub type Texts = BTreeMap<String, String>;

/// Whether the platform gives this one to a service itself, now or as soon as the project has a database.
pub fn is_ours(key: &str) -> bool {
    key.starts_with("OXARIUM_")
        || matches!(key, "PORT" | "DATABASE_URL" | "DATABASE_MIGRATION_URL" | "WORKSPACE_DATABASE_URL")
}

/// What the variables `gives` of the add-on `name` are called: as somebody `wished`, else as they were before (`had`),
/// else as in the catalogue, and with the add-on's name in front when somebody has that. `taken`: what others have, and
/// the project's names for this one.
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
        } else if !is_name(key) || !used.insert(key.clone()) {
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

/// What it gives, as `(name in the catalogue, name there, value)`, and after its own the project's names, each with
/// its part of the address in the first place.
pub async fn open(
    conn: &mut PgConnection,
    state: &AppState,
    addon: &AddonRow,
) -> AppResult<Vec<(String, String, String)>> {
    let mut given = given(conn, state, addon).await?;
    let all = addon.variables.iter().chain(addon.names.iter().map(|(name, part)| (part, name)));
    let of = |(name, key): (&String, &String)| Some((name.clone(), key.clone(), given.remove(key)?));
    Ok(all.filter_map(of).collect())
}

/// What its own variables say, by their names in the catalogue.
pub async fn own(conn: &mut PgConnection, state: &AppState, addon: &AddonRow) -> AppResult<Texts> {
    let mut given = given(conn, state, addon).await?;
    let of = |(name, key): (&String, &String)| Some((name.clone(), given.remove(key)?));
    Ok(addon.variables.iter().filter_map(of).collect())
}

/// Each with its name, as [`super::addon_names`] reads them.
pub fn read(texts: &Texts) -> impl Iterator<Item = (&str, &str)> {
    texts.iter().map(|(name, text)| (name.as_str(), text.as_str()))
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
    let values: Texts = gives.iter().cloned().collect();
    let catalogue: Vec<&str> = values.keys().map(String::as_str).collect();
    let taken = taken(conn, addon.environment_id, Some(addon.id)).await?;
    let all = taken.iter().chain(addon.names.keys()).cloned().collect();
    // Nobody wishes anything here, so nothing can be wrong with it.
    let keys = choose(&catalogue, &addon.name, &addon.variables, &Keys::new(), &all).map_err(AppError::validation)?;
    // One that was away for a day may have lost some of them to others.
    let names = Given::new(read(&values), &keys, &taken).free(&addon.names);
    put(conn, state, &addon, &keys, &names, &values).await
}

/// Calls them by other names; their values stay. The caller holds the environment that the add-on runs in.
pub async fn rename(
    conn: &mut PgConnection,
    state: &AppState,
    addon: &AddonRow,
    keys: &Keys,
    names: &Names,
) -> AppResult<()> {
    let values = own(conn, state, addon).await?;
    put(conn, state, addon, keys, names, &values).await
}

/// Only what differs is written: with every write the services there learn that their variables have changed.
async fn put(
    conn: &mut PgConnection,
    state: &AppState,
    addon: &AddonRow,
    keys: &Keys,
    names: &Names,
    values: &Texts,
) -> AppResult<()> {
    let given = given(conn, state, addon).await?;
    let own = values.iter().filter_map(|(name, value)| Some((keys.get(name)?.as_str(), value.as_str())));
    let parts = addon_names::texts(read(values), names).into_iter().map(|(name, _, text)| (name, text));
    let wanted: BTreeMap<&str, &str> = parts.chain(own).collect();
    let stay: Vec<&str> = wanted.keys().copied().collect();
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
    let mut now = addon.clone();
    now.names = names.clone();
    now.variables.extend(keys.iter().map(|(name, key)| (name.clone(), key.clone())));
    if now.variables != addon.variables || now.names != addon.names {
        repo::addons::set(&mut *conn, &now).await?;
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
        // The platform has this one only where there is a database.
        assert_eq!(chosen("redis", &had, &[("REDIS_URL", "DATABASE_URL")], &[])[0], "DATABASE_URL");
        assert_eq!(refused(&had, &[("REDIS_URL", "DATABASE_URL")], &["DATABASE_URL"])[0].1, "taken");
    }

    #[test]
    fn a_name_that_nobody_can_have() {
        let of = |name: &str, code: &'static str| (format!("variables.{name}"), code);
        for (key, code) in [
            ("A", "taken"),
            ("DATABASE_MIGRATION_URL", "taken"),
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
