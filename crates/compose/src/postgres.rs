//! A Postgres of the file that Oxarium can provide itself, instead of starting its container.

use std::sync::Arc;

use crate::service::{Service, Variable};

/// The plain image, or the one with `vector` in it: the same Postgres, which takes its user, its
/// password and its database from the environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Image {
    Plain,
    Vector,
}

/// Any version and any registry's copy, but no image that others made of it.
pub(crate) fn image(text: &str) -> Option<Image> {
    let name = text.split('@').next().unwrap_or_default();
    // A colon in front of the last slash is the port of the registry.
    let name = match name.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => name,
        _ => name,
    };
    let path = match name.split_once('/') {
        Some((host, path)) if host.contains(['.', ':']) || host == "localhost" => path,
        _ => name,
    };
    match path {
        "postgres" | "library/postgres" | "docker/library/postgres" => Some(Image::Plain),
        "pgvector/pgvector" => Some(Image::Vector),
        _ => None,
    }
}

/// Who may come in, and where to. The defaults are those of the image.
pub(crate) struct Access {
    pub user: Arc<str>,
    pub password: Arc<str>,
    pub database: Arc<str>,
}

/// The variables that say it.
pub(crate) const ACCESS: [&str; 3] = ["POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"];

/// The variable with its password.
pub(crate) fn password(service: &Service) -> Option<&Variable> {
    service.environment.iter().find(|v| &*v.name == "POSTGRES_PASSWORD")
}

/// What a container of this service would be more than a database with a user and a password. `value`
/// gives its variables, `alone` is false when another service has its disk as well.
pub(crate) fn access<'v>(
    service: &Service,
    value: impl Fn(&str) -> Option<&'v Arc<str>>,
    alone: bool,
) -> Result<Access, &'static str> {
    let given = |name: &str| value(name).filter(|v| !v.is_empty()).cloned();
    if service.command.as_ref().or(service.entrypoint.as_ref()).is_some_and(|c| !c.is_empty()) {
        return Err("It has a `command` of its own");
    }
    const INIT: &str = "/docker-entrypoint-initdb.d";
    let mounts = service.mounts.iter().map(|m| &m.path).chain(&service.lost);
    let mounts = mounts.chain(service.folders.iter().map(|(path, _)| path));
    if mounts.chain(service.files.iter().map(|f| &f.path)).any(|path| path.starts_with(INIT)) {
        return Err("It is filled by scripts in `/docker-entrypoint-initdb.d`");
    }
    if ["POSTGRES_INITDB_ARGS", "POSTGRES_HOST_AUTH_METHOD"].iter().any(|name| given(name).is_some()) {
        return Err("It is set up with options of its own");
    }
    if ACCESS.iter().any(|name| given(&format!("{name}_FILE")).is_some()) {
        return Err("Its password comes from a file");
    }
    if !alone {
        return Err("Another service has its disk as well");
    }
    // One that somebody is still asked for is no missing one. While it is empty, the install waits.
    let asked = password(service).is_some_and(|v| v.open().next().is_some());
    let Some(password) = given("POSTGRES_PASSWORD").or_else(|| asked.then(|| "".into())) else {
        return Err("It has no password");
    };
    let user = given("POSTGRES_USER").unwrap_or_else(|| "postgres".into());
    let database = given("POSTGRES_DB").unwrap_or_else(|| user.clone());
    // Postgres cuts longer names, and two could be one then.
    if user.len() > 63 || database.len() > 63 {
        return Err("The name of its user or its database is longer than 63 characters");
    }
    if ours(&user) {
        return Err("Its user is named like the logins that Oxarium makes");
    }
    Ok(Access { user, password, database })
}

/// `<name>.<14 small letters and digits, a letter first>`: the database router looks for such a
/// login in a database of the project, and never in one that is provided for an app.
fn ours(user: &str) -> bool {
    user.rsplit_once('.').is_some_and(|(name, id)| {
        let small = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        !name.is_empty() && id.len() == 14 && id.starts_with(|c: char| c.is_ascii_lowercase()) && id.bytes().all(small)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn images() {
        for text in [
            "postgres",
            "postgres:17-alpine",
            "library/postgres:16",
            "docker.io/postgres:16",
            "docker.io/library/postgres:16",
            "public.ecr.aws/docker/library/postgres:16",
            "localhost:5000/postgres",
            "postgres:16@sha256:0123",
            "postgres@sha256:0123",
        ] {
            assert_eq!(image(text), Some(Image::Plain), "{text}");
        }
        for text in ["pgvector/pgvector:pg17", "ghcr.io/pgvector/pgvector"] {
            assert_eq!(image(text), Some(Image::Vector), "{text}");
        }
        for text in [
            "supabase/postgres:17",
            "ghcr.io/immich-app/postgres:16",
            "bitnami/postgresql",
            "postgis/postgis",
            "tensorchord/pgvecto-rs",
            "example.com/me/pgvector",
            "postgres-exporter",
            "",
        ] {
            assert_eq!(image(text), None, "{text}");
        }
    }

    #[test]
    fn logins_of_our_own() {
        for user in ["app.abcdefghij0123", "a.b.abcdefghijklmn"] {
            assert!(ours(user), "{user}");
        }
        for user in
            ["app", "app.short", "app.0bcdefghij0123", "app.Abcdefghij0123", ".abcdefghij0123", "abcdefghij0123"]
        {
            assert!(!ours(user), "{user}");
        }
    }
}
