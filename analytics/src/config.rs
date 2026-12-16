//! Settings from the environment (contract/insights.md "Two deployments, one binary").

use std::path::PathBuf;

/// Where the internal API listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listen {
    Unix(PathBuf),
    Tcp(String),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: Listen,
    pub data_dir: PathBuf,
    /// DuckDB `memory_limit`, as DuckDB writes it (`64MB`). With the image's
    /// `MIMALLOC_PURGE_DELAY=0` the shard peaked at 141 MiB under 2 000 ev/s (order 27).
    pub memory_limit: String,
    pub threads: u32,
    pub geo_db: Option<PathBuf>,
    pub retention_days: u32,
    /// TLS on TCP (`OXA_ANALYTICS_TLS`, on unless `off` on a loopback address).
    pub tls: Option<crate::tls::TlsFiles>,
    /// The bearer token for TCP (from `OXA_ANALYTICS_TOKEN_FILE`); never logged.
    pub token: Option<String>,
    /// This shard's id in file names (`part-<shard>-…`); `local` for self-host.
    pub shard: String,
    /// Staged rows that trigger a flush to Parquet. Appends wait while a flush
    /// writes: at 2 000 ev/s, 100 000-row flushes held a batch up to 3.7 s, 25 000-row
    /// ones 1.3 s (order 27); compaction merges the files.
    pub flush_rows: u64,
    /// Seconds between flushes otherwise.
    pub flush_secs: u64,
    /// The bucket every flush is copied to (`OXA_ANALYTICS_S3_*`); none: no
    /// copy, and this shard can neither hand an environment over nor take one.
    pub remote: Option<RemoteConfig>,
}

#[derive(Clone)]
pub struct RemoteConfig {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    /// Never logged.
    pub secret_access_key: String,
    pub path_style: bool,
    /// Prepended to every key; empty or ending in `/`.
    pub prefix: String,
}

impl std::fmt::Debug for RemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

fn remote(get: &impl Fn(&str) -> Option<String>) -> Result<Option<RemoteConfig>, String> {
    let Some(endpoint) = get("OXA_ANALYTICS_S3_ENDPOINT").filter(|v| !v.is_empty()) else { return Ok(None) };
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err("OXA_ANALYTICS_S3_ENDPOINT: an http(s) URL".into());
    }
    let need = |k: &str| get(k).filter(|v| !v.is_empty()).ok_or_else(|| format!("OXA_ANALYTICS_S3_ENDPOINT needs {k}"));
    let prefix = get("OXA_ANALYTICS_S3_PREFIX").unwrap_or_default();
    if !(prefix.is_empty() || prefix.ends_with('/')) || prefix.starts_with('/') {
        return Err("OXA_ANALYTICS_S3_PREFIX: empty, or ending in / (and not starting with one)".into());
    }
    Ok(Some(RemoteConfig {
        endpoint,
        region: get("OXA_ANALYTICS_S3_REGION").unwrap_or_else(|| "auto".into()),
        bucket: need("OXA_ANALYTICS_S3_BUCKET")?,
        access_key_id: need("OXA_ANALYTICS_S3_ACCESS_KEY_ID")?,
        secret_access_key: need("OXA_ANALYTICS_S3_SECRET_ACCESS_KEY")?,
        path_style: get("OXA_ANALYTICS_S3_PATH_STYLE").is_some_and(|v| v == "true" || v == "1"),
        prefix,
    }))
}

fn listen(get: &impl Fn(&str) -> Option<String>) -> Result<Listen, String> {
    Ok(match get("OXA_ANALYTICS_LISTEN").as_deref().unwrap_or("unix:/run/oxarium/analytics.sock") {
        l if l.starts_with("unix:") => Listen::Unix(PathBuf::from(&l[5..])),
        l if l.starts_with("tcp:") => Listen::Tcp(l[4..].to_owned()),
        l => return Err(format!("OXA_ANALYTICS_LISTEN must start with unix: or tcp: (got {l:?})")),
    })
}

/// The data directory and TLS (`OXA_ANALYTICS_TLS`: on unless `off` on a loopback address).
fn tls_settings(
    get: &impl Fn(&str) -> Option<String>,
    listen: &Listen,
) -> Result<(PathBuf, Option<crate::tls::TlsFiles>), String> {
    let data_dir = PathBuf::from(get("OXA_ANALYTICS_DATA_DIR").unwrap_or_else(|| "/var/lib/oxarium/analytics".into()));
    let tls = match (listen, get("OXA_ANALYTICS_TLS").as_deref().unwrap_or("on")) {
        (Listen::Unix(_), _) => None,
        (Listen::Tcp(addr), "off") => {
            let loopback =
                addr.rsplit_once(':').map(|(host, _)| host.trim_start_matches('[').trim_end_matches(']')).is_some_and(
                    |host| host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()),
                );
            if !loopback {
                return Err("OXA_ANALYTICS_TLS=off only on a loopback address".into());
            }
            None
        }
        (Listen::Tcp(_), "on") => Some(match (get("OXA_ANALYTICS_TLS_CERT_FILE"), get("OXA_ANALYTICS_TLS_KEY_FILE")) {
            (Some(cert), Some(key)) => crate::tls::TlsFiles { cert: cert.into(), key: key.into(), generate: false },
            (None, None) => crate::tls::TlsFiles::in_data_dir(&data_dir),
            _ => return Err("OXA_ANALYTICS_TLS_CERT_FILE and OXA_ANALYTICS_TLS_KEY_FILE go together".into()),
        }),
        (_, other) => return Err(format!("OXA_ANALYTICS_TLS must be on or off (got {other:?})")),
    };
    Ok((data_dir, tls))
}

/// Only what `oxa-analytics fingerprint` needs (no token yet).
pub fn tls_from_env() -> Result<Option<crate::tls::TlsFiles>, String> {
    let get = |k: &str| std::env::var(k).ok();
    Ok(tls_settings(&get, &listen(&get)?)?.1)
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from(|k| std::env::var(k).ok())
    }

    pub fn from(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let listen = listen(&get)?;
        // Only TCP takes a token: a unix socket is guarded by its file mode, and the
        // image sets the file for TCP, so a unix listener ignores it (as an empty value).
        let token_file = get("OXA_ANALYTICS_TOKEN_FILE").filter(|p| !p.is_empty() && matches!(listen, Listen::Tcp(_)));
        let token = match token_file {
            Some(path) => {
                let raw = std::fs::read_to_string(&path).map_err(|e| format!("OXA_ANALYTICS_TOKEN_FILE: {e}"))?;
                let token = raw.trim().to_owned();
                if token.len() < 32 {
                    return Err("OXA_ANALYTICS_TOKEN_FILE: the token must be at least 32 characters".into());
                }
                Some(token)
            }
            None => None,
        };
        if matches!(listen, Listen::Tcp(_)) && token.is_none() {
            return Err("OXA_ANALYTICS_LISTEN=tcp:… needs OXA_ANALYTICS_TOKEN_FILE".into());
        }
        let memory_limit = get("OXA_ANALYTICS_MEMORY_LIMIT").unwrap_or_else(|| "64MB".into());
        if !memory_limit.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("OXA_ANALYTICS_MEMORY_LIMIT: a size such as 128MB".into());
        }
        let (data_dir, tls) = tls_settings(&get, &listen)?;
        let shard = get("OXA_ANALYTICS_SHARD").unwrap_or_else(|| "local".into());
        if shard.is_empty() || shard.len() > 40 || !shard.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err("OXA_ANALYTICS_SHARD: letters, digits and '-', at most 40".into());
        }
        Ok(Self {
            listen,
            data_dir,
            tls,
            memory_limit,
            threads: num(&get, "OXA_ANALYTICS_THREADS", 1, 1..=16)?,
            geo_db: get("OXA_ANALYTICS_GEO_DB").map(PathBuf::from),
            retention_days: num(&get, "OXA_ANALYTICS_RETENTION_DAYS", 760, 1..=3650)?,
            token,
            shard,
            flush_rows: u64::from(num(&get, "OXA_ANALYTICS_FLUSH_ROWS", 25_000, 1..=10_000_000)?),
            flush_secs: u64::from(num(&get, "OXA_ANALYTICS_FLUSH_SECS", 300, 1..=3600)?),
            remote: remote(&get)?,
        })
    }
}

fn num(
    get: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: u32,
    range: std::ops::RangeInclusive<u32>,
) -> Result<u32, String> {
    match get(key) {
        None => Ok(default),
        Some(v) => match v.parse::<u32>() {
            Ok(n) if range.contains(&n) => Ok(n),
            _ => Err(format!("{key} must be a number in {}..={}", range.start(), range.end())),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Config, String> {
        let map: std::collections::HashMap<String, String> =
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        Config::from(|k| map.get(k).cloned())
    }

    #[test]
    fn defaults_and_tcp_needs_a_token() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.listen, Listen::Unix("/run/oxarium/analytics.sock".into()));
        assert_eq!((c.memory_limit.as_str(), c.threads, c.retention_days), ("64MB", 1, 760));
        assert!(cfg(&[("OXA_ANALYTICS_LISTEN", "tcp:0.0.0.0:8700")]).unwrap_err().contains("TOKEN_FILE"));
        // The image's token file, absent, does not stop a unix listener (compose's local shard).
        let unix =
            cfg(&[("OXA_ANALYTICS_TOKEN_FILE", "/run/secrets/none"), ("OXA_ANALYTICS_LISTEN", "unix:/tmp/a.sock")]);
        assert!(unix.unwrap().token.is_none());
        assert!(cfg(&[("OXA_ANALYTICS_TOKEN_FILE", ""), ("OXA_ANALYTICS_LISTEN", "tcp:0.0.0.0:8700")]).is_err());
        assert!(cfg(&[("OXA_ANALYTICS_MEMORY_LIMIT", "1GB; DROP")]).is_err());
        assert!(cfg(&[("OXA_ANALYTICS_THREADS", "0")]).is_err());
        assert!(c.remote.is_none());
        let s3 = [
            ("OXA_ANALYTICS_S3_ENDPOINT", "https://r2.example"),
            ("OXA_ANALYTICS_S3_BUCKET", "b"),
            ("OXA_ANALYTICS_S3_ACCESS_KEY_ID", "k"),
            ("OXA_ANALYTICS_S3_SECRET_ACCESS_KEY", "very-secret"),
            ("OXA_ANALYTICS_S3_PREFIX", "analytics/"),
        ];
        let r = cfg(&s3).unwrap().remote.unwrap();
        assert_eq!((r.region.as_str(), r.prefix.as_str(), r.path_style), ("auto", "analytics/", false));
        assert!(!format!("{r:?}").contains("very-secret"));
        assert!(cfg(&s3[..2]).unwrap_err().contains("ACCESS_KEY_ID"));
        assert!(cfg(&[s3[0], s3[1], s3[2], s3[3], ("OXA_ANALYTICS_S3_PREFIX", "no-slash")]).is_err());
    }
    #[test]
    fn tcp_is_tls_unless_off_on_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("t");
        std::fs::write(&token, "x".repeat(40)).unwrap();
        let token = token.to_str().unwrap();
        let tcp = |addr: &str, extra: &[(&'static str, &'static str)]| {
            let mut pairs = vec![
                ("OXA_ANALYTICS_LISTEN", addr),
                ("OXA_ANALYTICS_TOKEN_FILE", token),
                ("OXA_ANALYTICS_DATA_DIR", "/d"),
            ];
            pairs.extend_from_slice(extra);
            cfg(&pairs)
        };
        let made = tcp("tcp:0.0.0.0:8700", &[]).unwrap().tls.unwrap();
        assert_eq!((made.cert, made.generate), (PathBuf::from("/d/tls/cert.pem"), true));
        assert!(cfg(&[]).unwrap().tls.is_none(), "unix: needs none");
        assert!(tcp("tcp:127.0.0.1:8700", &[("OXA_ANALYTICS_TLS", "off")]).unwrap().tls.is_none());
        assert!(tcp("tcp:[::1]:8700", &[("OXA_ANALYTICS_TLS", "off")]).unwrap().tls.is_none());
        assert!(tcp("tcp:10.0.0.5:8700", &[("OXA_ANALYTICS_TLS", "off")]).unwrap_err().contains("loopback"));
        let given = [("OXA_ANALYTICS_TLS_CERT_FILE", "/c.pem"), ("OXA_ANALYTICS_TLS_KEY_FILE", "/k.pem")];
        let files = tcp("tcp:0.0.0.0:8700", &given).unwrap().tls.unwrap();
        assert_eq!((files.cert, files.generate), (PathBuf::from("/c.pem"), false));
        assert!(tcp("tcp:0.0.0.0:8700", &given[..1]).unwrap_err().contains("go together"));
    }
}
