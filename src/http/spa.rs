//! Optional static dashboard (`DASHBOARD_DIR`): serves the built SPA at `/`
//! with an `index.html` fallback for client-side routes. API paths never
//! fall through to the SPA.
//!
//! Security and cache headers come from the build's `_headers` file, the same
//! file Cloudflare applies, so self-hosted and edge deployments serve identical
//! policies (including the CSP script hashes SvelteKit generates). Without that
//! file a strict built-in policy is used.

use std::path::Path;

use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use http::header::CACHE_CONTROL;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};

use crate::error::AppError;
use crate::http::middleware::SpaResponse;

const HEADERS_FILE: &str = "_headers";
const MAX_HEADERS_FILE: u64 = 64 * 1024;

const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
                           img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; \
                           base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

/// Path pattern of a `_headers` rule: exact, or a prefix ending in `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    Exact(String),
    Prefix(String),
}

impl Pattern {
    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(p) => path == p,
            Self::Prefix(p) => path.starts_with(p.as_str()),
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    pattern: Pattern,
    detach: Vec<HeaderName>,
    set: Vec<(HeaderName, HeaderValue)>,
}

/// The subset of the Cloudflare `_headers` format the dashboard build uses:
/// a path line (`/*`, `/prefix/*` or an exact path) followed by indented
/// `Name: value` lines, and `! Name` to drop a header set by an earlier rule.
/// Matching rules apply in file order; a later value replaces an earlier one.
#[derive(Debug, Clone)]
pub struct HeaderRules(Vec<Rule>);

impl HeaderRules {
    /// Reads `<dir>/_headers` if present. `Ok(None)` when the file does not exist.
    pub fn load(dir: &Path) -> Result<Option<Self>, String> {
        let path = dir.join(HEADERS_FILE);
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        if meta.len() > MAX_HEADERS_FILE {
            return Err(format!("{} is larger than {MAX_HEADERS_FILE} bytes", path.display()));
        }
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map(Some).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut rules: Vec<Rule> = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw.trim_end();
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indented = line.len() != trimmed.len();
            if !indented {
                if !trimmed.starts_with('/') {
                    return Err(format!("line {line_no}: expected a path starting with '/'"));
                }
                let pattern = match trimmed.strip_suffix('*') {
                    Some(prefix) => Pattern::Prefix(prefix.to_owned()),
                    None => Pattern::Exact(trimmed.to_owned()),
                };
                rules.push(Rule { pattern, detach: Vec::new(), set: Vec::new() });
                continue;
            }
            let rule = rules.last_mut().ok_or_else(|| format!("line {line_no}: header before any path"))?;
            if let Some(name) = trimmed.strip_prefix('!') {
                let name = HeaderName::from_bytes(name.trim().as_bytes())
                    .map_err(|_| format!("line {line_no}: invalid header name"))?;
                rule.detach.push(name);
                continue;
            }
            let (name, value) =
                trimmed.split_once(':').ok_or_else(|| format!("line {line_no}: expected 'Name: value'"))?;
            let name = HeaderName::from_bytes(name.trim().as_bytes())
                .map_err(|_| format!("line {line_no}: invalid header name"))?;
            let value =
                HeaderValue::from_str(value.trim()).map_err(|_| format!("line {line_no}: invalid header value"))?;
            rule.set.push((name, value));
        }
        if rules.is_empty() {
            return Err("no rules".to_owned());
        }
        Ok(Self(rules))
    }

    fn apply(&self, path: &str, headers: &mut HeaderMap) {
        for rule in self.0.iter().filter(|rule| rule.pattern.matches(path)) {
            for name in &rule.detach {
                headers.remove(name);
            }
            for (name, value) in &rule.set {
                headers.insert(name.clone(), value.clone());
            }
        }
    }

    /// Strict policy used when the build ships no `_headers` file.
    fn builtin() -> Self {
        let all = [
            ("content-security-policy", DEFAULT_CSP),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "strict-origin-when-cross-origin"),
            ("cross-origin-opener-policy", "same-origin"),
            ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
        ];
        let immutable = [("cache-control", "public, max-age=31536000, immutable")];
        let rule = |pattern: Pattern, headers: &[(&'static str, &'static str)]| Rule {
            pattern,
            detach: Vec::new(),
            set: headers.iter().map(|(n, v)| (HeaderName::from_static(n), HeaderValue::from_static(v))).collect(),
        };
        Self(vec![
            rule(Pattern::Prefix("/".into()), &all),
            rule(Pattern::Prefix("/_app/immutable/".into()), &immutable),
            rule(Pattern::Prefix("/assets/".into()), &immutable),
        ])
    }
}

#[derive(Clone)]
pub struct Spa {
    files: ServeDir,
    index: ServeFile,
    rules: std::sync::Arc<HeaderRules>,
}

pub fn is_api_path(path: &str) -> bool {
    path == "/v1" || path.starts_with("/v1/") || path == "/healthz" || path == "/readyz"
}

impl Spa {
    /// `_headers` was already validated at config load; a failure here can only
    /// come from the file changing underneath us, so fall back to the strict default.
    pub fn new(dir: &Path) -> Self {
        let files = ServeDir::new(dir).precompressed_br().precompressed_gzip().append_index_html_on_directories(true);
        let index = ServeFile::new(dir.join("index.html"));
        let rules = match HeaderRules::load(dir) {
            Ok(Some(rules)) => rules,
            Ok(None) => HeaderRules::builtin(),
            Err(error) => {
                tracing::error!(%error, "dashboard _headers unreadable; using built-in policy");
                HeaderRules::builtin()
            }
        };
        Self { files, index, rules: std::sync::Arc::new(rules) }
    }

    /// Files (anything with an extension, and `assets/`) are served as-is and
    /// 404 when missing; every other path is a client-side route.
    fn is_file_path(path: &str) -> bool {
        path.starts_with("/assets/")
            || path.starts_with("/_app/")
            || path.rsplit('/').next().is_some_and(|last| last.contains('.'))
    }

    pub async fn serve(self, req: Request) -> Response {
        if is_api_path(req.uri().path()) {
            return AppError::not_found().into_response();
        }
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return http::StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        let path = req.uri().path().to_owned();
        // The headers file itself is deployment metadata, not content.
        if path == "/_headers" {
            return AppError::not_found().into_response();
        }
        let served = if path == "/" || Self::is_file_path(&path) {
            self.files.oneshot(req).await.map(|r| r.map(Body::new))
        } else {
            self.index.oneshot(req).await.map(|r| r.map(Body::new))
        };
        let response = match served {
            Ok(response) => response,
            Err(never) => match never {},
        };
        let mut response = response.into_response();
        let success = response.status().is_success();
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        self.rules.apply(&path, headers);
        // Never let an error page be cached as if it were an immutable asset.
        if !success {
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        }
        response.extensions_mut().insert(SpaResponse);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# comment\n/*\n  Content-Security-Policy: default-src 'none'; script-src 'self' 'sha256-abc='\n  X-Frame-Options: DENY\n  Cache-Control: no-cache\n\n/_app/immutable/*\n  ! Cache-Control\n  Cache-Control: public, max-age=31536000, immutable\n";

    #[test]
    fn parses_and_applies_in_order() {
        let Ok(rules) = HeaderRules::parse(SAMPLE) else { panic!("sample must parse") };
        let mut headers = HeaderMap::new();
        rules.apply("/login", &mut headers);
        assert_eq!(headers["cache-control"], "no-cache");
        assert!(headers["content-security-policy"].to_str().is_ok_and(|csp| csp.contains("sha256-abc=")));

        let mut headers = HeaderMap::new();
        rules.apply("/_app/immutable/entry/start.js", &mut headers);
        assert_eq!(headers["cache-control"], "public, max-age=31536000, immutable");
        assert_eq!(headers["x-frame-options"], "DENY");
    }

    #[test]
    fn rejects_malformed_files() {
        assert!(HeaderRules::parse("  X-Frame-Options: DENY\n").is_err());
        assert!(HeaderRules::parse("/*\n  Bad Header: x\n").is_err());
        assert!(HeaderRules::parse("/*\n  X-Test: bad\u{7f}value\n").is_err());
        assert!(HeaderRules::parse("nonsense\n").is_err());
        assert!(HeaderRules::parse("# only comments\n").is_err());
    }

    #[test]
    fn exact_pattern_matches_only_that_path() {
        let Ok(rules) = HeaderRules::parse("/login\n  X-Test: 1\n") else { panic!("rule must parse") };
        let mut headers = HeaderMap::new();
        rules.apply("/login/extra", &mut headers);
        assert!(headers.get("x-test").is_none());
        rules.apply("/login", &mut headers);
        assert_eq!(headers["x-test"], "1");
    }
}
