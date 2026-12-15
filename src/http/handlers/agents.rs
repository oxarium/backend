//! Agent documents (AG-06): `/llms.txt`, `/llms-full.txt` (built by
//! `scripts/gen_llms.py` at release time and compiled in) and a project's
//! `agents.md`.

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use http::header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, VARY};
use serde::Deserialize;

use crate::error::{AppError, AppResult};
use crate::http::extract::Auth;
use crate::http::handlers::path_id;
use crate::service::agents_md;
use crate::state::AppState;

const LLMS: &str = include_str!("../../docs/llms.txt");
const LLMS_FULL: &str = include_str!("../../docs/llms-full.txt");
const LLMS_FULL_GZ: &[u8] = include_bytes!("../../docs/llms-full.txt.gz");
const TEXT: &str = "text/plain; charset=utf-8";
const CACHE: &str = "public, max-age=3600";

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers.get_all(ACCEPT_ENCODING).iter().filter_map(|v| v.to_str().ok()).any(|v| {
        v.split(',').any(|part| {
            let mut it = part.split(';');
            let name = it.next().unwrap_or("").trim();
            let zero = it.any(|p| matches!(p.trim(), "q=0" | "q=0.0" | "q=0.00" | "q=0.000"));
            (name.eq_ignore_ascii_case("gzip") || name == "*") && !zero
        })
    })
}

pub async fn llms() -> Response {
    ([(CONTENT_TYPE, TEXT), (CACHE_CONTROL, CACHE)], LLMS).into_response()
}

pub async fn llms_full(headers: HeaderMap) -> Response {
    if accepts_gzip(&headers) {
        return (
            [(CONTENT_TYPE, TEXT), (CACHE_CONTROL, CACHE), (CONTENT_ENCODING, "gzip"), (VARY, "accept-encoding")],
            LLMS_FULL_GZ,
        )
            .into_response();
    }
    ([(CONTENT_TYPE, TEXT), (CACHE_CONTROL, CACHE), (VARY, "accept-encoding")], LLMS_FULL).into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct AgentsQuery {
    pub environment_id: Option<String>,
}

pub async fn agents_md(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<AgentsQuery>,
) -> AppResult<impl IntoResponse> {
    let environment_id = match query.environment_id.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => Some(
            crate::validation::parse_uuid(raw).ok_or_else(|| AppError::field("environment_id", "invalid_format"))?,
        ),
    };
    let md = agents_md::render(&state, &caller, path_id(&project_id)?, environment_id).await?;
    Ok(([(CONTENT_TYPE, "text/markdown; charset=utf-8"), (CACHE_CONTROL, "private, no-store")], md))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_is_negotiated() {
        let mut h = HeaderMap::new();
        assert!(!accepts_gzip(&h));
        h.insert(ACCEPT_ENCODING, "br, gzip;q=0.8".parse().unwrap());
        assert!(accepts_gzip(&h));
        h.insert(ACCEPT_ENCODING, "gzip;q=0, br".parse().unwrap());
        assert!(!accepts_gzip(&h));
    }

    #[test]
    fn the_compressed_copy_matches_and_fits() {
        use std::io::Read;
        assert!(LLMS_FULL.len() <= 200 * 1024);
        assert!(LLMS_FULL_GZ.starts_with(&[0x1f, 0x8b]));
        assert!(LLMS_FULL_GZ.len() < LLMS_FULL.len());
        // The gzip stream's trailer holds the uncompressed length (mod 2^32).
        let n = LLMS_FULL_GZ.len();
        let mut tail = [0u8; 4];
        (&LLMS_FULL_GZ[n - 4..]).read_exact(&mut tail).unwrap();
        assert_eq!(u32::from_le_bytes(tail) as usize, LLMS_FULL.len(), "rerun scripts/gen_llms.py");
    }
}
