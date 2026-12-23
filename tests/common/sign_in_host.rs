//! The sign-in host served on a loopback port for clients that run outside
//! the test process (supabase-js in node): a layer gives every request the
//! workspace's `Host` and a fixed peer address, and `/__test/mail?to=`
//! answers the code and the magic link of the last captured mail to that
//! address (`MAIL_CAPTURE=on`).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{RawQuery, Request, State};
use axum::routing::get;
use http::HeaderValue;
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};

use super::stack::HOST;

/// The code and the magic link of the last captured mail to `?to=`.
async fn last_mail(State(state): State<AppState>, RawQuery(query): RawQuery) -> axum::Json<Value> {
    let to: String = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "to")
        .map(|(_, v)| v.to_lowercase())
        .unwrap_or_default();
    let mail = state.mailer.captured().into_iter().rev().find(|m| m.to == to);
    let Some(mail) = mail else { return axum::Json(json!({})) };
    let code = mail.text.lines().map(str::trim).find(|l| l.len() == 6 && l.bytes().all(|b| b.is_ascii_digit()));
    let link = mail.text.split_whitespace().find(|w| w.starts_with("https://") && w.contains("token="));
    axum::Json(json!({ "code": code, "link": link }))
}

/// Serves the sign-in host on a loopback port; its URL.
pub async fn serve(state: AppState) -> String {
    let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
    let app = Router::new()
        .route("/__test/mail", get(last_mail).with_state(state.clone()))
        .merge(oxarium_backend::enduser::runtime::router(state))
        .layer(axum::middleware::map_request(move |mut req: Request| async move {
            req.headers_mut().insert(http::header::HOST, HeaderValue::from_static(HOST));
            req.extensions_mut().insert(PeerAddr(peer));
            req
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}
