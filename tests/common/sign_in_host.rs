//! The auth runtime served on a loopback port for clients that run outside
//! the test process (supabase-js in node, a browser): a layer gives every request one
//! `Host` (a project's API host for supabase-js) and a fixed peer address, and `/__test/mail?to=`
//! answers the code and the magic link of the last captured mail to that
//! address (`MAIL_CAPTURE=on`).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use axum::Router;
use axum::extract::{RawQuery, Request, State};
use axum::routing::get;
use http::HeaderValue;
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};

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

/// Serves the auth runtime on a loopback port, as `host` or as whatever the client names; its URL.
pub async fn serve(state: AppState, host: Option<&str>) -> String {
    let host = host.map(|host| HeaderValue::from_str(host).unwrap());
    let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
    let app = Router::new()
        .route("/__test/mail", get(last_mail).with_state(state.clone()))
        .merge(oxarium_backend::enduser::runtime::router(state))
        .layer(axum::middleware::map_request(move |mut req: Request| {
            let host = host.clone();
            async move {
                if let Some(host) = host {
                    req.headers_mut().insert(http::header::HOST, host);
                }
                req.extensions_mut().insert(PeerAddr(peer));
                req
            }
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// Runs node in `dir` on a blocking thread, so the server keeps answering it.
pub async fn node(dir: &Path, args: &[&str], envs: Vec<(&'static str, String)>) -> Output {
    let mut command = Command::new("node");
    command.args(args).current_dir(dir).envs(envs);
    let run = tokio::task::spawn_blocking(move || command.output());
    tokio::time::timeout(Duration::from_secs(240), run)
        .await
        .expect("node finished")
        .expect("joined")
        .expect("node ran")
}
