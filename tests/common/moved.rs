//! Sessions of a Supabase project, as that server gives them out and as they stand here afterwards: for the tests of
//! what comes along when a project moves.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use oxarium_backend::crypto::sha256;
use oxarium_backend::enduser::flow::{Macs, runtime_key};
use oxarium_backend::enduser::moved::{Opener, Openers};
use sha2::Sha256;
use uuid::Uuid;

use crate::common::stack::Stack;

/// A refresh token as that server signs it with the key of its session: 0, the session, the counter in base 128, 16
/// bytes of the HMAC and 4 of the SHA-256 of all that.
pub fn signed(session: Uuid, counter: u64, key: &[u8]) -> String {
    let mut token = vec![0];
    token.extend_from_slice(session.as_bytes());
    let mut rest = counter;
    while rest >= 0x80 {
        token.push(u8::try_from(rest & 0x7f).unwrap() | 0x80);
        rest >>= 7;
    }
    token.push(u8::try_from(rest).unwrap());
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(&token);
    token.extend_from_slice(&mac.finalize().into_bytes()[..16]);
    let checksum = sha256(&token);
    token.extend_from_slice(&checksum[..4]);
    BASE64URL_NOPAD.encode(&token)
}

/// What makes the first rows of the tokens of `project`'s sessions.
pub async fn macs(stack: &Stack) -> Macs {
    Macs::new(runtime_key(&stack.app.state).await.unwrap(), stack.owner.workspace_id)
}

pub fn openers<'a>(stack: &'a Stack, macs: &'a Macs, project: Uuid) -> Openers<'a> {
    Openers { keyring: &stack.app.state.keyring, macs, workspace_id: stack.owner.workspace_id, project }
}

/// A session of `user`'s account in `project` (its publishable key is `key`) as an import writes it, begun on 1 March
/// 2025. It ends at `not_after` (SQL).
pub async fn session(stack: &Stack, project: Uuid, key: &str, user: Uuid, opener: &Opener, not_after: &str) -> Uuid {
    let sql = format!(
        "WITH session AS ( \
           INSERT INTO auth_private.sessions (id, user_id, project_id, token_hash, amr, auth_time, not_after, \
                                              expires_at) \
           SELECT $1, $2, $3, sha256(uuid_send($1)), '{{import}}', '2025-03-01T00:00:00Z', x.ends, \
                  least(now() + interval '30 days', x.ends) \
             FROM (SELECT ({not_after})::timestamptz AS ends) x RETURNING id) \
         INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, parent_hash, moved, user_id, session_id, \
                                                  client_id, project_id, scope, env, expires_at) \
         SELECT $4, $4, decode($5, 'hex'), decode($6, 'hex'), $7::jsonb, $2, id, $8, $3, 'openid email profile', \
                'production', now() + interval '30 days' FROM session"
    );
    let id = Uuid::now_v7();
    let added = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(user)
        .bind(project)
        .bind(opener.token_id)
        .bind(&opener.mac)
        .bind(&opener.parent)
        .bind(serde_json::to_string(&opener.kept).unwrap())
        .bind(key)
        .execute(&mut stack.admin().await)
        .await
        .unwrap();
    assert_eq!(added.rows_affected(), 1);
    id
}
