//! What somebody has in their hands for the tests with two projects: an authenticator app and a passkey, each on the
//! books already as if they had added it.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use oxarium_backend::crypto::Aad;
use oxarium_backend::enduser::factors::Enrolment;
use oxarium_backend::enduser::webauthn::Place;
use oxarium_backend::totp;
use serde_json::json;
use uuid::Uuid;

use crate::common::authenticator::{Passkey, Says, encode};
use crate::common::stack::HOST;
use crate::two_projects::{EMAIL, Site};

/// The origin of the sign-in pages.
pub const PAGES: &str = "https://kopi.auth.example.test";

/// The code that the authenticator app with `secret` shows so many seconds from now.
pub fn shown(secret: &str, seconds: i64) -> String {
    let at = totp::now_unix().checked_add_signed(seconds).unwrap();
    totp::generate(totp::decode_secret(secret).unwrap(), at).unwrap()
}

impl Site {
    /// Gives the person, or their account in `project`, an authenticator app: its secret.
    pub async fn authenticator_app(&self, project: Option<Uuid>) -> String {
        let new = Enrolment::new().unwrap();
        let secret = new.secret();
        let aad = Aad::EndUserFactor { workspace_id: self.stack.owner.workspace_id, factor_id: new.id };
        let sealed = self.stack.app.state.keyring.seal(&totp::decode_secret(&secret).unwrap(), aad).unwrap();
        let add = "INSERT INTO auth_private.factors (id, user_id, project_id, kind, key_id, sealed, verified_at) \
                   SELECT $1, id, $2, 'totp', $3, $4, now() FROM auth.users WHERE email = $5";
        let add = sqlx::query(add).bind(new.id).bind(project).bind(&sealed.key_id).bind(&sealed.blob).bind(EMAIL);
        assert_eq!(add.execute(&mut self.stack.admin().await).await.unwrap().rows_affected(), 1);
        secret
    }

    /// Gives `owner` a passkey for the sign-in pages, or their account in `project` one. It is bound to the name of
    /// those pages, unless the device says another.
    pub async fn passkey(&self, owner: Uuid, project: Option<Uuid>, says: &Says) -> Passkey {
        let name = says.name.as_deref().unwrap_or(HOST);
        let options = json!({
            "challenge": encode(b"anything"),
            "rp": { "id": name },
            "user": { "id": encode(owner.to_string().as_bytes()) },
        });
        let (passkey, answer) = Passkey::create(&options, says);
        let origins = [says.origin.clone()];
        let place = Place { name, origins: &origins, verified: false };
        let new = place.added(&serde_json::from_value(answer).unwrap()).unwrap();
        let add = "INSERT INTO auth_private.factors (id, user_id, project_id, kind, name, verified_at, credential_id, \
                                                     public_key, rp_id, sign_count, transports, aaguid, \
                                                     backup_eligible, backed_up, holder_checked) \
                   VALUES ($1, $2, $3, 'passkey', 'Phone', now(), $4, $5, $6, $7, $8, $9, $10, $11, $12)";
        sqlx::query(add)
            .bind(Uuid::now_v7())
            .bind(owner)
            .bind(project)
            .bind(&new.credential_id)
            .bind(&new.public_key)
            .bind(name)
            .bind(new.sign_count)
            .bind(json!(new.transports))
            .bind(new.aaguid)
            .bind(new.backup_eligible)
            .bind(new.backed_up)
            .bind(new.verified)
            .execute(&mut self.stack.admin().await)
            .await
            .unwrap();
        passkey
    }

    /// The workspace's sign-in methods, with or without passkeys.
    pub async fn allow_passkeys(&self, passkey: bool) {
        let (app, owner) = (&self.stack.app, &self.stack.owner);
        let methods = json!({ "password": true, "email_code": true, "passkey": passkey });
        let body = json!({ "enabled": true, "slug": "kopi", "methods": methods });
        let path = format!("/v1/workspaces/{}/auth", owner.workspace_id);
        app.put(&path, &owner.auth, body).await.assert(http::StatusCode::OK, "");
    }

    /// The id of the person, and of their accounts.
    pub async fn person(&self) -> Uuid {
        self.stack.text(format!("SELECT id::text FROM auth.users WHERE email = '{EMAIL}'")).await.parse().unwrap()
    }
}
