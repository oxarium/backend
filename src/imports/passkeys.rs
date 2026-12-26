//! The passkeys of a source's users (migration.md "Auth users"). A passkey opens only the name that it was added
//! under, and that name stands in the source's settings, not in its database. So they come without one: a device signs
//! the name at every sign-in, and the first that the project takes says which it is
//! ([`Passkey`](crate::enduser::factors::Passkey)).
//!
//! The source does not keep either whether a device had checked who holds it when its passkey was added. Such a passkey
//! opens a session at `aal1`, as it did there.

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::users::{Columns, EACH_MAX, name_of};
use crate::enduser::factors::MAX_PASSKEYS;
use crate::enduser::webauthn;

/// Bytes of a public key that are read: one with 4096 bits has 528.
const KEY_MAX: usize = 1024;

/// A passkey as the source has it.
#[derive(Deserialize)]
pub(super) struct SourcePasskey {
    id: Uuid,
    name: Option<String>,
    /// In hex, like the key, and missing where it is longer than one can be.
    credential_id: Option<String>,
    public_key: Option<String>,
    aaguid: Option<Uuid>,
    sign_count: Option<i64>,
    transports: Option<Value>,
    backup_eligible: Option<bool>,
    backed_up: Option<bool>,
    created_at: Option<String>,
    last_used_at: Option<String>,
}

/// One that comes along.
#[derive(Serialize)]
pub(super) struct NewPasskey {
    id: Uuid,
    /// Its id where the workspace has the source's already: a source may be imported into two projects.
    other_id: Uuid,
    name: String,
    credential_id: String,
    public_key: String,
    aaguid: Option<Uuid>,
    sign_count: u32,
    transports: Vec<String>,
    backup_eligible: bool,
    backed_up: bool,
    created_at: Option<String>,
    last_used_at: Option<String>,
}

impl NewPasskey {
    /// None where the project could not check what its device signs.
    fn new(there: SourcePasskey) -> Option<Self> {
        let (credential_id, public_key) = (there.credential_id?, there.public_key?);
        let bytes = |hex: &str| HEXLOWER.decode(hex.as_bytes()).ok();
        let (id, key) = (bytes(&credential_id)?, bytes(&public_key)?);
        if !(1..=webauthn::ID_MAX).contains(&id.len()) || !webauthn::readable(&key) {
            return None;
        }
        let sign_count = u32::try_from(there.sign_count?).ok()?;
        let said = there.transports.as_ref().and_then(Value::as_array).into_iter().flatten();
        let said: Vec<String> = said.filter_map(Value::as_str).map(str::to_owned).collect();
        let name = name_of(there.name);
        Some(Self {
            id: there.id,
            other_id: Uuid::now_v7(),
            name: if name.is_empty() {
                webauthn::first_name(there.aaguid.unwrap_or_default()).to_owned()
            } else {
                name
            },
            credential_id,
            public_key,
            aaguid: there.aaguid,
            sign_count,
            transports: webauthn::transports(&said),
            backup_eligible: there.backup_eligible.unwrap_or_default(),
            backed_up: there.backed_up.unwrap_or_default(),
            created_at: there.created_at,
            last_used_at: there.last_used_at,
        })
    }
}

/// Those of a user that come along: as many as an account may have here, the ones that were used last.
pub(super) fn along(there: Vec<SourcePasskey>) -> Vec<NewPasskey> {
    there.into_iter().filter_map(NewPasskey::new).take(MAX_PASSKEYS).collect()
}

/// SQL: the passkeys of the user `u` ([`SourcePasskey`]), the one that was used last first. A source from before
/// passkeys has no table of them.
pub(super) fn of_user_sql(columns: &Columns) -> String {
    const TABLE: &str = "webauthn_credentials";
    if !columns.has(TABLE, "user_id") {
        return "'[]'::jsonb".to_owned();
    }
    let column =
        |name: &str, kind: &str| if columns.has(TABLE, name) { format!("w.{name}") } else { format!("NULL::{kind}") };
    let hex = |name: &str, most: usize| {
        let bytes = column(name, "bytea");
        format!("CASE WHEN octet_length({bytes}) <= {most} THEN encode({bytes}, 'hex') END")
    };
    let transports = column("transports", "jsonb");
    let used = format!("coalesce({}, {})", column("last_used_at", "timestamptz"), column("created_at", "timestamptz"));
    format!(
        "(SELECT coalesce(jsonb_agg(p.passkey ORDER BY p.place), '[]'::jsonb) \
            FROM (SELECT row_number() OVER (ORDER BY {used} DESC NULLS LAST, w.id) AS place, \
                         jsonb_build_object( \
                           'id', w.id, 'name', left({name}, 200), 'credential_id', {credential_id}, \
                           'public_key', {public_key}, 'aaguid', {aaguid}, 'sign_count', {sign_count}, \
                           'transports', CASE WHEN octet_length({transports}::text) <= 500 THEN {transports} END, \
                           'backup_eligible', {backup_eligible}, 'backed_up', {backed_up}, \
                           'created_at', {created_at}, 'last_used_at', {last_used_at}) AS passkey \
                    FROM auth.{TABLE} w WHERE w.user_id = u.id ORDER BY place LIMIT {EACH_MAX}) p)",
        name = column("friendly_name", "text"),
        credential_id = hex("credential_id", webauthn::ID_MAX),
        public_key = hex("public_key", KEY_MAX),
        aaguid = column("aaguid", "uuid"),
        sign_count = column("sign_count", "bigint"),
        backup_eligible = column("backup_eligible", "boolean"),
        backed_up = column("backed_up", "boolean"),
        created_at = column("created_at", "timestamptz"),
        last_used_at = column("last_used_at", "timestamptz"),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A key as devices write one, of the kind that most of them make.
    fn key() -> String {
        let (x, y) = ("61".repeat(32), "62".repeat(32));
        format!("a5010203262001215820{x}225820{y}")
    }

    /// A passkey like those of the source, and what `differs`.
    fn there(differs: Value) -> SourcePasskey {
        let mut passkey = json!({
            "id": Uuid::now_v7(), "name": "Phone", "credential_id": "0aff", "public_key": key(), "aaguid": null,
            "sign_count": 7, "transports": ["internal", "hybrid"], "backup_eligible": true, "backed_up": false,
            "created_at": "2026-04-01T00:00:00+00:00", "last_used_at": null,
        });
        for (key, value) in differs.as_object().unwrap() {
            passkey[key] = value.clone();
        }
        serde_json::from_value(passkey).unwrap()
    }

    fn one(differs: Value) -> Option<NewPasskey> {
        along(vec![there(differs)]).pop()
    }

    #[test]
    fn a_passkey_comes_as_the_source_has_it() {
        let phone = one(json!({})).unwrap();
        assert_eq!((phone.name.as_str(), phone.credential_id.as_str(), phone.sign_count), ("Phone", "0aff", 7));
        assert_eq!((&phone.public_key, phone.transports.join(" ")), (&key(), "internal hybrid".to_owned()));
        assert!(phone.backup_eligible && !phone.backed_up && phone.id != phone.other_id);
        // Without a name there it is called after what keeps it. A longer one is cut, and of the ways to reach its
        // device only words come.
        assert_eq!(one(json!({ "name": "\u{7}" })).unwrap().name, "Passkey");
        let of_apple = json!({ "name": null, "aaguid": "fbfc3007-154e-4ecc-8c0b-6e020557d7bd" });
        assert_eq!(one(of_apple).unwrap().name, "Apple Passwords");
        assert_eq!(one(json!({ "name": "n".repeat(130) })).unwrap().name.len(), 120);
        for (said, kept) in
            [(json!(["usb", 5, "<b>"]), vec!["usb"]), (json!({ "usb": 1 }), vec![]), (json!(null), vec![])]
        {
            assert_eq!(one(json!({ "transports": said })).unwrap().transports, kept);
        }
    }

    #[test]
    fn one_that_nobody_could_check_stays_behind() {
        for (what, value) in [
            ("credential_id", json!(null)),
            ("credential_id", json!("")),
            ("credential_id", json!("0AFF")),
            ("credential_id", json!("00".repeat(1024))),
            ("public_key", json!(null)),
            ("public_key", json!("00")),
            ("public_key", json!(format!("{}00", key()))),
            ("sign_count", json!(null)),
            ("sign_count", json!(-1)),
            ("sign_count", json!(1_u64 << 32)),
        ] {
            assert!(one(json!({ what: value.clone() })).is_none(), "{what} {value}");
        }
        assert!(one(json!({ "credential_id": "00".repeat(1023), "sign_count": u32::MAX })).is_some());
        // As many as an account may have, the first of the list, and one that cannot come takes nobody's place.
        let mut many: Vec<SourcePasskey> = (0..12).map(|n| there(json!({ "name": format!("{n}") }))).collect();
        many[0].public_key = None;
        let come: Vec<String> = along(many).into_iter().map(|passkey| passkey.name).collect();
        assert_eq!((come.len(), come[0].as_str(), come[9].as_str()), (MAX_PASSKEYS, "1", "10"));
    }

    #[test]
    fn a_source_from_before_passkeys_is_asked_for_none() {
        assert_eq!(of_user_sql(&Columns::default()), "'[]'::jsonb");
    }
}
