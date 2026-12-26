//! What a browser hands over for a passkey, which anybody may send: the whole of it, and its parts inside an answer
//! that is right otherwise. Never a panic, and a key that is taken can be read again.
#![no_main]

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use libfuzzer_sys::fuzz_target;
use oxarium_backend::enduser::webauthn::{Answer, Kept, Place, readable};
use serde_json::{Value, json};

const NAME: &str = "app.example";
const ORIGIN: &str = "https://app.example";
/// SHA-256 of [`NAME`], with which everything begins that a device says.
const NAME_HASH: &[u8] = b"56d982012de18edf08cf57d8d94b5e81a97199d3eb14f23b7c2b75c5c75f546d";

fn answer(id: &[u8], response: Value) -> Answer {
    let id = BASE64URL_NOPAD.encode(id);
    let whole = json!({ "id": id, "rawId": id, "type": "public-key", "response": response });
    serde_json::from_value(whole).expect("the shape of an answer")
}

/// What the browser says of the page that asked.
fn client(purpose: &str) -> String {
    let said = json!({ "type": purpose, "challenge": "AAAA", "origin": ORIGIN });
    BASE64URL_NOPAD.encode(said.to_string().as_bytes())
}

/// The envelope of a new passkey around what the device says.
fn envelope(device: &[u8]) -> Vec<u8> {
    let len = u16::try_from(device.len()).unwrap_or(u16::MAX).to_be_bytes();
    [&b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59"[..], &len, device].concat()
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, data)) = data.split_first() else { return };
    let origins = [ORIGIN.to_owned()];
    let place = Place { name: NAME, origins: &origins, verified: false };
    let part = BASE64URL_NOPAD.encode(data);
    match kind % 3 {
        // The whole, as it comes.
        0 => {
            if let Ok(answer) = serde_json::from_slice::<Answer>(data) {
                let _ = (place.added(&answer), place.shown(&answer));
            }
        }
        // The envelope of a new passkey, what the browser says, and a key.
        1 => {
            let new = json!({ "clientDataJSON": client("webauthn.create"), "attestationObject": part });
            let shown = json!({
                "clientDataJSON": part, "authenticatorData": part, "signature": part, "userHandle": part,
            });
            let _ = (place.added(&answer(b"id", new)), place.shown(&answer(b"id", shown)), readable(data));
        }
        // What the device says for the right name: a new passkey, then a sign-in that its key has not signed.
        _ => {
            let name = HEXLOWER.decode(NAME_HASH).expect("a hash");
            // The flags, the counter, what keeps the passkey, the length of its id, the id, the key.
            let Some(len) = data.get(21..23) else { return };
            let Some(id) = data.get(23..23 + usize::from(u16::from_be_bytes([len[0], len[1]]))) else { return };
            let object = BASE64URL_NOPAD.encode(&envelope(&[&name[..], data].concat()));
            let new = json!({ "clientDataJSON": client("webauthn.create"), "attestationObject": object });
            let Ok(new) = place.added(&answer(id, new)) else { return };
            assert_eq!(new.credential_id, id);
            assert!(readable(&new.public_key));
            // Without a key and without anything after it.
            let device = [&name[..], &[data[0] & 0x3f], &data[1..5]].concat();
            let shown = json!({
                "clientDataJSON": client("webauthn.get"), "authenticatorData": BASE64URL_NOPAD.encode(&device),
                "signature": part, "userHandle": "",
            });
            let kept = Kept {
                public_key: &new.public_key,
                sign_count: new.sign_count,
                backup_eligible: new.backup_eligible,
                verified: new.verified,
            };
            let _ = place.shown(&answer(id, shown)).map(|shown| shown.proven(&kept));
        }
    }
});
