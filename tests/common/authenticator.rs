//! The device of a passkey in software, with the browser before it: it makes a pair of keys where a page asks for one,
//! and signs what a page hands it. The two say what is true, unless a test has them say something else.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use data_encoding::BASE64URL_NOPAD;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Somebody was there.
pub const PRESENT: u8 = 0x01;
/// The device has checked who.
pub const VERIFIED: u8 = 0x04;
pub const BACKUP_ELIGIBLE: u8 = 0x08;
pub const BACKED_UP: u8 = 0x10;
/// Set where a passkey is made.
pub const WITH_KEY: u8 = 0x40;
pub const WITH_EXTENSIONS: u8 = 0x80;

/// What browser and device say of one call, beside what the page asked of them.
#[derive(Clone, Debug)]
pub struct Says {
    pub origin: String,
    pub flags: u8,
    /// The name that is signed instead of the one that the page gave.
    pub name: Option<String>,
    /// What stands in the browser's words instead of what belongs there, or beside it.
    pub client: Value,
    /// What the device counts instead of its uses.
    pub count: Option<u32>,
    /// Follows on what the device says.
    pub extensions: Vec<u8>,
    pub aaguid: Uuid,
}

impl Says {
    /// Somebody on a page of `origin` whose phone has looked at them. It copies its passkeys to their other devices.
    pub fn at(origin: &str) -> Self {
        Self {
            origin: origin.to_owned(),
            flags: PRESENT | VERIFIED | BACKUP_ELIGIBLE | BACKED_UP,
            name: None,
            client: json!({}),
            count: None,
            extensions: Vec::new(),
            aaguid: Uuid::nil(),
        }
    }

    pub fn flags(mut self, flags: u8) -> Self {
        self.flags = flags;
        self
    }

    pub fn client(mut self, client: Value) -> Self {
        self.client = client;
        self
    }

    pub fn name(mut self, name: &str) -> Self {
        self.name = Some(name.to_owned());
        self
    }

    fn client_data(&self, purpose: &str, options: &Value) -> Vec<u8> {
        let challenge = &options["challenge"];
        let mut said = json!({ "type": purpose, "challenge": challenge, "origin": self.origin, "crossOrigin": false });
        for (name, value) in self.client.as_object().unwrap() {
            said[name] = value.clone();
        }
        serde_json::to_vec(&said).unwrap()
    }
}

pub struct Passkey {
    /// The name that it is bound to.
    pub name: String,
    pub id: Vec<u8>,
    /// Whose it is.
    pub handle: Vec<u8>,
    /// How often it was used; 0 stays 0, for a device that does not count.
    pub count: u32,
    pair: EcdsaKeyPair,
}

impl Passkey {
    /// `navigator.credentials.create({ publicKey: options })`: the passkey, and what `toJSON()` gives the page.
    pub fn create(options: &Value, says: &Says) -> (Self, Value) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let mut id = vec![0; 32];
        rng.fill(&mut id).unwrap();
        let name = options["rp"]["id"].as_str().unwrap().to_owned();
        let passkey = Self { name, id, handle: decode(&options["user"]["id"]), count: 0, pair };
        let answer = passkey.made(options, says);
        (passkey, answer)
    }

    /// What `create` gives the page for this passkey.
    pub fn made(&self, options: &Value, says: &Says) -> Value {
        let mut data = self.data(&Says { flags: says.flags | WITH_KEY, ..says.clone() });
        data.extend_from_slice(says.aaguid.as_bytes());
        data.extend_from_slice(&u16::try_from(self.id.len()).unwrap().to_be_bytes());
        data.extend_from_slice(&self.id);
        data.extend_from_slice(&self.public_key());
        data.extend_from_slice(&says.extensions);
        let object = map(&[(text("fmt"), text("none")), (text("attStmt"), map(&[])), (text("authData"), bytes(&data))]);
        self.answer(json!({
            "clientDataJSON": encode(&says.client_data("webauthn.create", options)),
            "attestationObject": encode(&object),
            "transports": ["internal", "hybrid"],
        }))
    }

    /// `navigator.credentials.get({ publicKey: options })`.
    pub fn sign(&mut self, options: &Value, says: &Says) -> Value {
        if self.count > 0 {
            self.count += 1;
        }
        let mut data = self.data(says);
        data.extend_from_slice(&says.extensions);
        let client_data = says.client_data("webauthn.get", options);
        let signed = [&data[..], &sha256(&client_data)].concat();
        self.answer(json!({
            "clientDataJSON": encode(&client_data),
            "authenticatorData": encode(&data),
            "signature": encode(self.pair.sign(&SystemRandom::new(), &signed).unwrap().as_ref()),
            "userHandle": encode(&self.handle),
        }))
    }

    /// The public key as devices write it (COSE).
    pub fn public_key(&self) -> Vec<u8> {
        let point: &[u8] = self.pair.public_key().as_ref();
        p256(&point[1..33], &point[33..])
    }

    fn data(&self, says: &Says) -> Vec<u8> {
        let name = says.name.as_ref().unwrap_or(&self.name);
        let count = says.count.unwrap_or(self.count);
        [&sha256(name.as_bytes())[..], &[says.flags], &count.to_be_bytes()].concat()
    }

    fn answer(&self, response: Value) -> Value {
        let id = encode(&self.id);
        json!({
            "id": id, "rawId": id, "type": "public-key", "response": response,
            "authenticatorAttachment": "platform", "clientExtensionResults": {},
        })
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub fn decode(base64url: &Value) -> Vec<u8> {
    BASE64URL_NOPAD.decode(base64url.as_str().unwrap().as_bytes()).unwrap()
}

/// A key on the curve P-256 for ES256.
pub fn p256(x: &[u8], y: &[u8]) -> Vec<u8> {
    map(&[(int(1), int(2)), (int(3), int(-7)), (int(-1), int(1)), (int(-2), bytes(x)), (int(-3), bytes(y))])
}

// CBOR, one item each.

pub fn int(value: i64) -> Vec<u8> {
    if value < 0 { head(1, (-1 - value) as usize) } else { head(0, value as usize) }
}

pub fn bytes(value: &[u8]) -> Vec<u8> {
    [&head(2, value.len())[..], value].concat()
}

pub fn text(value: &str) -> Vec<u8> {
    [&head(3, value.len())[..], value.as_bytes()].concat()
}

pub fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let items = entries.iter().flat_map(|(name, value)| [&name[..], &value[..]]).collect::<Vec<_>>().concat();
    [head(5, entries.len()), items].concat()
}

fn head(kind: u8, number: usize) -> Vec<u8> {
    match number {
        0..=23 => vec![kind << 5 | number as u8],
        24..=255 => vec![kind << 5 | 24, number as u8],
        _ => [&[kind << 5 | 25][..], &u16::try_from(number).unwrap().to_be_bytes()].concat(),
    }
}
