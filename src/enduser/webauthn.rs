//! What a passkey says (WebAuthn Level 3, sections 7.1 and 7.2), taken apart and checked: no database, no network. A
//! passkey is a pair of keys in a device, and the server keeps the public one. To sign in, the device signs what the
//! browser wrote down (the server's challenge, and the origin of the page that asked) together with what it says
//! itself: the name that the passkey is bound to, that somebody was there, and whether it has checked who.
//!
//! Which device it is, is its own word: no attestation is asked for, and none is looked at.

use std::fmt;
use std::ops::RangeInclusive;

use data_encoding::BASE64URL_NOPAD;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::Deserialize;
use serde::de::IgnoredAny;
use uuid::Uuid;

use crate::crypto::sha256;

/// COSE's numbers of the algorithms that are taken, in the order in which we ask for them. `RS256` is there for Windows
/// Hello.
pub const ALGORITHMS: [i64; 3] = [ES256, EDDSA, RS256];
const ES256: i64 = -7;
const EDDSA: i64 = -8;
const RS256: i64 = -257;

/// Bytes of a passkey's id at most (section 7.1).
pub const ID_MAX: usize = 1023;
/// Bits of an RSA key. A longer one would only cost time.
const RSA_BITS: RangeInclusive<usize> = 2048..=4096;
/// 65537, the exponent of every device.
const RSA_EXPONENT: [u8; 3] = [1, 0, 1];
/// How deep lists and maps may stand in each other. An attestation needs four levels at most.
const DEPTH: u8 = 8;
/// Ways to reach the device that are kept of what the browser says; it knows seven.
const TRANSPORTS_MAX: usize = 8;

// What the device says in one bit each (section 6.1).
const PRESENT: u8 = 1;
const VERIFIED: u8 = 1 << 2;
const BACKUP_ELIGIBLE: u8 = 1 << 3;
const BACKED_UP: u8 = 1 << 4;
const WITH_KEY: u8 = 1 << 6;
const WITH_EXTENSIONS: u8 = 1 << 7;

/// Why an answer is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A part that is not what browsers send.
    Shape(&'static str),
    Purpose,
    Origin,
    Frame,
    Name,
    Presence,
    Verification,
    Backup,
    Key,
    Signature,
    Counter,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Shape(part) => return write!(f, "{part} cannot be read"),
            Self::Purpose => "the answer is for something else (adding a passkey, or signing in)",
            Self::Origin => "the page that asked is on none of the hostnames that may",
            Self::Frame => "the page that asked stands in a frame of another origin",
            Self::Name => "the passkey is bound to another name",
            Self::Presence => "nobody was at the device",
            Self::Verification => "the device has not checked who holds it",
            Self::Backup => "whether the passkey may be copied is not what it was",
            Self::Key => "the key is of a kind that is not taken",
            Self::Signature => "the signature is not that of the passkey",
            Self::Counter => "the device's counter does not go up",
        };
        f.write_str(text)
    }
}

/// Where an answer has to come from.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// The name that the passkeys are bound to (the RP ID).
    pub name: &'a str,
    /// The origins of the pages that may ask, compared to the letter.
    pub origins: &'a [String],
    /// The device has to check who holds it.
    pub verified: bool,
}

/// What the browser hands over, as its `toJSON()` writes it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    id: String,
    raw_id: String,
    #[serde(rename = "type")]
    kind: String,
    response: Parts,
}

/// The parts in base64url: `attestation_object` of a new passkey, the three after it of a sign-in.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Parts {
    #[serde(rename = "clientDataJSON")]
    client_data: String,
    attestation_object: Option<String>,
    authenticator_data: Option<String>,
    signature: Option<String>,
    user_handle: Option<String>,
    transports: Option<Vec<String>>,
}

/// A new passkey. Nothing has shown yet that the device has its key: its first sign-in does.
#[derive(Debug, PartialEq, Eq)]
pub struct Added {
    /// What the browser says that it was asked. Whoever asked has to know it again.
    pub challenge: Vec<u8>,
    /// Of the page that asked: one of [`Place::origins`].
    pub origin: String,
    pub credential_id: Vec<u8>,
    /// As the device wrote it (COSE).
    pub public_key: Vec<u8>,
    pub aaguid: Uuid,
    pub sign_count: i64,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backed_up: bool,
    /// The device has checked who holds it ([`Kept::verified`]).
    pub verified: bool,
}

/// A sign-in that nothing has proven yet ([`Shown::proven`]).
#[derive(Debug)]
pub struct Shown {
    /// What the browser says that it was asked. Whoever asked has to know it again.
    pub challenge: Vec<u8>,
    /// Of the page that asked: one of [`Place::origins`].
    pub origin: String,
    pub credential_id: Vec<u8>,
    /// Whose passkey it is, as the device keeps it.
    pub handle: Vec<u8>,
    flags: u8,
    sign_count: i64,
    /// What the device has signed.
    signed: Vec<u8>,
    signature: Vec<u8>,
}

/// What is kept of a passkey.
#[derive(Clone, Copy, Debug)]
pub struct Kept<'a> {
    pub public_key: &'a [u8],
    pub sign_count: i64,
    pub backup_eligible: bool,
    /// The device had checked who holds it when the passkey was added. Where it had not, its later word for it counts
    /// for nothing: whoever finds a key without a PIN gives it one.
    pub verified: bool,
}

/// What a proven sign-in says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proof {
    /// The device has checked who holds it, now and when the passkey was added.
    pub verified: bool,
    pub sign_count: i64,
    pub backed_up: bool,
}

impl Place<'_> {
    pub fn added(&self, answer: &Answer) -> Result<Added, Refused> {
        let id = answer.id()?;
        let parts = &answer.response;
        let (challenge, origin) = self.asked("webauthn.create", &bytes(&parts.client_data, "clientDataJSON")?)?;
        let object = part(parts.attestation_object.as_deref(), "attestationObject")?;
        let said = device_data(&object).and_then(Said::parse).ok_or(Refused::Shape("attestationObject"))?;
        self.takes(&said)?;
        let new = said.new.ok_or(Refused::Shape("attestationObject"))?;
        if new.id != id {
            return Err(Refused::Shape("id"));
        }
        if !readable(new.key) {
            return Err(Refused::Key);
        }
        Ok(Added {
            challenge,
            origin,
            credential_id: id,
            public_key: new.key.to_vec(),
            aaguid: new.aaguid,
            sign_count: said.sign_count,
            transports: transports(parts.transports.as_deref().unwrap_or_default()),
            backup_eligible: said.flags & BACKUP_ELIGIBLE != 0,
            backed_up: said.flags & BACKED_UP != 0,
            verified: said.flags & VERIFIED != 0,
        })
    }

    pub fn shown(&self, answer: &Answer) -> Result<Shown, Refused> {
        let credential_id = answer.id()?;
        let parts = &answer.response;
        let client_data = bytes(&parts.client_data, "clientDataJSON")?;
        let (challenge, origin) = self.asked("webauthn.get", &client_data)?;
        let mut signed = part(parts.authenticator_data.as_deref(), "authenticatorData")?;
        let said = Said::parse(&signed).ok_or(Refused::Shape("authenticatorData"))?;
        self.takes(&said)?;
        if said.new.is_some() {
            return Err(Refused::Shape("authenticatorData"));
        }
        let (flags, sign_count) = (said.flags, said.sign_count);
        signed.extend_from_slice(&sha256(&client_data));
        Ok(Shown {
            challenge,
            origin,
            credential_id,
            handle: part(parts.user_handle.as_deref(), "userHandle")?,
            flags,
            sign_count,
            signed,
            signature: part(parts.signature.as_deref(), "signature")?,
        })
    }

    /// What the browser says about the page that asked: the challenge that it was given, and its origin.
    fn asked(&self, purpose: &str, client_data: &[u8]) -> Result<(Vec<u8>, String), Refused> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ClientData {
            #[serde(rename = "type")]
            purpose: String,
            challenge: String,
            origin: String,
            cross_origin: Option<bool>,
            top_origin: Option<IgnoredAny>,
        }
        let json = client_data.strip_prefix("\u{feff}".as_bytes()).unwrap_or(client_data);
        let said: ClientData = serde_json::from_slice(json).map_err(|_| Refused::Shape("clientDataJSON"))?;
        if said.purpose != purpose {
            return Err(Refused::Purpose);
        }
        if !self.origins.contains(&said.origin) {
            return Err(Refused::Origin);
        }
        if said.cross_origin == Some(true) || said.top_origin.is_some() {
            return Err(Refused::Frame);
        }
        Ok((bytes(&said.challenge, "challenge")?, said.origin))
    }

    fn takes(&self, said: &Said) -> Result<(), Refused> {
        let says = |flag: u8| said.flags & flag != 0;
        if *said.name != sha256(self.name.as_bytes()) {
            Err(Refused::Name)
        } else if !says(PRESENT) {
            Err(Refused::Presence)
        } else if self.verified && !says(VERIFIED) {
            Err(Refused::Verification)
        } else if says(BACKED_UP) && !says(BACKUP_ELIGIBLE) {
            Err(Refused::Backup)
        } else {
            Ok(())
        }
    }
}

impl Answer {
    /// The passkey's id, which stands there twice.
    fn id(&self) -> Result<Vec<u8>, Refused> {
        let id = bytes(&self.id, "id")?;
        let sound = self.kind == "public-key" && (1..=ID_MAX).contains(&id.len());
        if sound && bytes(&self.raw_id, "rawId")? == id { Ok(id) } else { Err(Refused::Shape("id")) }
    }
}

impl Shown {
    /// Whether the passkey `kept` has signed this. Everything before was only what the answer says of itself.
    pub fn proven(&self, kept: &Kept) -> Result<Proof, Refused> {
        let key = Key::parse(kept.public_key).ok_or(Refused::Key)?;
        if !key.verifies(&self.signed, &self.signature) {
            return Err(Refused::Signature);
        }
        if (self.flags & BACKUP_ELIGIBLE != 0) != kept.backup_eligible {
            return Err(Refused::Backup);
        }
        // Passkeys that are synced have no counter and always say 0. Where there is one, two devices with the same key
        // show by it.
        let counts = self.sign_count != 0 || kept.sign_count != 0;
        if counts && self.sign_count <= kept.sign_count {
            return Err(Refused::Counter);
        }
        Ok(Proof {
            verified: kept.verified && self.flags & VERIFIED != 0,
            sign_count: self.sign_count,
            backed_up: self.flags & BACKED_UP != 0,
        })
    }
}

/// Whether a key can prove a sign-in here.
pub fn readable(public_key: &[u8]) -> bool {
    Key::parse(public_key).is_some()
}

/// What a passkey is called until its owner names it: what keeps it says which one it is.
pub fn first_name(aaguid: Uuid) -> &'static str {
    match aaguid.as_u128() {
        0xea9b8d66_4d01_1d21_3ce4_b6b48cb575d4 => "Google Password Manager",
        0xfbfc3007_154e_4ecc_8c0b_6e020557d7bd => "Apple Passwords",
        0xdd4ec289_e01d_41c9_bb89_70fa845d4bf2 => "iCloud Keychain (Managed)",
        0x08987058_cadc_4b81_b6e1_30de50dcbe96
        | 0x9ddd1817_af5a_4672_a2b9_3e3dd95000a9
        | 0x6028b017_b1d4_4c02_b4b3_afcdafc96bb2 => "Windows Hello",
        0xd3452668_01fd_4c12_926c_83a4204853aa => "Microsoft Password Manager",
        0x53414d53_554e_4700_0000_000000000000 => "Samsung Pass",
        0xadce0002_35bc_c60a_648b_0b25f1f05503 => "Chrome on Mac",
        0x771b48fd_d3d4_4f74_9232_fc157ab0507a => "Edge on Mac",
        0xbada5566_a7aa_401f_bd96_45619a55120d => "1Password",
        0xd548826e_79b4_db40_a3d8_11116f7e8349 => "Bitwarden",
        0x531126d6_e717_415c_9320_3d9aa6981239 => "Dashlane",
        0xf3809540_7f14_49c1_a8b3_8f813b225541 => "Enpass",
        0xfdb141b2_5d84_443e_8a35_4698c205a502 => "KeePassXC",
        0x0ea242b4_43c4_4a1b_8b17_dd6d0b6baec6 => "Keeper",
        0xb78a0a55_6ef8_d246_a042_ba0f6d55050c => "LastPass",
        0xb84e4048_15dc_4dd0_8640_f4f60813c8af => "NordPass",
        0x50726f74_6f6e_5061_7373_50726f746f6e => "Proton Pass",
        _ => "Passkey",
    }
}

fn bytes(base64url: &str, name: &'static str) -> Result<Vec<u8>, Refused> {
    BASE64URL_NOPAD.decode(base64url.trim_end_matches('=').as_bytes()).map_err(|_| Refused::Shape(name))
}

fn part(base64url: Option<&str>, name: &'static str) -> Result<Vec<u8>, Refused> {
    bytes(base64url.ok_or(Refused::Shape(name))?, name)
}

/// The ways to reach the device, a hint for later calls: what is no word of the standard's kind is left out.
pub fn transports(said: &[String]) -> Vec<String> {
    let word = |s: &&String| (2..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    said.iter().filter(word).take(TRANSPORTS_MAX).cloned().collect()
}

/// What a device says (section 6.1).
struct Said<'a> {
    /// SHA-256 of the name that the passkey is bound to.
    name: &'a [u8; 32],
    flags: u8,
    sign_count: i64,
    new: Option<New<'a>>,
}

/// The passkey that the device has just made (section 6.5.1).
struct New<'a> {
    aaguid: Uuid,
    id: &'a [u8],
    key: &'a [u8],
}

impl<'a> Said<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let (name, rest) = data.split_first_chunk::<32>()?;
        let (&flags, rest) = rest.split_first()?;
        let (sign_count, mut rest) = rest.split_first_chunk::<4>()?;
        let mut new = None;
        if flags & WITH_KEY != 0 {
            let (aaguid, after) = rest.split_first_chunk::<16>()?;
            let (len, after) = after.split_first_chunk::<2>()?;
            let (id, after) = after.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
            let mut cbor = Cbor(after);
            cbor.item(DEPTH)?;
            let (key, after) = after.split_at_checked(after.len() - cbor.0.len())?;
            new = Some(New { aaguid: Uuid::from_bytes(*aaguid), id, key });
            rest = after;
        }
        if flags & WITH_EXTENSIONS != 0 {
            let mut cbor = Cbor(rest);
            for _ in 0..cbor.map()? {
                cbor.item(DEPTH)?;
                cbor.item(DEPTH)?;
            }
            rest = cbor.0;
        }
        rest.is_empty().then_some(Self { name, flags, sign_count: u32::from_be_bytes(*sign_count).into(), new })
    }
}

/// What the device says, out of the envelope of a new passkey (section 6.5.4).
fn device_data(object: &[u8]) -> Option<&[u8]> {
    let mut cbor = Cbor(object);
    let mut data = None;
    for _ in 0..cbor.map()? {
        let (name, value) = (cbor.item(DEPTH)?, cbor.item(DEPTH)?);
        if name == Item::Text(b"authData") {
            let Item::Bytes(bytes) = value else { return None };
            if data.replace(bytes).is_some() {
                return None;
            }
        }
    }
    data.filter(|_| cbor.0.is_empty())
}

/// A public key of one of the kinds that are taken.
enum Key<'a> {
    /// The two coordinates of a point.
    P256(&'a [u8; 32], &'a [u8; 32]),
    Ed25519(&'a [u8; 32]),
    /// The modulus.
    Rsa(&'a [u8]),
}

impl<'a> Key<'a> {
    /// A key as devices write it (COSE, RFC 9053), to its last byte.
    fn parse(cose: &'a [u8]) -> Option<Self> {
        let mut cbor = Cbor(cose);
        // Kind, algorithm, and up to three parts that depend on the kind.
        let (mut kty, mut alg, mut first, mut second, mut third) = (None, None, None, None, None);
        for _ in 0..cbor.map()? {
            let (label, value) = (cbor.item(DEPTH)?, cbor.item(DEPTH)?);
            let place = match label {
                Item::Int(1) => &mut kty,
                Item::Int(3) => &mut alg,
                Item::Int(-1) => &mut first,
                Item::Int(-2) => &mut second,
                Item::Int(-3) => &mut third,
                _ => continue,
            };
            if place.replace(value).is_some() {
                return None;
            }
        }
        if !cbor.0.is_empty() {
            return None;
        }
        match (kty?, alg?, first?, second?, third) {
            (Item::Int(2), Item::Int(ES256), Item::Int(1), Item::Bytes(x), Some(Item::Bytes(y))) => {
                Some(Self::P256(x.try_into().ok()?, y.try_into().ok()?))
            }
            (Item::Int(1), Item::Int(EDDSA), Item::Int(6), Item::Bytes(x), None) => {
                Some(Self::Ed25519(x.try_into().ok()?))
            }
            (Item::Int(3), Item::Int(RS256), Item::Bytes(n), Item::Bytes(e), None) => {
                let bits = n.len() * 8 - n.first()?.leading_zeros() as usize;
                (*n.first()? != 0 && RSA_BITS.contains(&bits) && e == RSA_EXPONENT).then_some(Self::Rsa(n))
            }
            _ => None,
        }
    }

    fn verifies(&self, signed: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::P256(x, y) => {
                let point = [&[4][..], &x[..], &y[..]].concat();
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).verify(signed, signature)
            }
            Self::Ed25519(x) => UnparsedPublicKey::new(&ED25519, x).verify(signed, signature),
            Self::Rsa(n) => {
                let key = RsaPublicKeyComponents { n: *n, e: &RSA_EXPONENT[..] };
                key.verify(&RSA_PKCS1_2048_8192_SHA256, signed, signature)
            }
        }
        .is_ok()
    }
}

/// CBOR (RFC 8949) as devices write it: a length stands before what it counts, never an end after it. This is what is
/// left to read. Each item takes a byte at least, so that no number in it makes anybody read longer than it is.
struct Cbor<'a>(&'a [u8]);

/// An item, as far as somebody here looks at it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Item<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a [u8]),
    /// A list, a map, a tag, a word or a fraction, read over.
    Other,
}

impl<'a> Cbor<'a> {
    /// The kind of the next item, and its number: a value or a length.
    fn head(&mut self) -> Option<(u8, u64)> {
        let (&first, rest) = self.0.split_first()?;
        let width = match first & 31 {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return None,
        };
        let (number, rest) = rest.split_at_checked(width)?;
        self.0 = rest;
        let number = match width {
            0 => u64::from(first & 31),
            _ => number.iter().fold(0, |sum, byte| sum << 8 | u64::from(*byte)),
        };
        Some((first >> 5, number))
    }

    fn take(&mut self, len: u64) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(usize::try_from(len).ok()?)?;
        self.0 = rest;
        Some(taken)
    }

    /// The next item with everything in it, `depth` levels at most.
    fn item(&mut self, depth: u8) -> Option<Item<'a>> {
        let (kind, number) = self.head()?;
        let within = match kind {
            0 => return Some(Item::Int(i64::try_from(number).ok()?)),
            1 => return Some(Item::Int(-1 - i64::try_from(number).ok()?)),
            2 => return self.take(number).map(Item::Bytes),
            3 => return self.take(number).map(Item::Text),
            4 => number,
            5 => number.checked_mul(2)?,
            6 => 1,
            _ => 0,
        };
        let deeper = if within == 0 { depth } else { depth.checked_sub(1)? };
        for _ in 0..within {
            self.item(deeper)?;
        }
        Some(Item::Other)
    }

    /// How many entries the next item has, which has to be a map.
    fn map(&mut self) -> Option<u64> {
        self.head().and_then(|(kind, entries)| (kind == 5).then_some(entries))
    }
}

#[cfg(test)]
#[path = "../../tests/common/authenticator.rs"]
mod authenticator;

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::authenticator::{Passkey, Says, bytes as cbor_bytes, decode, encode, int, map, p256, text};
    use super::*;

    const SITE: &str = "https://app.shop.example";

    fn answer(value: Value) -> Answer {
        serde_json::from_value(value).unwrap()
    }

    fn kept(new: &Added) -> Kept<'_> {
        let Added { public_key, sign_count, backup_eligible, verified, .. } = new;
        Kept { public_key, sign_count: *sign_count, backup_eligible: *backup_eligible, verified: *verified }
    }

    /// The vectors of the standard's section 16, each with the answers that a browser would make of them.
    fn vectors() -> Vec<(String, Value, Value)> {
        let all: Value = serde_json::from_str(include_str!("../../tests/fixtures/webauthn.json")).unwrap();
        let answered = |vector: &Value, part: &str| {
            let mut response = vector[part].clone();
            response["userHandle"] = json!("c29tZWJvZHk");
            json!({ "id": vector["id"], "rawId": vector["id"], "type": "public-key", "response": response })
        };
        let each = |v: &Value| (v["name"].as_str().unwrap().to_owned(), answered(v, "added"), answered(v, "shown"));
        all["vectors"].as_array().unwrap().iter().map(each).collect()
    }

    #[test]
    fn the_vectors_of_the_standard() {
        let origins = ["https://example.org".to_owned()];
        let place = Place { name: "example.org", origins: &origins, verified: false };
        let strict = Place { verified: true, ..place };
        let mut proven = 0;
        for (name, add, show) in vectors() {
            let flags = |of: &Value| u8::try_from(of["response"]["flags"].as_u64().unwrap()).unwrap();
            let (first, now) = (flags(&add), flags(&show));
            let (new, shown) = (place.added(&answer(add.clone())), place.shown(&answer(show.clone())));
            if name.ends_with("crossOrigin") || name.ends_with("topOrigin") {
                assert_eq!((new.unwrap_err(), shown.unwrap_err()), (Refused::Frame, Refused::Frame), "{name}");
                continue;
            }
            let shown = shown.unwrap();
            assert_eq!(encode(&shown.challenge), show["response"]["challenge"], "{name}");
            if ["packed.ES384", "packed.ES512", "packed.Ed448"].contains(&name.as_str()) {
                assert_eq!(new.unwrap_err(), Refused::Key, "{name}");
                continue;
            }
            let new = new.unwrap();
            assert_eq!(encode(&new.challenge), add["response"]["challenge"], "{name}");
            assert_eq!(encode(&new.credential_id), add["id"], "{name}");
            let said = [(new.verified, VERIFIED), (new.backup_eligible, BACKUP_ELIGIBLE), (new.backed_up, BACKED_UP)];
            assert!(said.iter().all(|(value, flag)| *value == (first & flag != 0)), "{name}");
            let verified = first & now & VERIFIED != 0;
            let proof = Proof { verified, sign_count: 0, backed_up: now & BACKED_UP != 0 };
            assert_eq!(shown.proven(&kept(&new)), Ok(proof), "{name}");
            proven += 1;
            let refused = |flags: u8| (flags & VERIFIED == 0).then_some(Refused::Verification);
            assert_eq!(strict.added(&answer(add)).err(), refused(first), "{name}");
            assert_eq!(strict.shown(&answer(show)).err(), refused(now), "{name}");
        }
        assert_eq!(proven, 10);
    }

    #[test]
    fn a_flipped_bit_proves_nothing() {
        let origins = ["https://example.org".to_owned()];
        let place = Place { name: "example.org", origins: &origins, verified: false };
        for (name, add, show) in vectors() {
            if !["none.ES256", "packed.EdDSA", "packed.RS256"].contains(&name.as_str()) {
                continue;
            }
            let new = place.added(&answer(add)).unwrap();
            let proven = |value: &Value| place.shown(&answer(value.clone()))?.proven(&kept(&new));
            assert!(proven(&show).is_ok(), "{name}");
            for part in ["clientDataJSON", "authenticatorData", "signature"] {
                let whole = decode(&show["response"][part]);
                for at in 0..whole.len() {
                    let mut flipped = whole.clone();
                    flipped[at] ^= 1 << (at % 8);
                    let mut other = show.clone();
                    other["response"][part] = json!(encode(&flipped));
                    assert!(proven(&other).is_err(), "{name} {part} {at}");
                }
            }
        }
    }

    /// A page of the project, what it asks, and a passkey made there.
    fn asked() -> (Vec<String>, Value) {
        let options = json!({
            "challenge": encode(b"sixteen random bytes and more"),
            "rp": { "id": "shop.example", "name": "Shop" },
            "user": { "id": encode(b"somebody"), "name": "budi@example.com", "displayName": "Budi" },
        });
        (vec!["https://shop.example".to_owned(), SITE.to_owned()], options)
    }

    #[test]
    fn a_device_adds_a_passkey_and_signs_in() {
        let (origins, options) = asked();
        let place = Place { name: "shop.example", origins: &origins, verified: true };
        let says = Says::at(SITE);
        let (mut passkey, added) = Passkey::create(&options, &says);
        let new = place.added(&answer(added)).unwrap();
        assert_eq!((&new.credential_id, new.public_key.clone()), (&passkey.id, passkey.public_key()));
        assert_eq!(new.challenge, b"sixteen random bytes and more");
        assert_eq!(new.transports, ["internal", "hybrid"]);
        assert!(readable(&new.public_key) && new.verified && new.backup_eligible && new.backed_up);
        let shown = place.shown(&answer(passkey.sign(&options, &says))).unwrap();
        assert_eq!((&shown.credential_id, shown.handle.as_slice()), (&passkey.id, &b"somebody"[..]));
        assert_eq!(shown.proven(&kept(&new)), Ok(Proof { verified: true, sign_count: 0, backed_up: true }));
        // A device may add what nobody asked it for.
        let more = Says { extensions: map(&[(text("credProtect"), int(2))]), ..says.clone().flags(0x9d) };
        let (_, added) = Passkey::create(&options, &more);
        assert!(place.added(&answer(added)).is_ok());
        let shown = place.shown(&answer(passkey.sign(&options, &more))).unwrap();
        assert!(shown.proven(&kept(&new)).is_ok());
        // Another passkey of the same person has another key.
        let (other, _) = Passkey::create(&options, &says);
        let key = other.public_key();
        assert_eq!(shown.proven(&Kept { public_key: &key, ..kept(&new) }), Err(Refused::Signature));
        // And a browser puts a mark before its words, or does not.
        let words = r#"{"type":"webauthn.get","challenge":"AAE","origin":"https://shop.example"}"#;
        for mark in ["", "\u{feff}"] {
            assert_eq!(
                place.asked("webauthn.get", format!("{mark}{words}").as_bytes()),
                Ok((vec![0, 1], "https://shop.example".to_owned()))
            );
        }
        let twice = words.replace("}", r#","origin":"https://evil.example"}"#);
        assert_eq!(place.asked("webauthn.get", twice.as_bytes()), Err(Refused::Shape("clientDataJSON")));
    }

    #[test]
    fn who_asked_and_for_what_is_compared_to_the_letter() {
        let (origins, options) = asked();
        let place = Place { name: "shop.example", origins: &origins, verified: true };
        let refused = |says: &Says| {
            let (mut passkey, added) = Passkey::create(&options, says);
            let shown = place.shown(&answer(passkey.sign(&options, says)));
            (place.added(&answer(added)).err(), shown.err())
        };
        let both = |refusal: Refused| (Some(refusal), Some(refusal));
        for origin in [
            "http://app.shop.example",
            "https://app.shop.example:8443",
            "https://app.shop.example/",
            "https://app.shop.example.",
            "https://APP.shop.example",
            "https://old.shop.example",
            "https://app.shop.example.evil.example",
            "https://evil.example",
            "app.shop.example",
            "null",
            "",
        ] {
            assert_eq!(refused(&Says::at(origin)), both(Refused::Origin), "{origin}");
        }
        for frame in [
            json!({ "crossOrigin": true }),
            json!({ "topOrigin": "https://evil.example" }),
            json!({ "crossOrigin": true, "topOrigin": SITE }),
        ] {
            assert_eq!(refused(&Says::at(SITE).client(frame.clone())), both(Refused::Frame), "{frame}");
        }
        for name in ["app.shop.example", "example", "evil.example", ""] {
            assert_eq!(refused(&Says::at(SITE).name(name)), both(Refused::Name), "{name}");
        }
        let (mut passkey, _) = Passkey::create(&options, &Says::at(SITE));
        let of = |purpose: &str| Says::at(SITE).client(json!({ "type": purpose }));
        let swapped = place.added(&answer(passkey.made(&options, &of("webauthn.get"))));
        assert_eq!(swapped.unwrap_err(), Refused::Purpose);
        let swapped = place.shown(&answer(passkey.sign(&options, &of("webauthn.create"))));
        assert_eq!(swapped.unwrap_err(), Refused::Purpose);
    }

    #[test]
    fn what_the_device_says_of_itself() {
        let (origins, options) = asked();
        let place = Place { name: "shop.example", origins: &origins, verified: false };
        let strict = Place { verified: true, ..place };
        let says = |flags: u8| Says::at(SITE).flags(flags);
        let (mut passkey, _) = Passkey::create(&options, &says(PRESENT));
        for (flags, refusal) in
            [(0, Refused::Presence), (VERIFIED, Refused::Presence), (PRESENT | BACKED_UP, Refused::Backup)]
        {
            assert_eq!(place.added(&answer(passkey.made(&options, &says(flags)))).unwrap_err(), refusal, "{flags}");
            assert_eq!(place.shown(&answer(passkey.sign(&options, &says(flags)))).unwrap_err(), refusal, "{flags}");
        }
        assert_eq!(strict.added(&answer(passkey.made(&options, &says(PRESENT)))).err(), Some(Refused::Verification));
        assert_eq!(strict.shown(&answer(passkey.sign(&options, &says(PRESENT)))).err(), Some(Refused::Verification));

        // Whoever finds a key without a PIN gives it one: that is no second step.
        let plain = place.added(&answer(passkey.made(&options, &says(PRESENT)))).unwrap();
        let mut verified = |new: &Added, flags: u8| {
            let shown = place.shown(&answer(passkey.sign(&options, &says(flags)))).unwrap();
            shown.proven(&kept(new)).map(|proof| proof.verified)
        };
        assert_eq!(verified(&plain, PRESENT | VERIFIED), Ok(false));
        let checked = Added { verified: true, ..plain };
        assert_eq!(verified(&checked, PRESENT | VERIFIED), Ok(true));
        assert_eq!(verified(&checked, PRESENT), Ok(false));

        // A passkey that could not be copied cannot be copied later, and the other way round.
        assert_eq!(verified(&checked, PRESENT | BACKUP_ELIGIBLE), Err(Refused::Backup));
        let copied = Added { backup_eligible: true, ..checked };
        assert_eq!(verified(&copied, PRESENT), Err(Refused::Backup));
        assert_eq!(verified(&copied, PRESENT | BACKUP_ELIGIBLE | BACKED_UP), Ok(false));
    }

    #[test]
    fn a_counter_that_does_not_go_up_is_a_copy() {
        let (origins, options) = asked();
        let place = Place { name: "shop.example", origins: &origins, verified: false };
        let (mut passkey, added) = Passkey::create(&options, &Says::at(SITE));
        let new = place.added(&answer(added)).unwrap();
        for (kept_count, count, good) in
            [(0, 0, true), (0, 1, true), (5, 6, true), (5, 500, true), (5, 5, false), (5, 4, false), (5, 0, false)]
        {
            let says = Says { count: Some(count), ..Says::at(SITE) };
            let shown = place.shown(&answer(passkey.sign(&options, &says))).unwrap();
            let proof = shown.proven(&Kept { sign_count: kept_count, ..kept(&new) });
            let expected = if good { Ok(i64::from(count)) } else { Err(Refused::Counter) };
            assert_eq!(proof.map(|p| p.sign_count), expected, "{kept_count} {count}");
        }
    }

    #[test]
    fn an_answer_that_no_browser_gives() {
        let (origins, options) = asked();
        let place = Place { name: "shop.example", origins: &origins, verified: false };
        let says = Says::at(SITE);
        let (mut passkey, added) = Passkey::create(&options, &says);
        let shown = passkey.sign(&options, &says);
        let (other, _) = Passkey::create(&options, &says);
        let changed = |of: &Value, path: &str, value: Value| {
            let mut changed = of.clone();
            *changed.pointer_mut(path).unwrap() = value;
            changed
        };
        let refused = |value: Value| place.added(&answer(value)).unwrap_err();
        for (path, value) in [
            ("/type", json!("password")),
            ("/rawId", json!(encode(&other.id))),
            ("/id", json!("")),
            ("/id", json!("not base64url!")),
        ] {
            assert_eq!(refused(changed(&added, path, value.clone())), Refused::Shape("id"), "{path} {value}");
            assert!(place.shown(&answer(changed(&shown, path, value))).is_err(), "{path}");
        }
        // The id outside is that of another passkey than the one that the device has made.
        let mut borrowed = changed(&added, "/id", json!(encode(&other.id)));
        borrowed["rawId"] = json!(encode(&other.id));
        assert_eq!(refused(borrowed), Refused::Shape("id"));
        // An answer of the other kind, a part that is missing, and one that does not end where it should.
        assert_eq!(refused(shown.clone()), Refused::Purpose);
        assert_eq!(place.shown(&answer(added.clone())).unwrap_err(), Refused::Purpose);
        for part in ["authenticatorData", "signature", "userHandle"] {
            let mut less = shown.clone();
            less["response"].as_object_mut().unwrap().remove(part);
            assert_eq!(place.shown(&answer(less)).unwrap_err(), Refused::Shape(part));
        }
        for (flags, more) in
            [(0x01, vec![0]), (0x41, vec![]), (0x81, vec![]), (0x81, vec![0x80]), (0x81, vec![0xa0, 0])]
        {
            let says = Says { extensions: more, ..says.clone().flags(flags) };
            let answered = place.shown(&answer(passkey.sign(&options, &says)));
            assert_eq!(answered.unwrap_err(), Refused::Shape("authenticatorData"), "{flags}");
        }
        // A key inside what is signed at a sign-in has nothing to do there.
        let with_key = [&[0; 16][..], &[0, 1, 7], &passkey.public_key()].concat();
        let says = Says { extensions: with_key, ..says.flags(0x41) };
        let answered = place.shown(&answer(passkey.sign(&options, &says)));
        assert_eq!(answered.unwrap_err(), Refused::Shape("authenticatorData"));
    }

    #[test]
    fn cbor_that_no_device_writes() {
        let (_, options) = asked();
        let (_, added) = Passkey::create(&options, &Says::at(SITE));
        let object = decode(&added["response"]["attestationObject"]);
        let data = device_data(&object).unwrap();
        assert!(Said::parse(data).is_some());
        for len in 0..object.len() {
            assert!(device_data(&object[..len]).is_none(), "{len}");
        }
        for len in 0..data.len() {
            assert!(Said::parse(&data[..len]).is_none(), "{len}");
        }
        assert!(device_data(&[&object[..], &[0]].concat()).is_none(), "something after its end");
        assert!(Said::parse(&[data, &[0]].concat()).is_none(), "something after its end");
        let twice = map(&[(text("authData"), cbor_bytes(data)), (text("authData"), cbor_bytes(data))]);
        assert!(device_data(&twice).is_none());
        assert!(device_data(&map(&[(text("authData"), text("words"))])).is_none());
        assert!(device_data(&map(&[])).is_none() && device_data(&int(1)).is_none());

        let whole = |bytes: &[u8]| Cbor(bytes).item(DEPTH).is_some();
        // Lists in lists, and a map whose lists go on for ever.
        assert!(whole(&[&[0x81; DEPTH as usize][..], &[0]].concat()));
        assert!(!whole(&[&[0x81; DEPTH as usize + 1][..], &[0]].concat()));
        assert!(!whole(&[0x81; 100_000]) && !whole(&[0xc1; 100_000]));
        // A length of 2^64 - 1, of 2^32 - 1, and one more than there is.
        for kind in [0x40, 0x60, 0x80, 0xa0] {
            assert!(!whole(&[&[kind | 27][..], &[0xff; 8], &[0; 64]].concat()), "{kind}");
            assert!(!whole(&[&[kind | 26][..], &[0xff; 4], &[0; 64]].concat()), "{kind}");
            assert!(!whole(&[kind | 2, 0]), "{kind}");
            assert!(!whole(&[kind | 31, 0xff]), "{kind}: an end after it");
        }
        // Kinds of a number that nobody has given out, and an end of nothing.
        assert!((28..=31).all(|number| !whole(&[number, 0, 0, 0, 0])) && !whole(&[0xff]) && !whole(&[]));
        // Numbers that do not fit.
        assert!(!whole(&[&[0x1b][..], &[0xff; 8]].concat()) && !whole(&[&[0x3b][..], &[0xff; 8]].concat()));
        assert!(Cbor(&[0x3b, 0x7f, 255, 255, 255, 255, 255, 255, 255]).item(0) == Some(Item::Int(i64::MIN)));
        // Words, a fraction, a tag: read over.
        assert!(whole(&[0x84, 0xf5, 0xf6, 0xfb, 0, 0, 0, 0, 0, 0, 0, 0, 0xc1, 0x01]));
    }

    #[test]
    fn keys_of_the_kinds_that_are_taken() {
        let (x, y) = ([1; 32], [2; 32]);
        let ec = |kty: i64, alg: i64, crv: i64, x: &[u8], y: &[u8]| {
            let parts = [(int(1), int(kty)), (int(3), int(alg)), (int(-1), int(crv)), (int(-2), cbor_bytes(x))];
            map(&[&parts[..], &[(int(-3), cbor_bytes(y))]].concat())
        };
        assert!(readable(&ec(2, ES256, 1, &x, &y)));
        assert_eq!(ec(2, ES256, 1, &x, &y), p256(&x, &y));
        for (kty, alg, crv) in [(2, EDDSA, 1), (2, RS256, 1), (2, -35, 1), (2, ES256, 2), (1, ES256, 1), (3, ES256, 1)]
        {
            assert!(!readable(&ec(kty, alg, crv, &x, &y)), "{kty} {alg} {crv}");
        }
        assert!(!readable(&ec(2, ES256, 1, &x[1..], &y)) && !readable(&ec(2, ES256, 1, &x, &[2; 33])));
        // A point that is not on the curve proves nothing, whatever is signed.
        let nowhere = p256(&x, &y);
        assert!(!Key::parse(&nowhere).unwrap().verifies(b"", b""));

        let okp = |alg: i64, crv: i64, x: &[u8]| {
            map(&[(int(1), int(1)), (int(3), int(alg)), (int(-1), int(crv)), (int(-2), cbor_bytes(x))])
        };
        assert!(readable(&okp(EDDSA, 6, &x)));
        assert!(!readable(&okp(EDDSA, 4, &x)) && !readable(&okp(ES256, 6, &x)) && !readable(&okp(EDDSA, 6, &x[1..])));

        let rsa = |n: &[u8], e: &[u8]| {
            map(&[(int(1), int(3)), (int(3), int(RS256)), (int(-1), cbor_bytes(n)), (int(-2), cbor_bytes(e))])
        };
        let modulus = |bytes: usize, first: u8| [&[first][..], &vec![0xff; bytes - 1]].concat();
        assert!(readable(&rsa(&modulus(256, 0x80), &[1, 0, 1])) && readable(&rsa(&modulus(512, 0xff), &[1, 0, 1])));
        for (bytes, first) in [(128, 0xff), (256, 0x7f), (257, 0), (513, 1)] {
            assert!(!readable(&rsa(&modulus(bytes, first), &[1, 0, 1])), "{bytes} {first}");
        }
        for e in [&[3][..], &[1], &[0], &[], &[0, 1, 0, 1], &[1, 0, 0]] {
            assert!(!readable(&rsa(&modulus(256, 0x80), e)), "{e:?}");
        }

        // One label twice, one that nobody knows, one that is missing, and something after the key.
        let good = [(int(1), int(1)), (int(3), int(EDDSA)), (int(-1), int(6)), (int(-2), cbor_bytes(&x))];
        let with = |more: (Vec<u8>, Vec<u8>)| map(&[&good[..], &[more]].concat());
        assert!(!readable(&with((int(-2), cbor_bytes(&y)))) && !readable(&with((int(1), int(1)))));
        assert!(readable(&with((int(2), cbor_bytes(b"name")))) && readable(&with((text("name"), int(1)))));
        assert!((0..4).all(|at| !readable(&map(&[&good[..at], &good[at + 1..]].concat()))));
        assert!(!readable(&[&map(&good)[..], &[0]].concat()) && !readable(&[]));
    }

    #[test]
    fn the_first_name_and_the_ways_to_the_device() {
        assert_eq!(first_name("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4".parse().unwrap()), "Google Password Manager");
        assert_eq!(first_name(Uuid::nil()), "Passkey");
        let said = ["usb", "smart-card", "", "x", "<script>", "INTERNAL", "a-word-that-is-far-too-long"];
        assert_eq!(transports(&said.map(str::to_owned)), ["usb", "smart-card"]);
        assert_eq!(transports(&vec!["nfc".to_owned(); 100]).len(), TRANSPORTS_MAX);
    }
}
