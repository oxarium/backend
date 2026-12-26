//! Refresh tokens of a Supabase project that moved here (docs/auth-parity.md section 7 point 3). The app's users have
//! them in their browsers, and each opens its session once: the answer holds one of ours.
//!
//! That server gives out two kinds. A random one has 60 bits. A signed one names its session and a counter, under a key
//! that the session has for itself. The Workspace DB holds neither a random token's plain hash nor such a key: a MAC
//! under the instance's key finds the row, and the session's key is sealed. As there the token before the newest passes
//! too, because the answer with the newest may have been lost, and so does a signed one that was given out after the
//! session was read.

use std::ops::RangeInclusive;

use data_encoding::{BASE64, BASE64URL_NOPAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use super::flow::{self, Macs};
use super::store::{self, Presented};
use crate::crypto::{Aad, Keyring, sha256};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::wsdb::Conn;

/// Characters of a random token: 12, and 22 from older servers. One of ours has 43.
const RANDOM: RangeInclusive<usize> = 12..=42;
/// Characters of a signed one.
const SIGNED: RangeInclusive<usize> = 51..=62;
const MAC_LEN: usize = 16;
const CHECKSUM_LEN: usize = 4;
/// Bytes of a session's key.
pub const KEY_LEN: usize = 32;

/// What a token says. Nothing of it is proven.
#[derive(Debug, PartialEq, Eq)]
enum Token {
    /// Its SHA-256.
    Random([u8; 32]),
    Signed {
        session: Uuid,
        counter: i64,
        /// What the MAC is made of: the version, the session and the counter.
        text: Vec<u8>,
        mac: [u8; MAC_LEN],
    },
}

impl Token {
    fn parse(value: &str) -> Option<Self> {
        if RANDOM.contains(&value.len()) {
            let simple = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
            return value.bytes().all(simple).then(|| Self::Random(sha256(value.as_bytes())));
        }
        if !SIGNED.contains(&value.len()) {
            return None;
        }
        let raw = BASE64URL_NOPAD.decode(value.as_bytes()).ok()?;
        let (body, checksum) = raw.split_last_chunk::<CHECKSUM_LEN>()?;
        let (text, mac) = body.split_last_chunk::<MAC_LEN>()?;
        let (session, counter) = text.strip_prefix(b"\0")?.split_first_chunk::<16>()?;
        let counter = uvarint(counter).filter(|_| sha256(body).starts_with(checksum))?;
        Some(Self::Signed { session: Uuid::from_bytes(*session), counter, text: text.to_vec(), mac: *mac })
    }
}

/// A number in base 128 that fills `digits`, the lowest first (Go's `binary.Uvarint`).
fn uvarint(digits: &[u8]) -> Option<i64> {
    let (last, others) = digits.split_last()?;
    let whole = digits.len() <= 9 && *last < 0x80 && others.iter().all(|digit| *digit >= 0x80);
    whole.then(|| digits.iter().rev().fold(0, |n, digit| (n << 7) | i64::from(digit & 0x7f)))
}

fn is_signed_by(key: &[u8], text: &[u8], mac: &[u8; MAC_LEN]) -> bool {
    let Ok(mut right) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) else { return false };
    right.update(text);
    right.verify_truncated_left(mac).is_ok()
}

/// What stands beside the token that a session came with (`refresh_tokens.moved`). The import that brought it stands
/// there too (`import`), for [`crate::imports::sessions`].
#[derive(Serialize, Deserialize)]
pub struct Kept {
    /// Where its tokens are signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<SessionKey>,
}

/// The key of a session's tokens, sealed for the row that it stands in, and the counter of the newest when the session
/// was read.
#[derive(Serialize, Deserialize)]
struct SessionKey {
    key_id: String,
    /// base64
    sealed: String,
    counter: i64,
}

/// What a session's first row of `refresh_tokens` gets, so that the tokens of the other server open it ([`Theirs`]).
#[derive(Serialize)]
pub struct Opener {
    pub token_id: Uuid,
    /// What finds the row (`token_hash`), and what finds it by the random token before the newest (`parent_hash`), hex.
    pub mac: String,
    pub parent: Option<String>,
    pub kept: Kept,
}

/// Makes the [`Opener`]s of one project.
pub struct Openers<'a> {
    pub keyring: &'a Keyring,
    pub macs: &'a Macs,
    pub workspace_id: Uuid,
    pub project: Uuid,
}

impl Openers<'_> {
    /// Of random tokens: the newest and the one before it, as their SHA-256.
    pub fn random(&self, newest: &[u8; 32], parent: Option<&[u8; 32]>) -> Opener {
        let mac = |hash: &[u8; 32]| self.macs.moved_token(self.project, hash);
        Opener { token_id: Uuid::now_v7(), mac: mac(newest), parent: parent.map(mac), kept: Kept { key: None } }
    }

    /// Of the tokens that `session` signs with `key`, the newest of them with `counter`.
    pub fn signed(&self, session: Uuid, key: &[u8; KEY_LEN], counter: i64) -> AppResult<Opener> {
        let token_id = Uuid::now_v7();
        let sealed = self.keyring.seal(key, Aad::MovedSession { workspace_id: self.workspace_id, token_id })?;
        let key = SessionKey { key_id: sealed.key_id, sealed: BASE64.encode(&sealed.blob), counter };
        let mac = self.macs.moved_token(self.project, session.as_bytes());
        Ok(Opener { token_id, mac, parent: None, kept: Kept { key: Some(key) } })
    }
}

/// A refresh token of another server that was presented to a project.
pub struct Theirs {
    token: Token,
    workspace_id: Uuid,
    /// Under which the project keeps it.
    mac: String,
}

impl Theirs {
    /// `None`: no such token looks like `value`.
    pub async fn read(state: &AppState, workspace_id: Uuid, project: Uuid, value: &str) -> AppResult<Option<Self>> {
        let Some(token) = Token::parse(value) else { return Ok(None) };
        let macs = Macs::new(flow::runtime_key(state).await?, workspace_id);
        let mac = match &token {
            Token::Random(hash) => macs.moved_token(project, hash),
            Token::Signed { session, .. } => macs.moved_token(project, session.as_bytes()),
        };
        Ok(Some(Self { token, workspace_id, mac }))
    }

    /// A random one: 60 bits are few enough to count who tries them.
    pub fn may_be_guessed(&self) -> bool {
        matches!(self.token, Token::Random(_))
    }

    /// [`store::lock_refresh`] of this one; `None` too when that server did not give it out.
    pub async fn lock(&self, state: &AppState, conn: &mut Conn) -> AppResult<Option<Presented>> {
        let Some(found) = store::lock_moved(conn, &self.mac).await? else { return Ok(None) };
        let mut row = found.presented;
        match (&self.token, &found.kept.0.key) {
            (Token::Random(_), None) => {}
            (Token::Signed { counter, text, mac, .. }, Some(kept)) => {
                let sealed = BASE64.decode(kept.sealed.as_bytes()).map_err(AppError::internal)?;
                let aad = Aad::MovedSession { workspace_id: self.workspace_id, token_id: row.id };
                if !is_signed_by(&state.keyring.open(&kept.key_id, &sealed, aad)?, text, mac) {
                    return Ok(None);
                }
                if counter.saturating_add(1) < kept.counter {
                    // Two newer ones were given out: somebody else has the session too, and it ends, as there.
                    row.rotated_for = Some(f64::INFINITY);
                }
            }
            _ => return Ok(None),
        }
        Ok(Some(row))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Of the session `6ba7b810-9dad-41d1-80b4-00c04fd430c8` with the key 0, 1, … 31.
    const SIGNED_THERE: [(i64, &str); 3] = [
        (0, "AGunuBCdrUHRgLQAwE_UMMgA9o_Vn48vAmNpoLc1uBsC0QRvSo0"),
        (300, "AGunuBCdrUHRgLQAwE_UMMisAkvC00en1hl0B6uolB5dua3qhJ-A"),
        (i64::MAX, "AGunuBCdrUHRgLQAwE_UMMj__________38IdP60d560ufWCryRzsP3fEWAMHw"),
    ];

    #[test]
    fn a_signed_token_names_its_session_and_passes_with_its_key_only() {
        let key: Vec<u8> = (0..32).collect();
        for (number, value) in SIGNED_THERE {
            let Some(Token::Signed { session, counter, text, mac }) = Token::parse(value) else { panic!("{value}") };
            assert_eq!((session.to_string().as_str(), counter), ("6ba7b810-9dad-41d1-80b4-00c04fd430c8", number));
            assert!(is_signed_by(&key, &text, &mac) && !is_signed_by(&key[1..], &text, &mac));
            // Another counter under the same MAC.
            let mut other = text.clone();
            *other.last_mut().unwrap() ^= 1;
            assert!(!is_signed_by(&key, &other, &mac));
        }
    }

    #[test]
    fn whatever_looks_like_no_token_of_that_server_is_none() {
        let (_, whole) = SIGNED_THERE[1];
        for value in [
            "",
            "abcdefghijk",
            "abcdefghijk=",
            "abcdefghijkl mn",
            // One of ours, and a signed one that lost its end, gained one or changed.
            &"a".repeat(43),
            &whole[..51],
            &format!("{whole}A"),
            &whole.replace("AGunu", "AGunv"),
            &whole.replace("AGunu", "BGunu"),
            &"_".repeat(52),
        ] {
            assert_eq!(Token::parse(value), None, "{value}");
        }
        for value in ["abcdefgh2345", "0A-_bcdefghijklmnopqrs"] {
            assert_eq!(Token::parse(value), Some(Token::Random(sha256(value.as_bytes()))), "{value}");
        }
        assert_eq!(uvarint(&[0xff; 9]), None);
        assert_eq!(uvarint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 1]), None, "over 63 bits");
        assert_eq!(uvarint(&[5, 1]), None, "a digit too many");
    }
}
