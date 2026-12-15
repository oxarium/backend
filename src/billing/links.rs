//! Unguessable links to the pages of a payment (`/pay/<token>`,
//! `/receipts/<token>`): the payment's id and a MAC over it, so nothing is
//! stored and a link cannot be made for another payment or purpose.

use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::crypto::Aad;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::state::AppState;

/// `instance_secrets.name` of the key the links are signed with.
const LINK_KEY: &str = "billing_link_key";
/// Bytes of the MAC kept in a token (128 bits).
const MAC_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Checkout,
    Receipt,
    /// A subscription's renewal link (billing.md "Subscriptions").
    Renew,
}

impl Purpose {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Checkout => b"billing-checkout/v1/",
            Self::Receipt => b"billing-receipt/v1/",
            Self::Renew => b"billing-renew/v1/",
        }
    }
}

/// The instance's link key, created on first use.
pub async fn key(state: &AppState) -> AppResult<[u8; 32]> {
    state
        .billing
        .link_key
        .get_or_try_init(|| async {
            let aad = || Aad::InstanceSecret { name: LINK_KEY };
            if repo::registry::secret(&state.db, LINK_KEY).await?.is_none() {
                let sealed = state.keyring.seal(&crate::crypto::random_array::<32>()?, aad())?;
                repo::registry::init_secret(&state.db, LINK_KEY, &sealed).await?;
            }
            let (key_id, blob) = repo::registry::secret(&state.db, LINK_KEY)
                .await?
                .ok_or_else(|| AppError::internal("the billing link key vanished"))?;
            <[u8; 32]>::try_from(state.keyring.open(&key_id, &blob, aad())?.as_slice()).map_err(AppError::internal)
        })
        .await
        .copied()
}

fn mac(key: &[u8; 32], purpose: Purpose, id: Uuid) -> AppResult<[u8; MAC_LEN]> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(AppError::internal)?;
    mac.update(purpose.label());
    mac.update(id.as_bytes());
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&full[..MAC_LEN]);
    Ok(out)
}

/// 43 URL-safe characters.
pub fn token(key: &[u8; 32], purpose: Purpose, id: Uuid) -> AppResult<String> {
    let mut bytes = [0u8; 16 + MAC_LEN];
    bytes[..16].copy_from_slice(id.as_bytes());
    bytes[16..].copy_from_slice(&mac(key, purpose, id)?);
    Ok(BASE64URL_NOPAD.encode(&bytes))
}

/// The payment a token names, if the token is ours for this purpose.
pub fn open(key: &[u8; 32], purpose: Purpose, token: &str) -> Option<Uuid> {
    if token.len() != 43 {
        return None;
    }
    let bytes = BASE64URL_NOPAD.decode(token.as_bytes()).ok()?;
    let (id, given) = bytes.split_at_checked(16)?;
    let id = Uuid::from_slice(id).ok()?;
    let expected = mac(key, purpose, id).ok()?;
    bool::from(expected.ct_eq(given)).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_open_only_for_their_payment_and_purpose() {
        let key = [7u8; 32];
        let id = Uuid::from_u128(0x0199_c1b0_0000_7000_8000_0000_0000_0001);
        let token = token(&key, Purpose::Checkout, id).unwrap_or_default();
        assert_eq!(token.len(), 43);
        assert_eq!(open(&key, Purpose::Checkout, &token), Some(id));
        assert_eq!(open(&key, Purpose::Receipt, &token), None);
        assert_eq!(open(&[8u8; 32], Purpose::Checkout, &token), None);
        // Another payment's id with this MAC.
        let mut bytes = BASE64URL_NOPAD.decode(token.as_bytes()).unwrap_or_default();
        bytes[15] ^= 1;
        assert_eq!(open(&key, Purpose::Checkout, &BASE64URL_NOPAD.encode(&bytes)), None);
        for bad in ["", "short", &"A".repeat(43), &"!".repeat(43), &format!("{token}A")] {
            assert_eq!(open(&key, Purpose::Checkout, bad), None, "{bad}");
        }
    }
}
