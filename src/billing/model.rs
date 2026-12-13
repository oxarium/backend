//! The contract's words (openapi.yaml: `PaymentProvider`, `PaymentMode`,
//! `PaymentMethod`, `PaymentStatus`, `ProductKind`, `SubscriptionStatus`).

use serde::{Deserialize, Serialize};

/// Largest amount of one payment, in minor units (billing.md "Limits").
pub const MONEY_MAX: i64 = 999_999_999_999;

/// `1..=MONEY_MAX`: what the contract calls `Money`.
pub fn is_money(amount: i64) -> bool {
    (1..=MONEY_MAX).contains(&amount)
}

macro_rules! words {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $text)] $variant),+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text),+
                }
            }

            pub fn parse(value: &str) -> Option<Self> {
                match value {
                    $($text => Some($name::$variant),)+
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = String;
            fn try_from(value: String) -> Result<Self, String> {
                Self::parse(&value).ok_or_else(|| format!("unknown {}: {value}", stringify!($name)))
            }
        }

        impl $crate::wsdb::ToParam for $name {
            fn to_param(&self) -> Option<String> {
                Some(self.as_str().to_owned())
            }
        }
    };
}

words!(ProviderKind { Manual => "manual", Midtrans => "midtrans", Xendit => "xendit", Stripe => "stripe" });
words!(Mode { Test => "test", Live => "live" });
words!(Method {
    Qris => "qris",
    VirtualAccount => "virtual_account",
    Ewallet => "ewallet",
    Card => "card",
    ManualTransfer => "manual_transfer",
});
words!(PaymentStatus {
    Pending => "pending",
    AwaitingReview => "awaiting_review",
    Paid => "paid",
    Failed => "failed",
    Expired => "expired",
    Refunded => "refunded",
    PartiallyRefunded => "partially_refunded",
});
words!(ProductKind { OneTime => "one_time", Subscription => "subscription", TopUp => "top_up" });
words!(SubscriptionStatus { Active => "active", Ending => "ending", Expired => "expired", Canceled => "canceled" });
words!(Direction { Credit => "credit", Debit => "debit" });
words!(Interval { Month => "month", Year => "year" });

impl PaymentStatus {
    /// The payer can still pay (or an admin still decide).
    pub fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::AwaitingReview)
    }
}

impl ProviderKind {
    /// Methods a connection of this provider can serve (billing.md
    /// "Payment connections").
    pub fn methods(self) -> &'static [Method] {
        match self {
            Self::Manual => &[Method::ManualTransfer],
            Self::Midtrans | Self::Xendit => &[Method::Qris, Method::VirtualAccount, Method::Ewallet],
            Self::Stripe => &[Method::Card],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_round_trip_and_money_is_bounded() {
        for status in PaymentStatus::ALL {
            assert_eq!(PaymentStatus::parse(status.as_str()), Some(*status));
        }
        assert_eq!(serde_json::to_string(&Method::VirtualAccount).ok().as_deref(), Some("\"virtual_account\""));
        assert_eq!(serde_json::from_str::<Mode>("\"live\"").ok(), Some(Mode::Live));
        assert_eq!(ProviderKind::parse("paypal"), None);
        assert!(is_money(1) && is_money(MONEY_MAX));
        assert!(!is_money(0) && !is_money(-5) && !is_money(MONEY_MAX + 1));
        assert!(PaymentStatus::Pending.is_open() && !PaymentStatus::Paid.is_open());
        assert_eq!(ProviderKind::Stripe.methods(), [Method::Card]);
    }
}
