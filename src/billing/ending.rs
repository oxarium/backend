//! Accounts that end (docs/auth-parity.md "How ending is stored"): what
//! stays for the books (payments with their credit notes, subscriptions a
//! payment names, entries of the project's own ledgers) moves from the
//! person's id to the ending's key of `auth_private.ended_accounts`; the
//! rest of the account's billing goes. Shared ledgers stay with the person.

use uuid::Uuid;

use crate::billing::ledger::{BalanceMove, move_balances};
use crate::params;

/// A list of ids as one `uuid[]` parameter.
fn uuid_array(ids: &[Uuid]) -> String {
    let inner: Vec<String> = ids.iter().map(Uuid::to_string).collect();
    format!("{{{}}}", inner.join(","))
}

/// The statements that end the billing of the accounts of `users` in
/// `project`, each under its key (`keys[i]` for `users[i]`), for the
/// caller's pipeline (one transaction). The keys' rows in
/// `auth_private.ended_accounts` come first, in the same transaction: the
/// entries' guard lets an entry move only to such a key. Needs
/// [`crate::db::migrations::ENDED_ACCOUNTS`] (billing waits for it).
///
/// The payments move to the key first (see below). A running subscription
/// ends at once (no renewal, no reminder); the
/// balances of the project's own ledgers are written off by entries
/// ([`move_balances`]), then those entries and the others of these ledgers
/// move to the key and the emptied accounts go; entitlements go, and the
/// previews' balances with their entries.
pub fn end_accounts(project: Uuid, users: &[Uuid], keys: &[Uuid]) -> Vec<(String, Vec<Option<String>>)> {
    let pairs: Vec<(Uuid, Uuid)> = users.iter().copied().zip(keys.iter().copied()).collect();
    if pairs.is_empty() || users.len() != keys.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let ids: (Vec<Uuid>, Vec<Uuid>) = pairs.iter().copied().unzip();
    let (users_param, keys_param) = (uuid_array(&ids.0), uuid_array(&ids.1));
    let each = "unnest($2::uuid[], $3::uuid[]) AS k(user_id, key)";
    // The payments first, in the order `settle` locks (the payment, then the
    // balance): a top-up confirmed after this is credited to the key, which
    // names no user, so no balance appears under the person's id again.
    out.push((
        format!(
            "UPDATE billing.payments p SET user_id = k.key, updated_at = now() FROM {each} \
              WHERE p.project_id = $1::uuid AND p.user_id = k.user_id"
        ),
        params![project, users_param, keys_param],
    ));
    for (user, key) in &pairs {
        out.extend(move_balances(project, *user, None, BalanceMove::End { key: *key }));
    }
    let (users, keys) = (users_param, keys_param);
    // $1 project, $2 users, $3 their keys.
    let moves = [
        format!(
            "UPDATE billing.subscriptions s \
                SET status = 'expired', current_period_end = least(s.current_period_end, now()), updated_at = now() \
               FROM {each} \
              WHERE s.project_id = $1::uuid AND s.user_id = k.user_id AND s.status <> 'expired'"
        ),
        format!(
            "UPDATE billing.subscriptions s SET user_id = k.key, updated_at = now() FROM {each} \
              WHERE s.project_id = $1::uuid AND s.user_id = k.user_id \
                AND EXISTS (SELECT 1 FROM billing.payments p WHERE p.id = s.last_payment_id)"
        ),
        format!(
            "UPDATE ledger.entries e SET user_id = k.key FROM {each}, ledger.definitions d \
              WHERE d.name = e.ledger AND d.project_id = $1::uuid AND e.user_id = k.user_id"
        ),
    ];
    // $1 project, $2 users.
    let deletes = [
        "DELETE FROM billing.entitlements e WHERE e.project_id = $1::uuid AND e.user_id = ANY ($2::uuid[])",
        "DELETE FROM billing.subscriptions s WHERE s.project_id = $1::uuid AND s.user_id = ANY ($2::uuid[])",
        "DELETE FROM ledger.accounts a USING ledger.definitions d \
          WHERE d.name = a.ledger AND d.project_id = $1::uuid AND a.user_id = ANY ($2::uuid[]) AND a.balance = 0",
        "DELETE FROM ledger.preview_entries e WHERE e.project_id = $1::uuid AND e.user_id = ANY ($2::uuid[])",
        "DELETE FROM ledger.preview_accounts a WHERE a.project_id = $1::uuid AND a.user_id = ANY ($2::uuid[])",
    ];
    // Entitlements first: a subscription's go with it.
    out.push((deletes[0].to_owned(), params![project, users]));
    for sql in moves {
        out.push((sql, params![project, users, keys]));
    }
    for sql in &deletes[1..] {
        out.push(((*sql).to_owned(), params![project, users]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_one_parameter_and_a_mismatch_is_nothing() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(uuid_array(&[a, b]), format!("{{{a},{b}}}"));
        assert!(end_accounts(Uuid::nil(), &[a, b], &[a]).is_empty());
        assert!(end_accounts(Uuid::nil(), &[], &[]).is_empty());
        let statements = end_accounts(Uuid::nil(), &[a], &[b]);
        // The payments, two of the balances' write-off, one deletion, three moves, four deletions.
        assert_eq!(statements.len(), 1 + 2 + 1 + 3 + 4);
        assert!(statements[0].0.starts_with("UPDATE billing.payments"), "the payments first");
        assert!(statements.iter().all(|(sql, params)| {
            let used = (1..=params.len()).all(|n| sql.contains(&format!("${n}")));
            used && !sql.contains(&format!("${}", params.len() + 1))
        }));
    }
}
