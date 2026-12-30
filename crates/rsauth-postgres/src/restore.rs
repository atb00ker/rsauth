//! Invalidates temporary access in a restored database before listeners start.

#[cfg(doc)]
use rsauth_core::User;
use rsauth_core::{AuthError, AuthResult};
use sqlx::{PgConnection, Postgres, Transaction};

/// Counts of the access invalidated by [end_restored_access].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RestoredAccess {
    pub sessions: u64,
    pub access_tokens: u64,
    pub account_links: u64,
    /// Incomplete sign-ins, confirmation challenges, device requests and signup approval links.
    pub unfinished: u64,
}

/// Ends temporary access after restoring a backup, inside the caller's transaction.
///
/// Run while every listener and job that uses this database is stopped. Commit before opening
/// the service. An application can include its own cleanup in the same transaction. Repeating
/// a committed operation is safe. Pending signup details and what people sign in with (passwords,
/// passkeys, second factors) remain. Every account's access ends now ([`User::access_ended_at`]),
/// so the lasting credentials of an application from before the restore end too ([`User::admits`]).
/// In-use OIDC replay markers stay until expiry so a token already used cannot be exchanged again.
/// The sharing clock gets a new history, so every device reads its groups again
/// (`VaultError::Restored`) instead of missing the changes after the backup.
pub async fn end_restored_access(
    transaction: &mut Transaction<'_, Postgres>,
) -> AuthResult<RestoredAccess> {
    let connection = &mut **transaction;
    // End device requests before sessions so the counts include rows linked by cascade.
    let mut unfinished = 0;
    for statement in [
        "DELETE FROM auth.device_requests",
        "DELETE FROM auth.vault_transfers",
        // Keep delivery history for the per-mailbox and per-account rate limits.
        "UPDATE auth.email_challenges SET consumed_at = transaction_timestamp() WHERE consumed_at IS NULL",
        "DELETE FROM auth.mfa_challenges",
        "DELETE FROM auth.totp_factors WHERE confirmed_at IS NULL",
        "DELETE FROM auth.webauthn_challenges",
        "DELETE FROM auth.passkey_challenges",
        "DELETE FROM auth.opaque_states",
        "UPDATE auth.signup_requests SET expires_at = 'epoch'::timestamptz WHERE expires_at > 'epoch'::timestamptz",
    ] {
        unfinished += invalidate(connection, statement).await?;
    }
    // The backup does not know which access ended after it was made. A later end stays.
    sqlx::query(
        "UPDATE auth.users
         SET access_ended_at = GREATEST(access_ended_at, transaction_timestamp())",
    )
    .execute(&mut *connection)
    .await
    .map_err(|error| AuthError::internal("rsauth.restore.access.failed", error))?;
    sqlx::query("UPDATE auth.sharing_clock SET history = gen_random_uuid()")
        .execute(&mut *connection)
        .await
        .map_err(|error| AuthError::internal("rsauth.restore.history.failed", error))?;
    Ok(RestoredAccess {
        sessions: invalidate(connection, "DELETE FROM auth.sessions").await?,
        access_tokens: invalidate(connection, "DELETE FROM auth.access_tokens").await?,
        account_links: invalidate(connection, "DELETE FROM auth.opaque_enrollments").await?,
        unfinished,
    })
}

async fn invalidate(connection: &mut PgConnection, statement: &'static str) -> AuthResult<u64> {
    sqlx::query(statement)
        .execute(connection)
        .await
        .map(|result| result.rows_affected())
        .map_err(|error| AuthError::internal("rsauth.restore.invalidate.failed", error))
}
