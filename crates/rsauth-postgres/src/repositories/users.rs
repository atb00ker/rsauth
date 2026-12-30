//! `SqlxUserRepository`: accounts and their lockout state in `auth.users`, plus the lockout
//! state of usernames without an account in
//! `auth.login_failures`. First-run setup and the last-administrator guard count active
//! administrators: approved (`pending_since IS NULL`), enabled ones.

use async_trait::async_trait;
use jiff::Timestamp;
use rsauth_core::{
    AcceptedWays, AuthError, AuthResult, Caller, Email, Lockout, Names, NewUser, Page, Reservation,
    Role, Subject, User, UserId, UserPatch, UserRepository, Username, check_setup_open,
};
use sqlx::{PgConnection, PgPool};

use crate::repositories::groups::{
    delete_unreachable, groups_of, lock_account, lock_groups, member_groups, stamp_groups,
    tell_gone, tick, write,
};
use crate::repositories::rows::{LockoutRow, UserRow, lockout_columns, user_columns};
use crate::repositories::shared::ToSql;
use crate::repositories::shared::{
    admit, advisory_lock, count, end_access, internal, orphaned, other_administrators,
    sign_in_ways, spend_mailed, violates,
};

/// The unique index on `lower(username)`.
const USERNAME_INDEX: &str = "users_username_key";

/// [`UserRepository`] on Postgres, with runtime-checked queries (builds never need a database).
///
/// Every change the last-administrator guard checks (`update`, `delete`), like
/// self-registration (`SqlxOpaqueRepository::sign_up`), runs in one transaction that first takes a fixed advisory lock, so these decisions are
/// serialized across connections and processes. Lockout steps are single atomic statements.
///
/// Display names are stored sealed under `names` (ADR-020); every read opens them.
#[derive(Clone, Debug)]
pub struct SqlxUserRepository {
    pool: PgPool,
    names: Names,
}

impl SqlxUserRepository {
    pub fn new(pool: PgPool, names: Names) -> Self {
        Self { pool, names }
    }

    /// Inserts the user with `role` and no credential on `conn` (inside the caller's
    /// transaction), pending since its creation when `pending` is set. `UsernameTaken` when the
    /// name is in use.
    pub(crate) async fn add(
        conn: &mut PgConnection,
        names: &Names,
        user: NewUser,
        role: Role,
        pending: bool,
    ) -> AuthResult<User> {
        let row: UserRow = sqlx::query_as(concat!(
            "INSERT INTO auth.users AS u ",
            "(created_at, updated_at, id, username, display_name, role, pending_since) ",
            "VALUES ($1, $1, $2, $3, $4, $5, $6) RETURNING ",
            user_columns!()
        ))
        .bind(user.created_at.sql())
        .bind(user.id.as_uuid())
        .bind(user.username.as_str())
        .bind(names.seal(user.id, &user.display_name))
        .bind(role.as_str())
        .bind(pending.then_some(user.created_at).sql())
        .fetch_one(&mut *conn)
        .await
        .map_err(|error| {
            if violates(&error, USERNAME_INDEX) {
                AuthError::UsernameTaken
            } else {
                AuthError::internal("rsauth.users.insert.failed", error)
            }
        })?;
        row.decode(names)
    }

    /// Deletes the request for approval of an account that no longer waits for one.
    async fn end_request(
        conn: &mut PgConnection,
        user: UserId,
        key: &'static str,
    ) -> AuthResult<()> {
        sqlx::query("DELETE FROM auth.signup_requests WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(conn)
            .await
            .map_err(internal(key))?;
        Ok(())
    }

    /// The active administrators ([`User::is_active_administrator`]) on `conn`.
    pub(crate) async fn administrators_on(
        conn: &mut PgConnection,
        key: &'static str,
    ) -> AuthResult<u64> {
        // The role is written out so that the partial index on administrators applies.
        let total: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM auth.users ",
            "WHERE role = 'administrator' AND disabled_at IS NULL AND pending_since IS NULL"
        ))
        .fetch_one(conn)
        .await
        .map_err(internal(key))?;
        Ok(count(total))
    }

    /// Locks the account's row until the transaction on `conn` ends, so changes of its
    /// credentials (an OPAQUE record saved, a reset, an enrollment) queue instead of
    /// interleaving. `NotFound` when the account is missing.
    pub(crate) async fn hold(
        conn: &mut PgConnection,
        user: UserId,
        key: &'static str,
    ) -> AuthResult<()> {
        let found: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE")
                .bind(user.as_uuid())
                .fetch_optional(&mut *conn)
                .await
                .map_err(internal(key))?;
        found.map(|_| ()).ok_or(AuthError::not_found("User"))
    }

    /// Deletes the account's OPAQUE record and pending enrollment on `conn`.
    pub(crate) async fn forget(
        conn: &mut PgConnection,
        user: UserId,
        key: &'static str,
    ) -> AuthResult<()> {
        for statement in [
            "DELETE FROM auth.opaque_credentials WHERE user_id = $1",
            "DELETE FROM auth.opaque_enrollments WHERE user_id = $1",
        ] {
            sqlx::query(statement)
                .bind(user.as_uuid())
                .execute(&mut *conn)
                .await
                .map_err(internal(key))?;
        }
        Ok(())
    }

    /// The user with `id`, locked for the rest of the transaction on `conn`.
    async fn locked(
        conn: &mut PgConnection,
        names: &Names,
        id: UserId,
        key: &'static str,
    ) -> AuthResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE u.id = $1 FOR UPDATE"
        ))
        .bind(id.as_uuid())
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal(key))?;
        row.map(|row| row.decode(names)).transpose()
    }

    /// The stored lockout of `subject`, `None` when there is none.
    async fn lockout(&self, subject: &Subject, key: &'static str) -> AuthResult<Option<Lockout>> {
        let row: Option<LockoutRow> = match subject {
            Subject::User(id) => sqlx::query_as(concat!(
                "SELECT ",
                lockout_columns!(),
                " FROM auth.users WHERE id = $1"
            ))
            .bind(id.as_uuid()),
            _ => sqlx::query_as(concat!(
                "SELECT ",
                lockout_columns!(),
                " FROM auth.login_failures WHERE username = $1"
            ))
            .bind(subject.key()),
        }
        .fetch_optional(&self.pool)
        .await
        .map_err(internal(key))?;
        row.map(Lockout::try_from).transpose()
    }

    /// [`User::ensure_admin_remains`] for changing `user` into `next`, on `conn`, which holds the
    /// [`advisory_lock`].
    async fn guard(
        conn: &mut PgConnection,
        user: &User,
        next: Option<&User>,
        accepted: &AcceptedWays,
        key: &'static str,
    ) -> AuthResult<()> {
        if !user.is_active_administrator() {
            return Ok(());
        }
        let ways = sign_in_ways(conn, user.id, key).await?;
        let others = other_administrators(conn, user.id, key).await?;
        user.ensure_admin_remains(next, &ways, &others, accepted)
    }

    /// Deletes the account under the administrator guard, with the `accepted` ways to sign in;
    /// without them only while it waits for approval, when it is nobody's administrator.
    async fn remove(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        accepted: Option<&AcceptedWays>,
    ) -> AuthResult<bool> {
        const KEY: &str = "rsauth.users.delete.failed";
        let account = id.as_uuid();
        let (mut tx, user, locked) = loop {
            let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
            write(&mut tx, KEY).await?;
            advisory_lock(&mut tx, KEY).await?;
            let has_key = lock_account(&mut tx, account, KEY).await?.is_some();
            let locked = if has_key {
                let ids = groups_of(&mut tx, account, KEY).await?;
                lock_groups(&mut tx, &ids, KEY).await?
            } else {
                Vec::new()
            };
            let Some(user) = Self::locked(&mut tx, &self.names, id, KEY).await? else {
                return Ok(false);
            };
            if !has_key {
                // A vault can acquire its first sharing key while we wait for the user lock.
                // Restart to lock that key and its groups before the user.
                let appeared: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM auth.sharing_keys WHERE user_id = $1)",
                )
                .bind(account)
                .fetch_one(&mut *tx)
                .await
                .map_err(internal(KEY))?;
                if appeared {
                    tx.rollback().await.map_err(internal(KEY))?;
                    continue;
                }
            }
            break (tx, user, locked);
        };
        if let Some(caller) = caller {
            admit(&mut tx, caller, KEY).await?;
        }
        match accepted {
            Some(accepted) => Self::guard(&mut tx, &user, None, accepted, KEY).await?,
            None if !user.is_pending() => return Ok(false),
            None => (),
        }
        // The credential and sessions go with it (ON DELETE CASCADE). An application reference
        // without CASCADE or SET NULL refuses the delete, at once or (deferred) at commit.
        let in_use = |error: sqlx::Error| {
            if orphaned(&error) {
                AuthError::UserInUse
            } else {
                AuthError::internal(KEY, error)
            }
        };
        let joined = member_groups(&mut tx, account, KEY).await?;
        let mut lost = Vec::new();
        if !locked.is_empty() {
            lost = delete_unreachable(&mut tx, &locked, Some(account))
                .await
                .map_err(in_use)?;
        }
        sqlx::query("DELETE FROM auth.users WHERE id = $1")
            .bind(account)
            .execute(&mut *tx)
            .await
            .map_err(in_use)?;
        // Last: every group change waits for the position, and the account's records take long.
        if !locked.is_empty() {
            let position = tick(&mut tx, KEY).await?;
            stamp_groups(&mut tx, position, &joined, KEY).await?;
            tell_gone(&mut tx, position, &lost).await.map_err(in_use)?;
        }
        tx.commit().await.map_err(in_use)?;
        Ok(true)
    }
}

#[async_trait]
impl UserRepository for SqlxUserRepository {
    async fn get(&self, id: UserId) -> AuthResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE u.id = $1"
        ))
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.users.get.failed"))?;
        row.map(|row| row.decode(&self.names)).transpose()
    }

    async fn find_many(&self, ids: &[UserId]) -> AuthResult<Vec<User>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<uuid::Uuid> = ids.iter().map(UserId::as_uuid).collect();
        let rows: Vec<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE u.id = ANY($1)"
        ))
        .bind(ids)
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.users.get-many.failed"))?;
        rows.into_iter()
            .map(|row| row.decode(&self.names))
            .collect()
    }

    async fn find_by_username(&self, username: &Username) -> AuthResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE lower(u.username) = $1"
        ))
        .bind(username.canonical())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.users.find-by-username.failed"))?;
        row.map(|row| row.decode(&self.names)).transpose()
    }

    async fn find_by_email(&self, email: &Email) -> AuthResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE lower(u.email) = $1 AND u.email_verified_at IS NOT NULL"
        ))
        .bind(email.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.users.find-by-email.failed"))?;
        row.map(|row| row.decode(&self.names)).transpose()
    }

    async fn list(&self, page: Page) -> AuthResult<(Vec<User>, u64)> {
        let offset = i64::try_from(page.offset()).unwrap_or(i64::MAX);
        let rows = sqlx::query_as::<_, UserRow>(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u ORDER BY lower(u.username), u.id LIMIT $1 OFFSET $2"
        ))
        .bind(i64::from(page.limit()))
        .bind(offset);
        let total = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM auth.users");
        let (rows, total) =
            tokio::try_join!(rows.fetch_all(&self.pool), total.fetch_one(&self.pool))
                .map_err(internal("rsauth.users.list.failed"))?;
        let users = rows
            .into_iter()
            .map(|row| row.decode(&self.names))
            .collect::<AuthResult<_>>()?;
        Ok((users, count(total)))
    }

    async fn update(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        patch: &UserPatch,
        at: Timestamp,
        accepted: &AcceptedWays,
    ) -> AuthResult<User> {
        const KEY: &str = "rsauth.users.update.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        advisory_lock(&mut tx, KEY).await?;
        let user = Self::locked(&mut tx, &self.names, id, KEY)
            .await?
            .ok_or_else(|| AuthError::not_found("User"))?;
        if let Some(caller) = caller {
            admit(&mut tx, caller, KEY).await?;
        }
        let next = user.patched(patch, at);
        Self::guard(&mut tx, &user, Some(&next), accepted, KEY).await?;
        if patch.end_access {
            end_access(&mut tx, id, None, at, KEY).await?;
        }
        if patch.remove_email
            && let Some(address) = &user.email
        {
            spend_mailed(&mut tx, id, address.as_str(), at, KEY).await?;
        }
        let row: UserRow = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET display_name = COALESCE($2, u.display_name), ",
            "role = COALESCE($3, u.role), disabled_at = $4, updated_at = $5, ",
            "email = CASE WHEN $6 THEN NULL ELSE u.email END, ",
            "email_verified_at = CASE WHEN $6 THEN NULL ELSE u.email_verified_at END ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(id.as_uuid())
        .bind(
            patch
                .display_name
                .as_ref()
                .map(|name| self.names.seal(id, name)),
        )
        .bind(patch.role.map(|role| role.as_str()))
        .bind(next.disabled_at.sql())
        .bind(next.updated_at.sql())
        .bind(patch.remove_email)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        row.decode(&self.names)
    }

    async fn delete(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        accepted: &AcceptedWays,
    ) -> AuthResult<bool> {
        self.remove(caller, id, Some(accepted)).await
    }

    async fn reject(&self, caller: Option<&Caller>, id: UserId) -> AuthResult<bool> {
        self.remove(caller, id, None).await
    }

    async fn approve(
        &self,
        caller: Option<&Caller>,
        id: UserId,
        at: Timestamp,
    ) -> AuthResult<Option<User>> {
        const KEY: &str = "rsauth.users.approve.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        advisory_lock(&mut tx, KEY).await?;
        let user = Self::locked(&mut tx, &self.names, id, KEY).await?;
        if let Some(caller) = caller {
            admit(&mut tx, caller, KEY).await?;
        }
        if !user.is_some_and(|user| user.is_pending()) {
            return Ok(None);
        }
        let row: UserRow = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET pending_since = NULL, updated_at = $2 ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(id.as_uuid())
        .bind(at.sql())
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        Self::end_request(&mut tx, id, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        row.decode(&self.names).map(Some)
    }

    async fn claim(&self, user: UserId, at: Timestamp) -> AuthResult<User> {
        const KEY: &str = "rsauth.users.claim.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        advisory_lock(&mut tx, KEY).await?;
        check_setup_open(Self::administrators_on(&mut tx, KEY).await?)?;
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET role = $2, pending_since = NULL, updated_at = $3 ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(user.as_uuid())
        .bind(Role::Administrator.as_str())
        .bind(at.sql())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        let Some(row) = row else {
            return Err(AuthError::not_found("User"));
        };
        Self::end_request(&mut tx, user, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        row.decode(&self.names)
    }

    async fn administrators(&self) -> AuthResult<u64> {
        const KEY: &str = "rsauth.users.administrators.failed";
        let mut conn = self.pool.acquire().await.map_err(internal(KEY))?;
        Self::administrators_on(&mut conn, KEY).await
    }

    /// [`Lockout::reserve`] in one statement: an `UPDATE` of the account, or an upsert of the
    /// username's row in `auth.login_failures`, whose `WHERE` repeats the refusal rule.
    /// Concurrent attempts queue on the row lock and each one re-checks the rule against the
    /// row as the previous one left it, so no more checks pass than the threshold allows.
    ///
    /// The rule is repeated in SQL because calling the core on the locked row takes a transaction
    /// of four round trips for every attempt (ADR-002). `tests/postgres/lockout.rs` compares both.
    async fn reserve(
        &self,
        subject: &Subject,
        at: Timestamp,
        since: Timestamp,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        const KEY: &str = "rsauth.users.reserve.failed";
        let threshold = i32::try_from(threshold).unwrap_or(i32::MAX);
        let forgotten = at - Lockout::MEMORY;
        let granted: Option<LockoutRow> =
            match subject {
                Subject::User(id) => {
                    sqlx::query_as(concat!(
                        "UPDATE auth.users SET failed_login_count = CASE ",
                        "WHEN last_failed_login_at IS NULL OR last_failed_login_at < $3 THEN 1 ",
                        "ELSE failed_login_count + 1 END, last_failed_login_at = $2, ",
                        "failed_streak = LEAST(failed_streak, 2147483646) + 1, ",
                        "lockout_count = CASE WHEN locked_until <= $5 THEN 0 ",
                        "ELSE lockout_count END ",
                        "WHERE id = $1 AND (locked_until IS NULL OR locked_until <= $2) ",
                        "AND (last_failed_login_at IS NULL OR last_failed_login_at < $3 ",
                        "OR failed_login_count < $4) RETURNING ",
                        lockout_columns!()
                    ))
                    .bind(id.as_uuid())
                    .bind(at.sql())
                    .bind(since.sql())
                    .bind(threshold)
                    .bind(forgotten.sql())
                    .fetch_optional(&self.pool)
                    .await
                }
                _ => sqlx::query_as(concat!(
                    "INSERT INTO auth.login_failures AS f ",
                    "(last_failed_login_at, failed_login_count, failed_streak, username) ",
                    "VALUES ($2, 1, 1, $1) ",
                    "ON CONFLICT (username) DO UPDATE SET failed_login_count = CASE ",
                    "WHEN f.last_failed_login_at IS NULL OR f.last_failed_login_at < $3 THEN 1 ",
                    "ELSE f.failed_login_count + 1 END, last_failed_login_at = $2, ",
                    "failed_streak = LEAST(f.failed_streak, 2147483646) + 1, ",
                    "lockout_count = CASE WHEN f.locked_until <= $5 THEN 0 ",
                    "ELSE f.lockout_count END ",
                    "WHERE (f.locked_until IS NULL OR f.locked_until <= $2) ",
                    "AND (f.last_failed_login_at IS NULL OR f.last_failed_login_at < $3 ",
                    "OR f.failed_login_count < $4) RETURNING ",
                    lockout_columns!()
                ))
                .bind(subject.key())
                .bind(at.sql())
                .bind(since.sql())
                .bind(threshold)
                .bind(forgotten.sql())
                .fetch_optional(&self.pool)
                .await,
            }
            .map_err(internal(KEY))?;
        if let Some(row) = granted {
            return Ok(Reservation::Granted(Lockout::try_from(row)?));
        }
        match (self.lockout(subject, KEY).await?, subject) {
            (Some(stored), _) => Ok(Reservation::Refused(stored)),
            (None, Subject::User(_)) => Err(AuthError::not_found("User")),
            // Only a refused upsert returns no row, and it leaves the row in place.
            (None, _) => Ok(Reservation::Refused(Lockout::default())),
        }
    }

    /// [`Lockout::lock`], applied only while the row still [`Lockout::holds`] `seen`: the same
    /// lockout counter and at least the failures `seen` counted.
    async fn lock(&self, subject: &Subject, seen: Lockout, until: Timestamp) -> AuthResult<bool> {
        let (Ok(lockouts), Ok(failures)) = (
            i32::try_from(seen.lockouts),
            i32::try_from(seen.failed_count),
        ) else {
            // The stored counters are `integer`s, so they cannot hold these values.
            return Ok(false);
        };
        let done = match subject {
            Subject::User(id) => sqlx::query(concat!(
                "UPDATE auth.users SET failed_login_count = 0, ",
                "lockout_count = lockout_count + 1, locked_until = $2 ",
                "WHERE id = $1 AND lockout_count = $3 AND failed_login_count >= $4"
            ))
            .bind(id.as_uuid()),
            _ => sqlx::query(concat!(
                "UPDATE auth.login_failures SET failed_login_count = 0, ",
                "lockout_count = lockout_count + 1, locked_until = $2 ",
                "WHERE username = $1 AND lockout_count = $3 AND failed_login_count >= $4"
            ))
            .bind(subject.key()),
        }
        .bind(until.sql())
        .bind(lockouts)
        .bind(failures)
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.users.lock.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Resets the account's columns, or deletes the username's row, in one statement that
    /// leaves a locked subject alone.
    async fn clear(&self, subject: &Subject, at: Timestamp) -> AuthResult<Option<Lockout>> {
        const KEY: &str = "rsauth.users.clear.failed";
        let done = match subject {
            Subject::User(id) => sqlx::query(concat!(
                "UPDATE auth.users SET failed_login_count = 0, lockout_count = 0, failed_streak = 0, ",
                "last_failed_login_at = NULL, locked_until = NULL ",
                "WHERE id = $1 AND (locked_until IS NULL OR locked_until <= $2)"
            ))
            .bind(id.as_uuid()),
            _ => sqlx::query(concat!(
                "DELETE FROM auth.login_failures ",
                "WHERE username = $1 AND (locked_until IS NULL OR locked_until <= $2)"
            ))
            .bind(subject.key()),
        }
        .bind(at.sql())
        .execute(&self.pool)
        .await
        .map_err(internal(KEY))?;
        if done.rows_affected() > 0 {
            return Ok(None);
        }
        match (self.lockout(subject, KEY).await?, subject) {
            (None, Subject::User(_)) => Err(AuthError::not_found("User")),
            (stored, _) => Ok(stored),
        }
    }

    async fn forgive(&self, user: UserId) -> AuthResult<()> {
        sqlx::query("UPDATE auth.users SET failed_streak = 0 WHERE id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.users.forgive.failed"))?;
        Ok(())
    }

    async fn unlock(&self, caller: Option<&Caller>, user: UserId) -> AuthResult<()> {
        const KEY: &str = "rsauth.users.unlock.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        if let Some(caller) = caller {
            // Every write of an administrator takes this lock first, so two of them that
            // change each other's accounts queue.
            advisory_lock(&mut tx, KEY).await?;
            Self::hold(&mut tx, user, KEY).await?;
            admit(&mut tx, caller, KEY).await?;
        }
        let found: bool = sqlx::query_scalar("SELECT auth.unlock_account($1)")
            .bind(user.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        if !found {
            return Err(AuthError::not_found("User"));
        }
        tx.commit().await.map_err(internal(KEY))?;
        Ok(())
    }

    async fn end_access(&self, user: UserId, at: Timestamp) -> AuthResult<()> {
        sqlx::query(
            "UPDATE auth.users SET access_ended_at = GREATEST(access_ended_at, $2) WHERE id = $1",
        )
        .bind(user.as_uuid())
        .bind(at.sql())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.users.end-access.failed"))?;
        Ok(())
    }

    async fn prune(&self, since: Timestamp, at: Timestamp) -> AuthResult<u64> {
        let done = sqlx::query(concat!(
            "DELETE FROM auth.login_failures ",
            "WHERE (last_failed_login_at IS NULL OR last_failed_login_at < $1) ",
            "AND (locked_until <= $2 OR (locked_until IS NULL AND lockout_count = 0))"
        ))
        .bind(since.sql())
        .bind((at - Lockout::MEMORY).sql())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.users.prune.failed"))?;
        Ok(done.rows_affected())
    }
}
