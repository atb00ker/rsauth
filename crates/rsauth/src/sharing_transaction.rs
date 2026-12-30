use rsauth_core::MemberAction;
use sqlx::PgConnection;

use crate::{
    AuthError, AuthResult, Changed, ChangesInput, GroupId, JobVault, Membership, Principal, RsAuth,
    SharingService, UserId,
};

/// Sharing operations on a caller-owned PostgreSQL transaction.
///
/// Use the default `READ COMMITTED` isolation. Run RSAuth operations before application writes
/// and roll back the transaction on error.
pub struct SharingTransaction<'a> {
    auth: &'a RsAuth,
    conn: &'a mut PgConnection,
    pool_backed: bool,
}

impl<'a> SharingTransaction<'a> {
    pub(crate) fn new(auth: &'a RsAuth, conn: &'a mut PgConnection, pool_backed: bool) -> Self {
        Self {
            auth,
            conn,
            pool_backed,
        }
    }

    fn require_pool(&self) -> AuthResult<()> {
        if self.pool_backed {
            return Ok(());
        }
        Err(AuthError::internal(
            "rsauth.sharing.transaction-unavailable",
            "transactional sharing requires a Postgres pool-backed RSAuth instance",
        ))
    }

    /// Checks and saves a batch of the principal's group changes.
    pub async fn change_groups(
        &mut self,
        principal: &Principal,
        input: &ChangesInput,
    ) -> AuthResult<Changed> {
        self.require_pool()?;
        let changes = self.auth.sharing().prepare(principal, input)?;
        let saved = rsauth_postgres::change_groups(self.conn, &changes).await?;
        tracing::info!(
            user_id = %principal.user_id,
            groups = input.groups.len(),
            deleted = input.delete.len(),
            position = saved.position,
            "rsauth.sharing.groups-changed"
        );
        Ok(saved)
    }

    /// Checks and saves a job's group changes under a lock on the vault it opened.
    pub async fn change_groups_for(
        &mut self,
        job: &JobVault,
        input: &ChangesInput,
    ) -> AuthResult<Changed> {
        self.require_pool()?;
        let changes = self.auth.sharing().for_job(job).prepare(input)?;
        let saved = rsauth_postgres::change_groups(self.conn, &changes).await?;
        tracing::info!(
            user_id = %job.user(),
            groups = input.groups.len(),
            deleted = input.delete.len(),
            position = saved.position,
            reason = job.reason(),
            "rsauth.sharing.job-groups-changed"
        );
        Ok(saved)
    }

    /// Accepts the principal's invitation.
    pub async fn accept(&mut self, principal: &Principal, group: GroupId) -> AuthResult<()> {
        self.require_pool()?;
        let user = SharingService::authorize_member_action(principal)?;
        let changed = rsauth_postgres::accept(self.conn, group, user).await?;
        SharingService::member_changed(MemberAction::Accept, user, group, changed)
    }

    /// Takes the principal out of the group or declines their invitation.
    pub async fn leave(&mut self, principal: &Principal, group: GroupId) -> AuthResult<()> {
        self.require_pool()?;
        let user = SharingService::authorize_member_action(principal)?;
        let changed = rsauth_postgres::leave(self.conn, group, user).await?;
        SharingService::member_changed(MemberAction::Leave, user, group, changed)
    }

    /// Declines every open invitation of the principal and returns how many there were.
    pub async fn decline_all(&mut self, principal: &Principal) -> AuthResult<usize> {
        self.require_pool()?;
        let user = SharingService::authorize_member_action(principal)?;
        let declined = rsauth_postgres::decline_all(self.conn, user).await?;
        tracing::info!(user_id = %user, groups = declined, "rsauth.sharing.invitations-declined");
        Ok(declined)
    }

    /// Allows a manager to invite the principal again after they left.
    pub async fn rejoin(&mut self, principal: &Principal, group: GroupId) -> AuthResult<()> {
        self.require_pool()?;
        let user = SharingService::authorize_member_action(principal)?;
        let changed = rsauth_postgres::rejoin(self.conn, group, user).await?;
        SharingService::member_changed(MemberAction::Rejoin, user, group, changed)
    }

    /// Permanently deletes the named groups and returns how many existed. Include every descendant.
    pub async fn remove(&mut self, groups: &[GroupId]) -> AuthResult<usize> {
        self.require_pool()?;
        rsauth_postgres::remove(self.conn, groups).await
    }

    /// Locks group rows until commit. Call `memberships` afterward to check access.
    /// Returns [`AuthError::SharingConflict`] if a named group could not be locked.
    pub async fn lock(&mut self, groups: &[GroupId]) -> AuthResult<()> {
        self.require_pool()?;
        rsauth_postgres::lock(self.conn, groups).await
    }

    /// Reads the account's accepted places in the named groups.
    pub async fn memberships(
        &mut self,
        user: UserId,
        groups: &[GroupId],
    ) -> AuthResult<Vec<Membership>> {
        self.require_pool()?;
        rsauth_postgres::memberships(self.conn, user, groups).await
    }
}

impl std::fmt::Debug for SharingTransaction<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SharingTransaction")
            .finish_non_exhaustive()
    }
}
