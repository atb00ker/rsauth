use crate::entities::GroupChanges;
use crate::entities::{Changed, Principal};
use crate::error::AuthResult;
use crate::services::shared::approved;
use crate::services::sharing::changes::ChangesInput;
use crate::services::sharing::{JobSharing, SharingService};

impl SharingService {
    /// Validates the parts of a batch that do not depend on stored group state.
    pub fn prepare(&self, principal: &Principal, input: &ChangesInput) -> AuthResult<GroupChanges> {
        principal.require_sign_in()?;
        approved(principal)?;
        GroupChanges::parse(
            input,
            principal.user_id,
            self.clock.now(),
            self.digest.as_ref(),
            None,
        )
    }

    /// Checks and saves all group changes in one transaction.
    pub async fn change_groups(
        &self,
        principal: &Principal,
        input: &ChangesInput,
    ) -> AuthResult<Changed> {
        let changes = self.prepare(principal, input)?;
        let saved = self.sharing.change_groups(&changes).await?;
        tracing::info!(
            user_id = %principal.user_id,
            groups = input.groups.len(),
            deleted = input.delete.len(),
            position = saved.position,
            "rsauth.sharing.groups-changed"
        );
        Ok(saved)
    }
}

impl JobSharing<'_> {
    /// Validates a batch for the account and vault key opened by this job.
    pub fn prepare(&self, input: &ChangesInput) -> AuthResult<GroupChanges> {
        self.service.vault.check_job_scope(self.job)?;
        GroupChanges::parse(
            input,
            self.job.user(),
            self.service.clock.now(),
            self.service.digest.as_ref(),
            Some(self.job.status().clone()),
        )
    }

    /// Checks and saves all group changes with the authorization of this job.
    pub async fn change_groups(&self, input: &ChangesInput) -> AuthResult<Changed> {
        self.service
            .vault
            .check_job(self.job, Some(&input.proof))
            .await?;
        let changes = self.prepare(input)?;
        let saved = self.service.sharing.change_groups(&changes).await?;
        tracing::info!(
            user_id = %self.job.user(),
            groups = input.groups.len(),
            deleted = input.delete.len(),
            position = saved.position,
            reason = self.job.reason(),
            "rsauth.sharing.job-groups-changed"
        );
        Ok(saved)
    }
}
