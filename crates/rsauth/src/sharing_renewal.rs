use std::sync::atomic::{AtomicI64, Ordering};

use crate::ports::SlotId;
use crate::vault::{
    Access, Caller, KeyRing, Operation, OsRandom, People, Plan, Planned, Trust, VaultError,
    to_changed, to_changes, to_group, to_keys, to_page, to_public_key, to_sharing,
};
use crate::{
    AuthError, AuthResult, GroupId, JobSharing, JobVault, MANAGERS_PAGE, MAX_MEMBERS, RsAuth,
    Since, UserId,
};

/// What one call of [`RsAuth::renew_shared_groups`] did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct SharingRenewal {
    /// Committed sharing batches.
    pub saved: usize,
    /// Accounts and groups that failed. Each is logged with its id, skipped and tried again on
    /// the next call.
    pub failed: usize,
}

pub(crate) async fn renew(auth: &RsAuth, cursor: &AtomicI64) -> AuthResult<SharingRenewal> {
    let since = cursor.load(Ordering::Relaxed);
    let (position, mut managers) = auth.sharing().due(since, None).await?;
    let mut page = managers.len();
    while page == MANAGERS_PAGE as usize {
        let (_, next) = auth.sharing().due(since, managers.last().copied()).await?;
        page = next.len();
        managers.extend(next);
    }
    let mut renewal = SharingRenewal::default();
    let mut retry = false;
    for user in managers {
        let result = auth
            .vault()
            .open_for_job(user, "renew shared groups", async |opened| {
                renew_for(auth.sharing().for_job(opened), opened, &mut renewal).await
            })
            .await;
        match result {
            Ok(()) => (),
            Err(
                error @ (AuthError::SharingConflict
                | AuthError::VaultClosed
                | AuthError::VaultMissing
                | AuthError::AccountPending
                | AuthError::Unauthorized),
            ) => {
                // A fresh scan can choose another manager if eligibility changed after selection.
                retry = true;
                tracing::debug!(user_id = %user, code = error.code(), "rsauth.sharing.renewal-skipped");
            }
            Err(error) => {
                // One account must not hold back the groups of everybody after it.
                retry = true;
                renewal.failed += 1;
                tracing::warn!(user_id = %user, code = error.code(), error = %error, "rsauth.sharing.renewal.account-failed");
            }
        }
    }
    if !retry && renewal.failed == 0 {
        cursor.fetch_max(position, Ordering::Relaxed);
    }
    Ok(renewal)
}

async fn renew_for(
    job: JobSharing<'_>,
    opened: &JobVault,
    renewal: &mut SharingRenewal,
) -> AuthResult<()> {
    let keys = to_keys(opened.key()).map_err(vault_error)?;
    let account = opened.user().to_string();
    let stored = job.get().await?;
    let (identity, mut trust) = to_sharing(&stored)
        .open(&keys, &account, 0, Access::Server)
        .map_err(vault_error)?;
    let caller = Caller {
        identity: &identity,
        keys: &keys,
        access: Access::Server,
    };
    let mut ring = KeyRing::new();
    renewal.failed += read_round(&job, &mut ring, caller, &mut trust).await?;
    loop {
        let operations = ring.chores(caller, &trust).map_err(vault_error)?;
        if operations.is_empty() {
            return Ok(());
        }
        let Some(plan) =
            plan_for(&job, &ring, caller, (&trust, stored.revision), &operations).await?
        else {
            return Ok(());
        };
        let answer = job
            .change_groups(&to_changes(plan.request().clone()))
            .await?;
        renewal.saved += 1;
        ring.done(&mut trust, *plan, &to_changed(&answer));
    }
}

/// Reads the account's groups and returns how many failed to open. Those stay out of the renewal,
/// so the other groups of the account still get their new keys.
async fn read_round(
    job: &JobSharing<'_>,
    ring: &mut KeyRing,
    caller: Caller<'_>,
    trust: &mut Trust,
) -> AuthResult<usize> {
    let mut round = ring.begin(caller.access, trust);
    let mut since = Since::default();
    loop {
        let page = job.page(since).await?;
        since.after = Some(page.position);
        since.after_group = page.after_group;
        let mut page = to_page(&page);
        page.groups.retain(|group| group.own.is_none());
        if !round.add(caller.keys, page).map_err(vault_error)? {
            break;
        }
    }
    let waiting = ring.apply(caller, trust, round).map_err(vault_error)?;
    let mut answers = Vec::with_capacity(waiting.len());
    for (id, from) in waiting {
        let group = GroupId::parse(&id, "group")?;
        let item = match job.group(group, Some(from)).await {
            Ok(item) if item.own.is_none() => Some(to_group(&item)),
            Ok(_) => None,
            Err(AuthError::NotFound { .. }) => None,
            Err(error) => return Err(error),
        };
        answers.push((id, item));
    }
    let problems = ring.retry(caller, trust, answers).map_err(vault_error)?;
    for (group, error) in &problems {
        tracing::warn!(
            user_id = caller.identity.account(),
            group_id = %group,
            error = %error,
            "rsauth.sharing.renewal.group-failed"
        );
    }
    Ok(problems.len())
}

async fn plan_for(
    job: &JobSharing<'_>,
    ring: &KeyRing,
    caller: Caller<'_>,
    trust: (&Trust, i64),
    operations: &[Operation],
) -> AuthResult<Option<Box<Plan>>> {
    let mut people = People::new();
    loop {
        let plan = ring
            .plan(&mut OsRandom, caller, trust, operations, &people)
            .map_err(vault_error)?;
        match plan {
            Planned::Nothing => return Ok(None),
            Planned::Ready(plan) => return Ok(Some(plan)),
            Planned::People(accounts) => {
                for batch in accounts.chunks(MAX_MEMBERS) {
                    let ids = batch
                        .iter()
                        .map(|account| {
                            SlotId::parse(account, "account").map(|id| UserId::from(id.as_uuid()))
                        })
                        .collect::<AuthResult<Vec<_>>>()?;
                    people.extend(batch.iter().cloned().map(|account| (account, None)));
                    for (id, key) in job.people(&ids).await? {
                        people.insert(id.to_string(), Some(to_public_key(&key)));
                    }
                }
            }
            _ => {
                return Err(AuthError::internal(
                    "rsauth.sharing.renewal.failed",
                    "Unsupported vault plan",
                ));
            }
        }
    }
}

fn vault_error(error: VaultError) -> AuthError {
    match error {
        VaultError::Restored | VaultError::OtherKey => AuthError::SharingConflict,
        _ => AuthError::internal("rsauth.sharing.renewal.failed", error),
    }
}
