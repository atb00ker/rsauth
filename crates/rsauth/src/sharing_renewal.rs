use std::sync::atomic::{AtomicI64, Ordering};

use crate::ports::SlotId;
use crate::vault::{
    Access, Caller, KeyRing, Operation, OsRandom, People, Plan, Planned, Trust, VaultError,
    changed_of, changes_of, group_of, keys_of, page_of, public_key_of, sharing_of,
};
use crate::{
    AuthError, AuthResult, GroupId, JobSharing, JobVault, MAX_MEMBERS, RsAuth, Since, UserId,
};

pub(crate) async fn renew(auth: &RsAuth, cursor: &AtomicI64) -> AuthResult<usize> {
    let (position, managers) = auth.sharing().due(cursor.load(Ordering::Relaxed)).await?;
    let mut saved = 0;
    let mut retry = false;
    for user in managers {
        let result = auth
            .vault()
            .open_for_job(user, "renew shared groups", async |opened| {
                renew_for(auth.sharing().for_job(opened), opened, &mut saved).await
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
            Err(error) => return Err(error),
        }
    }
    if !retry {
        cursor.fetch_max(position, Ordering::Relaxed);
    }
    Ok(saved)
}

async fn renew_for(job: JobSharing<'_>, opened: &JobVault, saved: &mut usize) -> AuthResult<()> {
    let keys = keys_of(opened.key()).map_err(vault_error)?;
    let account = opened.user().to_string();
    let stored = job.get().await?;
    let (identity, mut trust) = sharing_of(&stored)
        .open(&keys, &account, 0, Access::Server)
        .map_err(vault_error)?;
    let caller = Caller {
        identity: &identity,
        keys: &keys,
        access: Access::Server,
    };
    let mut ring = KeyRing::new();
    read_round(&job, &mut ring, caller, &mut trust).await?;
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
            .change_groups(&changes_of(plan.request().clone()))
            .await?;
        *saved += 1;
        ring.done(&mut trust, *plan, &changed_of(&answer));
    }
}

async fn read_round(
    job: &JobSharing<'_>,
    ring: &mut KeyRing,
    caller: Caller<'_>,
    trust: &mut Trust,
) -> AuthResult<()> {
    let mut round = ring.begin(caller.access, trust);
    let mut since = Since::default();
    loop {
        let page = job.page(since).await?;
        since.after = Some(page.position);
        let mut page = page_of(&page);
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
            Ok(item) if item.own.is_none() => Some(group_of(&item)),
            Ok(_) => None,
            Err(AuthError::NotFound { .. }) => None,
            Err(error) => return Err(error),
        };
        answers.push((id, item));
    }
    let problems = ring.retry(caller, trust, answers).map_err(vault_error)?;
    if let Some((_, error)) = problems.into_iter().next() {
        return Err(vault_error(error));
    }
    Ok(())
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
                        people.insert(id.to_string(), Some(public_key_of(&key)));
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
