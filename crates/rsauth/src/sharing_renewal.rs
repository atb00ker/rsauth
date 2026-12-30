use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use crate::ports::SlotId;
use crate::vault::{
    Access, Caller, GroupState, KeyRing, Operation, OsRandom, People, Plan, Planned, Trust,
    VaultError, to_changed, to_changes, to_group, to_keys, to_page, to_public_key, to_sharing,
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
    /// Accounts and groups that failed. Each is logged with its id and skipped; its account is
    /// tried again on the next calls, up to three times in all.
    pub failed: usize,
}

/// How many calls in a row try an account that failed, or hold back the scan for one that was
/// skipped, before the job lets it go until its groups change again.
const ATTEMPTS: u8 = 3;

/// The most accounts kept for another try. Past it, an account waits for its next change.
const RETRY_LIMIT: usize = 1000;

/// What the job keeps between calls: where the scan of due groups goes on, the failed accounts it
/// tries again, and how many calls in a row held the scan back.
#[derive(Debug, Default)]
pub(crate) struct RenewalState {
    inner: Mutex<Progress>,
}

#[derive(Clone, Debug, Default)]
struct Progress {
    cursor: i64,
    held: u8,
    retry: BTreeMap<UserId, u8>,
}

impl RenewalState {
    fn load(&self) -> Progress {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn store(&self, progress: Progress) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cursor = inner.cursor.max(progress.cursor);
        *inner = Progress { cursor, ..progress };
    }
}

pub(crate) async fn renew(auth: &RsAuth, state: &RenewalState) -> AuthResult<SharingRenewal> {
    let progress = state.load();
    // Accounts that failed, on earlier calls or on this one, are not chosen for a group.
    let mut failing: BTreeSet<UserId> = progress.retry.keys().copied().collect();
    let (position, mut managers) = due(auth, progress.cursor, &failing).await?;
    managers.extend(failing.iter().copied());
    let mut tried = BTreeSet::new();
    let mut renewal = SharingRenewal::default();
    let mut skipped = false;
    let mut retry = BTreeMap::new();
    while !managers.is_empty() {
        let mut replace = false;
        for user in managers {
            tried.insert(user);
            let before = renewal.failed;
            let outcome = renew_account(auth, user, &mut renewal).await;
            skipped |= outcome != Outcome::Done;
            // A conflict ends no retries: the account may be the only one that can renew its groups.
            let again = outcome == Outcome::Conflict && progress.retry.contains_key(&user);
            if again || renewal.failed > before {
                replace |= failing.insert(user);
                let attempts = progress.retry.get(&user).copied().unwrap_or(0) + 1;
                if attempts < ATTEMPTS && retry.len() < RETRY_LIMIT {
                    retry.insert(user, attempts);
                } else {
                    tracing::warn!(user_id = %user, "rsauth.sharing.renewal.given-up");
                }
            }
        }
        managers = if replace {
            let (_, mut others) = due(auth, progress.cursor, &failing).await?;
            others.retain(|user| !tried.contains(user));
            others
        } else {
            Vec::new()
        };
    }
    // A skip holds the scan back for a few calls, a failure never does: failed accounts are tried
    // again from the retry list, so one of them cannot make every later call read more.
    let held = if skipped && progress.held + 1 < ATTEMPTS {
        progress.held + 1
    } else {
        0
    };
    let cursor = if held > 0 { progress.cursor } else { position };
    state.store(Progress {
        cursor,
        held,
        retry,
    });
    Ok(renewal)
}

/// The managers of the groups that changed since `cursor`, none of them in `except`.
async fn due(
    auth: &RsAuth,
    cursor: i64,
    except: &BTreeSet<UserId>,
) -> AuthResult<(i64, Vec<UserId>)> {
    let except: Vec<_> = except.iter().copied().collect();
    let (position, mut managers) = auth.sharing().due(cursor, None, &except).await?;
    let mut page = managers.len();
    while page == MANAGERS_PAGE as usize {
        let (_, next) = auth
            .sharing()
            .due(cursor, managers.last().copied(), &except)
            .await?;
        page = next.len();
        managers.extend(next);
    }
    Ok((position, managers))
}

/// How the try of one account ended.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Outcome {
    /// It renewed what it could. A failure is counted in the [`SharingRenewal`].
    Done,
    /// Something else changed its groups at the same time.
    Conflict,
    /// The job may not use the account any more.
    Unavailable,
}

/// Renews the groups one account manages. For an outcome other than [`Outcome::Done`], a fresh scan
/// may find another manager.
async fn renew_account(auth: &RsAuth, user: UserId, renewal: &mut SharingRenewal) -> Outcome {
    let result = auth
        .vault()
        .open_for_job(user, "renew shared groups", async |opened| {
            renew_for(auth.sharing().for_job(opened), opened, renewal).await
        })
        .await;
    match result {
        Ok(()) => Outcome::Done,
        Err(
            error @ (AuthError::SharingConflict
            | AuthError::VaultClosed
            | AuthError::VaultMissing
            | AuthError::AccountPending
            | AuthError::Unauthorized),
        ) => {
            tracing::debug!(user_id = %user, code = error.code(), "rsauth.sharing.renewal-skipped");
            if matches!(error, AuthError::SharingConflict) {
                Outcome::Conflict
            } else {
                Outcome::Unavailable
            }
        }
        Err(error) => {
            // One account must not hold back the groups of everybody after it.
            renewal.failed += 1;
            tracing::warn!(user_id = %user, code = error.code(), error = %error, "rsauth.sharing.renewal.account-failed");
            Outcome::Done
        }
    }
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
        answers.push((id, read_group(job, group, from).await?));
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

/// A shared group from epoch `from` on, in as many reads as it takes. `None` when it is gone or
/// private.
async fn read_group(
    job: &JobSharing<'_>,
    group: GroupId,
    from: i64,
) -> AuthResult<Option<GroupState>> {
    let mut whole: Option<GroupState> = None;
    let (mut from, mut past) = (from, None);
    loop {
        let item = match job.group(group, Some(from), past).await {
            Ok(item) if item.own.is_none() => to_group(&item),
            Ok(_) | Err(AuthError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error),
        };
        let rest = item.rest;
        match &mut whole {
            Some(whole) => whole.extend(item),
            None => whole = Some(item),
        }
        match rest {
            Some(rest) => (from, past) = (rest.from, Some(rest.past)),
            None => return Ok(whole),
        }
    }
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
                    for person in job.people(&ids).await? {
                        let key = to_public_key(&person.public_key, person.vouch.as_ref());
                        people.insert(person.account.to_string(), Some(key));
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
