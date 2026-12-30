//! `SqlxSharingRepository`: sharing keys and groups round-trip, writes are guarded by the revision
//! and the epoch (one of two concurrent changes wins), and what an account shares goes with its
//! vault.

mod batch;
mod invitations;
mod pages;
mod restore;

use std::sync::Arc;

use rsauth_core::{
    AcceptedWays, AuthError, AuthResult, Changed, EncryptionKey, Fingerprint, GrantInput,
    GroupChangeInput, GroupId, KeySlot, Kid, Label, Membership, PastInput, PastKey, PublicKey,
    Replaced, RetiredKey, RetiredWrap, Role, SHARING_SCHEME, Seal, SealedGrant, SealedIdentity,
    SealedTrust, SharingKey, SharingRepository, Signature, SignedHeader, SigningKey, SlotId,
    SlotKind, Successor, UserId, UserRepository, Vault, VaultRepository, VaultScheme, VaultStatus,
    Verifier,
};
use rsauth_postgres::{SqlxSharingRepository, SqlxUserRepository, SqlxVaultRepository};
use sqlx::PgPool;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::support::{at, create, names};

/// The accepted places of `user` in `groups`.
async fn places(pool: &PgPool, user: UserId, groups: &[GroupId]) -> Vec<Membership> {
    let mut tx = pool.begin().await.expect("connected");
    rsauth_postgres::memberships(&mut tx, user, groups)
        .await
        .expect("read")
}

fn encode(bytes: &[u8]) -> String {
    rsauth_core::values::base64::encode(bytes)
}

fn kid(byte: u8) -> Kid {
    Kid::parse(&encode(&[byte; 16]), "kid").expect("kid")
}

fn grant(byte: u8) -> SealedGrant {
    SealedGrant::parse(&encode(&[byte; 1193]), "grant").expect("grant")
}

fn id() -> GroupId {
    GroupId::from(Uuid::from_u128(0x0195_a2b4_7c1d_7e3f_8a9b_0000_0000_00a1))
}

fn key(user_id: UserId, revision: i64, byte: u8) -> SharingKey {
    SharingKey {
        user_id,
        revision,
        kid: kid(1),
        public_key: PublicKey {
            scheme: SHARING_SCHEME.into(),
            encryption: EncryptionKey::parse(&encode(&[byte; 1216]), "key").expect("key"),
            signing: SigningKey::parse(&encode(&[byte; 32]), "key").expect("key"),
        },
        fingerprint: Fingerprint::parse(&encode(&[byte; 32]), "fingerprint").expect("fingerprint"),
        vouch: None,
        sealed: SealedIdentity::parse(&encode(&[byte; 73]), "sealed").expect("sealed"),
        trust: SealedTrust::parse(&encode(&[byte; 90]), "trust").expect("trust"),
        created_at: at(0),
        updated_at: at(revision),
    }
}

type Seats = Vec<(UserId, bool, Option<SealedGrant>)>;

#[derive(Clone)]
struct Edit {
    id: GroupId,
    epoch: i64,
    key: u8,
    members: Seats,
    past: Option<PastKey>,
}

fn update(epoch: i64, key: u8, members: Seats) -> Edit {
    Edit {
        id: id(),
        epoch,
        key,
        members,
        past: None,
    }
}

impl Edit {
    fn actor(&self) -> UserId {
        self.members.first().expect("a fixture signer").0
    }

    fn header(&self, actor: UserId) -> SignedHeader {
        let header = self.change(actor).headers.remove(0);
        SignedHeader {
            header: header.header,
            signature: Signature::parse(&header.signature, "signature").unwrap(),
        }
    }

    fn change(&self, actor: UserId) -> GroupChangeInput {
        use rsauth_core::testing::sharing_batches::{member, shared};

        let mut edit = shared(
            self.id,
            self.epoch == 1,
            actor,
            (self.epoch, self.key),
            None,
            self.members
                .iter()
                .map(|(user, manager, _)| member(*user, *manager, false))
                .collect(),
            &[],
        );
        edit.grants = self
            .members
            .iter()
            .filter_map(|(user, _, grant)| {
                grant.as_ref().map(|grant| GrantInput {
                    account: user.to_string(),
                    sealed: grant.to_string(),
                })
            })
            .collect();
        edit.past = self.past.as_ref().map(|past| PastInput {
            kid: past.kid.to_string(),
            wrap: past.wrap.to_string(),
        });
        edit
    }
}

async fn requested(
    sharing: &SqlxSharingRepository,
    edit: &Edit,
    actor: UserId,
    job: Option<VaultStatus>,
) -> AuthResult<Changed> {
    let changes = batch::with_job(
        actor,
        &rsauth_core::testing::sharing_batches::input(vec![edit.change(actor)]),
        job,
    );
    sharing.change_groups(&changes).await
}

async fn write(sharing: &SqlxSharingRepository, edit: &Edit) -> AuthResult<Changed> {
    requested(sharing, edit, edit.actor(), None).await
}

fn assert_one_change(first: AuthResult<Changed>, second: AuthResult<Changed>) {
    assert!(
        matches!(
            (&first, &second),
            (Ok(_), Err(AuthError::SharingConflict)) | (Err(AuthError::SharingConflict), Ok(_))
        ),
        "{first:?} {second:?}"
    );
}

fn past(kid_: u8, next: u8) -> PastKey {
    PastKey {
        kid: kid(kid_),
        next_kid: kid(next),
        wrap: RetiredWrap::parse(&encode(&[3; 73]), "wrap").expect("wrap"),
    }
}

/// Two accounts with a vault and a sharing key.
async fn people(pool: &PgPool) -> (UserId, UserId) {
    (person(pool, "ann", 1).await, person(pool, "bob", 2).await)
}

async fn person(pool: &PgPool, name: &str, byte: u8) -> UserId {
    let sharing = SqlxSharingRepository::new(pool.clone());
    let user = create(pool, name, Role::User).await;
    let refused = sharing.save(&key(user.id, 1, byte)).await;
    assert!(!refused.expect("no vault yet"));
    create_sharing_vault(pool, user.id, byte).await;
    user.id
}

async fn create_sharing_vault(pool: &PgPool, user: UserId, byte: u8) {
    let vault = Vault::new(
        user,
        VaultScheme::RsAuthV1,
        kid(1),
        Verifier::parse(&encode(&[1; 32]), "verifier").expect("verifier"),
        Seal::parse(&encode(&[1; 32]), "seal").expect("seal"),
        Vec::new(),
        at(0),
    );
    let vaults = SqlxVaultRepository::new(pool.clone());
    assert!(
        vaults
            .insert(&vault, &key(user, 1, byte), None)
            .await
            .expect("vault")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn sharing_keys_are_guarded_by_their_revision(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert_eq!(sharing.find(ann).await.expect("read"), Some(key(ann, 1, 1)));
    assert!(!sharing.save(&key(ann, 1, 1)).await.expect("exists"));
    assert!(!sharing.save(&key(ann, 3, 1)).await.expect("skips one"));
    let mut stale = key(ann, 2, 3);
    stale.kid = kid(9);
    assert!(!sharing.save(&stale).await.expect("another data key"));
    assert!(sharing.save(&key(ann, 2, 3)).await.expect("saved"));
    assert_eq!(sharing.find(ann).await.expect("read"), Some(key(ann, 2, 3)));

    let found = sharing.public_keys(&[bob, ann]).await.expect("read");
    assert_eq!(found.len(), 2);
    sqlx::query("UPDATE auth.users SET disabled_at = now() WHERE id = $1")
        .bind(bob.as_uuid())
        .execute(&pool)
        .await
        .expect("disabled");
    let found = sharing.public_keys(&[bob, ann]).await.expect("read");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].account, ann);
    assert_eq!(found[0].public_key, key(ann, 2, 3).public_key);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn groups_round_trip(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    assert!(matches!(
        write(&sharing, &first).await,
        Err(AuthError::SharingConflict)
    ));
    assert_eq!(
        sharing.view(id(), bob, None, None).await.expect("read"),
        None
    );

    let members = vec![(ann, true, None), (bob, false, Some(grant(2)))];
    let second = update(2, 10, members);
    write(&sharing, &second).await.expect("changed");
    assert!(matches!(
        write(&sharing, &second).await,
        Err(AuthError::SharingConflict)
    ));
    let view = sharing.view(id(), bob, None, None).await.expect("read");
    let view = view.expect("member");
    assert_eq!(view.headers.len(), 1, "since bob joined");
    assert_eq!(view.grant, Some(grant(2)));
    assert_eq!(view.headers, [second.header(ann)]);
    let view = sharing.view(id(), ann, Some(1), None).await.expect("read");
    let view = view.expect("member");
    assert_eq!(view.headers, [first.header(ann), second.header(ann)]);
    assert_eq!(view.grant, Some(grant(1)), "kept");
    let view = sharing.view(id(), ann, Some(3), None).await.expect("read");
    let view = view.expect("member");
    assert!(view.headers.is_empty(), "nothing newer");

    let mut third = update(3, 11, vec![(ann, true, Some(grant(3)))]);
    third.past = Some(past(10, 11));
    write(&sharing, &third).await.expect("bob removed");
    let place = sharing.membership(id(), bob).await.expect("read");
    assert_eq!(place, None);
    assert!(places(&pool, bob, &[id()]).await.is_empty());
    let view = sharing.view(id(), ann, Some(99), None).await.expect("read");
    let view = view.expect("member");
    assert!(view.headers.is_empty());
    assert_eq!(
        (view.grant, view.past),
        (Some(grant(3)), vec![past(10, 11)])
    );
    let place = sharing.membership(id(), ann).await.expect("read");
    let place = place.expect("member");
    assert_eq!(
        (place.kid.clone(), place.epoch, place.manager),
        (kid(11), 3, true)
    );
    assert_eq!(places(&pool, ann, &[id()]).await, [place]);

    let mut reused = update(4, 10, vec![(ann, true, Some(grant(4)))]);
    reused.past = Some(past(11, 10));
    assert!(matches!(
        write(&sharing, &reused).await,
        Err(AuthError::SharingConflict)
    ));
    assert_eq!(sharing.remove(&[id()]).await.expect("deleted"), 1);
    assert_eq!(sharing.remove(&[id()]).await.expect("gone"), 0);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_change_that_does_not_fit_changes_nothing(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let nobody = UserId::from(Uuid::from_u128(1));
    let first = |who| {
        let members = vec![(ann, true, Some(grant(1))), (who, false, Some(grant(2)))];
        update(1, 10, members)
    };
    assert!(matches!(
        write(&sharing, &first(nobody)).await,
        Err(AuthError::Validation { .. })
    ));
    assert_eq!(
        sharing.view(id(), ann, None, None).await.expect("read"),
        None
    );
    write(&sharing, &first(bob)).await.expect("created");
    let before = sharing.view(id(), ann, None, None).await.expect("read");
    for (who, change) in [
        (nobody, None),
        (nobody, Some(grant(5))),
        (bob, Some(grant(5))),
    ] {
        let next = update(2, 10, vec![(ann, true, None), (who, true, change)]);
        assert!(matches!(
            write(&sharing, &next).await,
            Err(AuthError::SharingConflict | AuthError::Validation { .. })
        ));
    }
    assert_eq!(
        sharing.view(id(), ann, None, None).await.expect("read"),
        before
    );
    assert_eq!(
        position(&pool).await,
        1,
        "failed writes did not advance the clock"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn one_of_two_concurrent_changes_wins(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = Arc::new(SqlxSharingRepository::new(pool.clone()));
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    let mut tasks = JoinSet::new();
    for byte in 11..19 {
        let sharing = sharing.clone();
        tasks.spawn(async move {
            let mut next = update(2, byte, vec![(ann, true, Some(grant(byte)))]);
            next.past = Some(past(10, byte));
            write(&sharing, &next).await
        });
    }
    let saved = tasks.join_all().await;
    assert_eq!(saved.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(
        saved
            .iter()
            .all(|result| matches!(result, Ok(_) | Err(AuthError::SharingConflict)))
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn sharing_job_writes_check_current_vault_and_manager(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let vaults = SqlxVaultRepository::new(pool.clone());
    let owner = vaults.status(ann).await.expect("read").expect("vault");
    let guest = vaults.status(bob).await.expect("read").expect("vault");
    for account in [ann, bob] {
        sqlx::query(
            "INSERT INTO auth.vault_slots (created_at, updated_at, id, user_id, kind, scheme)
                     VALUES (now(), now(), gen_random_uuid(), $1, 'server', 'rsauth/v1')",
        )
        .bind(account.as_uuid())
        .execute(&pool)
        .await
        .expect("server slot");
    }
    let first = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );
    requested(&sharing, &first, ann, Some(owner.clone()))
        .await
        .expect("created");
    let next = update(2, 10, vec![(ann, true, None), (bob, false, None)]);
    let mut guest_edit = next.clone();
    guest_edit.members[1].1 = true;
    let refused = requested(&sharing, &guest_edit, bob, Some(guest)).await;
    assert!(
        matches!(refused, Err(AuthError::Forbidden { .. })),
        "{refused:?}"
    );
    let (first, second) = tokio::join!(
        requested(&sharing, &next, ann, Some(owner.clone())),
        requested(&sharing, &next, ann, Some(owner.clone()))
    );
    assert_one_change(first, second);
    let mut saved = sharing
        .view(id(), ann, None, None)
        .await
        .expect("read")
        .expect("group");
    assert_eq!(
        sharing.membership(id(), ann).await.unwrap().unwrap().epoch,
        2
    );

    // Keep the vault row locked until the job's group update has started. After closure
    // commits, the job must see it inside the same transaction and roll back its update.
    let mut close = pool.begin().await.expect("close transaction");
    sqlx::query("UPDATE auth.vaults SET epoch = epoch + 1 WHERE user_id = $1")
        .bind(ann.as_uuid())
        .execute(&mut *close)
        .await
        .expect("hold vault");
    sqlx::query("DELETE FROM auth.vault_slots WHERE user_id = $1 AND kind = 'server'")
        .bind(ann.as_uuid())
        .execute(&mut *close)
        .await
        .expect("close server access");
    let final_update = update(3, 10, vec![(ann, true, None), (bob, false, None)]);
    let running = requested(&sharing, &final_update, ann, Some(owner));
    tokio::pin!(running);
    tokio::select! {
        result = &mut running => panic!("write returned before the vault check: {result:?}"),
        () = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
    }
    close.commit().await.expect("closed");
    assert!(matches!(running.await, Err(AuthError::VaultClosed)));
    let manager = saved
        .members
        .iter_mut()
        .find(|member| member.account == ann)
        .unwrap();
    assert!(manager.open);
    manager.open = false;
    assert_eq!(
        sharing.view(id(), ann, None, None).await.expect("read"),
        Some(saved)
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn sharing_job_and_signed_in_create_share_the_managed_limit(pool: PgPool) {
    use rsauth_core::entities::{MAX_CHANGES, MAX_MANAGED_GROUPS};
    use rsauth_core::testing::sharing_batches::{member, shared};

    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let owner = SqlxVaultRepository::new(pool.clone())
        .status(ann)
        .await
        .expect("read")
        .expect("vault");
    sqlx::query(
        "INSERT INTO auth.vault_slots (created_at, updated_at, id, user_id, kind, scheme)
                 VALUES (now(), now(), gen_random_uuid(), $1, 'server', 'rsauth/v1')",
    )
    .bind(ann.as_uuid())
    .execute(&pool)
    .await
    .expect("server slot");
    let ids = (0..MAX_MANAGED_GROUPS - 1)
        .map(|index| {
            GroupId::from(Uuid::from_u128(
                id().as_uuid().as_u128() + 1 + index as u128,
            ))
        })
        .collect::<Vec<_>>();
    for batch in ids.chunks(MAX_CHANGES) {
        let groups = batch
            .iter()
            .map(|&id| {
                shared(
                    id,
                    true,
                    ann,
                    (1, 10),
                    None,
                    vec![member(ann, true, false)],
                    &[ann],
                )
            })
            .collect();
        batch::save(&sharing, ann, groups)
            .await
            .expect("seed managed groups");
    }

    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    let mut second = first.clone();
    second.id = GroupId::from(Uuid::from_u128(2));
    let (signed_in, job) = tokio::join!(
        write(&sharing, &first),
        requested(&sharing, &second, ann, Some(owner)),
    );
    let outcomes = (signed_in, job);
    assert!(
        matches!(
            outcomes,
            (Ok(_), Err(AuthError::Validation { .. })) | (Err(AuthError::Validation { .. }), Ok(_))
        ),
        "{outcomes:?}"
    );
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT group_id FROM auth.sharing_members WHERE user_id = $1")
            .bind(ann.as_uuid())
            .fetch_all(&pool)
            .await
            .expect("group ids");
    let ids: Vec<_> = ids.into_iter().map(GroupId::from).collect();
    assert_eq!(places(&pool, ann, &ids).await.len(), MAX_MANAGED_GROUPS);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn managers_do_not_leave_a_group_behind(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = Arc::new(SqlxSharingRepository::new(pool.clone()));
    let both = |epoch, change: fn(u8) -> Option<SealedGrant>| {
        update(
            epoch,
            10,
            vec![(ann, true, change(1)), (bob, epoch > 1, change(2))],
        )
    };
    let first = both(1, |byte| Some(grant(byte)));
    write(&sharing, &first).await.expect("created");
    let error = sharing.leave(id(), ann).await;
    assert!(matches!(error, Err(AuthError::LastManager)));
    sharing.accept(id(), bob).await.unwrap();
    let second = both(2, |_| None);
    write(&sharing, &second).await.expect("two managers");

    let (ann_result, bob_result) = tokio::join!(sharing.leave(id(), ann), sharing.leave(id(), bob));
    assert!(matches!(
        (&ann_result, &bob_result),
        (Ok(true), Err(AuthError::LastManager)) | (Err(AuthError::LastManager), Ok(true))
    ));
    let remaining = if matches!(ann_result, Ok(true)) {
        bob
    } else {
        ann
    };
    let group = sharing
        .view(id(), remaining, None, None)
        .await
        .expect("read")
        .expect("group stays");
    assert_eq!(group.members.len(), 1);
}

async fn position(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT position FROM auth.sharing_clock")
        .fetch_one(pool)
        .await
        .expect("clock")
}

async fn gone(pool: &PgPool, user: UserId) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT position FROM auth.sharing_gone WHERE user_id = $1 AND group_id = $2",
    )
    .bind(user.as_uuid())
    .bind(id().as_uuid())
    .fetch_optional(pool)
    .await
    .expect("gone")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn every_change_takes_the_next_number(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert_eq!(position(&pool).await, 0);
    let first = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );

    let (left, right) = tokio::join!(write(&sharing, &first), write(&sharing, &first));
    assert_one_change(left, right);
    assert_eq!(position(&pool).await, 1);
    assert!(sharing.accept(id(), bob).await.expect("accepted"));
    assert_eq!(position(&pool).await, 2);
    let mut next = update(
        2,
        11,
        vec![(ann, true, Some(grant(3))), (bob, false, Some(grant(4)))],
    );
    next.past = Some(past(10, 11));
    write(&sharing, &next).await.expect("renewed");
    assert_eq!(position(&pool).await, 3);
    assert!(matches!(
        write(&sharing, &next).await,
        Err(AuthError::SharingConflict)
    ));
    assert_eq!(
        position(&pool).await,
        3,
        "a refused change rolls back the tick"
    );

    let positions: (i64, i64, i64) = sqlx::query_as(
        "SELECT g.position, g.placed, h.position FROM auth.sharing_groups AS g
         JOIN auth.sharing_headers AS h ON h.group_id = g.id AND h.epoch = g.epoch",
    )
    .fetch_one(&pool)
    .await
    .expect("positions");
    assert_eq!(positions, (3, 1, 3));
    let members: Vec<i64> =
        sqlx::query_scalar("SELECT position FROM auth.sharing_members ORDER BY position")
            .fetch_all(&pool)
            .await
            .expect("member positions");
    assert_eq!(members, [1, 2]);
    let retired: i64 = sqlx::query_scalar("SELECT position FROM auth.sharing_past_keys")
        .fetch_one(&pool)
        .await
        .expect("past position");
    assert_eq!(retired, 3);
    assert!(sharing.leave(id(), bob).await.expect("left"));
    assert_eq!(position(&pool).await, 4);
    assert_eq!(sharing.remove(&[id()]).await.expect("deleted"), 1);
    assert_eq!(position(&pool).await, 5);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_second_accept_takes_no_number(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );

    write(&sharing, &first).await.expect("created");
    assert!(sharing.accept(id(), bob).await.expect("accepted"));
    let accepted = position(&pool).await;
    assert_eq!(accepted, 2);
    assert!(sharing.accept(id(), bob).await.expect("already accepted"));
    assert_eq!(position(&pool).await, accepted);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn losing_a_group_leaves_a_gone_row(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );
    write(&sharing, &first).await.expect("created");
    let mut remove = update(2, 11, vec![(ann, true, Some(grant(3)))]);
    remove.past = Some(past(10, 11));
    write(&sharing, &remove).await.expect("removed");
    assert_eq!(gone(&pool, bob).await, Some(2));
    let add = update(3, 11, vec![(ann, true, None), (bob, false, Some(grant(4)))]);
    write(&sharing, &add).await.expect("added");
    assert!(sharing.leave(id(), bob).await.expect("left"));
    assert_eq!(gone(&pool, bob).await, Some(4));
    assert_eq!(sharing.remove(&[id()]).await.expect("deleted"), 1);
    assert_eq!(gone(&pool, ann).await, Some(5));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn joining_again_clears_the_gone_row(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );
    write(&sharing, &first).await.expect("created");
    assert!(sharing.leave(id(), bob).await.expect("left"));
    assert!(sharing.rejoin(id(), bob).await.expect("asked to rejoin"));
    assert_eq!(gone(&pool, bob).await, Some(2));
    let add = update(2, 10, vec![(ann, true, None), (bob, false, Some(grant(3)))]);
    write(&sharing, &add).await.expect("added");
    assert_eq!(gone(&pool, bob).await, None);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn the_only_manager_stays_also_alone(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(1, 10, vec![(ann, true, Some(grant(1)))]);
    write(&sharing, &first).await.expect("created");
    assert!(matches!(
        sharing.leave(id(), ann).await,
        Err(AuthError::LastManager)
    ));
    assert_eq!(position(&pool).await, 1);
    assert_eq!(gone(&pool, ann).await, None);
}

async fn change_while_people_join(
    sharing: &SqlxSharingRepository,
    group: GroupId,
    ann: UserId,
    bob: UserId,
) {
    let Some(current) = sharing.membership(group, ann).await.expect("listed") else {
        return;
    };
    let other = if sharing
        .membership(group, bob)
        .await
        .expect("read")
        .is_some()
    {
        None
    } else {
        Some(grant(2))
    };
    let mut next = update(
        current.epoch + 1,
        10,
        vec![(ann, true, None), (bob, false, other)],
    );
    next.id = group;
    // A concurrent departure can temporarily refuse an invitation.
    match write(sharing, &next).await {
        Ok(_)
        | Err(AuthError::Validation { .. } | AuthError::SharingConflict | AuthError::LeftGroup) => {
        }
        Err(error) => panic!("unexpected concurrent change error: {error:?}"),
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn changes_at_once_do_not_block_each_other(pool: PgPool) {
    use std::time::{Duration, Instant};

    let (ann, bob) = people(&pool).await;
    let cy = create(&pool, "cyd", Role::User).await.id;
    create_sharing_vault(&pool, cy, 3).await;
    let sharing = Arc::new(SqlxSharingRepository::new(pool.clone()));
    let mut tasks = JoinSet::new();
    batch::prepare_overlap(&sharing, ann).await;
    let until = Instant::now() + Duration::from_secs(2);
    for reverse in [false, true] {
        let sharing = sharing.clone();
        tasks.spawn(async move {
            batch::move_private_groups_while_writing(&sharing, ann, until, reverse).await;
        });
    }
    for task in 0..6 {
        let sharing = sharing.clone();
        let member = if task < 4 { cy } else { bob };
        tasks.spawn(async move {
            let group = GroupId::from(Uuid::from_u128(
                10 + task % 2 + if task < 4 { 0 } else { 2 },
            ));
            let mut first = update(
                1,
                10,
                vec![(ann, true, Some(grant(1))), (member, false, Some(grant(2)))],
            );
            first.id = group;

            while Instant::now() < until {
                match write(&sharing, &first).await {
                    Ok(_) | Err(AuthError::SharingConflict | AuthError::Validation { .. }) => (),
                    result => panic!("unexpected group creation result: {result:?}"),
                }
                change_while_people_join(&sharing, group, ann, member).await;
                sharing.accept(group, member).await.expect("accept");
                sharing.leave(group, member).await.expect("leave");
                sharing.rejoin(group, member).await.expect("rejoin");
            }
        });
    }
    let vaults = SqlxVaultRepository::new(pool.clone());
    let rotating_vaults = vaults.clone();
    let rotating_sharing = sharing.clone();
    let rotating_pool = pool.clone();
    tasks.spawn(async move {
        while Instant::now() < until {
            let current = rotating_vaults
                .find(ann)
                .await
                .expect("read")
                .expect("vault");
            let mut next = current.clone();
            next.epoch += 1;
            next.kid =
                Kid::parse(&encode(&i128::from(next.epoch).to_be_bytes()), "kid").expect("key id");
            let current_key = rotating_sharing
                .find(ann)
                .await
                .expect("read")
                .expect("sharing");
            let revision = current_key.revision + 1;
            let mut replacement = key(ann, revision, revision.to_le_bytes()[0]);
            replacement.kid = next.kid.clone();
            let retired = RetiredKey::new(
                &current,
                Some(Successor {
                    kid: next.kid.clone(),
                    seal: current.seal.clone(),
                    wrap: past(1, 2).wrap,
                }),
                at(revision),
            );
            let own = batch::overlap_slots(&rotating_pool, ann).await;
            let replaced = Replaced {
                retired: &retired,
                sharing: &replacement,
                own: &own,
            };
            match rotating_vaults
                .save(&next, current.epoch, Some(replaced), None)
                .await
            {
                Ok(true) | Err(AuthError::SharingConflict) => (),
                result => panic!("unexpected rotation result: {result:?}"),
            }
        }
    });
    let users = SqlxUserRepository::new(pool.clone(), names());
    tasks.spawn(async move {
        let current = vaults.find(bob).await.expect("read").expect("vault");
        let retired = RetiredKey::new(&current, None, at(5));
        assert!(
            vaults
                .delete(&retired, current.created_at)
                .await
                .expect("start over")
        );
        let mut next = current;
        next.kid = kid(99);
        next.created_at = at(6);
        next.updated_at = next.created_at;
        let mut replacement = key(bob, 1, 99);
        replacement.kid = next.kid.clone();
        replacement.created_at = next.created_at;
        replacement.updated_at = next.updated_at;
        assert!(
            vaults
                .insert(&next, &replacement, None)
                .await
                .expect("recreate")
        );
        let first = update(1, 12, vec![(bob, true, Some(grant(2)))]);
        write(&sharing, &first).await.expect("created");
        assert!(
            users
                .delete(None, bob, &AcceptedWays::default())
                .await
                .expect("remove")
        );
    });
    tokio::time::timeout(Duration::from_secs(15), tasks.join_all())
        .await
        .expect("no stalled writes");
    batch::no_visible_gone(&pool).await;
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn what_an_account_shares_goes_with_its_vault(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let vaults = SqlxVaultRepository::new(pool.clone());
    let members = vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))];
    let first = update(1, 10, members);
    write(&sharing, &first).await.expect("created");
    let vault = VaultRepository::find(&vaults, bob).await.expect("read");
    let vault = vault.expect("vault");
    let retired = RetiredKey::new(&vault, None, at(5));
    let deleted = vaults.delete(&retired, vault.created_at).await;
    assert!(deleted.expect("deleted"));
    assert_eq!(
        SharingRepository::find(&sharing, bob).await.expect("read"),
        None
    );
    let group = sharing
        .view(id(), ann, None, None)
        .await
        .expect("read")
        .expect("stays");
    assert_eq!(group.members.len(), 1);

    let users = SqlxUserRepository::new(pool.clone(), names());
    let deleted = users.delete(None, ann, &AcceptedWays::default()).await;
    deleted.expect("deleted");
    assert_eq!(
        sharing.view(id(), ann, None, None).await.expect("read"),
        None
    );
}

async fn group_position(pool: &PgPool, group: GroupId) -> Option<i64> {
    sqlx::query_scalar("SELECT position FROM auth.sharing_groups WHERE id = $1")
        .bind(group.as_uuid())
        .fetch_optional(pool)
        .await
        .expect("group position")
}

async fn account_change_groups(pool: &PgPool) -> (UserId, UserId, GroupId) {
    let (ann, bob) = people(pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let shared = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(2)))],
    );
    write(&sharing, &shared).await.expect("shared group");
    let mut alone = update(1, 11, vec![(bob, true, Some(grant(2)))]);
    alone.id = GroupId::from(Uuid::from_u128(0x0195_a2b4_7c1d_7e3f_8a9b_0000_0000_00a2));
    write(&sharing, &alone).await.expect("sole member group");
    (ann, bob, alone.id)
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_new_sharing_key_numbers_the_groups(pool: PgPool) {
    let (_, bob, alone) = account_change_groups(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert!(sharing.save(&key(bob, 2, 9)).await.expect("new key"));
    assert_eq!(position(&pool).await, 3);
    assert_eq!(group_position(&pool, id()).await, Some(3));
    assert_eq!(group_position(&pool, alone).await, Some(3));
    assert!(
        !sharing
            .save(&key(bob, 2, 10))
            .await
            .expect("stale revision")
    );
    assert_eq!(position(&pool).await, 3);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_new_trust_does_not(pool: PgPool) {
    let (_, bob, alone) = account_change_groups(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let mut next = key(bob, 2, 2);
    next.trust = SealedTrust::parse(&encode(&[4; 90]), "trust").expect("trust");
    assert!(sharing.save(&next).await.expect("new trust"));
    assert_eq!(position(&pool).await, 2);
    assert_eq!(group_position(&pool, id()).await, Some(1));
    assert_eq!(group_position(&pool, alone).await, Some(2));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn closing_the_account_to_the_server_numbers_the_groups_once(pool: PgPool) {
    let (_, bob, alone) = account_change_groups(&pool).await;
    let vaults = SqlxVaultRepository::new(pool.clone());
    let mut opened = vaults.find(bob).await.expect("read").expect("vault");
    opened.slots.push(KeySlot::new(
        SlotId::from(Uuid::from_u128(42)),
        SlotKind::Server,
        VaultScheme::RsAuthV1,
        Label::default(),
        None,
        at(1),
    ));
    opened.epoch += 1;
    assert!(
        vaults
            .save(&opened, opened.epoch - 1, None, None)
            .await
            .expect("opened")
    );
    assert_eq!(position(&pool).await, 3);
    assert_eq!(group_position(&pool, id()).await, Some(3));
    assert_eq!(group_position(&pool, alone).await, Some(3));

    let mut closed = opened.clone();
    closed.slots.clear();
    closed.kid = kid(2);
    closed.epoch += 1;
    let retired = RetiredKey::new(
        &opened,
        Some(Successor {
            kid: closed.kid.clone(),
            seal: opened.seal.clone(),
            wrap: past(1, 2).wrap,
        }),
        at(2),
    );
    let mut sharing = key(bob, 2, 9);
    sharing.kid = closed.kid.clone();
    let replaced = Replaced {
        retired: &retired,
        sharing: &sharing,
        own: &[],
    };
    assert!(
        vaults
            .save(&closed, opened.epoch, Some(replaced), None)
            .await
            .expect("closed")
    );
    assert_eq!(position(&pool).await, 4);
    assert_eq!(group_position(&pool, id()).await, Some(4));
    assert_eq!(group_position(&pool, alone).await, Some(4));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn starting_over_numbers_the_groups_and_deletes_the_empty_ones(pool: PgPool) {
    let (_, bob, alone) = account_change_groups(&pool).await;
    let vaults = SqlxVaultRepository::new(pool.clone());
    let vault = vaults.find(bob).await.expect("read").expect("vault");
    let retired = RetiredKey::new(&vault, None, at(7));
    sqlx::query("INSERT INTO auth.sharing_gone (position, user_id, group_id) VALUES (1, $1, $2)")
        .bind(bob.as_uuid())
        .bind(Uuid::from_u128(93))
        .execute(&pool)
        .await
        .expect("prior loss");
    assert!(!vaults.delete(&retired, at(9)).await.expect("stale"));
    assert_eq!(position(&pool).await, 2);
    assert!(
        vaults
            .delete(&retired, vault.created_at)
            .await
            .expect("start over")
    );
    assert_eq!(position(&pool).await, 3);
    assert_eq!(group_position(&pool, id()).await, Some(3));
    assert_eq!(group_position(&pool, alone).await, None);
    assert_eq!(gone(&pool, bob).await, None);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_deleted_account_numbers_the_groups_and_deletes_the_empty_ones(pool: PgPool) {
    let (_, bob, alone) = account_change_groups(&pool).await;
    let users = SqlxUserRepository::new(pool.clone(), names());
    assert!(
        users
            .delete(None, bob, &AcceptedWays::default())
            .await
            .expect("deleted")
    );
    assert_eq!(position(&pool).await, 3);
    assert_eq!(group_position(&pool, id()).await, Some(3));
    assert_eq!(group_position(&pool, alone).await, None);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn group_references_refuse_account_cleanup_without_advancing_the_clock(pool: PgPool) {
    let (_, bob, alone) = account_change_groups(&pool).await;
    sqlx::query(
        "CREATE TABLE widgets (group_id uuid REFERENCES auth.sharing_groups (id)
         DEFERRABLE INITIALLY DEFERRED)",
    )
    .execute(&pool)
    .await
    .expect("application table");
    sqlx::query("INSERT INTO widgets VALUES ($1)")
        .bind(alone.as_uuid())
        .execute(&pool)
        .await
        .expect("reference the sole-member group");

    let users = SqlxUserRepository::new(pool.clone(), names());
    assert!(matches!(
        users.delete(None, bob, &AcceptedWays::default()).await,
        Err(AuthError::UserInUse)
    ));
    let vaults = SqlxVaultRepository::new(pool.clone());
    let vault = vaults.find(bob).await.expect("read").expect("vault");
    let retired = RetiredKey::new(&vault, None, at(7));
    assert!(matches!(
        vaults.delete(&retired, vault.created_at).await,
        Err(AuthError::VaultInUse)
    ));
    assert_eq!(position(&pool).await, 2);
    assert_eq!(group_position(&pool, id()).await, Some(1));
    assert_eq!(group_position(&pool, alone).await, Some(2));
    let sharing = SqlxSharingRepository::new(pool.clone());
    assert!(
        sharing
            .membership(alone, bob)
            .await
            .expect("read")
            .is_some()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn deleting_an_account_counts_memberships_created_with_its_first_vault(pool: PgPool) {
    use std::time::Duration;

    let (ann, _) = people(&pool).await;
    let cy = create(&pool, "cyd", Role::User).await.id;
    let mut blocker = pool.begin().await.expect("begin");
    // This lock stalls account deletion while still allowing the first vault's foreign key.
    let pid: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM auth.users WHERE id = $1 FOR NO KEY UPDATE",
    )
    .bind(cy.as_uuid())
    .fetch_one(&mut *blocker)
    .await
    .expect("lock user");
    let users = SqlxUserRepository::new(pool.clone(), names());
    let deleting =
        tokio::spawn(async move { users.delete(None, cy, &AcceptedWays::default()).await });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(&pool)
            .await
            .expect("check deletion wait");
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("deletion reached the user lock");

    create_sharing_vault(&pool, cy, 3).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let group = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (cy, false, Some(grant(3)))],
    );
    write(&sharing, &group).await.expect("created");
    blocker.commit().await.expect("release user");
    assert!(deleting.await.expect("joined").expect("deleted"));
    assert_eq!(position(&pool).await, 2);
    assert_eq!(group_position(&pool, group.id).await, Some(2));
    assert_eq!(sharing.membership(group.id, cy).await.expect("read"), None);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_rotation_stores_the_sharing_key_in_the_same_step(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let vaults = SqlxVaultRepository::new(pool.clone());
    let vault = VaultRepository::find(&vaults, ann).await.expect("read");
    let vault = vault.expect("vault");
    let mut next = vault.clone();
    (next.kid, next.epoch) = (kid(2), vault.epoch + 1);
    let after = Successor {
        kid: next.kid.clone(),
        seal: vault.seal.clone(),
        wrap: past(1, 2).wrap,
    };
    let retired = RetiredKey::new(&vault, Some(after), at(5));
    let mut skipping = key(ann, 3, 3);
    skipping.kid = kid(2);
    let replaced = Replaced {
        retired: &retired,
        sharing: &skipping,
        own: &[],
    };
    let saved = vaults.save(&next, vault.epoch, Some(replaced), None).await;
    assert!(!saved.expect("refused"));
    assert_eq!(
        vaults.retired_after(ann, 0).await.expect("read"),
        Vec::new()
    );
    let mut moved = key(ann, 2, 3);
    moved.kid = kid(2);
    let replaced = Replaced {
        retired: &retired,
        sharing: &moved,
        own: &[],
    };
    let saved = vaults.save(&next, vault.epoch, Some(replaced), None).await;
    assert!(saved.expect("saved"));
    assert_eq!(sharing.find(ann).await.expect("read"), Some(moved));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_sharing_key_waits_for_a_rotation(pool: PgPool) {
    let (ann, _) = people(&pool).await;
    // A rotation that has not committed yet.
    let mut rotation = pool.begin().await.expect("begin");
    sqlx::query("UPDATE auth.vaults SET kid = $2, epoch = epoch + 1 WHERE user_id = $1")
        .bind(ann.as_uuid())
        .bind(kid(2).as_str())
        .execute(&mut *rotation)
        .await
        .expect("rotated");
    sqlx::query("UPDATE auth.sharing_keys SET kid = $2, revision = 2 WHERE user_id = $1")
        .bind(ann.as_uuid())
        .bind(kid(2).as_str())
        .execute(&mut *rotation)
        .await
        .expect("sealed again");
    let sharing = SqlxSharingRepository::new(pool.clone());
    let (saved, ()) = tokio::join!(
        async { sharing.save(&key(ann, 2, 1)).await.expect("answered") },
        async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            rotation.commit().await.expect("committed");
        }
    );
    assert!(!saved, "stored under the replaced key");
    let stored = sharing.find(ann).await.expect("read").expect("stored");
    assert_eq!((stored.kid, stored.revision), (kid(2), 2));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn invitations_are_accepted_and_leaving_is_remembered(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let first = update(
        1,
        10,
        vec![(ann, true, Some(grant(1))), (bob, true, Some(grant(2)))],
    );

    write(&sharing, &first).await.expect("created");
    let invited = sharing.membership(id(), bob).await.expect("read");
    assert!(!invited.expect("invited").accepted);
    // An invited manager does not count as one.
    let error = sharing.leave(id(), ann).await;
    assert!(matches!(error, Err(AuthError::LastManager)));

    assert!(sharing.accept(id(), bob).await.expect("accepted"));
    let member = sharing.membership(id(), bob).await.expect("read");
    assert!(member.expect("member").accepted);
    assert!(!sharing.rejoin(id(), bob).await.expect("did not leave"));
    assert!(sharing.leave(id(), bob).await.expect("left"));
    assert!(!sharing.accept(id(), bob).await.expect("gone"));

    let mut again = update(
        2,
        11,
        vec![(ann, true, Some(grant(1))), (bob, false, Some(grant(3)))],
    );
    again.past = Some(past(10, 11));
    let error = write(&sharing, &again).await;
    assert!(matches!(error, Err(AuthError::LeftGroup)));
    assert_eq!(
        sharing.membership(id(), ann).await.unwrap().unwrap().epoch,
        1
    );
    assert!(sharing.rejoin(id(), bob).await.expect("asked"));
    write(&sharing, &again).await.expect("invited");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_member_leaves_a_group_without_a_manager(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let manager = create(&pool, "manager", Role::User).await.id;
    create_sharing_vault(&pool, manager, 3).await;
    let first = update(
        1,
        10,
        vec![
            (manager, true, Some(grant(3))),
            (ann, false, Some(grant(1))),
            (bob, false, Some(grant(2))),
        ],
    );
    write(&sharing, &first).await.expect("created");
    sharing.accept(id(), ann).await.unwrap();
    sharing.accept(id(), bob).await.unwrap();
    SqlxUserRepository::new(pool.clone(), names())
        .delete(None, manager, &AcceptedWays::default())
        .await
        .unwrap();
    assert!(sharing.leave(id(), bob).await.expect("left"));
}

/// Starting over deletes the groups that nobody else is in, also when the last two members do it
/// at once, and a group tells which of its members the server can open.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn starting_over_leaves_no_empty_group(pool: PgPool) {
    let (ann, bob) = people(&pool).await;
    let sharing = SqlxSharingRepository::new(pool.clone());
    let vaults = Arc::new(SqlxVaultRepository::new(pool.clone()));
    let members = vec![(ann, true, Some(grant(1))), (bob, true, Some(grant(2)))];
    write(&sharing, &update(1, 10, members))
        .await
        .expect("created");
    let view = sharing.view(id(), ann, None, None).await.expect("read");
    assert!(
        view.expect("member")
            .members
            .iter()
            .all(|member| !member.open)
    );
    sqlx::query(
        "INSERT INTO auth.vault_slots (created_at, updated_at, id, user_id, kind, scheme) \
         VALUES (now(), now(), $1, $1, 'server', 'rsauth/v1')",
    )
    .bind(bob.as_uuid())
    .execute(&pool)
    .await
    .expect("a server slot");
    let view = sharing.view(id(), ann, None, None).await.expect("read");
    assert_eq!(
        view.expect("member")
            .members
            .iter()
            .filter(|member| member.open)
            .map(|member| member.account)
            .collect::<Vec<_>>(),
        [bob]
    );

    // A refused deletion keeps the group.
    let vault = VaultRepository::find(vaults.as_ref(), ann).await;
    let vault = vault.expect("read").expect("vault");
    let retired = RetiredKey::new(&vault, None, at(5));
    let late = vaults.delete(&retired, at(9)).await;
    assert!(!late.expect("refused"));
    assert!(
        sharing
            .view(id(), ann, None, None)
            .await
            .expect("read")
            .is_some()
    );

    let mut tasks = JoinSet::new();
    for who in [ann, bob] {
        let vaults = vaults.clone();
        tasks.spawn(async move {
            let vault = VaultRepository::find(vaults.as_ref(), who).await;
            let vault = vault.expect("read").expect("vault");
            let retired = RetiredKey::new(&vault, None, at(5));
            vaults.delete(&retired, vault.created_at).await
        });
    }
    for deleted in tasks.join_all().await {
        assert!(deleted.expect("deleted"));
    }
    assert_eq!(
        sharing.view(id(), ann, None, None).await.expect("read"),
        None
    );
}

/// While one account's data is deleted, however long that takes, another account's group change
/// gets the number it needs.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "needs Postgres (set DATABASE_URL)"]
async fn a_long_deletion_holds_up_no_group_change(pool: PgPool) {
    let (ann, bob, _) = account_change_groups(&pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN PERFORM pg_sleep(2); RETURN OLD; END $$;
         CREATE TRIGGER slow BEFORE DELETE ON auth.vaults
           FOR EACH ROW EXECUTE FUNCTION slow();",
    )
    .execute(&pool)
    .await
    .expect("slow records");
    let vaults = SqlxVaultRepository::new(pool.clone());
    let vault = vaults.find(bob).await.expect("read").expect("vault");
    let users = SqlxUserRepository::new(pool.clone(), names());
    let start_over = tokio::spawn({
        let vaults = vaults.clone();
        let retired = RetiredKey::new(&vault, None, at(7));
        async move { vaults.delete(&retired, vault.created_at).await }
    });
    stranger_takes_a_number(&pool, &start_over).await;
    assert!(start_over.await.expect("joins").expect("started over"));
    assert_eq!(
        group_position(&pool, id()).await,
        Some(position(&pool).await)
    );
    let delete =
        tokio::spawn(async move { users.delete(None, ann, &AcceptedWays::default()).await });
    stranger_takes_a_number(&pool, &delete).await;
    assert!(delete.await.expect("joins").expect("deleted"));
}

/// Takes the next number, as every group change does, while `deletion` is under way.
async fn stranger_takes_a_number<T>(pool: &PgPool, deletion: &tokio::task::JoinHandle<T>) {
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let mut tx = pool.begin().await.expect("connected");
    sqlx::query("SET LOCAL lock_timeout = '500ms'")
        .execute(&mut *tx)
        .await
        .expect("set");
    sqlx::query("UPDATE auth.sharing_clock SET position = position + 1")
        .execute(&mut *tx)
        .await
        .expect("nothing holds the clock");
    tx.commit().await.expect("committed");
    assert!(!deletion.is_finished(), "the deletion is still under way");
}
