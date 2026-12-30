//! The lists read for one request stop at their limit, and the next page goes on where the
//! last one ended.

use rsauth_core::{
    MANAGERS_PAGE, MAX_SESSIONS, RETIRED_KEYS_PAGE, Role, STARTED_OVER_PAGE, SessionRepository,
    SharingRepository, VaultRepository,
};
use rsauth_postgres::{SqlxSessionRepository, SqlxSharingRepository, SqlxVaultRepository};
use sqlx::PgPool;

use crate::support::{at, create, names, session};

/// `count` accounts with ids of their own, in order.
async fn accounts(pool: &PgPool, count: u32) {
    sqlx::query(
        "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
         SELECT now(), now(), lpad(to_hex(n), 32, '0')::uuid, 'user' || n, \
         decode(repeat('00', 32), 'hex'), 'user' FROM generate_series(1, $1) n",
    )
    .bind(i64::from(count))
    .execute(pool)
    .await
    .expect("accounts");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn another_session_ends_the_one_unused_for_longest(pool: PgPool) {
    let sessions = SqlxSessionRepository::new(pool.clone(), names());
    let jane = create(&pool, "jane", Role::User).await.id;
    let mut all = Vec::new();
    for n in 0..=MAX_SESSIONS {
        let mut next = session(jane, u8::try_from(n).expect("few"));
        next.last_used_at = at(i64::from(n));
        // The second oldest was used since.
        if n == 1 {
            next.last_used_at = at(1000);
        }
        sessions.insert(&next).await.expect("a full list signs in");
        all.push(next.id);
    }
    let stored = sessions.list(jane).await.expect("listed");
    let stored: Vec<_> = stored.iter().map(|session| session.id).collect();
    assert_eq!(stored.len(), MAX_SESSIONS as usize);
    assert!(!stored.contains(&all[0]));
    assert!(stored.contains(&all[1]));
    assert!(stored.contains(all.last().expect("newest")));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn earlier_keys_come_in_pages(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let jane = create(&pool, "jane", Role::User).await.id;
    let total = RETIRED_KEYS_PAGE + 1;
    sqlx::query(
        "INSERT INTO auth.vault_retired_keys (retired_at, epoch, user_id, kid) \
         SELECT now(), n, $1, translate(rtrim(encode(decode(md5(n::text), 'hex'), 'base64'), \
         '='), '+/', '-_') FROM generate_series(1, $2) n",
    )
    .bind(jane.as_uuid())
    .bind(i64::from(total))
    .execute(&pool)
    .await
    .expect("retired");
    let first = vaults.retired_after(jane, 0).await.expect("read");
    assert_eq!(first.len(), RETIRED_KEYS_PAGE as usize);
    let last = first.last().expect("full").epoch;
    let next = vaults.retired_after(jane, last).await.expect("read");
    assert_eq!(
        next.iter().map(|key| key.epoch).collect::<Vec<_>>(),
        [i64::from(total)]
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn accounts_that_started_over_come_in_pages(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let total = STARTED_OVER_PAGE + 1;
    accounts(&pool, total).await;
    // All at one instant, so that only the account tells them apart.
    sqlx::query(
        "INSERT INTO auth.vault_retired_keys (retired_at, epoch, user_id, kid) \
         SELECT '2030-01-01Z', 1, lpad(to_hex(n), 32, '0')::uuid, translate(rtrim(encode( \
         decode(md5(n::text), 'hex'), 'base64'), '='), '+/', '-_') \
         FROM generate_series(1, $1) n",
    )
    .bind(i64::from(total))
    .execute(&pool)
    .await
    .expect("started over");
    let first = vaults.started_over(at(0), None).await.expect("read");
    assert_eq!(first.len(), STARTED_OVER_PAGE as usize);
    let last = first.last().expect("full");
    let next = vaults
        .started_over(last.at, Some(last.user_id))
        .await
        .expect("read");
    assert_eq!(next.len(), 1);
    assert!(next[0].user_id > last.user_id);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn managers_with_a_group_to_renew_come_in_pages(pool: PgPool) {
    let sharing = SqlxSharingRepository::new(pool.clone());
    let total = MANAGERS_PAGE + 1;
    accounts(&pool, total).await;
    // Each manages one group whose header lists somebody who has no place in it any more.
    for statement in [
        "INSERT INTO auth.vaults (created_at, updated_at, epoch, user_id, kid, verifier, seal, \
         scheme) SELECT now(), now(), 1, id, '', '', '', 'rsauth/v1' FROM auth.users",
        "INSERT INTO auth.vault_slots (created_at, updated_at, id, user_id, kind, scheme) \
         SELECT now(), now(), user_id, user_id, 'server', 'rsauth/v1' FROM auth.vaults",
        "INSERT INTO auth.sharing_keys (created_at, updated_at, revision, user_id, kid, scheme, \
         encryption, signing, fingerprint, sealed, trust) \
         SELECT now(), now(), 1, user_id, '', 'rsauth/sharing/v1', '', '', '', '', '' \
         FROM auth.vaults",
        "INSERT INTO auth.sharing_groups (created_at, updated_at, epoch, position, placed, id, \
         kid) SELECT now(), now(), 1, 1, 1, id, '' FROM auth.users",
        "INSERT INTO auth.sharing_headers (created_at, epoch, position, group_id, header, \
         signature) SELECT now(), 1, 1, id, \
         json_build_object('members', json_build_array(json_build_object( \
         'account', gen_random_uuid(), 'signing', '', 'inherited', false)))::text, '' \
         FROM auth.users",
        "INSERT INTO auth.sharing_members (joined_at, joined_epoch, position, group_id, \
         user_id, manager, accepted, sealed) SELECT now(), 1, 1, id, id, true, true, '' \
         FROM auth.users",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect(statement);
    }
    let (_, first) = sharing.due(0, None, &[]).await.expect("read");
    assert_eq!(first.len(), MANAGERS_PAGE as usize);
    let (_, next) = sharing
        .due(0, first.last().copied(), &[])
        .await
        .expect("read");
    assert_eq!(next.len(), 1);
    assert!(!first.contains(&next[0]));
}
