//! Pairs of writes that lock the same rows run many times at once, and neither one fails: the
//! order is written down in the repositories' `shared` module.

use rsauth_core::{
    AcceptedWays, AuthResult, Challenge, ChallengeId, Email, EmailRepository, OpaqueRepository,
    Purpose, Role, SessionRepository, TokenHash, UserId, UserPatch, UserRepository,
    VaultRepository,
};
use rsauth_postgres::{
    SqlxEmailRepository, SqlxOpaqueRepository, SqlxSessionRepository, SqlxUserRepository,
    SqlxVaultRepository,
};
use sqlx::PgPool;

use crate::support::{address, at, create, names, owner, password, record, session};
use crate::vaults::{insert, retired, vault};

const TRIES: u8 = 60;

fn change(user: UserId, address: &Email, seed: u8) -> Challenge {
    Challenge {
        id: ChallengeId::generate(),
        email: address.clone(),
        purpose: Purpose::Change,
        user_id: Some(user),
        code_hash: TokenHash::new([seed; TokenHash::LEN]),
        token_hash: TokenHash::new([seed.wrapping_add(100); TokenHash::LEN]),
        attempts: 0,
        created_at: at(0),
        expires_at: at(15),
        consumed_at: None,
    }
}

fn done<T>(result: AuthResult<T>) -> T {
    result.expect("neither write fails")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn sending_a_code_waits_for_a_removed_address(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), names());
    let users = SqlxUserRepository::new(pool.clone(), names());
    let jane = create(&pool, "jane", Role::User).await.id;
    let gone = UserPatch {
        remove_email: true,
        ..UserPatch::default()
    };
    let accepted = AcceptedWays::default();
    for seed in 0..TRIES {
        let mine = address(&pool, jane).await;
        // An open code, which both writes below spend.
        done(emails.issue(&change(jane, &mine, seed), at(0), 1000).await);
        let next = change(jane, &mine, seed + TRIES);
        let caller = owner(jane);
        let send = emails.issue(&next, at(0), 1000);
        // By the person and by an administrator in turn.
        if seed % 2 == 0 {
            let (sent, removed) = tokio::join!(send, emails.remove(&caller, at(1), &accepted));
            done(sent);
            done(removed);
        } else {
            let (sent, removed) = tokio::join!(send, users.update(None, jane, &gone, at(1)));
            done(sent);
            done(removed);
        }
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn starting_over_waits_for_a_password_change(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let opaque = SqlxOpaqueRepository::new(pool.clone(), names());
    let sessions = SqlxSessionRepository::new(pool.clone(), names());
    let jane = create(&pool, "jane", Role::User).await.id;
    password(&pool, jane, record(0, 0)).await;
    let kept = session(jane, 200);
    done(sessions.insert(&kept).await);
    let mut caller = owner(jane);
    caller.session_id = Some(kept.id);
    for seed in 0..TRIES {
        let stored = vault(jane, seed);
        assert!(insert(&vaults, &stored, None).await);
        // A new device waits for approval: its session ends with the password change.
        let device = session(jane, seed);
        done(sessions.insert(&device).await);
        sqlx::query(
            "INSERT INTO auth.vault_transfers (expires_at, next_poll, epoch, request_id, \
             user_id, recipient, origin, kid, encryption, signing) \
             VALUES (now(), now(), 1, gen_random_uuid(), $1, $2, '', '', '', '')",
        )
        .bind(jane.as_uuid())
        .bind(device.id.as_uuid())
        .execute(&pool)
        .await
        .expect("waiting");
        let end = retired(&stored);
        let proved = record(seed, 0).identifier;
        let next = record(seed + 1, 0);
        let (changed, deleted) = tokio::join!(
            opaque.save(&caller, &proved, next, None),
            vaults.delete(&end, stored.created_at),
        );
        assert!(done(changed).is_some());
        assert!(done(deleted));
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn cleaning_up_waits_for_no_ending_session(pool: PgPool) {
    let sessions = SqlxSessionRepository::new(pool.clone(), names());
    let users = SqlxUserRepository::new(pool.clone(), names());
    let jane = create(&pool, "jane", Role::User).await.id;
    let end = UserPatch {
        end_access: true,
        ..UserPatch::default()
    };
    for round in 0..TRIES {
        sqlx::query(
            "INSERT INTO auth.sessions (created_at, last_used_at, expires_at, id, user_id, \
             token_hash, methods, assurance, user_agent) \
             SELECT now(), now(), now(), gen_random_uuid(), $1, \
             sha256(convert_to($2 || '.' || n, 'UTF8')), '{password}', 'aal1', '' \
             FROM generate_series(1, 200) n",
        )
        .bind(jane.as_uuid())
        .bind(i32::from(round).to_string())
        .execute(&pool)
        .await
        .expect("signed in");
        let (purged, ended) = tokio::join!(
            sessions.purge_expired(at(0)),
            users.update(None, jane, &end, at(1)),
        );
        done(purged);
        done(ended);
    }
}
