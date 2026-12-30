//! Pairs of writes that lock the same rows run many times at once, and neither one fails: the
//! order is written down in the repositories' `shared` module. Cleaning up passes a held row.

use std::time::Duration;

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
        request_hash: TokenHash::new([seed; TokenHash::LEN]),
        device: None,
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
            let (sent, removed) =
                tokio::join!(send, users.update(None, jane, &gone, at(1), &accepted));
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
    let jane = create(&pool, "jane", Role::User).await.id;
    let ending = session(jane, 1);
    done(sessions.insert(&ending).await);
    done(sessions.insert(&session(jane, 2)).await);
    // Held as a sign-out or the end of all access holds a session it deletes.
    let mut held = pool.begin().await.expect("begun");
    sqlx::query("SELECT id FROM auth.sessions WHERE id = $1 FOR UPDATE")
        .bind(ending.id.as_uuid())
        .execute(&mut *held)
        .await
        .expect("locked");
    let purged = tokio::time::timeout(
        Duration::from_secs(10),
        sessions.purge_expired(at(1_000_000)),
    )
    .await
    .expect("cleaning up does not wait");
    assert_eq!(done(purged), 1);
}

/// A cleanup spans accounts, so it never waits for one of their rows: every statement of the
/// adapter that deletes by age skips the rows that are locked.
#[test]
fn every_cleanup_skips_locked_rows() {
    // These rows belong to no account, so no change of an account holds them.
    const OF_NO_ACCOUNT: [&str; 2] = ["auth.replays", "auth.passkey_challenges"];
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/src/repositories");
    for file in std::fs::read_dir(directory).expect("repositories") {
        let path = file.expect("entry").path();
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in source.lines() {
            let by_age = line.contains("DELETE FROM auth.")
                && ["expires_at <", "created_at <", "failed_at <"]
                    .iter()
                    .any(|age| line.contains(age));
            let by_token = line.contains("token_hash =");
            assert!(
                !by_age || by_token || OF_NO_ACCOUNT.iter().any(|table| line.contains(table)),
                "{}: use delete_unlocked! for {line}",
                path.display()
            );
        }
    }
}
