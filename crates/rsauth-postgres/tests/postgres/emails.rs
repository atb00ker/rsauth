//! `SqlxEmailRepository`: challenges are stored as hashes, limited per address and known device,
//! redeemed once (also under concurrency), and counted on wrong codes; accounts are found by
//! verified email only, unique case-insensitively; and the email service runs end to end.

use rsauth_core::testing::SERVER;
use std::sync::Arc;

use jiff::SignedDuration;
use rsauth_core::testing::{FakeMailer, Fakes};
use rsauth_core::{
    AcceptedWays, AuthConfig, AuthError, AuthMethod, AuthService, Challenge, ChallengeId,
    ChallengeKey, DeviceId, Email, EmailConfig, EmailRepository, Guess, OpaqueRepository, Ports,
    Purpose, Role, Signups, TokenHash, UserId, UserPatch, UserRepository,
};
use rsauth_postgres::{
    SqlxEmailRepository, SqlxOpaqueRepository, SqlxSessionRepository, SqlxUserRepository,
};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::{at, create, new_user, owner};

const JANE: &str = "jane@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

fn email(value: &str) -> Email {
    Email::new(value).expect("valid")
}

fn challenge(address: &str, seed: u8, minutes: i64) -> Challenge {
    Challenge {
        id: ChallengeId::generate(),
        email: email(address),
        purpose: Purpose::SignIn,
        user_id: None,
        code_hash: TokenHash::new([seed; TokenHash::LEN]),
        token_hash: TokenHash::new([seed.wrapping_add(100); TokenHash::LEN]),
        request_hash: TokenHash::new([seed; TokenHash::LEN]),
        device: None,
        attempts: 0,
        created_at: at(minutes),
        expires_at: at(minutes + 15),
        consumed_at: None,
    }
}

fn code(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

fn key(address: &str) -> ChallengeKey {
    ChallengeKey::SignIn(email(address))
}

/// A typed code with the handle of the challenge that has the seed `request`.
fn guess(key: ChallengeKey, request: u8, code_hash: TokenHash) -> Guess {
    Guess {
        request: (!matches!(key, ChallengeKey::Change(_)))
            .then(|| TokenHash::new([request; TokenHash::LEN])),
        code_hashes: vec![code_hash],
        key,
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn redeems_each_open_challenge_once(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    for seed in [1, 2] {
        let issued = emails.issue(&challenge(JANE, seed, 0), at(-60), 5).await;
        assert!(issued.expect("issued"));
    }
    // The code of the earlier one with the handle of the later one, once.
    let typed = guess(key(JANE), 2, code(1));
    let redeemed = emails.redeem(&typed, at(2), 5).await.expect("read");
    let redeemed = redeemed.expect("redeemed");
    assert_eq!(redeemed.consumed_at, Some(at(2)));
    assert_eq!(redeemed.email, email(JANE));
    assert_eq!(redeemed.code_hash, code(1));
    let again = emails.redeem(&typed, at(2), 5).await.expect("read");
    assert!(again.is_none());
    // The later one is still open, for its own code.
    let typed = guess(key(JANE), 2, code(2));
    let redeemed = emails.redeem(&typed, at(2), 5).await.expect("read");
    assert_eq!(redeemed.expect("redeemed").code_hash, code(2));
    // The link of a consumed challenge fails too.
    let token = TokenHash::new([102; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(2))
            .await
            .expect("read")
            .is_none()
    );
    // Only hashes are stored.
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT code_hash FROM auth.email_challenges")
        .fetch_all(&pool)
        .await
        .expect("read");
    assert!(stored.iter().all(|hash| hash.len() == TokenHash::LEN));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn counts_wrong_codes_and_ends_the_code(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    for _ in 0..3 {
        assert!(
            emails
                .redeem(&guess(key(JANE), 1, code(9)), at(1), 3)
                .await
                .expect("read")
                .is_none()
        );
    }
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM auth.email_challenges")
        .fetch_one(&pool)
        .await
        .expect("read");
    assert_eq!(attempts, 3);
    assert!(
        emails
            .redeem(&guess(key(JANE), 1, code(1)), at(1), 3)
            .await
            .expect("read")
            .is_none()
    );
    // Wrong codes do not close the link: its token cannot be guessed.
    let token = TokenHash::new([101; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(1))
            .await
            .expect("read")
            .is_some()
    );
    // Expired challenges fail as well.
    emails
        .issue(&challenge(JANE, 3, 2), at(-58), 5)
        .await
        .expect("issued");
    assert!(
        emails
            .redeem(&guess(key(JANE), 3, code(3)), at(17), 3)
            .await
            .expect("read")
            .is_none()
    );
    let token = TokenHash::new([103; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(17))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(16))
            .await
            .expect("read")
            .is_some()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn limits_challenges_per_address(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    for seed in 0..3 {
        let minutes = i64::from(seed);
        assert!(
            emails
                .issue(&challenge(JANE, seed, minutes), at(minutes - 60), 3)
                .await
                .expect("issued")
        );
    }
    assert!(
        !emails
            .issue(&challenge(JANE, 9, 3), at(-57), 3)
            .await
            .expect("read")
    );
    assert!(
        emails
            .issue(&challenge("john@example.com", 10, 3), at(-57), 3)
            .await
            .expect("another address")
    );
    // An hour after the first, there is room again.
    assert!(
        emails
            .issue(&challenge(JANE, 11, 60), at(0), 3)
            .await
            .expect("issued")
    );
    assert_eq!(emails.purge(at(18)).await.expect("purged"), 3);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn plus_addressed_variants_share_the_limit(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    for (seed, address) in [
        (1, "jane+one@example.com"),
        (2, "jane+two@example.com"),
        (6, "jane@example.com"),
    ] {
        assert!(
            emails
                .issue(&challenge(address, seed, 1), at(-59), 3)
                .await
                .expect("issued")
        );
    }
    assert!(
        !emails
            .issue(&challenge("jane+three@example.com", 3, 2), at(-58), 3)
            .await
            .expect("read")
    );
    assert!(
        !emails
            .issue(&challenge(JANE, 4, 2), at(-58), 3)
            .await
            .expect("read")
    );
    assert!(
        emails
            .issue(&challenge("john+one@example.com", 5, 2), at(-58), 3)
            .await
            .expect("another mailbox")
    );
    // Each variant is still redeemed by its own address only.
    assert!(
        emails
            .redeem(&guess(key("jane+two@example.com"), 2, code(1)), at(3), 5)
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem(&guess(key("jane+two@example.com"), 2, code(2)), at(3), 5)
            .await
            .expect("read")
            .is_some()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn limits_address_changes_per_account(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    let change = |address: &str, seed: u8| Challenge {
        purpose: Purpose::Change,
        user_id: Some(alice.id),
        ..challenge(address, seed, 1)
    };
    for seed in 0..2 {
        let address = format!("someone{seed}@example.com");
        assert!(
            emails
                .issue(&change(&address, seed), at(-59), 2)
                .await
                .expect("issued")
        );
    }
    assert!(
        !emails
            .issue(&change("someone9@example.com", 9), at(-59), 2)
            .await
            .expect("read")
    );
    // Sign-in challenges of that address are not held back by the account's changes.
    assert!(
        emails
            .issue(&challenge("someone9@example.com", 10, 1), at(-59), 2)
            .await
            .expect("issued")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn redeems_a_token_by_any_accepted_hash(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    let stored = TokenHash::new([101; TokenHash::LEN]);
    let other = TokenHash::new([77; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[other], at(1))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[other, stored], at(1))
            .await
            .expect("read")
            .is_some()
    );
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[], at(1))
            .await
            .expect("read")
            .is_none()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn concurrent_redemptions_succeed_once(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    let mut tasks = JoinSet::new();
    for index in 0..4 {
        let emails = emails.clone();
        tasks.spawn(async move {
            if index % 2 == 0 {
                emails.redeem(&guess(key(JANE), 1, code(1)), at(1), 5).await
            } else {
                let token = TokenHash::new([101; TokenHash::LEN]);
                emails.redeem_link(Purpose::SignIn, &[token], at(1)).await
            }
        });
    }
    let redeemed = tasks
        .join_all()
        .await
        .into_iter()
        .filter(|result| matches!(result, Ok(Some(_))))
        .count();
    assert_eq!(redeemed, 1);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn one_account_verifies_an_address(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    let (verified, previous) = emails
        .verify(&owner(alice.id), &email(JANE), at(1))
        .await
        .expect("verified");
    assert_eq!(previous, None);
    assert_eq!(verified.verified_email(), Some(&email(JANE)));
    assert_eq!(verified.access_ended_at, None);
    // Another address ends the account's access with the change.
    let (moved, previous) = emails
        .verify(&owner(alice.id), &email("alice@example.com"), at(1))
        .await
        .expect("changed");
    assert_eq!(previous, Some(email(JANE)));
    assert_eq!(moved.access_ended_at, Some(at(1)));
    emails
        .verify(&owner(alice.id), &email(JANE), at(1))
        .await
        .expect("changed back");
    // Another account cannot verify the same address, in any letter case.
    let bob = create(&pool, "bob", Role::User).await;
    let error = emails
        .verify(&owner(bob.id), &email(JANE), at(2))
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::EmailTaken), "{error:?}");
    sqlx::query(
        "UPDATE auth.users SET email = 'Jane@Example.com', email_verified_at = now() WHERE id = $1",
    )
    .bind(bob.id.as_uuid())
    .execute(&pool)
    .await
    .expect_err("unique case-insensitively");
    let error = emails
        .verify(
            &owner(UserId::generate()),
            &email("other@example.com"),
            at(2),
        )
        .await
        .expect_err("gone");
    assert!(matches!(error, AuthError::NotFound { .. }));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn enrolls_one_account_per_address(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    let mut tasks = JoinSet::new();
    for index in 0..4 {
        let emails = emails.clone();
        tasks.spawn(async move {
            emails
                .enroll(
                    new_user(&format!("jane_{index}"), Role::User),
                    &email(JANE),
                    true,
                )
                .await
        });
    }
    let results: Vec<_> = tasks
        .join_all()
        .await
        .into_iter()
        .map(|result| result.expect("enrolled"))
        .collect();
    assert_eq!(results.iter().filter(|(_, created)| *created).count(), 1);
    let id = results[0].0.id;
    assert!(results.iter().all(|(user, _)| user.id == id));
    let (user, _) = &results[0];
    assert!(user.is_pending());
    assert_eq!(user.verified_email(), Some(&email(JANE)));
    // A taken username is reported for the service to retry.
    let error = emails
        .enroll(
            new_user(user.username.as_str(), Role::User),
            &email("john@example.com"),
            false,
        )
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::UsernameTaken));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn change_challenges_belong_to_their_account(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone(), crate::support::names());
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    let change = Challenge {
        purpose: Purpose::Change,
        user_id: Some(alice.id),
        ..challenge(JANE, 1, 0)
    };
    emails.issue(&change, at(-60), 5).await.expect("issued");
    // Not a sign-in challenge, by code or by link.
    assert!(
        emails
            .redeem(&guess(key(JANE), 1, code(1)), at(1), 5)
            .await
            .expect("read")
            .is_none()
    );
    let token = TokenHash::new([101; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(1))
            .await
            .expect("read")
            .is_none()
    );
    let other = ChallengeKey::Change(UserId::generate());
    assert!(
        emails
            .redeem(&guess(other, 1, code(1)), at(1), 5)
            .await
            .expect("read")
            .is_none()
    );
    let redeemed = emails
        .redeem(&guess(ChallengeKey::Change(alice.id), 1, code(1)), at(1), 5)
        .await
        .expect("read")
        .expect("redeemed");
    assert_eq!(redeemed.user_id, Some(alice.id));
    // Deleting the account deletes its challenges.
    users
        .delete(None, alice.id, &AcceptedWays::default())
        .await
        .expect("deleted");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.email_challenges")
        .fetch_one(&pool)
        .await
        .expect("read");
    assert_eq!(left, 0);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn recovery_challenges_belong_to_their_account(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    let recover = |seed, minutes| Challenge {
        purpose: Purpose::Recover,
        user_id: Some(alice.id),
        ..challenge(JANE, seed, minutes)
    };
    emails
        .issue(&recover(1, 0), at(-60), 5)
        .await
        .expect("issued");
    emails
        .issue(&recover(2, 1), at(-59), 5)
        .await
        .expect("issued");
    // A change needs its account, and a sign-in has none.
    for (purpose, user_id) in [(Purpose::Change, None), (Purpose::SignIn, Some(alice.id))] {
        let refused = Challenge {
            purpose,
            user_id,
            ..recover(3, 2)
        };
        assert!(emails.issue(&refused, at(-58), 5).await.is_err());
    }
    let token = |seed: u8| TokenHash::new([seed.wrapping_add(100); TokenHash::LEN]);
    // Neither a sign-in nor a change redeems it.
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token(2)], at(2))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem_link(Purpose::Change, &[token(2)], at(2))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem(&guess(ChallengeKey::Change(alice.id), 1, code(2)), at(2), 5)
            .await
            .expect("read")
            .is_none()
    );
    let redeemed = emails
        .redeem_link(Purpose::Recover, &[token(2)], at(2))
        .await
        .expect("read")
        .expect("redeemed");
    assert_eq!(redeemed.purpose, Purpose::Recover);
    assert_eq!(redeemed.user_id, Some(alice.id));
    assert!(
        emails
            .redeem_link(Purpose::Recover, &[token(2)], at(3))
            .await
            .expect("read")
            .is_none(),
        "used once"
    );
    // The earlier one is still open.
    let earlier = emails
        .redeem_link(Purpose::Recover, &[token(1)], at(3))
        .await;
    assert!(earlier.expect("read").is_some());
    emails
        .issue(&recover(4, 5), at(-55), 5)
        .await
        .expect("issued");
    let redeemed = emails
        .redeem(
            &guess(ChallengeKey::Recover(email(JANE)), 4, code(4)),
            at(6),
            5,
        )
        .await
        .expect("read")
        .expect("redeemed by code");
    assert_eq!(redeemed.purpose, Purpose::Recover);
}

/// A recovery that belongs to nobody is stored, counts wrong codes and is redeemed like any other.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_recovery_without_an_account_counts_alike(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    for (address, user_id, seed) in [(JANE, Some(alice.id), 1), ("nobody@example.com", None, 2)] {
        let stored = Challenge {
            purpose: Purpose::Recover,
            user_id,
            ..challenge(address, seed, 0)
        };
        assert!(emails.issue(&stored, at(-60), 5).await.expect("issued"));
        let key = || ChallengeKey::Recover(email(address));
        let wrong = emails.redeem(&guess(key(), seed, code(9)), at(1), 5).await;
        assert!(wrong.expect("read").is_none());
        let attempts: i32 =
            sqlx::query_scalar("SELECT attempts FROM auth.email_challenges WHERE email = $1")
                .bind(address)
                .fetch_one(&pool)
                .await
                .expect("stored");
        assert_eq!(attempts, 1, "{address}");
        let right = emails
            .redeem(&guess(key(), seed, code(seed)), at(1), 5)
            .await
            .expect("read")
            .expect("redeemed");
        assert_eq!(right.user_id, user_id);
    }
}

/// Whoever read an earlier recovery mail cannot recover the account again after its owner did.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_new_password_ends_the_open_recoveries(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let records = SqlxOpaqueRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    let address = crate::support::address(&pool, alice.id).await;
    let recover = |seed| Challenge {
        purpose: Purpose::Recover,
        user_id: Some(alice.id),
        ..challenge(address.as_str(), seed, 0)
    };
    let token = |seed: u8| TokenHash::new([seed.wrapping_add(100); TokenHash::LEN]);
    let redeem = async |seed| {
        let redeemed = emails
            .redeem_link(Purpose::Recover, &[token(seed)], at(2))
            .await;
        redeemed.expect("read").is_some()
    };
    let issue = async |challenge: Challenge| {
        let issued = emails.issue(&challenge, at(-60), 10).await;
        assert!(issued.expect("read"));
    };
    issue(recover(1)).await;
    issue(challenge(address.as_str(), 2, 0)).await;
    let enrollment = crate::support::enrollment(alice.id);
    let offered = records.offer(&enrollment, &address).await;
    offered.expect("offered");
    assert!(!redeem(1).await, "after a recovery");
    issue(recover(3)).await;
    let record = crate::support::record(1, 1);
    let enrolled = records
        .enroll(alice.id, &enrollment.token_hash, record)
        .await;
    assert!(enrolled.expect("enrolled").is_some());
    assert!(!redeem(3).await, "after a new password");
    // Sign-in mails go to the address, which a new password keeps.
    let sign_in = emails
        .redeem_link(Purpose::SignIn, &[token(2)], at(2))
        .await;
    assert!(sign_in.expect("read").is_some());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn signs_in_and_sets_up_by_email_end_to_end(pool: PgPool) {
    let fakes = Fakes::new();
    let emails = Arc::new(SqlxEmailRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    let ports = Ports::new(
        Arc::new(SqlxUserRepository::new(
            pool.clone(),
            crate::support::names(),
        )),
        Arc::new(SqlxSessionRepository::new(
            pool.clone(),
            crate::support::names(),
        )),
        fakes.tokens.clone(),
        fakes.clock.clone(),
        crate::support::vault_ports(&pool),
    )
    .emails(emails)
    .mailer(fakes.mailer.clone())
    .keyed(fakes.tokens.clone());
    let settings = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .captcha(false)
        .new_accounts(Signups::Pending)
        .ttl(SignedDuration::from_mins(10))
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .methods(vec![AuthMethod::Email])
        .email(settings)
        .setup_token("setup-token-for-tests")
        .build()
        .expect("valid");
    let auth = AuthService::new(ports, config).await.expect("starts");
    let service = auth.email().expect("email").clone();
    let client = rsauth_core::ClientInfo::new(None, "test");
    service
        .start("Jane@Example.com", None, &client)
        .await
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let mail = fakes.mailer.last(JANE).expect("mailed");
    let signed = service
        .redeem_token(&FakeMailer::token(&mail).expect("token"), &client)
        .await
        .expect("redeemed")
        .session()
        .expect("signed in");
    assert!(signed.user.is_pending());
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
    let admin = service
        .setup(&principal, Some("setup-token-for-tests"))
        .await
        .expect("first administrator");
    assert_eq!(admin.role, Role::Administrator);
    assert!(auth.verify(signed.token.expose()).await.is_ok());
    assert_eq!(crate::support::accounts(&pool).await, 1);

    // The address is removed after the code was redeemed, before its session is stored.
    let delivery = service.start(JANE, None, &client).await.expect("started");
    let request = delivery.request().expose().to_owned();
    delivery.send().await.expect("delivered");
    let mail = fakes.mailer.last(JANE).expect("mailed");
    let mut gate = pool.begin().await.expect("gate connected");
    sqlx::raw_sql("LOCK TABLE auth.sessions IN SHARE MODE")
        .execute(&mut *gate)
        .await
        .expect("gate closed");
    let running = tokio::spawn({
        let service = service.clone();
        async move {
            let code = &mail.code()[..9];
            service.redeem_code(JANE, code, &request, &client).await
        }
    });
    crate::support::blocked(&mut gate, 1).await;
    sqlx::raw_sql("UPDATE auth.users SET email = NULL, email_verified_at = NULL")
        .execute(&mut *gate)
        .await
        .expect("removed");
    gate.commit().await.expect("gate opened");
    let refused = running.await.expect("ran");
    assert!(
        matches!(refused, Err(AuthError::InvalidCode)),
        "{refused:?}"
    );
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.sessions")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(sessions, 1);
}

/// Many wrong guesses at once never pass the attempt limit: after `max` wrong codes counted
/// in parallel, the right code no longer redeems.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn concurrent_wrong_guesses_never_pass_the_limit(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    // Open connections first, so that the guesses run side by side.
    let mut connections = Vec::new();
    for _ in 0..5 {
        connections.push(pool.acquire().await.expect("connection"));
    }
    drop(connections);
    let mut tasks = JoinSet::new();
    for _ in 0..12 {
        let emails = emails.clone();
        tasks.spawn(async move { emails.redeem(&guess(key(JANE), 1, code(9)), at(1), 3).await });
    }
    for result in tasks.join_all().await {
        assert!(result.expect("read").is_none());
    }
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM auth.email_challenges")
        .fetch_one(&pool)
        .await
        .expect("read");
    assert_eq!(attempts, 3, "each guess saw the ones before it");
    assert!(
        emails
            .redeem(&guess(key(JANE), 1, code(1)), at(1), 3)
            .await
            .expect("read")
            .is_none(),
        "the challenge ended after the limit"
    );
}

/// A right and a wrong guess racing: the challenge is redeemed at most once, and a right
/// guess that lost to a wrong one is not counted as a second success.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_right_and_a_wrong_guess_racing_redeem_once(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    let mut tasks = JoinSet::new();
    for index in 0..8 {
        let emails = emails.clone();
        let typed = if index % 2 == 0 { code(1) } else { code(9) };
        tasks.spawn(async move { emails.redeem(&guess(key(JANE), 1, typed), at(1), 5).await });
    }
    let redeemed = tasks
        .join_all()
        .await
        .into_iter()
        .filter(|result| matches!(result, Ok(Some(_))))
        .count();
    assert_eq!(redeemed, 1);
    assert!(
        emails
            .redeem(&guess(key(JANE), 1, code(1)), at(1), 5)
            .await
            .expect("read")
            .is_none(),
        "spent"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn recoveries_and_address_changes_have_their_own_budgets(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    // A stranger asks for five recoveries of the account in an hour.
    for seed in 1..=5u8 {
        let recover = Challenge {
            purpose: Purpose::Recover,
            user_id: Some(alice.id),
            ..challenge(JANE, seed, i64::from(seed))
        };
        assert!(emails.issue(&recover, at(-60), 5).await.expect("issued"));
    }
    let more = Challenge {
        purpose: Purpose::Recover,
        user_id: Some(alice.id),
        ..challenge(JANE, 6, 6)
    };
    assert!(!emails.issue(&more, at(-60), 5).await.expect("limited"));
    // The owner can still confirm a new address.
    let change = Challenge {
        purpose: Purpose::Change,
        user_id: Some(alice.id),
        ..challenge("alice.new@example.com", 7, 7)
    };
    assert!(emails.issue(&change, at(-60), 5).await.expect("issued"));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn removing_an_address_spends_what_was_mailed_to_it(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone(), crate::support::names());
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let records = SqlxOpaqueRepository::new(pool.clone(), crate::support::names());
    let alice = create(&pool, "alice", Role::User).await;
    let by_person = async || {
        let removed = emails
            .remove(&owner(alice.id), at(1), &AcceptedWays::default())
            .await;
        removed.map(|(user, was)| {
            assert_eq!(was, Some(email(JANE)));
            user
        })
    };
    let by_update = async || {
        let patch = UserPatch {
            remove_email: true,
            ..UserPatch::default()
        };
        users
            .update(None, alice.id, &patch, at(1), &AcceptedWays::default())
            .await
    };
    for seed in [1, 2] {
        emails
            .verify(&owner(alice.id), &email(JANE), at(0))
            .await
            .expect("verified");
        emails
            .issue(&challenge(JANE, seed, 0), at(-60), 5)
            .await
            .expect("issued");
        let offer = crate::support::enrollment(alice.id);
        records.offer(&offer, &email(JANE)).await.expect("offered");
        let user = if seed == 1 {
            by_person().await
        } else {
            by_update().await
        }
        .expect("removed");
        assert_eq!(user.email, None);
        assert_eq!(user.email_verified_at, None);
        let spent = emails
            .redeem(&guess(key(JANE), seed, code(seed)), at(2), 5)
            .await
            .expect("read");
        assert!(spent.is_none(), "seed {seed}");
        let enrollment = records.enrollment(&offer.token_hash, at(2)).await;
        assert!(enrollment.expect("read").is_none(), "seed {seed}");
    }
}

/// A stranger's wrong codes, and requests, leave the owner's challenge as it is.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn wrong_codes_count_against_their_own_handle(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    for seed in [1, 2] {
        let issued = emails.issue(&challenge(JANE, seed, 0), at(-60), 5).await;
        assert!(issued.expect("issued"));
    }
    for request in [2, 2, 2, 2, 77] {
        let wrong = guess(key(JANE), request, code(9));
        let refused = emails.redeem(&wrong, at(1), 3).await;
        assert!(refused.expect("read").is_none());
    }
    let attempts: Vec<i32> =
        sqlx::query_scalar("SELECT attempts FROM auth.email_challenges ORDER BY code_hash")
            .fetch_all(&pool)
            .await
            .expect("read");
    assert_eq!(attempts, [0, 3]);
    // No handle, or one that is out of tries, checks no code.
    for request in [77, 2] {
        let right = guess(key(JANE), request, code(1));
        let refused = emails.redeem(&right, at(1), 3).await;
        assert!(refused.expect("read").is_none());
    }
    let redeemed = emails.redeem(&guess(key(JANE), 1, code(1)), at(1), 3).await;
    assert!(redeemed.expect("read").is_some());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn known_devices_count_on_their_own(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone(), crate::support::names());
    let devices = [None, Some(DeviceId::generate()), Some(DeviceId::generate())];
    for (index, device) in (0u8..).zip(devices) {
        for number in 0..3 {
            let known = Challenge {
                device,
                ..challenge(JANE, index * 10 + number, 0)
            };
            let issued = emails.issue(&known, at(-60), 2).await.expect("read");
            assert_eq!(issued, number < 2, "device {index}, request {number}");
        }
    }
    // The device is stored with the challenge.
    let redeemed = emails
        .redeem(&guess(key(JANE), 10, code(10)), at(1), 5)
        .await;
    assert_eq!(
        redeemed.expect("read").expect("redeemed").device,
        devices[1]
    );
}

/// Requests at once, on any instance, never pass the limit, and those of a known device do not
/// take from it.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn concurrent_starts_keep_the_limits(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    let device = DeviceId::generate();
    let mut tasks = JoinSet::new();
    for seed in 0..20 {
        let emails = emails.clone();
        let known = Challenge {
            device: (seed % 2 == 0).then_some(device),
            ..challenge(JANE, seed, 0)
        };
        tasks.spawn(async move { (known.device, emails.issue(&known, at(-60), 3).await) });
    }
    let mut issued = [0, 0];
    for (device, stored) in tasks.join_all().await {
        issued[usize::from(device.is_some())] += u8::from(stored.expect("stored"));
    }
    assert_eq!(issued, [3, 3]);
}

/// Two mails of one address, each code typed with the handle of the other mail and each link
/// opened, all at once: each mail counts once, and nothing deadlocks.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn concurrent_redemptions_of_two_mails(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(
        pool.clone(),
        crate::support::names(),
    ));
    for round in 0..10u8 {
        let (one, two) = (round * 2, round * 2 + 1);
        // A third one, so that both handles stay open whichever code comes first.
        for seed in [one, two, 90 + round] {
            let issued = emails.issue(&challenge(JANE, seed, 0), at(-60), 100).await;
            assert!(issued.expect("issued"));
        }
        let mut tasks = JoinSet::new();
        for (request, typed) in [(one, two), (two, one), (90 + round, one), (90 + round, two)] {
            let codes = emails.clone();
            tasks.spawn(async move {
                let typed = guess(key(JANE), request, code(typed));
                codes.redeem(&typed, at(1), 5).await
            });
            let links = emails.clone();
            let token = TokenHash::new([typed + 100; TokenHash::LEN]);
            tasks.spawn(async move { links.redeem_link(Purpose::SignIn, &[token], at(1)).await });
        }
        let mut redeemed: Vec<u8> = tasks
            .join_all()
            .await
            .into_iter()
            .filter_map(|result| result.expect("no deadlock"))
            .map(|challenge| challenge.code_hash.as_bytes()[0])
            .collect();
        redeemed.sort_unstable();
        assert_eq!(redeemed, [one, two]);
    }
}
