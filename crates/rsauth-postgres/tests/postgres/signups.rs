//! `SqlxSignupRepository`: requests are stored only for pending accounts, replaced with their
//! tokens, found by either token while they work, ended by the approval, and gone with the account.

use rsauth_core::{
    AcceptedWays, AuthMethod, Email, OpaqueRepository, RegisterPolicy, Role, SignupRepository,
    SignupRequest, Signups, TokenHash, User, UserRepository, Verdict,
};
use rsauth_core::{IdentityKey, IdentityRepository, Provider};
use rsauth_postgres::{
    SqlxIdentityRepository, SqlxOpaqueRepository, SqlxSignupRepository, SqlxUserRepository,
};
use sqlx::PgPool;

use crate::support::{at, create, new_user, record};

fn hash(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

fn request(user: &User, seed: u8) -> SignupRequest {
    SignupRequest {
        user_id: user.id,
        method: AuthMethod::Password,
        email: Some(Email::new("jane@example.com").expect("valid")),
        verified: false,
        note: Some("Jane from accounting".to_owned()),
        approve_hash: hash(seed),
        reject_hash: hash(seed + 100),
        created_at: at(0),
        updated_at: at(0),
        expires_at: at(60),
    }
}

async fn pending(pool: &PgPool) -> User {
    SqlxOpaqueRepository::new(pool.clone(), crate::support::names())
        .sign_up(
            new_user("jane", Role::User),
            record(1, 0),
            RegisterPolicy {
                registration: Signups::Pending,
                setup_token_ok: false,
            },
        )
        .await
        .expect("pending")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn stores_finds_and_deletes_requests_of_pending_accounts(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone(), crate::support::names());
    let signups = SqlxSignupRepository::new(pool.clone());
    let admin = create(&pool, "root", Role::Administrator).await;
    assert!(
        !signups.save(&request(&admin, 1)).await.expect("saves"),
        "active accounts have no request"
    );
    let jane = pending(&pool).await;
    assert!(jane.is_pending());
    assert!(signups.save(&request(&jane, 1)).await.expect("saves"));
    let stored = signups.get(jane.id).await.expect("reads").expect("stored");
    assert_eq!(stored, request(&jane, 1));
    let (found, verdict) = signups
        .find(&hash(101), at(30))
        .await
        .expect("finds")
        .expect("found");
    assert_eq!(found.user_id, jane.id);
    assert_eq!(verdict, Verdict::Reject);
    assert!(
        signups
            .find(&hash(1), at(60))
            .await
            .expect("finds")
            .is_none(),
        "expired"
    );
    // A new request replaces the tokens.
    assert!(signups.save(&request(&jane, 2)).await.expect("saves"));
    assert!(
        signups
            .find(&hash(1), at(30))
            .await
            .expect("finds")
            .is_none()
    );
    let (_, verdict) = signups
        .find(&hash(2), at(30))
        .await
        .expect("finds")
        .expect("found");
    assert_eq!(verdict, Verdict::Approve);
    // The approval takes the request with it, once, and no new one is stored after it.
    let approved = users.approve(None, jane.id, at(5)).await.expect("approves");
    assert!(approved.is_some_and(|user| !user.is_pending()));
    assert!(signups.get(jane.id).await.expect("reads").is_none());
    let again = users.approve(None, jane.id, at(5)).await.expect("answers");
    assert!(again.is_none());
    assert!(!signups.save(&request(&jane, 4)).await.expect("saves"));
    users
        .delete(None, jane.id, &AcceptedWays::default())
        .await
        .expect("deletes");
    assert!(signups.get(jane.id).await.expect("reads").is_none());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn rejecting_deletes_only_pending_accounts(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone(), crate::support::names());
    let admin = create(&pool, "root", Role::Administrator).await;
    assert!(!users.reject(None, admin.id).await.expect("kept"));
    let jane = pending(&pool).await;
    users.approve(None, jane.id, at(5)).await.expect("approves");
    assert!(!users.reject(None, jane.id).await.expect("kept"));
    assert!(users.get(jane.id).await.expect("reads").is_some());
    users
        .delete(None, jane.id, &AcceptedWays::default())
        .await
        .expect("deletes");
    let jane = pending(&pool).await;
    assert!(users.reject(None, jane.id).await.expect("deletes"));
    assert!(users.get(jane.id).await.expect("reads").is_none());
    assert!(!users.reject(None, jane.id).await.expect("missing"));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn administrators_are_active_ones_with_a_verified_address(pool: PgPool) {
    let signups = SqlxSignupRepository::new(pool.clone());
    let admin = create(&pool, "root", Role::Administrator).await;
    let other = create(&pool, "other", Role::Administrator).await;
    create(&pool, "plain", Role::User).await;
    assert!(signups.administrators().await.expect("reads").is_empty());
    for (id, email, verified) in [
        (admin.id, "root@example.com", true),
        (other.id, "other@example.com", false),
    ] {
        sqlx::query(
            "UPDATE auth.users SET email = $2, \
             email_verified_at = CASE WHEN $3 THEN now() END WHERE id = $1",
        )
        .bind(id.as_uuid())
        .bind(email)
        .bind(verified)
        .execute(&pool)
        .await
        .expect("updates");
    }
    let emails = signups.administrators().await.expect("reads");
    assert_eq!(
        emails.iter().map(Email::as_str).collect::<Vec<_>>(),
        ["root@example.com"]
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn first_run_setup_deletes_the_request(pool: PgPool) {
    let signups = SqlxSignupRepository::new(pool.clone());
    let identities = SqlxIdentityRepository::new(pool.clone(), crate::support::names());
    // Setup is open, so the account comes from a provider.
    let key = IdentityKey {
        provider: Provider::Microsoft,
        tenant: "example".to_owned(),
        subject: "oid-jane".to_owned(),
    };
    let (jane, _) = identities
        .link(&key, new_user("jane", Role::User), true)
        .await
        .expect("linked");
    assert!(signups.save(&request(&jane, 1)).await.expect("saves"));
    SqlxUserRepository::new(pool.clone(), crate::support::names())
        .claim(jane.id, at(1))
        .await
        .expect("claimed");
    assert!(signups.get(jane.id).await.expect("reads").is_none());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_request_during_the_approval_leaves_none_behind(pool: PgPool) {
    let signups = SqlxSignupRepository::new(pool.clone());
    create(&pool, "root", Role::Administrator).await;
    let jane = pending(&pool).await;
    let mut approval = pool.begin().await.expect("begins");
    sqlx::query("UPDATE auth.users SET pending_since = NULL WHERE id = $1")
        .bind(jane.id.as_uuid())
        .execute(&mut *approval)
        .await
        .expect("approves");
    let request = request(&jane, 1);
    let saving = tokio::spawn({
        let signups = signups.clone();
        async move { signups.save(&request).await }
    });
    // The request waits for the approval.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!saving.is_finished());
    approval.commit().await.expect("commits");
    assert!(!saving.await.expect("joins").expect("saves"));
    assert!(signups.get(jane.id).await.expect("reads").is_none());
}
