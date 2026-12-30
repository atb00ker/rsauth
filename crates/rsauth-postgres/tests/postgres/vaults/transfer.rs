use std::time::Duration;

use jiff::SignedDuration;
use rsauth_core::testing::FakeClock;
use rsauth_core::{
    AuthError, AuthMethod, PublicKeyInput, Role, SHARING_SCHEME, SessionRepository,
    VaultRepository, VaultTransferOffer, VaultTransferOfferInput, VaultTransferOp,
    VaultTransferReply, VaultTransferSession,
};
use rsauth_postgres::{SqlxSessionRepository, SqlxVaultRepository};
use sqlx::PgPool;

use crate::support::{at, create, names, session};
use crate::vaults::{encode, insert, vault};

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn relay_limits_requests_and_ends_them_with_the_session(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let sessions = SqlxSessionRepository::new(pool.clone(), names());
    let origin = "https://auth.example.com";
    let user = create(&pool, "one", Role::User).await.id;
    let other = create(&pool, "two", Role::User).await.id;
    let recipient = session(user, 1);
    let mut approver = session(user, 2);
    approver.methods = vec![AuthMethod::Email];
    let unrelated = session(other, 3);
    for signed_in in [&recipient, &approver, &unrelated] {
        sessions.insert(signed_in).await.expect("session");
    }
    let vault = vault(user, 1);
    assert!(insert(&vaults, &vault, None).await);
    let offer = VaultTransferOffer::parse(VaultTransferOfferInput {
        request_id: "ad5432c8-2150-407a-ad83-d6f3b58c3da8".to_owned(),
        public_key: PublicKeyInput {
            scheme: SHARING_SCHEME.to_owned(),
            encryption: encode(&[1; 1216]),
            signing: encode(&[1; 32]),
            vouch: None,
        },
        account: user.to_string(),
        origin: origin.to_owned(),
        kid: vault.kid.as_str().to_owned(),
        epoch: vault.epoch,
        expires_at: at(6).as_second(),
    })
    .expect("offer");
    let id = offer.request_id;
    let clock = FakeClock::new(at(1));
    let caller = |session| VaultTransferSession {
        user,
        session,
        origin,
        clock: &clock,
        methods: &[AuthMethod::Password],
        session_max: SignedDuration::from_hours(24),
    };
    let receive = caller(recipient.id);
    let sign_in_policy = caller(approver.id);
    let confirm = VaultTransferSession {
        methods: &[AuthMethod::Password, AuthMethod::Email],
        ..sign_in_policy
    };

    assert!(matches!(
        vaults
            .relay_transfer(caller(unrelated.id), VaultTransferOp::Begin(&offer))
            .await,
        Err(AuthError::Unauthorized)
    ));
    vaults
        .relay_transfer(receive, VaultTransferOp::Begin(&offer))
        .await
        .expect("started");
    assert!(matches!(
        vaults
            .relay_transfer(receive, VaultTransferOp::Begin(&offer))
            .await,
        Err(AuthError::VaultConflict)
    ));
    // Another account with a vault of the same key and epoch cannot reach the request.
    assert!(insert(&vaults, &crate::vaults::vault(other, 1), None).await);
    let stranger = VaultTransferSession {
        user: other,
        ..caller(unrelated.id)
    };
    assert!(matches!(
        vaults
            .relay_transfer(stranger, VaultTransferOp::Offer(id))
            .await,
        Err(AuthError::NotFound { .. })
    ));
    assert!(matches!(
        vaults
            .relay_transfer(receive, VaultTransferOp::Collect(id))
            .await,
        Ok(VaultTransferReply::Pending)
    ));
    assert!(matches!(
        vaults
            .relay_transfer(receive, VaultTransferOp::Collect(id))
            .await,
        Err(AuthError::RateLimited { .. })
    ));
    assert!(matches!(
        vaults
            .relay_transfer(sign_in_policy, VaultTransferOp::Offer(id))
            .await,
        Err(AuthError::Unauthorized)
    ));
    for _ in 0..5 {
        assert!(matches!(
            vaults
                .relay_transfer(confirm, VaultTransferOp::CheckApproval(id))
                .await,
            Ok(VaultTransferReply::Offer(_))
        ));
    }
    assert!(matches!(
        vaults
            .relay_transfer(confirm, VaultTransferOp::CheckApproval(id))
            .await,
        Err(AuthError::NotFound { .. })
    ));
    let mut blocker = pool.begin().await.expect("transaction");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .expect("pid");
    sqlx::query("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE")
        .bind(user.as_uuid())
        .execute(&mut *blocker)
        .await
        .expect("held account");
    let collect = vaults.relay_transfer(receive, VaultTransferOp::Collect(id));
    let release_at_expiry = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))",
                ).bind(pid).fetch_one(&pool).await.expect("waiting");
                if waiting { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("collect took the account lock path");
        clock.set(at(6));
        blocker.commit().await.expect("unlock");
    };
    let (expired, ()) = tokio::join!(collect, release_at_expiry);
    assert!(matches!(expired, Err(AuthError::NotFound { .. })));
    sessions
        .delete(user, recipient.id)
        .await
        .expect("signed out");
    assert!(matches!(
        vaults
            .relay_transfer(confirm, VaultTransferOp::Offer(id))
            .await,
        Err(AuthError::NotFound { .. })
    ));
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.vault_transfers")
        .fetch_one(&pool)
        .await
        .expect("cascade count");
    assert_eq!(remaining, 0);
}
