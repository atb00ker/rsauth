//! The last way to sign in stays: removing an address or a sign-in passkey is refused when nothing
//! the server accepts would sign in to the account any more, also when both go at the same moment.

use rsauth_core::{
    AcceptedWays, AccessTokenChoice, Added, AuthError, AuthMethod, AuthResult, Caller,
    EmailRepository, IdentityKey, IdentityRepository, Passkey, PasskeyId, PasskeyRepository,
    Provider, Removal, Role, SessionRepository, UserId, UserRepository,
};
use rsauth_postgres::{
    SqlxEmailRepository, SqlxIdentityRepository, SqlxPasskeyRepository, SqlxSessionRepository,
    SqlxUserRepository,
};
use sqlx::{Connection, PgConnection, PgPool};

use crate::support::{
    address, at, blocked, by_challenge, insert, names, new_user, owner, password, record, session,
};

const ISSUER: &str = "https://id.example.com";

/// What this server accepts.
fn accepted() -> AcceptedWays {
    AcceptedWays {
        methods: vec![
            AuthMethod::Password,
            AuthMethod::Email,
            AuthMethod::Passkey,
            AuthMethod::Oidc,
        ],
        tenants: vec![(Provider::Oidc, ISSUER.to_owned())],
    }
}

struct Ways {
    users: SqlxUserRepository,
    emails: SqlxEmailRepository,
    keys: SqlxPasskeyRepository,
    caller: Caller,
    key: PasskeyId,
}

impl Ways {
    /// `user` with a verified address and a sign-in passkey.
    async fn new(pool: &PgPool, user: UserId) -> Self {
        address(pool, user).await;
        let keys = SqlxPasskeyRepository::new(pool.clone());
        let key = key(user);
        let added = keys.add(&key, 10, &by_challenge(None)).await;
        assert!(matches!(added.expect("added"), Added::Added { .. }));
        Self {
            users: SqlxUserRepository::new(pool.clone(), names()),
            emails: SqlxEmailRepository::new(pool.clone(), names()),
            keys,
            caller: owner(user),
            key: key.id,
        }
    }

    async fn remove_address(&self) -> AuthResult<()> {
        let removed = self.emails.remove(&self.caller, at(1), &accepted()).await;
        removed.map(|_| ())
    }

    async fn remove_passkey(&self) -> AuthResult<()> {
        let keep = AccessTokenChoice::Keep;
        let removed = self
            .keys
            .remove(&self.caller, self.key, false, keep, &accepted())
            .await?;
        assert!(matches!(removed, Removal::Removed { .. }), "{removed:?}");
        Ok(())
    }

    /// Whether the address and the passkey are there.
    async fn left(&self) -> (bool, bool) {
        let user = self.users.get(self.caller.user_id).await.expect("read");
        let keys = self.keys.list(self.caller.user_id).await.expect("read");
        let email = user.expect("exists").verified_email().is_some();
        (email, !keys.is_empty())
    }
}

fn key(user: UserId) -> Passkey {
    Passkey {
        id: PasskeyId::generate(),
        user_id: user,
        credential_id: user.as_uuid().as_bytes().to_vec(),
        public_key: vec![1; 77],
        sign_count: 0,
        transports: vec!["internal".to_owned()],
        aaguid: vec![1; 16],
        label: "Phone".to_owned(),
        backup_eligible: false,
        backup_state: false,
        discoverable: Some(true),
        user_handle: vec![2; 32],
        sign_in: true,
        created_at: at(0),
        last_used_at: None,
    }
}

fn refused(answer: &AuthResult<()>) -> bool {
    matches!(answer, Err(AuthError::LastSignIn { .. }))
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn the_last_way_in_stays_in_either_order(pool: PgPool) {
    let alice = insert(&pool, "alice", Role::User).await.id;
    let ways = Ways::new(&pool, alice).await;
    ways.remove_address().await.expect("the passkey is left");
    let sessions = SqlxSessionRepository::new(pool.clone(), names());
    let open = session(alice, 1);
    sessions.insert(&open).await.expect("signed in");
    let last = ways.remove_passkey().await;
    assert!(refused(&last), "{last:?}");
    assert_eq!(ways.left().await, (false, true));
    let found = SessionRepository::find(&sessions, &open.token_hash).await;
    assert!(found.expect("read").is_some(), "nothing else changed");

    let bob = insert(&pool, "bob", Role::User).await.id;
    let ways = Ways::new(&pool, bob).await;
    ways.remove_passkey().await.expect("the address is left");
    let last = ways.remove_address().await;
    assert!(refused(&last), "{last:?}");
    assert_eq!(ways.left().await, (true, false));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn both_removals_at_once_leave_one_way(pool: PgPool) {
    let alice = insert(&pool, "alice", Role::User).await.id;
    let ways = Ways::new(&pool, alice).await;
    let mut gate = PgConnection::connect_with(&pool.connect_options())
        .await
        .expect("gate connected");
    // Both removals have decided, or wait for the account, when the gate opens.
    sqlx::raw_sql("BEGIN; LOCK TABLE auth.sessions IN SHARE MODE")
        .execute(&mut gate)
        .await
        .expect("gate closed");
    let open = async {
        blocked(&mut gate, 2).await;
        sqlx::raw_sql("COMMIT")
            .execute(&mut gate)
            .await
            .expect("gate opened");
    };
    let (address, passkey, ()) = tokio::join!(ways.remove_address(), ways.remove_passkey(), open);
    assert!(
        refused(&address) != refused(&passkey),
        "one is refused: {address:?}, {passkey:?}"
    );
    let (email, key) = ways.left().await;
    assert!(email != key, "one way is left");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_password_or_an_accepted_identity_is_enough(pool: PgPool) {
    let alice = insert(&pool, "alice", Role::User).await.id;
    password(&pool, alice, record(1, 0)).await;
    let ways = Ways::new(&pool, alice).await;
    ways.remove_address().await.expect("the password is left");
    ways.remove_passkey().await.expect("the password is left");
    assert_eq!(ways.left().await, (false, false));

    let identities = SqlxIdentityRepository::new(pool.clone(), names());
    for (name, provider, tenant, allowed) in [
        ("jane", Provider::Oidc, ISSUER, true),
        ("joan", Provider::Oidc, "https://other.example.com", false),
        ("june", Provider::Okta, ISSUER, false),
    ] {
        let key = IdentityKey {
            provider,
            tenant: tenant.to_owned(),
            subject: name.to_owned(),
        };
        let user = new_user(name, Role::User);
        let linked = identities.link(&key, user, false).await.expect("linked");
        let ways = Ways::new(&pool, linked.0.id).await;
        ways.remove_address().await.expect("the passkey is left");
        let last = ways.remove_passkey().await;
        assert_eq!(!refused(&last), allowed, "{name}: {last:?}");
    }
}
