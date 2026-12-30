//! What a changed second factor ends: the account's other sessions and its open challenges, in
//! the transaction of the change, also when a session is stored at the same moment.

use rsauth_core::{
    AcceptedWays, AccessToken, AccessTokenChoice, AccessTokenId, AccessTokenRepository, Added,
    AuthError, AuthMethod, AuthResult, Caller, Enrolling, MfaChallenge, MfaPurpose, MfaRepository,
    MustRemain, Passkey, PasskeyId, PasskeyRepository, Removal, Role, Scope, Session,
    SessionRepository, TokenHash, TotpFactor, UserId,
};
use rsauth_postgres::{
    SqlxAccessTokenRepository, SqlxMfaRepository, SqlxPasskeyRepository, SqlxSessionRepository,
};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::sync::oneshot;

use crate::support::{at, blocked, insert, names, owner, session};

/// The four changes of a second factor by a signed-in person.
#[derive(Clone, Copy, Debug)]
enum Change {
    AddAuthenticator,
    AddKey,
    RemoveKey,
    RemoveAuthenticator,
}

/// An account with the session that changes its factors.
struct Account {
    pool: PgPool,
    mfa: SqlxMfaRepository,
    keys: SqlxPasskeyRepository,
    sessions: SqlxSessionRepository,
    tokens: SqlxAccessTokenRepository,
    caller: Caller,
    kept: Session,
    factor: TotpFactor,
    key: Passkey,
}

impl Account {
    async fn new(pool: &PgPool) -> Self {
        let user = insert(pool, "alice", Role::User).await.id;
        let kept = session(user, 1);
        let account = Self {
            pool: pool.clone(),
            mfa: SqlxMfaRepository::new(pool.clone()),
            keys: SqlxPasskeyRepository::new(pool.clone()),
            sessions: SqlxSessionRepository::new(pool.clone(), names()),
            tokens: SqlxAccessTokenRepository::new(pool.clone(), names()),
            caller: Caller {
                session_id: Some(kept.id),
                ..owner(user)
            },
            factor: TotpFactor {
                user_id: user,
                secret: vec![7; 60],
                last_step: 0,
                created_at: at(0),
                confirmed_at: None,
            },
            key: key(user),
            kept,
        };
        account
            .sessions
            .insert(&account.kept)
            .await
            .expect("signed in");
        let begun = account.mfa.begin(None, &account.factor).await;
        assert!(begun.expect("begun"));
        account
    }

    /// Makes `change`, which does `tokens` with the access tokens, and returns how many sessions
    /// ended with it.
    async fn change(&self, change: Change, tokens: AccessTokenChoice) -> AuthResult<u64> {
        let caller = &self.caller;
        let enrolling = Enrolling {
            caller: Some(caller),
            challenge: None,
            tokens,
        };
        let removed = match change {
            Change::AddAuthenticator => {
                let confirmed = self
                    .mfa
                    .confirm(&self.factor, 10, None, at(1), &enrolling)
                    .await?;
                return Ok(confirmed.expect("the current code"));
            }
            Change::AddKey => {
                let added = self.keys.add(&self.key, 10, &enrolling).await?;
                let Added::Added { sessions } = added else {
                    panic!("{added:?}");
                };
                return Ok(sessions);
            }
            Change::RemoveKey => {
                self.keys
                    .remove(caller, self.key.id, false, tokens, &AcceptedWays::default())
                    .await?
            }
            Change::RemoveAuthenticator => {
                self.mfa.remove(caller, MustRemain::Nothing, tokens).await?
            }
        };
        let Removal::Removed { sessions } = removed else {
            panic!("{removed:?}");
        };
        Ok(sessions)
    }

    /// Another session, and a sign-in that waits for its second step.
    async fn elsewhere(&self, seed: u8) -> Session {
        let other = session(self.caller.user_id, seed);
        self.sessions.insert(&other).await.expect("signed in");
        let waiting = challenge(self.caller.user_id, seed);
        self.mfa.issue(&waiting).await.expect("issued");
        other
    }

    /// Stores an access token of the account.
    async fn token(&self, seed: u8) {
        let token = AccessToken {
            id: AccessTokenId::generate(),
            user_id: self.caller.user_id,
            token_hash: TokenHash::new([seed; TokenHash::LEN]),
            name: "Script".to_owned(),
            scopes: vec![Scope::Read],
            created_at: at(0),
            expires_at: at(60),
            last_used_at: None,
        };
        let stored = self.tokens.insert(&self.caller, &token, 50).await;
        assert!(stored.expect("stored"));
    }

    /// How many access tokens the account has.
    async fn token_count(&self) -> usize {
        let held = self.tokens.list(self.caller.user_id).await;
        held.expect("read").len()
    }

    async fn signed_in(&self, session: &Session) -> bool {
        let found = SessionRepository::find(&self.sessions, &session.token_hash).await;
        found.expect("read").is_some()
    }

    async fn sql(&self, statement: &'static str) {
        let done = sqlx::raw_sql(statement).execute(&self.pool).await;
        done.expect("run");
    }
}

fn key(user: UserId) -> Passkey {
    Passkey {
        id: PasskeyId::generate(),
        user_id: user,
        credential_id: vec![1; 32],
        public_key: vec![1; 77],
        sign_count: 0,
        transports: vec!["usb".to_owned()],
        aaguid: vec![1; 16],
        label: "Blue".to_owned(),
        backup_eligible: false,
        backup_state: false,
        discoverable: None,
        user_handle: user.as_uuid().as_bytes().to_vec(),
        sign_in: false,
        created_at: at(1),
        last_used_at: None,
    }
}

fn challenge(user: UserId, seed: u8) -> MfaChallenge {
    MfaChallenge {
        token_hash: TokenHash::new([seed; TokenHash::LEN]),
        user_id: user,
        purpose: MfaPurpose::Verify,
        method: AuthMethod::Password,
        proof: TokenHash::new([0x0a; TokenHash::LEN]),
        created_at: at(0),
        expires_at: at(5),
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_changed_factor_ends_the_other_sessions_or_nothing_changes(pool: PgPool) {
    let account = Account::new(&pool).await;
    let user = account.caller.user_id;
    account
        .sql(
            "CREATE FUNCTION broken() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE 'connection lost'; END $$",
        )
        .await;
    for (seed, change) in (2..).zip([
        Change::AddAuthenticator,
        Change::AddKey,
        Change::RemoveKey,
        Change::RemoveAuthenticator,
    ]) {
        let other = account.elsewhere(seed).await;
        account.token(seed).await;
        let before = account.mfa.factors(user).await.expect("read");
        account
            .sql(
                "CREATE TRIGGER broken BEFORE DELETE ON auth.sessions \
                 FOR EACH ROW EXECUTE FUNCTION broken()",
            )
            .await;
        let failed = account.change(change, AccessTokenChoice::End).await;
        account.sql("DROP TRIGGER broken ON auth.sessions").await;
        assert!(
            matches!(failed, Err(AuthError::Internal { .. })),
            "{change:?}: {failed:?}"
        );
        let after = account.mfa.factors(user).await.expect("read");
        assert_eq!(after, before, "{change:?}: the factors are unchanged");
        assert_eq!(
            account.token_count().await,
            1,
            "{change:?}: the token stays"
        );

        // The same request again changes the factor and ends the rest.
        assert_eq!(
            account
                .change(change, AccessTokenChoice::End)
                .await
                .expect("changed"),
            1
        );
        assert_ne!(account.mfa.factors(user).await.expect("read"), before);
        assert!(!account.signed_in(&other).await, "{change:?}: ended");
        assert!(account.signed_in(&account.kept).await, "{change:?}: kept");
        assert_eq!(
            account.token_count().await,
            0,
            "{change:?}: the token ended"
        );
        let hash = challenge(user, seed).token_hash;
        let waiting = account.mfa.challenge(&hash, at(1)).await.expect("read");
        assert!(waiting.is_none(), "{change:?}: the open sign-in ended");
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_kept_token_outlives_the_changed_factor(pool: PgPool) {
    let account = Account::new(&pool).await;
    account.token(1).await;
    for change in [
        Change::AddAuthenticator,
        Change::AddKey,
        Change::RemoveKey,
        Change::RemoveAuthenticator,
    ] {
        let changed = account.change(change, AccessTokenChoice::Keep).await;
        changed.expect("changed");
        assert_eq!(account.token_count().await, 1, "{change:?}");
    }
}

/// A session is stored while the change is under way: it waits, so whoever signs in reads the
/// new factors afterwards and withdraws a session that lacks one.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_session_waits_for_the_change_of_a_factor(pool: PgPool) {
    for change in [Change::AddAuthenticator, Change::RemoveAuthenticator] {
        let account = Account::new(&pool).await;
        let user = account.caller.user_id;
        if matches!(change, Change::RemoveAuthenticator) {
            let added = account
                .change(Change::AddAuthenticator, AccessTokenChoice::End)
                .await;
            assert_eq!(added.expect("added"), 0);
        }
        let had = account.mfa.factors(user).await.expect("read").totp;
        account.elsewhere(2).await;
        let mut gate = PgConnection::connect_with(&pool.connect_options())
            .await
            .expect("gate connected");
        // The change ends the sessions first and then waits for the open challenge.
        sqlx::raw_sql("BEGIN; SELECT 1 FROM auth.mfa_challenges FOR UPDATE")
            .execute(&mut gate)
            .await
            .expect("gate closed");
        let late = session(user, 3);
        let (arrive, arrived) = oneshot::channel();
        let sign_in = async {
            arrived.await.expect("the change holds the account");
            account.sessions.insert(&late).await.expect("signed in");
            account.mfa.factors(user).await.expect("read").totp
        };
        let open = async {
            blocked(&mut gate, 1).await;
            arrive.send(()).expect("waiting");
            blocked(&mut gate, 2).await;
            sqlx::raw_sql("COMMIT")
                .execute(&mut gate)
                .await
                .expect("gate opened");
        };
        let (changed, seen, ()) = tokio::join!(
            account.change(change, AccessTokenChoice::End),
            sign_in,
            open
        );
        changed.expect("changed");
        assert_eq!(seen, !had, "{change:?}: the sign-in sees the change");
        account.sql("DELETE FROM auth.users").await;
    }
}
