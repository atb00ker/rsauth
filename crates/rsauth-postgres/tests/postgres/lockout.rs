//! The lockout rule in SQL against the one in the core (`rsauth_core::Lockout`): every step gives
//! what the core gives, for every kind of stored state, so that a change of one alone fails.

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use rsauth_core::{
    AuthError, Lockout, MfaRepository, Reservation, Role, Subject, UserId, UserRepository, Username,
};
use rsauth_postgres::{SqlxMfaRepository, SqlxUserRepository};
use sqlx::PgPool;

use crate::support::{at, create, names};

const THRESHOLD: u32 = 3;

fn minutes(count: i64) -> SignedDuration {
    SignedDuration::from_mins(count)
}

fn now() -> Timestamp {
    at(10_000)
}

/// The start of the failure window.
fn since() -> Timestamp {
    now() - minutes(15)
}

/// What the steps leave stored, around each limit of the rule: the count, the last failure at the
/// start of the window, and the lock at its end and when it is forgotten.
fn states() -> Vec<Lockout> {
    let failures = [since() - minutes(1), since(), now() - minutes(1)];
    let forgotten = now() - Lockout::MEMORY;
    let locks = [
        None,
        Some(forgotten),
        Some(forgotten + minutes(1)),
        Some(now()),
        Some(now() + minutes(1)),
    ];
    let mut states = vec![Lockout::default()];
    for failed_count in 0..=THRESHOLD {
        for last_failed_at in failures {
            for locked_until in locks {
                let state = Lockout {
                    failed_count,
                    lockouts: if locked_until.is_some() { 2 } else { 0 },
                    last_failed_at: Some(last_failed_at),
                    locked_until,
                    streak: 7,
                };
                // Only a lock sets the count to 0 and keeps the time of the failure.
                let locked = state.forget(now()).locked_until.is_some();
                if failed_count > 0 || locked {
                    states.push(state);
                }
            }
        }
    }
    states
}

/// One place that keeps the state: an account, a username without one, or second factors.
#[derive(Debug)]
enum Store {
    Login(Subject),
    Factors(UserId),
}

struct Stores {
    pool: PgPool,
    users: SqlxUserRepository,
    mfa: SqlxMfaRepository,
}

impl Stores {
    async fn write(&self, store: &Store, state: Lockout) {
        let (statement, key) = match store {
            Store::Login(Subject::User(id)) => (
                "UPDATE auth.users SET failed_login_count = $2, lockout_count = $3, \
                 failed_streak = $4, last_failed_login_at = $5, locked_until = $6 \
                 WHERE id = $1::uuid",
                id.to_string(),
            ),
            Store::Login(subject) => (
                "INSERT INTO auth.login_failures (username, failed_login_count, lockout_count, \
                 failed_streak, last_failed_login_at, locked_until) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
                subject.key().expect("a username"),
            ),
            Store::Factors(id) => (
                "INSERT INTO auth.mfa_failures (user_id, failed_count, lockout_count, \
                 last_failed_at, locked_until) SELECT $1::uuid, $2, $3, $5, $6 WHERE $4 >= 0",
                id.to_string(),
            ),
        };
        for table in ["auth.login_failures", "auth.mfa_failures"] {
            sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
                .execute(&self.pool)
                .await
                .expect("emptied");
        }
        // Without a row, a username and second factors start from the default.
        if state == Lockout::default() && !matches!(store, Store::Login(Subject::User(_))) {
            return;
        }
        let count = |value: u32| i32::try_from(value).expect("small");
        sqlx::query(statement)
            .bind(key)
            .bind(count(state.failed_count))
            .bind(count(state.lockouts))
            .bind(count(state.streak))
            .bind(state.last_failed_at.map(ToSqlx::to_sqlx))
            .bind(state.locked_until.map(ToSqlx::to_sqlx))
            .execute(&self.pool)
            .await
            .expect("stored");
    }

    async fn reserve(&self, store: &Store) -> Reservation {
        match store {
            Store::Login(subject) => self.users.reserve(subject, now(), since(), THRESHOLD).await,
            Store::Factors(id) => self.mfa.reserve(*id, now(), since(), THRESHOLD).await,
        }
        .expect("reserved")
    }

    async fn lock(&self, store: &Store, seen: Lockout, until: Timestamp) -> bool {
        match store {
            Store::Login(subject) => self.users.lock(subject, seen, until).await,
            Store::Factors(id) => self.mfa.lock(*id, seen, until).await,
        }
        .expect("answered")
    }

    async fn clear(&self, store: &Store) -> Option<Lockout> {
        match store {
            Store::Login(subject) => self.users.clear(subject, now()).await,
            Store::Factors(id) => self.mfa.clear(*id, now()).await,
        }
        .expect("answered")
    }
}

/// What the core reserves from `state`, as it is stored: SQL leaves the end of a forgotten lock,
/// which no rule reads any more, and a refusal changes nothing.
fn reserved(store: &Store, state: Lockout) -> Reservation {
    let next = match store {
        Store::Login(_) => state.forget(now()).reserve(now(), since(), THRESHOLD),
        // Second factors remember their failures and lockouts until a right one (ADR-008).
        Store::Factors(_) => state.reserve_factor(now(), since(), THRESHOLD),
    };
    match next {
        Reservation::Granted(next) => Reservation::Granted(Lockout {
            locked_until: state.locked_until,
            ..next
        }),
        Reservation::Refused(_) => Reservation::Refused(state),
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn every_step_in_sql_follows_the_core_rule(pool: PgPool) {
    let user = create(&pool, "alice", Role::User).await.id;
    let ghost = Username::new("Nobody").expect("valid");
    let stores = Stores {
        users: SqlxUserRepository::new(pool.clone(), names()),
        mfa: SqlxMfaRepository::new(pool.clone()),
        pool,
    };
    let until = now() + minutes(30);
    for store in [
        Store::Login(Subject::User(user)),
        Store::Login(Subject::Name(ghost)),
        Store::Factors(user),
    ] {
        // Second factors have no streak.
        let kept = |state: Lockout| match store {
            Store::Login(_) => state,
            Store::Factors(_) => Lockout { streak: 0, ..state },
        };
        let without_streak = |reservation| match reservation {
            Reservation::Granted(state) => Reservation::Granted(kept(state)),
            Reservation::Refused(state) => Reservation::Refused(kept(state)),
        };
        for state in states() {
            stores.write(&store, state).await;
            assert_eq!(
                stores.reserve(&store).await,
                without_streak(reserved(&store, state)),
                "reserve on {store:?}: {state:?}"
            );

            let more = Lockout {
                failed_count: state.failed_count + 1,
                ..state
            };
            for seen in [state, more, state.lock(until), Lockout::default()] {
                stores.write(&store, state).await;
                // Nothing is stored for the default, and a missing row never locks.
                let stored =
                    state != Lockout::default() || matches!(store, Store::Login(Subject::User(_)));
                let holds = stored && state.holds(&seen);
                assert_eq!(
                    stores.lock(&store, seen, until).await,
                    holds,
                    "lock on {store:?}: {state:?}, seen {seen:?}"
                );
                if holds {
                    assert_eq!(
                        stores.reserve(&store).await,
                        Reservation::Refused(kept(state.lock(until))),
                        "locked on {store:?}: {state:?}"
                    );
                }
            }

            stores.write(&store, state).await;
            let locked = state.locked(now()).map(|_| kept(state));
            assert_eq!(
                stores.clear(&store).await,
                locked,
                "clear on {store:?}: {state:?}"
            );
            let left = locked.map_or_else(Lockout::default, |_| state);
            assert_eq!(
                stores.reserve(&store).await,
                without_streak(reserved(&store, left)),
                "cleared on {store:?}: {state:?}"
            );
        }
    }

    let nobody = Subject::User(UserId::generate());
    let missing = stores
        .users
        .reserve(&nobody, now(), since(), THRESHOLD)
        .await;
    assert!(matches!(missing, Err(AuthError::NotFound { .. })));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn prunes_what_the_core_calls_stale(pool: PgPool) {
    let stores = Stores {
        users: SqlxUserRepository::new(pool.clone(), names()),
        mfa: SqlxMfaRepository::new(pool.clone()),
        pool,
    };
    let ghost = Store::Login(Subject::Name(Username::new("nobody").expect("valid")));
    for state in states() {
        stores.write(&ghost, state).await;
        let pruned = stores.users.prune(since(), now()).await.expect("pruned");
        let stale = state != Lockout::default() && state.is_stale(since(), now());
        assert_eq!(pruned, u64::from(stale), "{state:?}");
    }
}
