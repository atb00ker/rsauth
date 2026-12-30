//! `SqlxPasskeyRepository`: keys round-trip, a credential id is registered once across
//! accounts, an account holds at most the limit, enrollment through a challenge consumes it or
//! stores nothing, the last primary factor stays when asked, recovery codes live while any
//! primary factor does, a use advances the counter once, ceremonies are taken once, and deleting
//! an account takes its keys. Passkey sign-in finds a key by its credential id, takes its
//! usernameless ceremonies once, and an administrator's reset clears every factor.

use std::sync::Arc;

use rsauth_core::OpaqueRepository;
use rsauth_core::{
    AcceptedWays, AccessTokenChoice, Added, AuthError, AuthMethod, Ceremony, CeremonyPurpose,
    MfaChallenge, MfaPurpose, MfaRepository, MustRemain, Passkey, PasskeyChallenge, PasskeyId,
    PasskeyRepository, Removal, Role, TokenHash, TotpFactor, User, UserId, UserRepository,
};
use rsauth_postgres::{
    SqlxMfaRepository, SqlxOpaqueRepository, SqlxPasskeyRepository, SqlxUserRepository,
};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::{
    address, at, by_challenge, create, enrollment, names, operator, owner, password, record,
};

async fn account(pool: &PgPool, name: &str) -> User {
    create(pool, name, Role::User).await
}

fn key(user: UserId, seed: u8) -> Passkey {
    Passkey {
        id: PasskeyId::generate(),
        user_id: user,
        credential_id: vec![seed; 32],
        public_key: vec![seed; 77],
        sign_count: 0,
        transports: vec!["usb".to_owned(), "nfc".to_owned()],
        aaguid: vec![seed; 16],
        label: format!("Key {seed}"),
        backup_eligible: true,
        backup_state: false,
        discoverable: Some(true),
        user_handle: user.as_uuid().as_bytes().to_vec(),
        sign_in: seed % 2 == 1,
        created_at: at(i64::from(seed)),
        last_used_at: None,
    }
}

fn hash(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

fn ceremony(user: UserId, purpose: CeremonyPurpose, binding: &[u8], seed: u8) -> Ceremony {
    Ceremony {
        user_id: user,
        purpose,
        binding: binding.to_vec(),
        challenge: vec![seed; 32],
        created_at: at(0),
        expires_at: at(5),
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn keys_round_trip_and_a_credential_id_is_registered_once(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let bob = account(&pool, "bob").await;
    let first = key(alice.id, 1);
    assert_eq!(
        keys.add(&first, 10, &by_challenge(None))
            .await
            .expect("adds"),
        Added::Added { sessions: 0 }
    );
    assert_eq!(
        keys.add(&key(alice.id, 2), 10, &by_challenge(None))
            .await
            .expect("adds"),
        Added::Added { sessions: 0 }
    );
    let listed = keys.list(alice.id).await.expect("lists");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0], first);
    assert_eq!(mfa.factors(alice.id).await.expect("read").passkeys, 2);
    // The same credential id for another account.
    let taken = Passkey {
        user_id: bob.id,
        ..key(bob.id, 1)
    };
    assert_eq!(
        keys.add(&taken, 10, &by_challenge(None))
            .await
            .expect("checked"),
        Added::Taken
    );
    // The limit.
    assert_eq!(
        keys.add(&key(alice.id, 3), 2, &by_challenge(None))
            .await
            .expect("checked"),
        Added::Full
    );
    // A missing account.
    let orphan = keys
        .add(&key(UserId::generate(), 4), 10, &by_challenge(None))
        .await;
    assert!(orphan.is_err());
    assert!(
        keys.rename(alice.id, first.id, "Blue")
            .await
            .expect("renames")
    );
    assert!(
        !keys
            .rename(bob.id, first.id, "Mine")
            .await
            .expect("not bob's")
    );
    assert_eq!(keys.list(alice.id).await.expect("lists")[0].label, "Blue");
    // Only the owner removes a key.
    assert_eq!(
        keys.remove(
            &owner(bob.id),
            first.id,
            false,
            AccessTokenChoice::Keep,
            &AcceptedWays::default()
        )
        .await
        .expect("not bob's"),
        Removal::Missing
    );
    assert_eq!(keys.list(alice.id).await.expect("lists").len(), 2);
    // A use advances the counter once, even in parallel.
    let keys = Arc::new(keys);
    let mut tasks = JoinSet::new();
    for count in 1..=4u32 {
        let keys = keys.clone();
        let seen = first.clone();
        tasks.spawn(async move { keys.used(&seen, count, true, at(9)).await });
    }
    let mut won = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("recorded") {
            won += 1;
        }
    }
    assert_eq!(won, 1);
    let stored = keys.list(alice.id).await.expect("lists").remove(0);
    assert!(stored.sign_count > 0);
    assert!(stored.backup_state);
    assert_eq!(stored.last_used_at, Some(at(9)));
    // Deleting the account takes its keys.
    let users = SqlxUserRepository::new(pool.clone(), names());
    assert!(
        users
            .delete(None, alice.id, &AcceptedWays::default())
            .await
            .expect("deleted")
    );
    assert!(keys.list(alice.id).await.expect("lists").is_empty());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn removal_keeps_the_last_factor_when_asked_and_takes_codes_with_it(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let blue = key(alice.id, 1);
    let green = key(alice.id, 2);
    keys.add(&blue, 10, &by_challenge(None))
        .await
        .expect("adds");
    keys.add(&green, 10, &by_challenge(None))
        .await
        .expect("adds");
    // Recovery codes live while a key does, without an authenticator.
    assert!(
        mfa.replace_codes(&owner(alice.id), &[hash(1), hash(2)], at(1))
            .await
            .expect("stored")
    );
    assert!(
        mfa.redeem_code(alice.id, &[hash(1)], at(2))
            .await
            .expect("redeemed")
    );
    assert_eq!(
        keys.remove(
            &owner(alice.id),
            blue.id,
            true,
            AccessTokenChoice::Keep,
            &AcceptedWays::default()
        )
        .await
        .expect("removes"),
        Removal::Removed { sessions: 0 }
    );
    assert_eq!(
        keys.remove(
            &owner(alice.id),
            green.id,
            true,
            AccessTokenChoice::Keep,
            &AcceptedWays::default()
        )
        .await
        .expect("refused"),
        Removal::Last
    );
    assert_eq!(keys.list(alice.id).await.expect("lists").len(), 1);
    assert_eq!(mfa.factors(alice.id).await.expect("read").recovery_codes, 1);
    assert_eq!(
        keys.remove(
            &owner(alice.id),
            blue.id,
            false,
            AccessTokenChoice::Keep,
            &AcceptedWays::default()
        )
        .await
        .expect("gone"),
        Removal::Missing
    );
    // With an authenticator too, the key goes and the codes stay.
    let factor = TotpFactor {
        user_id: alice.id,
        secret: vec![7; 60],
        last_step: 0,
        created_at: at(0),
        confirmed_at: None,
    };
    assert!(mfa.begin(None, &factor).await.expect("begins"));
    assert!(
        mfa.confirm(&factor, 10, None, at(1), &by_challenge(None))
            .await
            .expect("confirms")
            .is_some()
    );
    assert_eq!(
        keys.remove(
            &owner(alice.id),
            green.id,
            true,
            AccessTokenChoice::Keep,
            &AcceptedWays::default()
        )
        .await
        .expect("removes"),
        Removal::Removed { sessions: 0 }
    );
    assert_eq!(mfa.factors(alice.id).await.expect("read").recovery_codes, 1);
    // A key back, then removing the authenticator keeps the codes; removing the last key
    // deletes them.
    keys.add(&key(alice.id, 3), 10, &by_challenge(None))
        .await
        .expect("adds");
    // While security keys are off, a stored key is not the factor that stays.
    assert_eq!(
        mfa.remove(
            &owner(alice.id),
            MustRemain::OtherFactor,
            AccessTokenChoice::Keep
        )
        .await
        .expect("refused"),
        Removal::Last
    );
    assert!(mfa.factors(alice.id).await.expect("read").totp);
    assert_eq!(
        mfa.remove(
            &owner(alice.id),
            MustRemain::SecurityKey,
            AccessTokenChoice::Keep
        )
        .await
        .expect("removes"),
        Removal::Removed { sessions: 0 }
    );
    assert_eq!(mfa.factors(alice.id).await.expect("read").recovery_codes, 1);
    let last = keys.list(alice.id).await.expect("lists").remove(0);
    assert_eq!(
        keys.remove(
            &owner(alice.id),
            last.id,
            false,
            AccessTokenChoice::Keep,
            &AcceptedWays::default()
        )
        .await
        .expect("removes"),
        Removal::Removed { sessions: 0 }
    );
    let factors = mfa.factors(alice.id).await.expect("read");
    assert_eq!((factors.passkeys, factors.recovery_codes), (0, 0));
    // Without a key, removing the authenticator with `keep` is refused.
    assert!(mfa.begin(None, &factor).await.expect("begins"));
    assert!(
        mfa.confirm(&factor, 11, None, at(1), &by_challenge(None))
            .await
            .expect("confirms")
            .is_some()
    );
    assert_eq!(
        mfa.remove(
            &owner(alice.id),
            MustRemain::SecurityKey,
            AccessTokenChoice::Keep
        )
        .await
        .expect("refused"),
        Removal::Last
    );
    assert!(mfa.factors(alice.id).await.expect("read").totp);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn enrollment_consumes_the_challenge_or_stores_nothing(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let challenge = |seed: u8| MfaChallenge {
        token_hash: hash(seed),
        user_id: alice.id,
        purpose: MfaPurpose::Enroll,
        method: AuthMethod::Password,
        proof: hash(0x0a),
        created_at: at(0),
        expires_at: at(5),
    };
    mfa.issue(&challenge(1)).await.expect("issued");
    // Expired at the key's creation time: nothing stored.
    let late = Passkey {
        created_at: at(6),
        ..key(alice.id, 9)
    };
    assert_eq!(
        keys.add(&late, 10, &by_challenge(Some(&hash(1))))
            .await
            .expect("checked"),
        Added::Spent
    );
    assert!(keys.list(alice.id).await.expect("lists").is_empty());
    assert_eq!(
        keys.add(&key(alice.id, 1), 10, &by_challenge(Some(&hash(1))))
            .await
            .expect("adds"),
        Added::Added { sessions: 0 }
    );
    assert!(
        mfa.challenge(&hash(1), at(2))
            .await
            .expect("read")
            .is_none()
    );
    // A second enrollment challenge finds a primary factor now: nothing is stored, and the
    // transaction leaves the challenge as it was.
    mfa.issue(&challenge(2)).await.expect("issued");
    assert_eq!(
        keys.add(&key(alice.id, 2), 10, &by_challenge(Some(&hash(2))))
            .await
            .expect("checked"),
        Added::Enrolled
    );
    assert_eq!(keys.list(alice.id).await.expect("lists").len(), 1);
    // An authenticator confirmation through a challenge refuses once a key exists.
    mfa.issue(&challenge(3)).await.expect("issued");
    let factor = TotpFactor {
        user_id: alice.id,
        secret: vec![7; 60],
        last_step: 0,
        created_at: at(0),
        confirmed_at: None,
    };
    assert!(mfa.begin(None, &factor).await.expect("begins"));
    assert!(
        mfa.confirm(&factor, 10, None, at(1), &by_challenge(Some(&hash(3))))
            .await
            .expect("refused")
            .is_none()
    );
    assert!(!mfa.factors(alice.id).await.expect("read").totp);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn ceremonies_are_taken_once_by_their_binding(pool: PgPool) {
    let keys = Arc::new(SqlxPasskeyRepository::new(pool.clone()));
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let verify = ceremony(alice.id, CeremonyPurpose::Verify, b"challenge", 1);
    keys.start(&verify).await.expect("started");
    // A new one of the same purpose replaces it.
    let newer = ceremony(alice.id, CeremonyPurpose::Verify, b"challenge", 2);
    keys.start(&newer).await.expect("replaced");
    keys.start(&ceremony(alice.id, CeremonyPurpose::StepUp, b"session", 3))
        .await
        .expect("started");
    // Another binding or purpose takes nothing.
    assert!(
        keys.take(alice.id, CeremonyPurpose::Verify, b"other", at(1))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        keys.take(alice.id, CeremonyPurpose::Register, b"challenge", at(1))
            .await
            .expect("read")
            .is_none()
    );
    // Parallel takes: one wins.
    let mut tasks = JoinSet::new();
    for _ in 0..4 {
        let keys = keys.clone();
        tasks.spawn(async move {
            keys.take(alice.id, CeremonyPurpose::Verify, b"challenge", at(1))
                .await
        });
    }
    let mut taken = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Some(ceremony) = result.expect("joined").expect("read") {
            taken.push(ceremony);
        }
    }
    assert_eq!(taken, [newer]);
    // Expired: not taken, and purged.
    assert!(
        keys.take(alice.id, CeremonyPurpose::StepUp, b"session", at(5))
            .await
            .expect("read")
            .is_none()
    );
    assert!(mfa.purge(at(5), at(0)).await.expect("purged") >= 1);
    // Revoking the account's challenges takes its ceremonies too.
    keys.start(&ceremony(alice.id, CeremonyPurpose::StepUp, b"session", 4))
        .await
        .expect("started");
    mfa.revoke_challenges(alice.id).await.expect("revoked");
    assert!(
        keys.take(alice.id, CeremonyPurpose::StepUp, b"session", at(1))
            .await
            .expect("read")
            .is_none()
    );
    let orphan = keys
        .start(&ceremony(
            UserId::generate(),
            CeremonyPurpose::Verify,
            b"x",
            5,
        ))
        .await;
    assert!(orphan.is_err());
    let users = SqlxUserRepository::new(pool.clone(), names());
    assert!(
        users
            .delete(None, alice.id, &AcceptedWays::default())
            .await
            .expect("deleted")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn passkey_sign_in_finds_keys_and_takes_ceremonies_once(pool: PgPool) {
    let keys = Arc::new(SqlxPasskeyRepository::new(pool.clone()));
    let alice = account(&pool, "alice").await;
    keys.add(&key(alice.id, 1), 10, &by_challenge(None))
        .await
        .expect("adds");
    keys.add(&key(alice.id, 2), 10, &by_challenge(None))
        .await
        .expect("adds");
    let found = keys.find(&[1; 32]).await.expect("finds").expect("stored");
    assert_eq!(found.user_id, alice.id);
    assert!(found.sign_in);
    let second = keys.find(&[2; 32]).await.expect("finds").expect("stored");
    assert!(!second.sign_in);
    assert!(keys.find(&[3; 32]).await.expect("finds").is_none());

    let challenge = |seed: u8, expires: i64| PasskeyChallenge {
        token_hash: hash(seed),
        challenge: vec![seed; 32],
        created_at: at(0),
        expires_at: at(expires),
    };
    keys.issue(&challenge(1, 5)).await.expect("issued");
    keys.issue(&challenge(2, 5)).await.expect("issued");
    keys.issue(&challenge(3, 1)).await.expect("issued");
    // Two parallel redemptions: one wins.
    let mut tasks = JoinSet::new();
    for _ in 0..2 {
        let keys = keys.clone();
        tasks.spawn(async move { keys.redeem(&hash(1), at(2)).await.expect("redeems") });
    }
    let mut won = 0;
    while let Some(result) = tasks.join_next().await {
        if let Some(taken) = result.expect("joins") {
            assert_eq!(taken.challenge, vec![1; 32]);
            won += 1;
        }
    }
    assert_eq!(won, 1);
    // Expired: not taken, left for the purge with the other one that expires meanwhile.
    assert!(
        keys.redeem(&hash(3), at(2))
            .await
            .expect("redeems")
            .is_none()
    );
    assert_eq!(keys.purge(at(10)).await.expect("purges"), 2);
    assert!(
        keys.redeem(&hash(2), at(2))
            .await
            .expect("redeems")
            .is_none()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_reset_clears_every_factor_of_the_account(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let bob = account(&pool, "bob").await;
    keys.add(&key(alice.id, 1), 10, &by_challenge(None))
        .await
        .expect("adds");
    keys.add(&key(alice.id, 2), 10, &by_challenge(None))
        .await
        .expect("adds");
    keys.add(&key(bob.id, 3), 10, &by_challenge(None))
        .await
        .expect("adds");
    mfa.replace_codes(&owner(alice.id), &[hash(7)], at(0))
        .await
        .expect("codes");
    keys.start(&ceremony(alice.id, CeremonyPurpose::StepUp, b"session", 4))
        .await
        .expect("starts");
    let root = operator(&pool).await;
    let (removed, _) = mfa.reset(&root, alice.id, at(1)).await.expect("resets");
    assert_eq!(removed, 2);
    let factors = mfa.factors(alice.id).await.expect("factors");
    assert!(!factors.any());
    assert_eq!(factors.recovery_codes, 0);
    assert!(
        keys.take(alice.id, CeremonyPurpose::StepUp, b"session", at(1))
            .await
            .expect("takes")
            .is_none()
    );
    assert_eq!(keys.list(bob.id).await.expect("lists").len(), 1);
    assert_eq!(
        mfa.reset(&root, alice.id, at(2)).await.expect("resets"),
        (0, 0)
    );
}

/// Every new password, and every reset to one, deletes the sign-in passkeys, keeps the security
/// keys, and drops the recovery codes once no primary factor remains.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_new_password_ends_sign_in_passkeys(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let records = SqlxOpaqueRepository::new(pool.clone(), names());
    let root = operator(&pool).await;
    let alice = account(&pool, "alice").await;
    let caller = owner(alice.id);
    let offer = enrollment(alice.id);
    let mailbox = address(&pool, alice.id).await;
    password(&pool, alice.id, record(1, 0)).await;
    let plant = key(alice.id, 1);
    keys.add(&plant, 10, &by_challenge(None))
        .await
        .expect("adds");
    let refused = records.reset(&root, &offer).await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
    let refused = records.offer(&offer, &mailbox).await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
    assert_eq!(keys.list(alice.id).await.expect("lists").len(), 1);
    assert!(
        records
            .enrollment(&offer.token_hash, at(0))
            .await
            .expect("reads")
            .is_none()
    );

    let changed = records
        .save(&caller, &record(1, 0).identifier, record(1, 1), None)
        .await
        .expect("saves")
        .expect("saved");
    assert_eq!(changed.passkeys, 1);
    assert!(keys.list(alice.id).await.expect("lists").is_empty());

    records.offer(&offer, &mailbox).await.expect("offered");
    keys.add(&plant, 10, &by_challenge(None))
        .await
        .expect("adds");
    let refused = records
        .enroll(alice.id, &offer.token_hash, record(1, 2))
        .await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
    assert!(
        records
            .enrollment(&offer.token_hash, at(2))
            .await
            .expect("reads")
            .is_some()
    );
    keys.remove(
        &owner(alice.id),
        plant.id,
        false,
        AccessTokenChoice::Keep,
        &AcceptedWays::default(),
    )
    .await
    .expect("removes");

    keys.add(&key(alice.id, 1), 10, &by_challenge(None))
        .await
        .expect("adds");
    keys.add(&key(alice.id, 2), 10, &by_challenge(None))
        .await
        .expect("adds");
    assert!(
        mfa.replace_codes(&caller, &[hash(1)], at(0))
            .await
            .expect("stored")
    );
    records.offer(&offer, &mailbox).await.expect("offered");
    let kept = keys.list(alice.id).await.expect("lists");
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].sign_in);
    assert_eq!(
        mfa.factors(alice.id).await.expect("reads").recovery_codes,
        1
    );

    keys.remove(
        &owner(alice.id),
        kept[0].id,
        false,
        AccessTokenChoice::Keep,
        &AcceptedWays::default(),
    )
    .await
    .expect("removes");
    keys.add(&key(alice.id, 1), 10, &by_challenge(None))
        .await
        .expect("adds");
    assert!(
        mfa.replace_codes(&caller, &[hash(2)], at(0))
            .await
            .expect("stored")
    );
    let refused = records.offer(&offer, &mailbox).await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
    assert_eq!(
        mfa.factors(alice.id).await.expect("reads").recovery_codes,
        1
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn something_answers_a_stored_key_while_keys_are_off(pool: PgPool) {
    let alice = create(&pool, "alice", Role::User).await.id;
    let mfa = SqlxMfaRepository::new(pool.clone());
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let added = keys.add(&key(alice, 1), 10, &by_challenge(None)).await;
    assert!(matches!(added.expect("added"), Added::Added { .. }));
    let factor = TotpFactor {
        user_id: alice,
        secret: vec![7; 60],
        last_step: 0,
        created_at: at(0),
        confirmed_at: None,
    };
    assert!(mfa.begin(None, &factor).await.expect("begins"));
    let enrolling = by_challenge(None);
    let confirmed = mfa.confirm(&factor, 10, None, at(1), &enrolling);
    assert!(confirmed.await.expect("confirms").is_some());
    let caller = owner(alice);
    let remove = || mfa.remove(&caller, MustRemain::Answer, AccessTokenChoice::Keep);
    assert_eq!(remove().await.expect("no code"), Removal::Last);
    let code = TokenHash::new([5; TokenHash::LEN]);
    assert!(
        mfa.replace_codes(&caller, &[code], at(1))
            .await
            .expect("made")
    );
    assert!(mfa.redeem_code(alice, &[code], at(2)).await.expect("spent"));
    assert_eq!(remove().await.expect("a spent code"), Removal::Last);
    // While the authenticator answers, the codes may go.
    assert_eq!(mfa.delete_codes(alice, false).await.expect("ok"), Some(1));
    assert!(
        mfa.replace_codes(&caller, &[code], at(3))
            .await
            .expect("made")
    );
    let removed = Removal::Removed { sessions: 0 };
    assert_eq!(remove().await.expect("the code answers"), removed);
    assert_eq!(mfa.delete_codes(alice, false).await.expect("ok"), None);
    assert_eq!(mfa.factors(alice).await.expect("read").recovery_codes, 1);
    assert_eq!(mfa.delete_codes(alice, true).await.expect("ok"), Some(1));
}
