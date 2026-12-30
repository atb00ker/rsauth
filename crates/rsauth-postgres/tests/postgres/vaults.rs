//! `SqlxVaultRepository`: vaults round-trip with every kind of slot, writes are guarded by the
//! epoch (one of two concurrent saves wins), and an account's deletion takes its vault along.

mod transfer;

use std::sync::Arc;

use rsauth_core::{
    AcceptedWays, AuthError, CredentialId, EncryptionKey, Fingerprint, KdfParams, KeySlot, Kid,
    Label, PrfSalt, PublicKey, Replaced, RetiredKey, RetiredWrap, Role, RpId, SHARING_SCHEME, Salt,
    Seal, SealedIdentity, SealedTrust, SharingKey, SigningKey, SlotId, SlotKind, StartedOver,
    Successor, UserId, UserRepository, Vault, VaultRepository, VaultScheme, Verifier, Wrap,
};
use rsauth_postgres::{SqlxUserRepository, SqlxVaultRepository};
use sqlx::PgPool;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::support::{at, create};

fn encode(bytes: &[u8]) -> String {
    rsauth_core::values::base64::encode(bytes)
}

fn id(index: u128) -> SlotId {
    SlotId::from(Uuid::from_u128(
        0x0195_a2b4_7c1d_7e3f_8a9b_0000_0000_0000 + index,
    ))
}

fn wrap(byte: u8) -> Wrap {
    Wrap::parse(
        &format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48])),
        "wrap",
    )
    .expect("wrap")
}

fn slots() -> Vec<KeySlot> {
    let scheme = VaultScheme::RsAuthV1;
    vec![
        KeySlot::new(
            id(1),
            SlotKind::Passphrase,
            scheme,
            Label::parse("Passphrase", "label").expect("label"),
            Some(wrap(1)),
            at(0),
        )
        .kdf(KdfParams::parse("argon2id", 65536, 10, 1, &encode(&[1; 16]), "kdf").expect("kdf")),
        KeySlot::new(
            id(2),
            SlotKind::SecurityKey,
            scheme,
            Label::parse("Blue key", "label").expect("label"),
            Some(wrap(2)),
            at(0),
        )
        .security_key(
            PrfSalt::parse(&encode(&[2; 32]), "prf").expect("prf"),
            CredentialId::parse(&encode(&[2; 64]), "credential").expect("credential"),
        )
        .rp_id(RpId::parse("example.com", "rp").expect("rp")),
        KeySlot::new(
            id(3),
            SlotKind::RecoveryKey,
            scheme,
            Label::default(),
            Some(wrap(3)),
            at(0),
        ),
        KeySlot::new(
            id(4),
            SlotKind::SecurityKey,
            scheme,
            Label::parse("Phone passkey", "label").expect("label"),
            Some(wrap(4)),
            at(0),
        )
        .security_key(
            PrfSalt::parse(&encode(&[4; 32]), "prf").expect("prf"),
            CredentialId::parse(&encode(&[4; 16]), "credential").expect("credential"),
        )
        .rp_id(RpId::parse("vault.example.com", "rp").expect("rp")),
        KeySlot::new(
            id(5),
            SlotKind::Password,
            scheme,
            Label::parse("Password", "label").expect("label"),
            Some(wrap(5)),
            at(0),
        )
        .password(
            Salt::parse(&encode(&[5; 32]), "salt").expect("salt"),
            vec![6; 32],
        ),
    ]
}

pub(crate) fn vault(user: UserId, byte: u8) -> Vault {
    Vault::new(
        user,
        VaultScheme::RsAuthV1,
        Kid::parse(&encode(&[byte; 16]), "kid").expect("kid"),
        Verifier::parse(&encode(&[byte; 32]), "verifier").expect("verifier"),
        Seal::parse(&encode(&[byte; 32]), "seal").expect("seal"),
        slots(),
        at(0),
    )
}

/// The key of `vault`, retired with none after it.
pub(crate) fn retired(vault: &Vault) -> RetiredKey {
    RetiredKey::new(vault, None, at(20))
}

/// The sharing key of the account at `revision`, sealed under the key of `vault`.
fn sharing(vault: &Vault, revision: i64) -> SharingKey {
    SharingKey {
        user_id: vault.user_id,
        revision,
        kid: vault.kid.clone(),
        public_key: PublicKey {
            scheme: SHARING_SCHEME.into(),
            encryption: EncryptionKey::parse(&encode(&[1; 1216]), "key").expect("key"),
            signing: SigningKey::parse(&encode(&[1; 32]), "key").expect("key"),
        },
        fingerprint: Fingerprint::parse(&encode(&[1; 32]), "fingerprint").expect("fingerprint"),
        vouch: None,
        sealed: SealedIdentity::parse(&encode(&[1; 73]), "sealed").expect("sealed"),
        trust: SealedTrust::parse(&encode(&[1; 90]), "trust").expect("trust"),
        created_at: vault.created_at,
        updated_at: vault.updated_at,
    }
}

/// `vault` with a server slot.
fn with_server(mut vault: Vault) -> Vault {
    let scheme = VaultScheme::RsAuthV1;
    let kind = SlotKind::Server;
    let slot = KeySlot::new(id(7), kind, scheme, Label::default(), None, at(0));
    vault.slots.push(slot);
    vault
}

/// Stores `vault` with its first sharing key, and `copy` as the server's.
pub(crate) async fn insert(
    vaults: &SqlxVaultRepository,
    vault: &Vault,
    copy: Option<&[u8]>,
) -> bool {
    let stored = vaults.insert(vault, &sharing(vault, 1), copy).await;
    stored.expect("answered")
}

async fn copy(vaults: &SqlxVaultRepository, user: UserId) -> Option<Option<Vec<u8>>> {
    let found = vaults.server_copy(user).await.expect("read");
    found.map(|copy| copy.sealed)
}

/// The header's scheme is stored, and the column refuses schemes the library does not know
/// (ADR-018).

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn vault_schemes_are_stored_and_checked(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "jane", Role::User).await;
    assert!(insert(&vaults, &vault(user.id, 1), None).await);
    let stored = vaults.find(user.id).await.expect("read").expect("a vault");
    assert_eq!(stored.scheme, VaultScheme::RsAuthV1);
    let scheme: String = sqlx::query_scalar("SELECT scheme FROM auth.vaults WHERE user_id = $1")
        .bind(user.id.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("scheme");
    assert_eq!(scheme, "rsauth/v1");
    let refused = sqlx::query("UPDATE auth.vaults SET scheme = 'rsauth/v2' WHERE user_id = $1")
        .bind(user.id.as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "an unknown scheme");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn vaults_round_trip(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    assert_eq!(vaults.find(user.id).await.expect("read"), None);
    assert_eq!(vaults.status(user.id).await.expect("read"), None);
    let stored = vault(user.id, 1);
    assert!(insert(&vaults, &stored, None).await);
    assert!(!insert(&vaults, &vault(user.id, 2), None).await);
    assert_eq!(
        vaults.find(user.id).await.expect("read"),
        Some(stored.clone())
    );
    assert_eq!(
        vaults.status(user.id).await.expect("read"),
        Some(stored.status())
    );
    // Touching a slot changes only its last use.
    assert!(vaults.touch(user.id, id(3), at(5)).await.expect("touched"));
    assert!(!vaults.touch(user.id, id(9), at(5)).await.expect("missing"));
    let read = vaults.find(user.id).await.expect("read").expect("vault");
    assert_eq!(read.slots[2].last_used_at, Some(at(5)));
    assert_eq!(read.epoch, 1);
    assert_eq!(
        read.slots[3].rp_id.as_ref().map(RpId::as_str),
        Some("vault.example.com")
    );
    // Only security key slots hold a relying party id.
    let refused = sqlx::query("UPDATE auth.vault_slots SET rp_id = 'example.com' WHERE id = $1")
        .bind(id(3).as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "the check refuses it");
    // The password slot keeps its salt and the record it is bound to; only it has them.
    assert_eq!(read.slots[4].password_record, Some(vec![6; 32]));
    assert_eq!(
        read.slots[4].salt.as_ref().map(Salt::bytes),
        Some(vec![5; 32])
    );
    let refused = sqlx::query("UPDATE auth.vault_slots SET salt = 'AAAA' WHERE id = $1")
        .bind(id(3).as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "a salt on another kind");
    let refused = sqlx::query("UPDATE auth.vault_slots SET password_record = NULL WHERE id = $1")
        .bind(id(5).as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "a password slot without its record");
    let refused =
        sqlx::query("UPDATE auth.vault_slots SET password_record = '\\x01' WHERE id = $1")
            .bind(id(5).as_uuid())
            .execute(&pool)
            .await;
    assert!(refused.is_err(), "a digest of another size");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_vault_holds_one_password_slot(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    let mut stored = vault(user.id, 1);
    let mut second = stored.slots[4].clone();
    second.id = id(6);
    stored.slots.push(second);
    let refused = vaults.insert(&stored, &sharing(&stored, 1), None).await;
    assert!(refused.is_err(), "the index refuses it");
    assert_eq!(
        vaults.find(user.id).await.expect("read"),
        None,
        "rolled back"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn saves_are_guarded_by_the_epoch(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    let first = vault(user.id, 1);
    assert!(insert(&vaults, &first, None).await);
    let mut next = vault(user.id, 2).stamped(2, at(0), at(10));
    next.slots.truncate(1);
    assert!(!vaults.save(&next, 7, None, None).await.expect("stale"));
    assert!(vaults.save(&next, 1, None, None).await.expect("saved"));
    assert_eq!(
        vaults.find(user.id).await.expect("read"),
        Some(next.clone())
    );
    assert!(!vaults.save(&next, 1, None, None).await.expect("stale now"));
    assert!(!vaults.delete(&retired(&first), at(0)).await.expect("stale"));
    assert!(
        !vaults
            .delete(&retired(&next), at(9))
            .await
            .expect("another vault")
    );
    assert!(
        vaults
            .delete(&retired(&next), at(0))
            .await
            .expect("deleted")
    );
    assert_eq!(vaults.find(user.id).await.expect("read"), None);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.vault_slots")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(count, 0, "slots go with their vault");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn one_of_two_concurrent_saves_wins(pool: PgPool) {
    let vaults = Arc::new(SqlxVaultRepository::new(pool.clone()));
    let user = create(&pool, "alice", Role::User).await;
    assert!(insert(&vaults, &vault(user.id, 1), None).await);
    let mut tasks = JoinSet::new();
    for byte in 2..10u8 {
        let vaults = vaults.clone();
        let next = vault(user.id, byte).stamped(2, at(0), at(1));
        tasks.spawn(async move { vaults.save(&next, 1, None, None).await });
    }
    let mut saved = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("answered") {
            saved += 1;
        }
    }
    assert_eq!(saved, 1);
    let read = vaults.find(user.id).await.expect("read").expect("vault");
    assert_eq!(read.epoch, 2);
    assert_eq!(read.slots.len(), 5);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn slot_ids_are_unique_per_vault_only(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let alice = create(&pool, "alice", Role::User).await;
    let bob = create(&pool, "bob", Role::User).await;
    assert!(insert(&vaults, &vault(alice.id, 1), None).await);
    assert!(insert(&vaults, &vault(bob.id, 2), None).await);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn deleting_the_account_deletes_its_vault(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone(), crate::support::names());
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    assert!(insert(&vaults, &vault(user.id, 1), None).await);
    assert!(
        users
            .delete(None, user.id, &AcceptedWays::default())
            .await
            .expect("deleted")
    );
    assert_eq!(vaults.find(user.id).await.expect("read"), None);
}

/// Records that nobody can read without the vault keep it, however the application checks them.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_vault_that_records_reference_stays(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    sqlx::raw_sql(
        "CREATE TABLE notes (user_id uuid NOT NULL REFERENCES auth.vaults (user_id)); \
         CREATE TABLE drafts (user_id uuid NOT NULL REFERENCES auth.vaults (user_id) \
         DEFERRABLE INITIALLY DEFERRED)",
    )
    .execute(&pool)
    .await
    .expect("created the application tables");
    for (name, table) in [("alice", "notes"), ("bob", "drafts")] {
        let user = create(&pool, name, Role::User).await;
        let kept = vault(user.id, 1);
        assert!(insert(&vaults, &kept, None).await);
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table} (user_id) VALUES ($1)"
        )))
        .bind(user.id.as_uuid())
        .execute(&pool)
        .await
        .expect("inserted");
        let error = vaults
            .delete(&retired(&kept), kept.created_at)
            .await
            .expect_err("referenced");
        assert!(matches!(error, AuthError::VaultInUse), "{error:?}");
        assert_eq!(vaults.find(user.id).await.expect("read"), Some(kept));
    }
}

/// A change that read a vault which was then deleted and created again (back at epoch 1) must
/// not overwrite the new vault, nor delete it.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_recreated_vault_is_not_changed_by_a_late_save(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    let old = vault(user.id, 1);
    assert!(insert(&vaults, &old, None).await);
    // A change reads the old vault, then the vault is deleted and created again.
    let late = vault(user.id, 2).stamped(2, old.created_at, at(10));
    assert!(
        vaults
            .delete(&retired(&old), old.created_at)
            .await
            .expect("deleted")
    );
    let new = vault(user.id, 3).stamped(1, at(5), at(5));
    assert!(insert(&vaults, &new, None).await);
    assert!(!vaults.save(&late, 1, None, None).await.expect("refused"));
    assert!(
        !vaults
            .delete(&retired(&old), old.created_at)
            .await
            .expect("refused")
    );
    assert_eq!(vaults.find(user.id).await.expect("read"), Some(new));
}

/// A rotation stores the key it replaced and a deletion the last one, only when they happen, and
/// an account's deletion takes them along.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn retired_keys_are_stored_with_the_write(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone(), crate::support::names());
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    let first = vault(user.id, 1).stamped(7, at(0), at(1));
    assert!(insert(&vaults, &first, None).await);
    let second = vault(user.id, 2).stamped(8, at(0), at(2));
    let wrap = RetiredWrap::parse(&encode(&[4; 73]), "wrap").expect("wrap");
    let next = Successor {
        kid: second.kid.clone(),
        seal: first.seal.clone(),
        wrap,
    };
    let replaced = RetiredKey::new(&first, Some(next), at(20));
    let moved = sharing(&second, 2);
    // Refused writes record nothing.
    let rotation = Replaced {
        retired: &replaced,
        sharing: &moved,
        own: &[],
    };
    let stale = vaults.save(&second, 6, Some(rotation), None).await;
    assert!(!stale.expect("refused"));
    let late = vaults.delete(&retired(&first), at(9)).await;
    assert!(!late.expect("refused"));
    assert_eq!(
        vaults.retired_after(user.id, 0).await.expect("none"),
        Vec::new()
    );
    let rotated = vaults.save(&second, 7, Some(rotation), None).await;
    assert!(rotated.expect("saved"));
    let last = retired(&second);
    assert!(vaults.delete(&last, at(0)).await.expect("deleted"));
    assert_eq!(
        vaults.retired_after(user.id, 0).await.expect("both"),
        [replaced, last]
    );
    assert!(
        users
            .delete(None, user.id, &AcceptedWays::default())
            .await
            .expect("account deleted")
    );
    assert_eq!(
        vaults.retired_after(user.id, 0).await.expect("gone"),
        Vec::new()
    );
}

/// The server's copy follows the server slot: it stays while the slot does, moves with a new key,
/// and goes with the slot.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn the_servers_copy_goes_with_its_slot(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await.id;
    assert_eq!(copy(&vaults, user).await, None, "no vault");
    let first = with_server(vault(user, 1));
    assert!(insert(&vaults, &first, Some(b"one")).await);
    assert_eq!(copy(&vaults, user).await, Some(Some(b"one".to_vec())));
    let read = vaults.find(user).await.expect("read").expect("vault");
    assert_eq!(read, first);

    let mut kept = first.clone().stamped(2, at(0), at(1));
    kept.slots.remove(0);
    assert!(vaults.save(&kept, 1, None, None).await.expect("saved"));
    assert_eq!(copy(&vaults, user).await, Some(Some(b"one".to_vec())));

    // Only for the vault's key, and only over what is there.
    let other = vault(user, 2).kid;
    let refused = vaults.restore_server_copy(user, &other, b"two").await;
    assert!(!refused.expect("another key"));
    sqlx::query("DELETE FROM auth.vault_server_keys")
        .execute(&pool)
        .await
        .expect("lost");
    assert_eq!(copy(&vaults, user).await, Some(None), "a slot without it");
    for sealed in [b"two", b"six"] {
        let stored = vaults.restore_server_copy(user, &first.kid, sealed).await;
        assert!(stored.expect("restored"));
        assert_eq!(copy(&vaults, user).await, Some(Some(sealed.to_vec())));
    }

    let closed = vault(user, 2).stamped(3, at(0), at(2));
    assert!(vaults.save(&closed, 2, None, None).await.expect("saved"));
    assert_eq!(copy(&vaults, user).await, None);
    let refused = vaults.restore_server_copy(user, &closed.kid, b"two").await;
    assert!(!refused.expect("no server slot"));
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.vault_server_keys")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(left, 0);

    let wrapped = sqlx::query("UPDATE auth.vault_slots SET kind = 'server' WHERE id = $1")
        .bind(id(3).as_uuid())
        .execute(&pool)
        .await;
    assert!(wrapped.is_err(), "a server slot with a wrap");
}

/// A copy that waits for a rotation is not stored: it holds the key before it.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_restored_copy_waits_for_a_rotation(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await.id;
    let first = with_server(vault(user, 1));
    assert!(insert(&vaults, &first, Some(b"one")).await);
    let mut rotation = pool.begin().await.expect("begin");
    sqlx::query("UPDATE auth.vaults SET kid = $2, epoch = epoch + 1 WHERE user_id = $1")
        .bind(user.as_uuid())
        .bind(vault(user, 2).kid.as_str())
        .execute(&mut *rotation)
        .await
        .expect("rotated");
    let (stored, ()) = tokio::join!(
        vaults.restore_server_copy(user, &first.kid, b"old"),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            rotation.commit().await.expect("committed");
        }
    );
    assert!(!stored.expect("answered"));
    assert_eq!(copy(&vaults, user).await, Some(Some(b"one".to_vec())));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn accounts_that_started_over_are_listed(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let mut people = Vec::new();
    for (name, seconds) in [("alice", 30), ("bob", 10)] {
        let user = create(&pool, name, Role::User).await.id;
        let stored = vault(user, 1);
        assert!(insert(&vaults, &stored, None).await);
        let end = RetiredKey::new(&stored, None, at(seconds));
        assert!(vaults.delete(&end, at(0)).await.expect("deleted"));
        people.push(StartedOver::new(user, at(seconds)));
    }
    people.reverse();
    let all = vaults.started_over(at(0), None).await.expect("read");
    assert_eq!(all, people);
    let late = vaults.started_over(at(11), None).await.expect("read");
    assert_eq!(late, people[1..]);
}

fn private_id(index: u128) -> rsauth_core::GroupId {
    id(index).as_uuid().into()
}

fn private_changes(
    owner: UserId,
    groups: &[(rsauth_core::GroupId, bool, Option<rsauth_core::GroupId>)],
) -> rsauth_core::GroupChanges {
    use rsauth_core::ports::Digest;
    use rsauth_core::testing::sharing_batches::{input, private};

    struct FixtureDigest;

    impl Digest for FixtureDigest {
        fn sha256(&self, proof: &[u8]) -> [u8; 32] {
            proof.try_into().expect("fixed proof")
        }
    }

    let changes = input(
        groups
            .iter()
            .map(|(id, new, parent)| private(*id, *new, *parent))
            .collect(),
    );
    rsauth_core::GroupChanges::parse(&changes, owner, at(7), &FixtureDigest, None).unwrap()
}

fn replacement(first: &Vault, second: &Vault) -> RetiredKey {
    let next = Successor {
        kid: second.kid.clone(),
        seal: first.seal.clone(),
        wrap: RetiredWrap::parse(&encode(&[4; 73]), "wrap").unwrap(),
    };
    RetiredKey::new(first, Some(next), at(8))
}

fn resealed(index: u128, byte: u8) -> (rsauth_core::GroupId, rsauth_core::OwnSlot) {
    (
        private_id(index),
        rsauth_core::OwnSlot {
            kid: Kid::parse(&encode(&[10; 16]), "kid").unwrap(),
            sealed: rsauth_core::SealedOwnSlot::parse(&encode(&[byte; 105]), "sealed").unwrap(),
            parent: None,
        },
    )
}

async fn own_slots(pool: &PgPool, user: UserId) -> Vec<(Uuid, String, String, i64)> {
    sqlx::query_as(
        "SELECT id, kid, own, position FROM auth.sharing_groups WHERE owner_id = $1 ORDER BY id",
    )
    .bind(user.as_uuid())
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_rotation_takes_all_own_slots(pool: PgPool) {
    use rsauth_core::SharingRepository;
    use rsauth_postgres::SqlxSharingRepository;

    let user = create(&pool, "alice", Role::User).await.id;
    let vaults = SqlxVaultRepository::new(pool.clone());
    let groups = SqlxSharingRepository::new(pool.clone());
    let first = vault(user, 1);
    assert!(insert(&vaults, &first, None).await);
    groups
        .change_groups(&private_changes(
            user,
            &[(private_id(10), true, None), (private_id(11), true, None)],
        ))
        .await
        .unwrap();
    let before = own_slots(&pool, user).await;
    let second = vault(user, 2).stamped(2, at(0), at(8));
    let retired = replacement(&first, &second);
    let sharing = sharing(&second, 2);
    let own = [resealed(11, 12), resealed(10, 11)];
    let rotation = Replaced {
        retired: &retired,
        sharing: &sharing,
        own: &own,
    };

    assert!(vaults.save(&second, 1, Some(rotation), None).await.unwrap());
    let expected: Vec<_> = own
        .iter()
        .rev()
        .zip(before)
        .map(|((id, slot), (_, _, _, position))| {
            (
                id.as_uuid(),
                slot.kid.to_string(),
                slot.sealed.to_string(),
                position,
            )
        })
        .collect();
    assert_eq!(own_slots(&pool, user).await, expected);
    assert_eq!(vaults.find(user).await.unwrap().unwrap().kid, second.kid);
    assert_eq!(vaults.retired_after(user, 0).await.unwrap(), [retired]);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_missing_or_an_outdated_own_slot_refuses_the_rotation(pool: PgPool) {
    use rsauth_core::SharingRepository;
    use rsauth_postgres::SqlxSharingRepository;

    let user = create(&pool, "alice", Role::User).await.id;
    let vaults = SqlxVaultRepository::new(pool.clone());
    let first = vault(user, 1);
    assert!(insert(&vaults, &first, None).await);
    let groups = SqlxSharingRepository::new(pool.clone());
    groups
        .change_groups(&private_changes(
            user,
            &[(private_id(10), true, None), (private_id(11), true, None)],
        ))
        .await
        .unwrap();
    let before = own_slots(&pool, user).await;
    let second = vault(user, 2).stamped(2, at(0), at(8));
    let retired = replacement(&first, &second);
    let sharing = sharing(&second, 2);
    let mut stale = resealed(11, 12);
    stale.1.kid = first.kid.clone();
    for own in [vec![resealed(10, 11)], vec![resealed(10, 11), stale]] {
        let rotation = Replaced {
            retired: &retired,
            sharing: &sharing,
            own: &own,
        };
        assert!(matches!(
            vaults.save(&second, 1, Some(rotation), None).await,
            Err(AuthError::SharingConflict)
        ));
    }
    assert_eq!(own_slots(&pool, user).await, before);
    assert_eq!(vaults.find(user).await.unwrap(), Some(first));
    assert!(vaults.retired_after(user, 0).await.unwrap().is_empty());
    assert_eq!(groups.find(user).await.unwrap().unwrap().revision, 1);
    groups
        .change_groups(&private_changes(
            user,
            &[(private_id(11), false, Some(private_id(10)))],
        ))
        .await
        .unwrap();
    let moved = own_slots(&pool, user).await;
    let own = [resealed(10, 11), resealed(11, 12)];
    let rotation = Replaced {
        retired: &retired,
        sharing: &sharing,
        own: &own,
    };
    assert!(matches!(
        vaults.save(&second, 1, Some(rotation), None).await,
        Err(AuthError::SharingConflict)
    ));
    assert_eq!(own_slots(&pool, user).await, moved);
    assert_eq!(vaults.find(user).await.unwrap().unwrap().epoch, 1);
    assert_eq!(groups.find(user).await.unwrap().unwrap().revision, 1);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
async fn a_group_created_during_a_rotation_makes_it_a_conflict(pool: PgPool) {
    use std::time::Duration;

    let user = create(&pool, "alice", Role::User).await.id;
    let vaults = SqlxVaultRepository::new(pool.clone());
    let first = vault(user, 1);
    assert!(insert(&vaults, &first, None).await);
    let mut creating = pool.begin().await.unwrap();
    rsauth_postgres::change_groups(
        &mut creating,
        &private_changes(user, &[(private_id(10), true, None)]),
    )
    .await
    .unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *creating)
        .await
        .unwrap();
    let rotating = tokio::spawn(async move {
        let second = vault(user, 2).stamped(2, at(0), at(8));
        let retired = replacement(&first, &second);
        let sharing = sharing(&second, 2);
        let rotation = Replaced {
            retired: &retired,
            sharing: &sharing,
            own: &[],
        };
        vaults.save(&second, 1, Some(rotation), None).await
    });
    let blocked = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
                 AND $1 = ANY(pg_blocking_pids(pid)) AND query LIKE '%FROM auth.sharing_keys%FOR UPDATE%')",
            )
            .bind(blocker)
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    creating.commit().await.unwrap();
    blocked.expect("rotation waits for the private group's creation");
    assert!(matches!(
        rotating.await.unwrap(),
        Err(AuthError::SharingConflict)
    ));
    assert_eq!(own_slots(&pool, user).await.len(), 1);
    let vaults = SqlxVaultRepository::new(pool);
    assert_eq!(vaults.find(user).await.unwrap().unwrap().epoch, 1);
    assert!(vaults.retired_after(user, 0).await.unwrap().is_empty());
}
