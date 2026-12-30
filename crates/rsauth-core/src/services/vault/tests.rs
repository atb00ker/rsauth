use crate::services::shared::content_needs_key;
use crate::testing::SERVER;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};

use super::*;
use crate::config::AuthConfig;
use crate::entities::{AcceptedWays, OwnSlotInput, PublicKeyInput};
use crate::services::fixture::Harness;
use crate::testing::{FakeTokens, Fakes};
use crate::values::VaultScheme;
use crate::values::base64::encode;
use crate::values::{GroupId, RpId, Salt, Wrap};

const PASSPHRASE_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000001";
const RECOVERY_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000002";
const KEY_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000003";
const PASSWORD_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000004";
const SERVER_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000005";

struct Setup {
    harness: Harness,
    vault: Arc<VaultService>,
    caller: Principal,
}

async fn setup() -> Setup {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER)).await;
    let vault = harness.auth.vault().clone();
    let caller = harness.root().await;
    Setup {
        harness,
        vault,
        caller,
    }
}

fn wrap(byte: u8) -> String {
    format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48]))
}

/// An old key wrapped under the new one, as `Keys::rotate` makes it.
fn wrapped(byte: u8) -> String {
    encode(&[byte; 73])
}

/// [`new_vault`] under another key.
fn fresh_vault(byte: u8) -> NewVault {
    let mut vault = new_vault();
    vault.kid = kid(byte);
    vault.verifier = verifier(byte);
    vault.sharing = sharing(0, byte);
    vault
}

/// The sharing key after `revision`, sealed under the key `byte`. The key pair is the same for
/// every data key.
fn sharing(revision: i64, byte: u8) -> SharingInput {
    SharingInput::new(
        revision,
        proof(byte),
        kid(byte),
        PublicKeyInput {
            scheme: crate::entities::SHARING_SCHEME.into(),
            encryption: encode(&[1; 1216]),
            signing: encode(&[1; 32]),
            vouch: None,
        },
        encode(&[byte; 73]),
        encode(&[byte; 80]),
    )
}

/// [`sharing`] with another key pair.
fn new_sharing(revision: i64, byte: u8) -> SharingInput {
    let mut input = sharing(revision, byte);
    input.public_key.encryption = encode(&[byte; 1216]);
    input.public_key.signing = encode(&[byte; 32]);
    input
}

fn seal(byte: u8) -> String {
    encode(&[byte; 32])
}

fn kid(byte: u8) -> String {
    encode(&[byte; 16])
}

fn proof(byte: u8) -> String {
    encode(&[byte; 32])
}

/// The verifier of [`proof`]`(byte)` under the fake digest.
fn verifier(byte: u8) -> String {
    encode(&Fakes::new().tokens.sha256(&[byte; 32]))
}

fn passphrase(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "passphrase", "rsauth/v1", "Passphrase", wrap(byte)).kdf(KdfInput::new(
        "argon2id",
        65536,
        10,
        1,
        encode(&[byte; 16]),
    ))
}

fn recovery(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "recovery_key", "rsauth/v1", "Recovery key", wrap(byte))
}

fn security_key(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "security_key", "rsauth/v1", "Blue key", wrap(byte))
        .security_key(encode(&[byte; 32]), encode(&[byte; 64]))
        .rp_id("example.com")
}

fn password(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "password", "rsauth/v1", "Password", wrap(byte))
        .password(encode(&[byte; 32]))
}

fn slot_id(index: usize) -> String {
    format!("0195a2b4-7c1d-7e3f-8a9b-{index:012x}")
}

fn new_vault() -> NewVault {
    NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![recovery(RECOVERY_SLOT, 2), passphrase(PASSPHRASE_SLOT, 1)],
        sharing(0, 1),
    )
}

async fn created() -> Setup {
    let setup = setup().await;
    setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect("created");
    setup
}

/// From the key `from` at `epoch` to the key `to`, for a vault whose sharing key is at revision 1.
fn rotation(epoch: i64, from: u8, to: u8) -> Rotation {
    let mut next = fresh_vault(to);
    next.sharing = sharing(1, to);
    Rotation::new(epoch, proof(from), next, seal(7), wrapped(7), Vec::new())
}

fn field(error: &AuthError) -> &str {
    match error {
        AuthError::Validation { field, .. } => field,
        other => panic!("expected a validation error, got {other:?}"),
    }
}

#[tokio::test]
async fn creates_a_vault_at_epoch_one() {
    let setup = setup().await;
    assert_eq!(
        setup
            .vault
            .status(setup.caller.user_id)
            .await
            .expect("read"),
        None
    );
    let vault = setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect("created");
    assert_eq!(vault.epoch, 1);
    assert_eq!(vault.kid.as_str(), kid(1));
    let ids: Vec<_> = vault.slots.iter().map(|slot| slot.id.to_string()).collect();
    assert_eq!(ids, [PASSPHRASE_SLOT, RECOVERY_SLOT], "sorted by id");
    let stored = setup.vault.get(&setup.caller).await.expect("stored");
    assert_eq!(stored, vault);
    let status = setup
        .vault
        .status(setup.caller.user_id)
        .await
        .expect("read")
        .expect("on");
    assert_eq!(status, VaultStatus::new(vault.kid, 1));
}

/// The first vault comes without a question, so an old session is enough. After starting over, and
/// for starting over itself, only a new sign-in is.
#[tokio::test]
async fn only_the_first_vault_works_without_a_recent_sign_in() {
    let mut setup = setup().await;
    let clock = setup.harness.fakes.clock.clone();
    clock.advance(SignedDuration::from_mins(11));
    let first = setup.vault.create(&setup.caller, new_vault()).await;
    first.expect("no recent sign-in needed");
    let error = setup.vault.start_over(&setup.caller, &kid(1)).await;
    assert!(matches!(error, Err(AuthError::ReauthRequired)));
    setup.caller.signed_in_at = Some(clock.now());
    let over = setup.vault.start_over(&setup.caller, &kid(1)).await;
    over.expect("a new sign-in");
    clock.advance(SignedDuration::from_mins(11));
    let second = fresh_vault(2).epoch(2);
    let error = setup.vault.create(&setup.caller, second).await;
    assert!(matches!(error, Err(AuthError::ReauthRequired)));
}

#[tokio::test]
async fn a_second_vault_is_refused() {
    let setup = created().await;
    let error = setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect_err("exists");
    assert!(matches!(error, AuthError::VaultExists));
}

#[tokio::test]
async fn pending_accounts_are_refused() {
    let setup = setup().await;
    let pending = setup.caller.clone().pending(true);
    let error = setup
        .vault
        .create(&pending, new_vault())
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending));
    let error = setup.vault.get(&pending).await.expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending));
}

#[tokio::test]
async fn reading_a_missing_vault_fails() {
    let setup = setup().await;
    let error = setup.vault.get(&setup.caller).await.expect_err("missing");
    assert!(matches!(error, AuthError::VaultMissing));
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::VaultMissing));
}

#[tokio::test]
async fn slot_sets_are_checked_on_create() {
    let setup = setup().await;
    let cases: Vec<(Vec<SlotInput>, &str)> = vec![
        (vec![], "slots"),
        (
            vec![passphrase(PASSPHRASE_SLOT, 1), passphrase(RECOVERY_SLOT, 2)],
            "slots",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1), recovery(RECOVERY_SLOT, 2)],
            "slots",
        ),
        (
            vec![security_key(KEY_SLOT, 1), security_key(RECOVERY_SLOT, 1)],
            "slots",
        ),
        (
            (0..11)
                .map(|index| recovery(&slot_id(index + 1), 1))
                .collect(),
            "slots",
        ),
        (
            vec![SlotInput::new(
                PASSPHRASE_SLOT,
                "passphrase",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].kdf",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1).kdf(KdfInput::new(
                "argon2id",
                65536,
                10,
                1,
                encode(&[1; 16]),
            ))],
            "slots[0].kdf",
        ),
        (
            vec![SlotInput::new(
                KEY_SLOT,
                "security_key",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].prfSalt",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1).security_key(encode(&[1; 32]), encode(&[1; 8]))],
            "slots[0].prfSalt",
        ),
        (
            vec![passphrase(PASSPHRASE_SLOT, 1).kdf(KdfInput::new(
                "argon2id",
                1024,
                10,
                1,
                encode(&[1; 16]),
            ))],
            "slots[0].kdf.m",
        ),
        (
            vec![passphrase(PASSPHRASE_SLOT, 1).kdf(KdfInput::new(
                "argon2id",
                47103,
                1,
                1,
                encode(&[1; 16]),
            ))],
            "slots[0].kdf.t",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1).rp_id("example.com")],
            "slots[0].rpId",
        ),
        (
            vec![
                SlotInput::new(KEY_SLOT, "security_key", "rsauth/v1", "Key", wrap(1))
                    .security_key(encode(&[1; 32]), encode(&[1; 64])),
            ],
            "slots[0].rpId",
        ),
        (
            vec![security_key(KEY_SLOT, 1).rp_id("https://example.com")],
            "slots[0].rpId",
        ),
        (
            vec![security_key(KEY_SLOT, 1).rp_id("Example.com")],
            "slots[0].rpId",
        ),
        (
            vec![SlotInput::new(
                RECOVERY_SLOT,
                "prf",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].kind",
        ),
        (
            vec![SlotInput::new(
                "not-a-uuid",
                "recovery_key",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].id",
        ),
        (
            vec![SlotInput::new(
                RECOVERY_SLOT,
                "recovery_key",
                "my-app/keyring/v1",
                "",
                wrap(1),
            )],
            "slots[0].scheme",
        ),
        (
            vec![SlotInput::new(
                RECOVERY_SLOT,
                "recovery_key",
                "rsauth/v1",
                "",
                "x.y",
            )],
            "slots[0].wrap",
        ),
    ];
    for (slots, expected) in cases {
        let input = NewVault::new(
            "rsauth/v1",
            kid(1),
            verifier(1),
            seal(1),
            slots,
            sharing(0, 1),
        );
        let error = setup
            .vault
            .create(&setup.caller, input)
            .await
            .expect_err(expected);
        assert_eq!(field(&error), expected);
    }
    let error = setup
        .vault
        .create(
            &setup.caller,
            NewVault::new(
                "rsauth/v1",
                "short",
                verifier(1),
                seal(1),
                vec![recovery(RECOVERY_SLOT, 1)],
                sharing(0, 1),
            ),
        )
        .await
        .expect_err("kid");
    assert_eq!(field(&error), "kid");
    assert_eq!(
        setup
            .vault
            .status(setup.caller.user_id)
            .await
            .expect("read"),
        None
    );
}

/// A security key slot keeps the relying party id it was sent with, and one without it is
/// refused.
#[tokio::test]
async fn security_key_slots_store_their_relying_party() {
    let setup = setup().await;
    let other = "0195a2b4-7c1d-7e3f-8a9b-000000000004";
    let input = NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![
            security_key(KEY_SLOT, 1).rp_id("vault.example.com"),
            security_key(other, 2).rp_id("example.org"),
        ],
        sharing(0, 1),
    );
    let vault = setup
        .vault
        .create(&setup.caller, input)
        .await
        .expect("created");
    let stored = setup.vault.get(&setup.caller).await.expect("stored");
    assert_eq!(stored, vault);
    let rp_ids: Vec<_> = stored
        .slots
        .iter()
        .map(|slot| slot.rp_id.as_ref().map(RpId::as_str))
        .collect();
    assert_eq!(rp_ids, [Some("vault.example.com"), Some("example.org")]);
    let fresh = self::setup().await;
    let error = fresh
        .vault
        .create(
            &fresh.caller,
            NewVault::new(
                "rsauth/v1",
                kid(1),
                verifier(1),
                seal(1),
                vec![
                    SlotInput::new(other, "security_key", "rsauth/v1", "Key", wrap(2))
                        .security_key(encode(&[2; 32]), encode(&[2; 64])),
                ],
                sharing(0, 1),
            ),
        )
        .await
        .expect_err("no relying party");
    assert_eq!(field(&error), "slots[0].rpId");
}

#[tokio::test]
async fn new_passphrase_slots_meet_the_argon2_floor() {
    let weak = |m: u32, t: u32| {
        SlotInput::new(
            PASSPHRASE_SLOT,
            "passphrase",
            "rsauth/v1",
            "Passphrase",
            wrap(1),
        )
        .kdf(KdfInput::new("argon2id", m, t, 1, encode(&[1; 16])))
    };
    // OWASP's weakest settings and stronger pass.
    for (slot, accepted) in [
        (weak(19 * 1024, 2), true),
        (weak(46 * 1024, 1), true),
        (weak(46 * 1024 - 1, 1), false),
        (weak(19 * 1024, 1), false),
    ] {
        let setup = setup().await;
        let result = setup
            .vault
            .create(
                &setup.caller,
                NewVault::new(
                    "rsauth/v1",
                    kid(1),
                    verifier(1),
                    seal(1),
                    vec![slot],
                    sharing(0, 1),
                ),
            )
            .await;
        match result {
            Ok(_) => assert!(accepted),
            Err(error) => {
                assert!(!accepted);
                assert_eq!(field(&error), "slots[0].kdf.t");
            }
        }
    }
    // A change that adds or replaces a passphrase slot is held to the same floor.
    let setup = created().await;
    let change = VaultChange::new(1, proof(1), seal(2)).replace(weak(19 * 1024, 1));
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("weak");
    assert_eq!(field(&error), "replace[0].kdf.t");
}

#[tokio::test]
async fn a_full_vault_is_accepted() {
    let setup = setup().await;
    let mut slots = vec![passphrase(PASSPHRASE_SLOT, 1)];
    slots.extend((0..10).map(|index| recovery(&slot_id(100 + index), 2)));
    slots.extend((0..10).map(|index| security_key(&slot_id(200 + index), index as u8 + 10)));
    let vault = setup
        .vault
        .create(
            &setup.caller,
            NewVault::new(
                "rsauth/v1",
                kid(1),
                verifier(1),
                seal(1),
                slots,
                sharing(0, 1),
            ),
        )
        .await
        .expect("21 slots");
    assert_eq!(vault.slots.len(), 21);
}

#[tokio::test]
async fn changes_need_the_proof() {
    let setup = created().await;
    let change = VaultChange::new(1, proof(9), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("wrong proof");
    assert!(matches!(error, AuthError::ProofInvalid));
    let change = VaultChange::new(1, "short", seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("bad proof");
    assert_eq!(field(&error), "proof");
    assert_eq!(setup.vault.get(&setup.caller).await.expect("kept").epoch, 1);
}

#[tokio::test]
async fn stale_epochs_conflict() {
    let setup = created().await;
    let first = VaultChange::new(1, proof(1), seal(2)).insert(security_key(KEY_SLOT, 3));
    setup
        .vault
        .change(&setup.caller, first)
        .await
        .expect("first device");
    let second = VaultChange::new(1, proof(1), seal(3)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, second)
        .await
        .expect_err("stale");
    assert!(matches!(error, AuthError::VaultConflict));
    let error = setup
        .vault
        .rotate(&setup.caller, rotation(1, 1, 2))
        .await
        .expect_err("stale");
    assert!(matches!(error, AuthError::VaultConflict));
    let vault = setup.vault.get(&setup.caller).await.expect("kept");
    assert_eq!(vault.epoch, 2);
    assert_eq!(vault.slots.len(), 3);
}

#[tokio::test]
async fn changes_add_replace_and_remove_at_once() {
    let setup = created().await;
    setup
        .vault
        .used(&setup.caller, PASSPHRASE_SLOT)
        .await
        .expect("used");
    let before = setup.vault.get(&setup.caller).await.expect("stored");
    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_mins(30));
    let change = VaultChange::new(1, proof(1), seal(5))
        .remove(RECOVERY_SLOT)
        .replace(passphrase(PASSPHRASE_SLOT, 7))
        .insert(security_key(KEY_SLOT, 3));
    let vault = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("changed");
    assert_eq!(vault.epoch, 2);
    assert_eq!(vault.seal.as_str(), seal(5));
    assert_eq!(vault.kid, before.kid, "the key stays");
    let ids: Vec<_> = vault.slots.iter().map(|slot| slot.id.to_string()).collect();
    assert_eq!(ids, [PASSPHRASE_SLOT, KEY_SLOT]);
    let rewrapped = &vault.slots[0];
    assert_eq!(rewrapped.wrap.as_ref().map(Wrap::as_str), Some(&*wrap(7)));
    assert_eq!(rewrapped.last_used_at, before.slots[0].last_used_at);
    assert_eq!(rewrapped.created_at, before.slots[0].created_at);
    assert!(rewrapped.updated_at > before.slots[0].updated_at);
    assert_eq!(setup.vault.get(&setup.caller).await.expect("stored"), vault);
}

#[tokio::test]
async fn changes_keep_the_rules() {
    let setup = created().await;
    let cases: Vec<(VaultChange, &str)> = vec![
        (VaultChange::new(1, proof(1), seal(2)), "change"),
        (
            VaultChange::new(1, proof(1), seal(2)).insert(passphrase(KEY_SLOT, 3)),
            "slots",
        ),
        (
            VaultChange::new(1, proof(1), seal(2)).insert(recovery(RECOVERY_SLOT, 3)),
            "add[0].id",
        ),
        (
            VaultChange::new(1, proof(1), seal(2)).replace(recovery(PASSPHRASE_SLOT, 3)),
            "replace[0].kind",
        ),
        (
            VaultChange::new(1, proof(1), seal(2))
                .remove(RECOVERY_SLOT)
                .insert(recovery(RECOVERY_SLOT, 3)),
            "add[0].id",
        ),
        (
            VaultChange::new(1, proof(1), seal(2)).remove("bad"),
            "remove[0]",
        ),
        (
            VaultChange::new(1, proof(1), "bad").remove(RECOVERY_SLOT),
            "seal",
        ),
    ];
    for (change, expected) in cases {
        let error = setup
            .vault
            .change(&setup.caller, change)
            .await
            .expect_err(expected);
        assert_eq!(field(&error), expected);
    }
    let missing = VaultChange::new(1, proof(1), seal(2)).remove(KEY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, missing)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::NotFound { entity: "Slot" }));
    let missing = VaultChange::new(1, proof(1), seal(2)).replace(security_key(KEY_SLOT, 1));
    let error = setup
        .vault
        .change(&setup.caller, missing)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::NotFound { entity: "Slot" }));
    assert_eq!(setup.vault.get(&setup.caller).await.expect("kept").epoch, 1);
}

#[tokio::test]
async fn the_last_slot_stays() {
    let setup = created().await;
    let change = VaultChange::new(1, proof(1), seal(2))
        .remove(RECOVERY_SLOT)
        .remove(PASSPHRASE_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("last");
    assert!(matches!(error, AuthError::LastSlot));
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let vault = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("one left");
    assert_eq!(vault.slots.len(), 1);
}

/// The header's scheme is checked on creation and rotation (ADR-018): only `rsauth/v1`.
#[tokio::test]
async fn unknown_vault_schemes_are_refused() {
    let setup = setup().await;
    let mut input = new_vault();
    input.scheme = "rsauth/v2".to_owned();
    let error = setup
        .vault
        .create(&setup.caller, input)
        .await
        .expect_err("unknown scheme");
    assert_eq!(field(&error), "scheme");
    let setup = created().await;
    assert_eq!(
        setup.vault.get(&setup.caller).await.expect("read").scheme,
        VaultScheme::RsAuthV1
    );
    let rotation = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "",
            kid(2),
            verifier(2),
            seal(2),
            vec![recovery(KEY_SLOT, 4)],
            sharing(1, 2),
        ),
        seal(7),
        wrapped(7),
        Vec::new(),
    );
    let error = setup
        .vault
        .rotate(&setup.caller, rotation)
        .await
        .expect_err("no scheme");
    assert_eq!(field(&error), "vault.scheme");
}

#[tokio::test]
async fn rotation_replaces_the_key() {
    let setup = created().await;
    let same = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "rsauth/v1",
            kid(1),
            verifier(2),
            seal(2),
            vec![recovery(KEY_SLOT, 4)],
            sharing(0, 1),
        ),
        seal(7),
        wrapped(7),
        Vec::new(),
    );
    let error = setup
        .vault
        .rotate(&setup.caller, same)
        .await
        .expect_err("same kid");
    assert_eq!(field(&error), "vault.kid");
    let rotation = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "rsauth/v1",
            kid(2),
            verifier(2),
            seal(2),
            vec![recovery(KEY_SLOT, 4)],
            sharing(1, 2),
        ),
        seal(7),
        wrapped(7),
        Vec::new(),
    );
    let vault = setup
        .vault
        .rotate(&setup.caller, rotation)
        .await
        .expect("rotated");
    assert_eq!(vault.epoch, 2);
    assert_eq!(vault.kid.as_str(), kid(2));
    assert_eq!(vault.slots.len(), 1);
    // The old key's proof no longer works; the new one does.
    let change =
        |by| VaultChange::new(2, proof(by), seal(9)).insert(passphrase(PASSPHRASE_SLOT, 1));
    let error = setup
        .vault
        .change(&setup.caller, change(1))
        .await
        .expect_err("old proof");
    assert!(matches!(error, AuthError::ProofInvalid));
    setup
        .vault
        .change(&setup.caller, change(2))
        .await
        .expect("new proof");
}

#[tokio::test]
async fn starting_over_deletes_the_vault() {
    let setup = created().await;
    setup
        .vault
        .start_over(&setup.caller, &kid(1))
        .await
        .expect("started over");
    assert_eq!(
        setup
            .vault
            .status(setup.caller.user_id)
            .await
            .expect("read"),
        None
    );
    // A new vault can follow, with a new key, above the deleted vault's epoch.
    setup
        .vault
        .create(&setup.caller, fresh_vault(2).epoch(2))
        .await
        .expect("created again");
}

#[tokio::test]
async fn epochs_keep_rising_after_starting_over() {
    let setup = created().await;
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 2);
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("changed");
    setup
        .vault
        .start_over(&setup.caller, &kid(1))
        .await
        .expect("started over");
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 3);
    // A start epoch at or below the deleted vault's is a conflict: read `next` again.
    for epoch in [1, 2] {
        let error = setup
            .vault
            .create(&setup.caller, fresh_vault(3).epoch(epoch))
            .await
            .expect_err("not above the retired epoch");
        assert!(matches!(error, AuthError::VaultConflict), "{error:?}");
    }
    let error = setup
        .vault
        .create(&setup.caller, fresh_vault(3).epoch(0))
        .await
        .expect_err("zero");
    assert_eq!(field(&error), "epoch");
    let vault = setup
        .vault
        .create(&setup.caller, fresh_vault(3).epoch(3))
        .await
        .expect("created again");
    assert_eq!(vault.epoch, 3);
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 4);
    // Starting over again keeps the higher epoch.
    setup
        .vault
        .start_over(&setup.caller, &kid(3))
        .await
        .expect("started over");
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 4);
}

#[tokio::test]
async fn retired_keys_keep_their_proof() {
    let setup = created().await;
    setup
        .vault
        .rotate(&setup.caller, rotation(1, 1, 2))
        .await
        .expect("rotated");
    setup
        .vault
        .start_over(&setup.caller, &kid(2))
        .await
        .expect("started over");
    let retired = setup
        .vault
        .retired(&setup.caller, None)
        .await
        .expect("read");
    let [first, second] = retired.as_slice() else {
        panic!("two keys, got {retired:?}");
    };
    assert_eq!((first.kid.as_str(), first.epoch), (kid(1).as_str(), 1));
    let next = first.next.as_ref().expect("replaced");
    assert_eq!(
        (next.kid.as_str(), next.seal.as_str(), next.wrap.as_str()),
        (&*kid(2), &*seal(7), &*wrapped(7))
    );
    assert_eq!((second.kid.as_str(), second.epoch), (kid(2).as_str(), 2));
    assert_eq!(second.next, None);
    // A used key id would let its retired entry speak for the new key.
    let error = setup
        .vault
        .create(&setup.caller, new_vault().epoch(3))
        .await
        .expect_err("used kid");
    assert_eq!(field(&error), "kid");
    setup
        .vault
        .create(&setup.caller, fresh_vault(3).epoch(3))
        .await
        .expect("created again");
    let error = setup
        .vault
        .rotate(&setup.caller, rotation(3, 3, 2))
        .await
        .expect_err("used kid");
    assert_eq!(field(&error), "vault.kid");
}

#[tokio::test]
async fn retirement_values_are_checked() {
    let setup = created().await;
    for (sealed, wrap, name) in [
        ("short".to_owned(), wrapped(7), "retiredSeal"),
        (seal(7), "short".to_owned(), "retiredWrap"),
    ] {
        let rotation = Rotation::new(1, proof(1), fresh_vault(2), sealed, wrap, Vec::new());
        let error = setup
            .vault
            .rotate(&setup.caller, rotation)
            .await
            .expect_err("bad value");
        assert_eq!(field(&error), name);
    }
    let retired = setup
        .vault
        .retired(&setup.caller, None)
        .await
        .expect("read");
    assert_eq!(retired, Vec::new());
}

#[tokio::test]
async fn records_must_match_the_vault() {
    use crate::entities::{Refusal, admit};
    let setup = setup().await;
    let (current, other) = (kid(1), kid(2));
    let user = setup.caller.user_id;
    let none = setup.vault.status(user).await.expect("read");
    assert_eq!(admit(none.as_ref(), None), Err(Refusal::Plaintext));
    assert_eq!(admit(none.as_ref(), Some(&current)), Err(Refusal::NoVault));
    setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect("created");
    let on = setup.vault.status(user).await.expect("read");
    assert_eq!(admit(on.as_ref(), Some(&current)), Ok(()));
    assert_eq!(admit(on.as_ref(), None), Err(Refusal::Plaintext));
    assert_eq!(admit(on.as_ref(), Some(&other)), Err(Refusal::OtherKey));
}

#[tokio::test]
async fn used_slots_record_the_time() {
    let setup = created().await;
    let now: Timestamp = setup.harness.fakes.clock.now();
    setup
        .vault
        .used(&setup.caller, RECOVERY_SLOT)
        .await
        .expect("used");
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    let slot = vault
        .slots
        .iter()
        .find(|slot| slot.id.to_string() == RECOVERY_SLOT)
        .expect("slot");
    assert_eq!(slot.last_used_at, Some(now));
    assert_eq!(vault.epoch, 1, "metadata only");
    let error = setup
        .vault
        .used(&setup.caller, KEY_SLOT)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::NotFound { entity: "Slot" }));
}

#[tokio::test]
async fn vaults_are_per_account() {
    let setup = created().await;
    let other = setup
        .harness
        .create(&setup.caller, "bob", crate::values::Role::User)
        .await;
    let signed = setup
        .harness
        .login("bob", crate::services::fixture::PASSWORD)
        .await
        .expect("bob signs in");
    let bob = setup.harness.principal(&signed).await;
    assert_eq!(bob.user_id, other.id);
    let error = setup.vault.get(&bob).await.expect_err("own vault only");
    assert!(matches!(error, AuthError::VaultMissing));
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&bob, change)
        .await
        .expect_err("not bob's");
    assert!(matches!(error, AuthError::VaultMissing));
}

#[test]
fn inputs_hide_the_proof() {
    let change = VaultChange::new(1, "secret-proof-value", seal(1));
    assert!(!format!("{change:?}").contains("secret-proof-value"));
    let rotation = Rotation::new(
        1,
        "secret-proof-value",
        new_vault(),
        seal(7),
        wrapped(7),
        Vec::new(),
    );
    assert!(!format!("{rotation:?}").contains("secret-proof-value"));
}

#[tokio::test]
async fn callers_without_a_known_sign_in_create_only_the_first_vault() {
    let setup = setup().await;
    let external = microsoft(&setup);
    let vault = setup.vault.create(&external, new_vault()).await;
    assert_eq!(vault.expect("created").epoch, 1);
    let error = setup.vault.start_over(&external, &kid(1)).await;
    assert!(matches!(error, Err(AuthError::ReauthRequired)));

    // After a start over by another sign-in, the next vault needs a sign-in time too.
    let recent = external.clone().signed_in(setup.harness.fakes.clock.now());
    let over = setup.vault.start_over(&recent, &kid(1)).await;
    over.expect("a recent sign-in");
    let second = fresh_vault(2).epoch(2);
    let error = setup.vault.create(&external, second).await;
    assert!(matches!(error, Err(AuthError::ReauthRequired)));
}

/// A provider's token (`auth_time`) counts like a session's sign-in: only while it is recent.
#[tokio::test]
async fn a_microsoft_caller_starts_over_only_with_a_recent_sign_in() {
    let setup = setup().await;
    let clock = setup.harness.fakes.clock.clone();
    let signed_in = microsoft(&setup).signed_in(clock.now());
    let first = setup.vault.create(&signed_in, new_vault()).await;
    first.expect("first vault");
    clock.advance(SignedDuration::from_mins(11));
    let error = setup.vault.start_over(&signed_in, &kid(1)).await;
    assert!(matches!(error, Err(AuthError::ReauthRequired)));
    let again = microsoft(&setup).signed_in(clock.now());
    let over = setup.vault.start_over(&again, &kid(1)).await;
    over.expect("a new sign-in");
    let second = setup.vault.create(&again, fresh_vault(2).epoch(2)).await;
    second.expect("the next vault");
}

fn microsoft(setup: &Setup) -> Principal {
    Principal::external(
        setup.caller.user_id,
        setup.caller.username.clone(),
        setup.caller.role,
        AuthMethod::Microsoft,
    )
}

#[tokio::test]
async fn untrimmed_labels_are_refused() {
    let setup = setup().await;
    let slot = SlotInput::new(
        RECOVERY_SLOT,
        "recovery_key",
        "rsauth/v1",
        " Paper ",
        wrap(1),
    );
    let error = setup
        .vault
        .create(
            &setup.caller,
            NewVault::new(
                "rsauth/v1",
                kid(1),
                verifier(1),
                seal(1),
                vec![slot],
                sharing(0, 1),
            ),
        )
        .await
        .expect_err("untrimmed");
    assert_eq!(field(&error), "slots[0].label");
}

/// A vault of the caller with a recovery key slot and a password slot.
async fn with_password() -> Setup {
    let setup = setup().await;
    let input = NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![recovery(RECOVERY_SLOT, 2), password(PASSWORD_SLOT, 5)],
        sharing(0, 1),
    );
    setup
        .vault
        .create(&setup.caller, input)
        .await
        .expect("created");
    setup
}

fn password_slot(vault: &Vault) -> &KeySlot {
    vault
        .slots
        .iter()
        .find(|slot| slot.kind == SlotKind::Password)
        .expect("a password slot")
}

#[tokio::test]
async fn password_slots_are_bound_to_the_current_password() {
    let setup = with_password().await;
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    let slot = password_slot(&vault);
    assert!(!slot.stale);
    assert_eq!(slot.salt.as_ref().map(Salt::bytes), Some(vec![5; 32]));
    let identifier = setup
        .harness
        .fakes
        .store
        .identifier(
            setup.caller.user_id,
            setup.harness.opaque.suite(),
            &[setup.harness.opaque.server_key().to_owned()],
        )
        .await
        .expect("read")
        .expect("a record");
    let digest = setup.harness.fakes.tokens.sha256(&identifier).to_vec();
    assert_eq!(slot.password_record, Some(digest));
    assert!(
        vault
            .slots
            .iter()
            .filter(|slot| slot.kind != SlotKind::Password)
            .all(|slot| !slot.stale && slot.password_record.is_none() && slot.salt.is_none())
    );
}

#[tokio::test]
async fn a_password_change_makes_the_slot_stale_until_it_is_rewrapped() {
    let setup = with_password().await;
    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_mins(1));
    crate::services::fixture::change(
        &setup.harness.opaque,
        &setup.caller,
        crate::services::fixture::PASSWORD,
        "a brand new password",
        &crate::services::fixture::client(),
    )
    .await
    .expect("changed");
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    assert!(
        password_slot(&vault).stale,
        "wrapped against the old password"
    );

    // A relabel keeps the old wrap, so the slot stays stale.
    let relabel = VaultChange::new(1, proof(1), seal(2)).replace(
        SlotInput::new(PASSWORD_SLOT, "password", "rsauth/v1", "Sign-in", wrap(5))
            .password(encode(&[5; 32])),
    );
    let vault = setup
        .vault
        .change(&setup.caller, relabel)
        .await
        .expect("relabeled");
    assert!(password_slot(&vault).stale, "the same wrap");
    assert_eq!(password_slot(&vault).label.as_str(), "Sign-in");

    // The client rewraps under the new export key: bound to the new password.
    let rewrap = VaultChange::new(2, proof(1), seal(3)).replace(password(PASSWORD_SLOT, 6));
    let vault = setup
        .vault
        .change(&setup.caller, rewrap)
        .await
        .expect("rewrapped");
    assert!(!password_slot(&vault).stale);
    let stored = setup.vault.get(&setup.caller).await.expect("stored");
    assert!(!password_slot(&stored).stale);
}

/// A record of another `AUTH_OPAQUE_KEY` (or suite) is one no sign-in accepts: the slot reads
/// stale and no new password slot binds to it.
#[tokio::test]
async fn a_record_of_another_setup_counts_as_missing() {
    let setup = with_password().await;
    let store = setup.harness.fakes.store.clone();
    let (_, record) = OpaqueRepository::find(store.as_ref(), &setup.caller.username)
        .await
        .expect("read")
        .expect("an account");
    let record = record.expect("a record");
    let moved = crate::entities::NewRecord {
        suite: record.suite.clone(),
        server_key: "another setup".to_owned(),
        identifier: record.identifier.clone(),
        record: record.record.clone(),
        at: record.changed_at,
    };
    let caller = crate::entities::Caller {
        user_id: setup.caller.user_id,
        session_id: setup.caller.session_id,
        role: crate::values::Role::User,
    };
    OpaqueRepository::save(store.as_ref(), &caller, &record.identifier, moved, None)
        .await
        .expect("saved");
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    assert!(
        password_slot(&vault).stale,
        "the same identifier, another setup"
    );
    let replace = VaultChange::new(1, proof(1), seal(2)).replace(password(PASSWORD_SLOT, 6));
    let error = setup
        .vault
        .change(&setup.caller, replace)
        .await
        .expect_err("no usable record");
    assert_eq!(field(&error), "replace[0].kind");
}

/// During a rotation of the OPAQUE setup (ADR-017), a record under the previous setup still
/// signs in with the same export key, so its slot stays fresh; the rekey after that sign-in
/// makes a new record (a new export key), and the slot reads stale until the client rewraps it.
#[tokio::test]
async fn a_rekey_makes_the_slot_stale_until_it_is_rewrapped() {
    use crate::ports::OpaqueRepository;
    use crate::services::fixture::{PASSWORD, client};
    use crate::testing::FakeOpaque;

    let setup = with_password().await;
    // The record was made under a setup that is now the previous one.
    let previous = Fakes::setup(6);
    let store = setup.harness.fakes.store.clone();
    let (_, record) = OpaqueRepository::find(store.as_ref(), &setup.caller.username)
        .await
        .expect("read")
        .expect("an account");
    let record = record.expect("a record");
    let moved = crate::entities::NewRecord {
        suite: record.suite.clone(),
        server_key: encode(&[6; 32]),
        identifier: record.identifier.clone(),
        record: record.record.clone(),
        at: record.changed_at,
    };
    let caller = crate::entities::Caller {
        user_id: setup.caller.user_id,
        session_id: setup.caller.session_id,
        role: crate::values::Role::User,
    };
    OpaqueRepository::save(store.as_ref(), &caller, &record.identifier, moved, None)
        .await
        .expect("saved");
    let harness = Harness::on(
        setup.harness.fakes.clone(),
        AuthConfig::builder()
            .public_url(SERVER)
            .opaque_previous(previous),
    )
    .await;
    let vault = harness.auth.vault().clone();
    let stored = vault.get(&setup.caller).await.expect("stored");
    assert!(
        !password_slot(&stored).stale,
        "the previous setup still opens it"
    );

    let step = harness
        .opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let proven = harness
        .opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::proof(SERVER, PASSWORD),
            &client(),
        )
        .await
        .expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let caller = harness.principal(&signed).await;
    let start = harness
        .opaque
        .rekey_start(&caller, token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    harness
        .opaque
        .rekey_finish(&caller, start.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect("moved");
    let stored = vault.get(&caller).await.expect("stored");
    assert!(password_slot(&stored).stale, "a new export key");

    // A session from before the rekey only has the old export key: it makes no wrap.
    let late = VaultChange::new(1, proof(1), seal(2)).replace(password(PASSWORD_SLOT, 7));
    let error = vault.change(&setup.caller, late).await.expect_err("old");
    assert_eq!(field(&error), "slots");
    let mut turned = rotation(1, 1, 2);
    turned.vault.slots.push(password(PASSWORD_SLOT, 7));
    let error = vault.rotate(&setup.caller, turned).await.expect_err("old");
    assert_eq!(field(&error), "slots");
    // It still relabels the slot and changes the others.
    let relabel = VaultChange::new(1, proof(1), seal(2))
        .replace(
            SlotInput::new(PASSWORD_SLOT, "password", "rsauth/v1", "Sign-in", wrap(5))
                .password(encode(&[5; 32])),
        )
        .replace(recovery(RECOVERY_SLOT, 3));
    let changed = vault
        .change(&setup.caller, relabel)
        .await
        .expect("relabeled");
    assert!(password_slot(&changed).stale, "the same wrap");

    let rewrap = VaultChange::new(2, proof(1), seal(3)).replace(password(PASSWORD_SLOT, 6));
    let changed = vault.change(&caller, rewrap).await.expect("rewrapped");
    assert!(!password_slot(&changed).stale);

    // A password change gives the older session the new export key.
    crate::services::fixture::change(
        &harness.opaque,
        &setup.caller,
        PASSWORD,
        "a brand new password",
        &client(),
    )
    .await
    .expect("changed");
    let rewrap = VaultChange::new(3, proof(1), seal(4)).replace(password(PASSWORD_SLOT, 8));
    let changed = vault
        .change(&setup.caller, rewrap)
        .await
        .expect("rewrapped");
    assert!(!password_slot(&changed).stale);
}

#[tokio::test]
async fn a_password_reset_makes_the_slot_stale() {
    let setup = setup().await;
    let member = setup
        .harness
        .create(&setup.caller, "member", crate::values::Role::User)
        .await;
    let signed = setup
        .harness
        .login("member", crate::services::fixture::PASSWORD)
        .await
        .expect("signed in");
    let principal = setup.harness.principal(&signed).await;
    let input = NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![recovery(RECOVERY_SLOT, 2), password(PASSWORD_SLOT, 5)],
        sharing(0, 1),
    );
    setup
        .vault
        .create(&principal, input)
        .await
        .expect("created");

    // An administrator's reset deletes the record: the slot is stale, and no new password
    // slot can be made until the person enrolls again.
    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_mins(1));
    let enrollment = setup
        .harness
        .admin
        .enroll(&setup.caller, member.id)
        .await
        .expect("reset");
    let reader = Principal {
        user_id: member.id,
        ..setup.caller.clone()
    };
    let vault = setup.vault.get(&reader).await.expect("kept");
    assert!(password_slot(&vault).stale, "no record");
    let replace = VaultChange::new(1, proof(1), seal(2)).replace(password(PASSWORD_SLOT, 6));
    let error = setup
        .vault
        .change(&reader, replace)
        .await
        .expect_err("no password");
    assert_eq!(field(&error), "replace[0].kind");

    // The new password does not bring the old slot back: its export key differs.
    crate::services::fixture::enroll(
        &setup.harness.opaque,
        enrollment.token.expose(),
        "the password after a reset",
    )
    .await
    .expect("enrolled");
    let vault = setup.vault.get(&reader).await.expect("kept");
    assert!(password_slot(&vault).stale, "another record");
}

#[tokio::test]
async fn password_slots_keep_their_rules() {
    let setup = setup().await;
    let cases = [
        (
            vec![password(PASSWORD_SLOT, 5)],
            "slots",
            "a password slot alone",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                password(PASSWORD_SLOT, 5),
                password(&slot_id(9), 6),
            ],
            "slots",
            "two password slots",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                SlotInput::new(PASSWORD_SLOT, "password", "rsauth/v1", "", wrap(5)),
            ],
            "slots[1].salt",
            "no salt",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                SlotInput::new(PASSWORD_SLOT, "password", "rsauth/v1", "", wrap(5))
                    .password(encode(&[5; 8])),
            ],
            "slots[1].salt",
            "a short salt",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 2).password(encode(&[5; 32]))],
            "slots[0].salt",
            "a salt on another kind",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                password(PASSWORD_SLOT, 5).kdf(KdfInput::new(
                    "argon2id",
                    65536,
                    10,
                    1,
                    encode(&[1; 16]),
                )),
            ],
            "slots[1].kdf",
            "KDF parameters on a password slot",
        ),
    ];
    for (slots, name, case) in cases {
        let error = setup
            .vault
            .create(
                &setup.caller,
                NewVault::new(
                    "rsauth/v1",
                    kid(1),
                    verifier(1),
                    seal(1),
                    slots,
                    sharing(0, 1),
                ),
            )
            .await
            .expect_err(case);
        assert_eq!(field(&error), name, "{case}");
    }

    // The last slot beside a password slot stays.
    let setup = with_password().await;
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("password alone");
    assert_eq!(field(&error), "slots");
    let change = VaultChange::new(1, proof(1), seal(2))
        .remove(RECOVERY_SLOT)
        .insert(passphrase(PASSPHRASE_SLOT, 1));
    setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("another slot replaces it");
    let change = VaultChange::new(2, proof(1), seal(3)).remove(PASSWORD_SLOT);
    let vault = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("password slots can go");
    assert_eq!(vault.slots.len(), 1);
}

#[tokio::test]
async fn rotation_binds_the_new_password_wrap() {
    let setup = with_password().await;
    setup
        .harness
        .fakes
        .clock
        .advance(SignedDuration::from_mins(1));
    crate::services::fixture::change(
        &setup.harness.opaque,
        &setup.caller,
        crate::services::fixture::PASSWORD,
        "a brand new password",
        &crate::services::fixture::client(),
    )
    .await
    .expect("changed");
    let rotation = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "rsauth/v1",
            kid(2),
            verifier(2),
            seal(2),
            vec![recovery(RECOVERY_SLOT, 3), password(PASSWORD_SLOT, 7)],
            sharing(1, 2),
        ),
        seal(7),
        wrapped(7),
        Vec::new(),
    );
    let vault = setup
        .vault
        .rotate(&setup.caller, rotation)
        .await
        .expect("rotated");
    assert!(!password_slot(&vault).stale);
}

/// The key `byte` as the server holds it.
fn account_key(byte: u8) -> AccountKey {
    AccountKey::new(Kid::parse(&kid(byte), "kid").expect("valid"), [byte; 32])
}

/// The key `byte` as a device of `caller` seals it to the server.
fn sent(setup: &Setup, byte: u8) -> String {
    let user = setup.caller.user_id;
    FakeTokens::seal_key(setup.vault.server_key(), user, &account_key(byte))
}

/// What most accounts are: the server slot is the only one.
fn server_only(setup: &Setup, byte: u8) -> NewVault {
    let mut vault = fresh_vault(byte).server_key(sent(setup, byte));
    vault.slots = vec![SlotInput::server(SERVER_SLOT)];
    vault
}

async fn open_to_server() -> Setup {
    let setup = setup().await;
    let vault = server_only(&setup, 1);
    let created = setup.vault.create(&setup.caller, vault).await;
    assert!(created.expect("created").server_can_open());
    setup
}

async fn job(setup: &Setup) -> AuthResult<[u8; 32]> {
    let user = setup.caller.user_id;
    setup
        .vault
        .open_for(user, "a test", |key| async move { Ok(*key.bytes()) })
        .await
}

#[tokio::test]
async fn the_server_opens_an_account_with_its_slot() {
    let setup = open_to_server().await;
    let user = setup.caller.user_id;
    assert!(setup.vault.server_can_open(user).await.expect("read"));
    assert_eq!(job(&setup).await.expect("opened"), [1; 32]);
    let (key, sealed) = setup.vault.open(&setup.caller, "device").await.expect("ok");
    assert_eq!(key.as_str(), kid(1));
    assert_eq!(
        sealed,
        FakeTokens::seal_key("device", user, &account_key(1))
    );
    let error = setup.vault.open(&setup.caller, "").await.expect_err("bad");
    assert_eq!(field(&error), "deviceKey");
    let failed: AuthResult<()> = setup
        .vault
        .open_for(user, "a test", |_| async { Err(AuthError::Unauthorized) })
        .await;
    assert!(matches!(failed, Err(AuthError::Unauthorized)));
}

#[tokio::test]
async fn a_job_opens_only_active_accounts() {
    use crate::ports::UserRepository;

    let setup = open_to_server().await;
    let store = &setup.harness.fakes.store;
    setup
        .harness
        .create(&setup.caller, "second", crate::values::Role::Administrator)
        .await;
    let patch = crate::entities::UserPatch {
        disabled: Some(true),
        ..crate::entities::UserPatch::default()
    };
    let at = setup.harness.fakes.clock.now();
    UserRepository::update(
        store.as_ref(),
        None,
        setup.caller.user_id,
        &patch,
        at,
        &AcceptedWays::default(),
    )
    .await
    .expect("disabled");
    assert!(matches!(job(&setup).await, Err(AuthError::Unauthorized)));
}

#[tokio::test]
async fn without_a_slot_the_server_opens_nothing() {
    let setup = setup().await;
    let user = setup.caller.user_id;
    assert!(matches!(job(&setup).await, Err(AuthError::VaultMissing)));
    let vault = setup.vault.create(&setup.caller, new_vault()).await;
    assert!(!vault.expect("created").server_can_open());
    assert!(!setup.vault.server_can_open(user).await.expect("read"));
    assert!(matches!(job(&setup).await, Err(AuthError::VaultClosed)));
    let error = setup.vault.open(&setup.caller, "device").await;
    assert!(matches!(error, Err(AuthError::VaultClosed)));
    let error = setup
        .vault
        .restore(&setup.caller, &proof(1), &sent(&setup, 1))
        .await;
    assert!(matches!(error, Err(AuthError::VaultClosed)));
}

#[tokio::test]
async fn only_a_full_sign_in_gets_the_key() {
    let setup = open_to_server().await;
    let pending = setup.caller.clone().pending(true);
    let error = setup.vault.open(&pending, "device").await;
    assert!(matches!(error, Err(AuthError::AccountPending)));
    let error = setup.vault.start_over(&pending, &kid(1)).await;
    assert!(matches!(error, Err(AuthError::AccountPending)));
    let token = setup.caller.clone().method(AuthMethod::AccessToken);
    let error = setup.vault.open(&token, "device").await;
    assert!(matches!(error, Err(AuthError::Unauthorized)));
}

#[tokio::test]
async fn a_server_slot_comes_with_the_right_key() {
    let setup = setup().await;
    let good = server_only(&setup, 1);
    let mut cases = vec![good.clone(); 5];
    cases[0].server_key = None;
    cases[1].server_key = Some(sent(&setup, 2));
    cases[2].server_key = Some("junk".into());
    cases[3].slots = vec![recovery(RECOVERY_SLOT, 2)];
    let other = UserId::from(uuid::Uuid::from_u128(7));
    let foreign = FakeTokens::seal_key(setup.vault.server_key(), other, &account_key(1));
    cases[4].server_key = Some(foreign);
    for (index, case) in cases.into_iter().enumerate() {
        let error = setup.vault.create(&setup.caller, case).await;
        let error = error.expect_err("refused");
        assert_eq!(field(&error), "serverKey", "case {index}");
    }
    let mut named = good.clone();
    named.slots[0].label = "Server".into();
    let error = setup.vault.create(&setup.caller, named).await;
    assert_eq!(field(&error.expect_err("only an id")), "slots[0].kind");
    let mut twice = good;
    twice.slots.push(SlotInput::server(KEY_SLOT));
    let error = setup.vault.create(&setup.caller, twice).await;
    assert_eq!(field(&error.expect_err("one server")), "slots");
}

/// [`new_sharing`] with a signature of the key before.
fn signed_sharing(revision: i64, byte: u8) -> SharingInput {
    let mut input = new_sharing(revision, byte);
    input.public_key.vouch = Some(encode(&[9; 64]));
    input
}

#[tokio::test]
async fn only_closing_the_account_signs_a_new_key() {
    let setup = created().await;
    let mut replacing = rotation(1, 1, 2);
    replacing.vault.sharing = signed_sharing(1, 2);
    let error = setup.vault.rotate(&setup.caller, replacing).await;
    assert_eq!(field(&error.expect_err("refused")), "publicKey.vouch");

    let setup = open_to_server().await;
    let mut closing = rotation(1, 1, 2);
    closing.vault.sharing = signed_sharing(1, 2);
    closing.vault.sharing.public_key.vouch = Some(encode(&[9; 32]));
    let error = setup.vault.rotate(&setup.caller, closing.clone()).await;
    assert_eq!(field(&error.expect_err("short")), "publicKey.vouch");
    closing.vault.sharing = signed_sharing(1, 2);
    let closed = setup.vault.rotate(&setup.caller, closing).await;
    closed.expect("closed");
    let sharing = setup.harness.auth.sharing();
    let vouch = async || {
        let stored = sharing.get(&setup.caller).await.expect("stored");
        stored.vouch.map(|vouch| vouch.to_string())
    };
    assert_eq!(vouch().await, Some(encode(&[9; 64])));

    // Saving the same key again keeps the signature, another key drops it.
    let same = new_sharing(2, 2);
    sharing.save(&setup.caller, same).await.expect("saved");
    assert_eq!(vouch().await, Some(encode(&[9; 64])));
    let mut other = new_sharing(3, 2);
    other.public_key = new_sharing(3, 5).public_key;
    sharing.save(&setup.caller, other).await.expect("replaced");
    assert_eq!(vouch().await, None);
}

/// Every full sign-in gets the key of an account that the server can open, so only a recent one
/// replaces it, whether the server keeps its slot or not. A slot change leaves the server slot, and
/// the key of a closed account proves its person.
#[tokio::test]
async fn replacing_a_key_the_server_can_open_needs_a_recent_sign_in() {
    let mut setup = open_to_server().await;
    let clock = setup.harness.fakes.clock.clone();
    let mut keeping = rotation(1, 1, 2);
    keeping.vault.slots.push(SlotInput::server(SERVER_SLOT));
    keeping.vault.server_key = Some(sent(&setup, 2));
    let mut closing = rotation(2, 1, 3);
    closing.vault.sharing = new_sharing(1, 3);

    clock.advance(SignedDuration::from_mins(11));
    for refused in [&keeping, &closing] {
        let mut refused = refused.clone();
        refused.epoch = 1;
        let error = setup.vault.rotate(&setup.caller, refused).await;
        assert!(matches!(error, Err(AuthError::ReauthRequired)), "{error:?}");
    }
    assert_eq!(job(&setup).await.expect("unchanged"), [1; 32]);
    let change = VaultChange::new(1, proof(1), seal(2)).insert(recovery(RECOVERY_SLOT, 1));
    let changed = setup.vault.change(&setup.caller, change).await;
    assert!(changed.expect("a slot change").server_can_open());

    setup.caller.signed_in_at = Some(clock.now());
    let closed = setup.vault.rotate(&setup.caller, closing).await;
    assert!(!closed.expect("a new sign-in").server_can_open());

    clock.advance(SignedDuration::from_mins(11));
    let mut own = rotation(3, 3, 4);
    own.vault.sharing.revision = 2;
    let rotated = setup.vault.rotate(&setup.caller, own).await;
    rotated.expect("the key proves the person");
}

#[tokio::test]
async fn closing_the_account_needs_new_keys_and_deletes_the_copy() {
    let setup = open_to_server().await;
    let user = setup.caller.user_id;
    let remove = VaultChange::new(1, proof(1), seal(2))
        .insert(recovery(RECOVERY_SLOT, 2))
        .remove(SERVER_SLOT);
    let error = setup.vault.change(&setup.caller, remove).await;
    assert_eq!(field(&error.expect_err("the server had it")), "remove[0]");
    let replace = VaultChange::new(1, proof(1), seal(2)).replace(SlotInput::server(SERVER_SLOT));
    let error = setup.vault.change(&setup.caller, replace).await;
    assert_eq!(field(&error.expect_err("nothing to replace")), "replace[0]");

    let error = setup.vault.rotate(&setup.caller, rotation(1, 1, 2)).await;
    assert_eq!(
        field(&error.expect_err("the server had it")),
        "sharing.publicKey"
    );
    let mut half = rotation(1, 1, 2);
    half.vault.sharing.public_key.signing = new_sharing(1, 2).public_key.signing;
    let error = setup.vault.rotate(&setup.caller, half).await;
    assert_eq!(field(&error.expect_err("both parts")), "sharing.publicKey");
    assert_eq!(job(&setup).await.expect("unchanged"), [1; 32]);

    let mut closing = rotation(1, 1, 2);
    closing.vault.sharing = new_sharing(1, 2);
    let closed = setup.vault.rotate(&setup.caller, closing).await;
    assert!(!closed.expect("closed").server_can_open());
    assert!(!setup.vault.server_can_open(user).await.expect("read"));
    assert!(matches!(job(&setup).await, Err(AuthError::VaultClosed)));

    // A new key never opens the account; a change that proves the key does.
    let mut opening = rotation(2, 2, 3);
    opening.vault = server_only(&setup, 3);
    opening.vault.sharing = sharing(2, 3);
    let error = setup.vault.rotate(&setup.caller, opening).await;
    assert_eq!(field(&error.expect_err("refused")), "vault.slots");
    let open = |by| {
        VaultChange::new(2, proof(by), seal(3))
            .insert(SlotInput::server(SERVER_SLOT))
            .server_key(sent(&setup, 2))
    };
    let error = setup.vault.change(&setup.caller, open(1)).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));
    let opened = setup.vault.change(&setup.caller, open(2)).await;
    assert!(opened.expect("open again").server_can_open());
    assert_eq!(job(&setup).await.expect("opened"), [2; 32]);
}

#[tokio::test]
async fn a_new_key_of_an_open_account_brings_its_copy() {
    let setup = open_to_server().await;
    let mut next = rotation(1, 1, 2);
    next.vault = server_only(&setup, 2);
    next.vault.sharing = sharing(1, 2);
    let mut without = next.clone();
    without.vault.server_key = None;
    let error = setup.vault.rotate(&setup.caller, without).await;
    assert_eq!(field(&error.expect_err("no copy")), "serverKey");
    let rotated = setup.vault.rotate(&setup.caller, next).await;
    rotated.expect("rotated");
    assert_eq!(job(&setup).await.expect("opened"), [2; 32]);
    let add = VaultChange::new(2, proof(2), seal(3)).insert(recovery(RECOVERY_SLOT, 2));
    let error = setup
        .vault
        .change(&setup.caller, add.clone().server_key(sent(&setup, 2)))
        .await;
    assert_eq!(field(&error.expect_err("has one")), "serverKey");
    let added = setup.vault.change(&setup.caller, add).await;
    assert!(added.expect("added").server_can_open());
    assert_eq!(job(&setup).await.expect("kept"), [2; 32]);
}

/// With another server secret the copies are gone, nothing else is: an unlocked device brings the
/// key again and the header stays as it was.
#[tokio::test]
async fn a_lost_server_key_is_restored_by_a_device() {
    let mut setup = open_to_server().await;
    let before = setup.vault.get(&setup.caller).await.expect("read");
    assert!(!before.slots[0].stale);
    let other = encode(&[8; 32]);
    let other = crate::config::EncryptionConfig::new(&other).expect("valid");
    let mut ports = setup.harness.fakes.ports();
    ports.vault.keys = Fakes::vault_keys_under(&other);
    let config = AuthConfig::builder()
        .public_url(SERVER)
        .opaque_setup(Fakes::SETUP)
        .setup_token("setup-token-for-tests")
        .build()
        .expect("valid");
    setup.vault = Arc::new(VaultService::new(&ports, &config).expect("starts"));
    assert!(matches!(job(&setup).await, Err(AuthError::ServerKeyLost)));
    let error = setup.vault.open(&setup.caller, "device").await;
    assert!(matches!(error, Err(AuthError::ServerKeyLost)));
    let lost = setup.vault.get(&setup.caller).await.expect("read");
    assert!(lost.slots[0].stale);
    let user = setup.caller.user_id;
    assert!(!setup.vault.server_can_open(user).await.expect("read"));
    assert!(content_needs_key(&ports.vault, user).await);

    let good = sent(&setup, 1);
    let error = setup.vault.restore(&setup.caller, &proof(2), &good).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));
    let error = setup
        .vault
        .restore(&setup.caller, &proof(1), &sent(&setup, 2))
        .await;
    assert_eq!(field(&error.expect_err("another key")), "serverKey");
    let restored = setup.vault.restore(&setup.caller, &proof(1), &good).await;
    restored.expect("restored");
    assert_eq!(job(&setup).await.expect("opened"), [1; 32]);
    assert!(setup.vault.server_can_open(user).await.expect("read"));
    assert!(!content_needs_key(&ports.vault, user).await);
    let after = setup.vault.get(&setup.caller).await.expect("read");
    assert_eq!(after, before);
}

#[tokio::test]
async fn starting_over_names_the_vault_and_is_listed() {
    let setup = open_to_server().await;
    let user = setup.caller.user_id;
    let now = setup.harness.fakes.clock.now();
    let error = setup.vault.start_over(&setup.caller, &kid(2)).await;
    assert!(matches!(error, Err(AuthError::VaultConflict)));
    let listed = setup.vault.started_over(now, None).await.expect("read");
    assert_eq!(listed, []);
    let over = setup.vault.start_over(&setup.caller, &kid(1)).await;
    over.expect("started over");
    assert!(matches!(job(&setup).await, Err(AuthError::VaultMissing)));
    let listed = setup.vault.started_over(now, None).await.expect("read");
    assert_eq!(listed, [StartedOver::new(user, now)]);
    let later = now + SignedDuration::from_secs(1);
    let listed = setup.vault.started_over(later, None).await.expect("read");
    assert_eq!(listed, []);
    let error = setup.vault.start_over(&setup.caller, &kid(1)).await;
    assert!(matches!(error, Err(AuthError::VaultMissing)));
}

async fn create_private_groups(setup: &Setup) -> Vec<RekeyedSlot> {
    use crate::services::{ChangesInput, GroupChangeInput};

    let slots: Vec<_> = (10..12)
        .map(|index| RekeyedSlot {
            group: slot_id(index),
            slot: OwnSlotInput {
                kid: kid(4),
                sealed: encode(&[8; 105]),
                parent: None,
            },
        })
        .collect();
    let groups = slots
        .iter()
        .map(|rekeyed| {
            let mut group = GroupChangeInput::new(rekeyed.group.clone(), true);
            group.own = Some(rekeyed.slot.clone());
            group
        })
        .collect();
    setup
        .harness
        .auth
        .sharing()
        .change_groups(
            &setup.caller,
            &ChangesInput::new(proof(1), groups, Vec::new()),
        )
        .await
        .expect("private groups created");
    slots
}

#[tokio::test]
async fn a_rotation_takes_all_own_slots() {
    let setup = created().await;
    let mut next = rotation(1, 1, 2);
    next.own = create_private_groups(&setup).await;
    for rekeyed in &mut next.own {
        rekeyed.slot.sealed = encode(&[9; 105]);
    }
    next.own.reverse();
    let vault = setup
        .vault
        .rotate(&setup.caller, next.clone())
        .await
        .unwrap();
    assert_eq!(vault.epoch, 2);
    for RekeyedSlot { group: id, slot } in next.own {
        let group = setup
            .harness
            .auth
            .sharing()
            .group(
                &setup.caller,
                GroupId::parse(&id, "id").unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
        let own = group.own.unwrap();
        assert_eq!(own.kid.as_str(), slot.kid);
        assert_eq!(own.sealed.as_str(), slot.sealed);
    }
}

#[tokio::test]
async fn a_missing_or_an_outdated_own_slot_refuses_the_rotation() {
    let setup = created().await;
    let slots = create_private_groups(&setup).await;
    let mut next = rotation(1, 1, 2);

    next.own = slots[..1].to_vec();
    let missing = setup.vault.rotate(&setup.caller, next.clone()).await;
    assert!(matches!(missing, Err(AuthError::SharingConflict)));

    next.own = slots.clone();
    next.own[1].slot.kid = kid(99);
    let outdated = setup.vault.rotate(&setup.caller, next.clone()).await;
    assert!(matches!(outdated, Err(AuthError::SharingConflict)));

    next.own = slots.clone();
    next.own.push(slots[0].clone());
    let duplicate = setup.vault.rotate(&setup.caller, next).await.unwrap_err();
    assert_eq!(field(&duplicate), "own");

    let current = setup.vault.get(&setup.caller).await.unwrap();
    assert_eq!(current.epoch, 1);
    for RekeyedSlot { group: id, slot } in slots {
        let group = setup
            .harness
            .auth
            .sharing()
            .group(
                &setup.caller,
                GroupId::parse(&id, "id").unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(group.own.unwrap().sealed.as_str(), slot.sealed);
    }
}

#[tokio::test]
async fn a_group_created_during_a_rotation_makes_it_a_conflict() {
    let setup = created().await;
    let rotation = rotation(1, 1, 2);
    create_private_groups(&setup).await;
    let refused = setup.vault.rotate(&setup.caller, rotation).await;
    assert!(matches!(refused, Err(AuthError::SharingConflict)));
    assert_eq!(setup.vault.get(&setup.caller).await.unwrap().epoch, 1);
}

#[tokio::test]
async fn moving_a_private_group_without_renewing_refuses_a_stale_rotation() {
    use crate::services::{ChangesInput, GroupChangeInput};

    let setup = created().await;
    let mut next = rotation(1, 1, 2);
    next.own = create_private_groups(&setup).await;
    let parent = &next.own[0].group;
    let RekeyedSlot { group: child, slot } = &next.own[1];
    let moved_slot = encode(&[9; 105]);
    let mut moved = GroupChangeInput::new(child, false);
    moved.own = Some(OwnSlotInput {
        kid: slot.kid.clone(),
        sealed: moved_slot.clone(),
        parent: Some(parent.clone()),
    });
    setup
        .harness
        .auth
        .sharing()
        .change_groups(
            &setup.caller,
            &ChangesInput::new(proof(1), vec![moved], Vec::new()),
        )
        .await
        .unwrap();

    let result = setup.vault.rotate(&setup.caller, next.clone()).await;
    assert!(matches!(result, Err(AuthError::SharingConflict)));
    assert_eq!(setup.vault.get(&setup.caller).await.unwrap().epoch, 1);
    let id = GroupId::parse(child, "id").unwrap();
    let group = setup
        .harness
        .auth
        .sharing()
        .group(&setup.caller, id, None, None)
        .await
        .unwrap();
    let own = group.own.unwrap();
    assert_eq!(own.sealed.as_str(), moved_slot);
    assert_eq!(own.parent.unwrap().to_string(), *parent);
}

/// With `AUTH_END_TO_END_BY_DEFAULT` the first vault never gives the server its key. The person
/// can still open the account to the server later, and a vault after starting over is the
/// client's choice.
#[tokio::test]
async fn new_accounts_can_start_with_end_to_end_encryption() {
    let harness = Harness::with(
        AuthConfig::builder()
            .public_url(SERVER)
            .end_to_end_by_default(true),
    )
    .await;
    let setup = Setup {
        vault: harness.auth.vault().clone(),
        caller: harness.root().await,
        harness,
    };
    let error = setup
        .vault
        .create(&setup.caller, server_only(&setup, 1))
        .await
        .expect_err("refused");
    assert_eq!(field(&error), "slots");
    assert_eq!(
        setup
            .vault
            .status(setup.caller.user_id)
            .await
            .expect("read"),
        None
    );
    let vault = setup.vault.create(&setup.caller, new_vault()).await;
    assert!(!vault.expect("created").server_can_open());

    let open = VaultChange::new(1, proof(1), seal(2))
        .insert(SlotInput::server(SERVER_SLOT))
        .server_key(sent(&setup, 1));
    let opened = setup.vault.change(&setup.caller, open).await;
    assert!(opened.expect("the person may open it").server_can_open());

    setup
        .vault
        .start_over(&setup.caller, &kid(1))
        .await
        .expect("started over");
    let next = setup.vault.next(&setup.caller).await.expect("read");
    let mut again = server_only(&setup, 2).epoch(next);
    again.sharing = sharing(0, 2);
    let vault = setup.vault.create(&setup.caller, again).await;
    assert!(vault.expect("the client decides").server_can_open());
}

/// A new device's offer for the vault of the account.
fn transfer_offer(setup: &Setup, id: &str) -> crate::ports::VaultTransferOffer {
    let expires = setup.harness.fakes.clock.now() + SignedDuration::from_secs(240);
    crate::ports::VaultTransferOffer::parse(crate::ports::VaultTransferOfferInput {
        request_id: id.to_owned(),
        public_key: PublicKeyInput {
            scheme: crate::entities::SHARING_SCHEME.to_owned(),
            encryption: encode(&[3; 1216]),
            signing: encode(&[3; 32]),
            vouch: None,
        },
        account: setup.caller.user_id.to_string(),
        origin: SERVER.to_owned(),
        kid: kid(1),
        epoch: 1,
        expires_at: expires.as_second(),
    })
    .expect("valid offer")
}

/// The rules of a transfer hold in the in-memory store: only another session reads the offer,
/// at most five times before an approval, the new device polls at most every three seconds,
/// and the response arrives once.
#[tokio::test]
async fn a_transfer_runs_on_the_memory_store() {
    let setup = created().await;
    let clock = setup.harness.fakes.clock.clone();
    let signed = setup
        .harness
        .login("root", crate::services::fixture::PASSWORD)
        .await
        .expect("second device");
    let device = setup.harness.principal(&signed).await;
    let open = &setup.caller;
    let sealed = "A".repeat(1644);

    // Five reads to approve, then the offer is gone.
    let worn = "0195a2b4-7c1d-4e3f-8a9b-0000000000f1";
    setup
        .vault
        .begin_transfer(&device, &transfer_offer(&setup, worn))
        .await
        .expect("offered");
    for _ in 0..5 {
        let error = setup
            .vault
            .approve_transfer(open, worn, &proof(9), &sealed)
            .await;
        assert!(matches!(error, Err(AuthError::ProofInvalid)), "{error:?}");
    }
    let error = setup.vault.transfer_offer(open, worn).await;
    assert!(
        matches!(error, Err(AuthError::NotFound { .. })),
        "{error:?}"
    );

    let id = "0195a2b4-7c1d-4e3f-8a9b-0000000000f2";
    setup
        .vault
        .begin_transfer(&device, &transfer_offer(&setup, id))
        .await
        .expect("offered");
    let again = setup
        .vault
        .begin_transfer(&device, &transfer_offer(&setup, id))
        .await;
    assert!(matches!(again, Err(AuthError::VaultConflict)), "{again:?}");
    let own = setup.vault.transfer_offer(&device, id).await;
    assert!(matches!(own, Err(AuthError::NotFound { .. })), "{own:?}");
    let read = setup.vault.transfer_offer(open, id).await.expect("read");
    assert_eq!(
        (read.status.kid.as_str(), read.status.epoch),
        (kid(1).as_str(), 1)
    );

    let pending = setup.vault.collect_transfer(&device, id).await;
    assert_eq!(pending.expect("pending"), None);
    let early = setup.vault.collect_transfer(&device, id).await;
    assert!(
        matches!(
            early,
            Err(AuthError::RateLimited {
                retry_after_secs: 3
            })
        ),
        "{early:?}"
    );
    let stranger = setup.vault.collect_transfer(open, id).await;
    assert!(
        matches!(stranger, Err(AuthError::NotFound { .. })),
        "{stranger:?}"
    );

    setup
        .vault
        .approve_transfer(open, id, &proof(1), &sealed)
        .await
        .expect("approved");
    let twice = setup
        .vault
        .approve_transfer(open, id, &proof(1), &sealed)
        .await;
    assert!(
        matches!(twice, Err(AuthError::NotFound { .. })),
        "{twice:?}"
    );

    clock.advance(SignedDuration::from_secs(3));
    let collected = setup.vault.collect_transfer(&device, id).await;
    assert_eq!(collected.expect("collected"), Some(sealed));
    clock.advance(SignedDuration::from_secs(3));
    let spent = setup.vault.collect_transfer(&device, id).await;
    assert!(
        matches!(spent, Err(AuthError::NotFound { .. })),
        "{spent:?}"
    );
}

#[tokio::test]
async fn a_rekey_during_the_change_leaves_no_fresh_slot_with_the_old_wrap() {
    use crate::ports::OpaqueRepository;
    use crate::services::fixture::{PASSWORD, client, login};

    let setup = with_password().await;
    let signed = login(&setup.harness.opaque, "root", PASSWORD, &client()).await;
    let other = setup.harness.principal(&signed.expect("signs in")).await;
    let store = setup.harness.fakes.store.clone();
    let (_, record) = OpaqueRepository::find(store.as_ref(), &setup.caller.username)
        .await
        .expect("read")
        .expect("an account");
    let record = record.expect("a record");
    let next = crate::entities::NewRecord {
        suite: record.suite.clone(),
        server_key: record.server_key.clone(),
        identifier: vec![9; 32],
        record: record.record.clone(),
        at: record.changed_at,
    };
    let caller = crate::entities::Caller {
        user_id: other.user_id,
        session_id: other.session_id,
        role: crate::values::Role::User,
    };
    store.rekey_after_read(caller, &record.server_key, &record.identifier, next);

    let late = VaultChange::new(1, proof(1), seal(2)).replace(password(PASSWORD_SLOT, 7));
    let error = setup.vault.change(&setup.caller, late).await;
    assert_eq!(field(&error.expect_err("old")), "slots");
    let stored = setup.vault.get(&setup.caller).await.expect("stored");
    assert!(password_slot(&stored).stale, "the rekey was saved");
}

const OFFER: &str = "0195a2b4-7c1d-4e3f-8a9b-0000000000f3";

/// Offers [`OFFER`], and answers another session of the account, which approves.
async fn offered(setup: &Setup) -> Principal {
    setup
        .vault
        .begin_transfer(&setup.caller, &transfer_offer(setup, OFFER))
        .await
        .expect("offered");
    let password = crate::services::fixture::PASSWORD;
    let signed = setup
        .harness
        .login("root", password)
        .await
        .expect("signs in");
    setup.harness.principal(&signed).await
}

#[tokio::test]
async fn a_transfer_offer_is_for_this_account_and_server() {
    let setup = created().await;
    let mut account = transfer_offer(&setup, OFFER);
    account.account = UserId::generate();
    let mut server = transfer_offer(&setup, OFFER);
    server.origin = "https://other.example".to_owned();
    for offer in [account, server] {
        let error = setup.vault.begin_transfer(&setup.caller, &offer).await;
        assert_eq!(field(&error.expect_err("refused")), "offer");
    }
}

#[tokio::test]
async fn a_transfer_answer_has_the_sealed_form() {
    let setup = created().await;
    let other = offered(&setup).await;
    for sealed in [encode(&[1; 8]), "!".repeat(1644)] {
        let error = setup
            .vault
            .approve_transfer(&other, OFFER, &proof(1), &sealed)
            .await;
        assert_eq!(field(&error.expect_err("refused")), "sealed");
    }
}

#[tokio::test]
async fn a_vault_that_changed_during_an_approval_is_not_transferred() {
    let setup = created().await;
    let other = offered(&setup).await;
    let store = &setup.harness.fakes.store;
    let mut changed = VaultRepository::find(store.as_ref(), setup.caller.user_id)
        .await
        .expect("read")
        .expect("a vault");
    changed.kid = Kid::parse(&kid(9), "kid").expect("kid");
    store.replace_vault_after_approval_check(changed);
    let error = setup
        .vault
        .approve_transfer(&other, OFFER, &proof(1), &encode(&[1; 1233]))
        .await;
    assert!(matches!(error, Err(AuthError::VaultConflict)), "{error:?}");
}
