mod batch;

use crate::testing::SERVER;
use serde_json::json;

use super::*;
use crate::entities::Changed;
use crate::entities::PublicKeyInput;
use crate::entities::SHARING_SCHEME;
use crate::ports::Digest;
use crate::services::UserChanges;
use crate::services::fixture::{Harness, PASSWORD};
use crate::services::sharing::changes::header::GROUP_SCHEME;
use crate::services::{NewVault, Rotation, SlotInput};
use crate::testing::Fakes;
use crate::values::base64::encode;
use crate::values::{Role, SigningKey};

const GROUP: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000a1";
const OTHER_GROUP: &str = "0195a2b4-7c1d-7e3f-8a9b-0000000000a2";

/// Three accounts with a vault and a sharing key: the first is the administrator `root`.
struct Setup {
    harness: Harness,
    sharing: Arc<SharingService>,
    ann: Principal,
    bob: Principal,
    cy: Principal,
}

fn kid(byte: u8) -> String {
    encode(&[byte; 16])
}

/// `byte` tells the accounts' sharing keys apart.
fn vault(byte: u8) -> NewVault {
    let slots = [(1, "Paper"), (2, "Safe")].map(|(byte, label)| {
        SlotInput::new(
            format!("0195a2b4-7c1d-7e3f-8a9b-{byte:012x}"),
            "recovery_key",
            "rsauth/v1",
            label,
            format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48])),
        )
    });
    NewVault::new(
        "rsauth/v1",
        kid(1),
        encode(&Fakes::new().tokens.sha256(&[1; 32])),
        encode(&[1; 32]),
        slots[..1].to_vec(),
        key(0, byte),
    )
}

fn key(revision: i64, byte: u8) -> SharingInput {
    SharingInput::new(
        revision,
        encode(&[1; 32]),
        kid(1),
        PublicKeyInput {
            scheme: SHARING_SCHEME.into(),
            encryption: encode(&[byte; 1216]),
            signing: encode(&[byte; 32]),
            vouch: None,
        },
        encode(&[byte; 73]),
        encode(&[byte; 80]),
    )
}

async fn setup() -> Setup {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER)).await;
    let ann = harness.root().await;
    let mut others = Vec::new();
    for name in ["bob", "cyd"] {
        harness.create(&ann, name, Role::User).await;
        let signed = harness.login(name, PASSWORD).await.expect("signed in");
        others.push(harness.principal(&signed).await);
    }
    let cy = others.pop().expect("cy");
    let bob = others.pop().expect("bob");
    let sharing = harness.auth.sharing().clone();
    let vaults = harness.auth.vault();
    for (index, who) in [&ann, &bob, &cy].into_iter().enumerate() {
        let byte = u8::try_from(index).expect("small") + 1;
        vaults.create(who, vault(byte)).await.expect("vault");
    }
    Setup {
        harness,
        sharing,
        ann,
        bob,
        cy,
    }
}

fn header(epoch: i64, key: u8, signer: &Principal, members: &[(&Principal, bool)]) -> String {
    let mut members = members
        .iter()
        .map(|(who, manager)| crate::testing::sharing_batches::member(who.user_id, *manager, false))
        .collect::<Vec<_>>();
    members.sort_by(|left, right| left["account"].as_str().cmp(&right["account"].as_str()));
    json!({
        "scheme": GROUP_SCHEME,
        "group": GROUP,
        "epoch": epoch,
        "kid": kid(key),
        "check": encode(&[6; 32]),
        "signer": signer.user_id.to_string(),
        "members": members,
    })
    .to_string()
}

fn input(header: String, grants: &[&Principal]) -> GroupChangeInput {
    let parsed: serde_json::Value = serde_json::from_str(&header).unwrap();
    let mut edit = GroupChangeInput::new(parsed["group"].as_str().unwrap_or(GROUP), false);
    edit.headers.push(HeaderInput {
        header,
        signature: encode(&[9; 64]),
    });
    edit.grants = grants
        .iter()
        .map(|who| GrantInput {
            account: who.user_id.to_string(),
            sealed: encode(&[7; 1193]),
        })
        .collect();
    edit
}

fn wrapping(mut edit: GroupChangeInput, previous: u8) -> GroupChangeInput {
    edit.past = Some(PastInput {
        kid: kid(previous),
        wrap: encode(&[3; 73]),
    });
    edit
}

fn proof() -> String {
    encode(&[1; 32])
}

fn id() -> GroupId {
    GroupId::parse(GROUP, "id").expect("valid")
}

fn field(error: &AuthError) -> &str {
    match error {
        AuthError::Validation { field, .. } => field,
        other => panic!("expected a validation error, got {other:?}"),
    }
}

impl Setup {
    async fn group(&self) -> GroupItem {
        let header = header(1, 10, &self.ann, &[(&self.ann, true), (&self.bob, false)]);
        self.add(&self.ann, input(header, &[&self.ann, &self.bob]))
            .await
            .expect("created");
        self.sharing.accept(&self.bob, id()).await.expect("joined");
        self.sharing
            .group(&self.ann, id(), Some(1), None)
            .await
            .expect("read")
    }

    async fn add(&self, who: &Principal, mut edit: GroupChangeInput) -> AuthResult<Changed> {
        edit.new = true;
        self.sharing
            .change_groups(who, &ChangesInput::new(proof(), vec![edit], Vec::new()))
            .await
    }

    async fn change(&self, who: &Principal, edit: GroupChangeInput) -> AuthResult<GroupItem> {
        let header: serde_json::Value = serde_json::from_str(&edit.headers[0].header).unwrap();
        let epoch = header["epoch"].as_i64().unwrap();
        self.sharing
            .change_groups(who, &ChangesInput::new(proof(), vec![edit], Vec::new()))
            .await?;
        self.sharing.group(who, id(), Some(epoch), None).await
    }
}

#[tokio::test]
async fn a_sharing_key_needs_the_vault_proof_and_the_revision() {
    let setup = setup().await;
    let stored = setup.sharing.get(&setup.ann).await.expect("stored");
    assert_eq!((stored.revision, stored.kid.as_str()), (1, kid(1).as_str()));

    let mut wrong = key(1, 1);
    wrong.proof = encode(&[2; 32]);
    let error = setup.sharing.save(&setup.ann, wrong).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));

    let mut stale = key(1, 1);
    stale.kid = kid(2);
    let error = setup.sharing.save(&setup.ann, stale).await;
    assert!(matches!(error, Err(AuthError::VaultConflict)));

    let error = setup.sharing.save(&setup.ann, key(0, 1)).await;
    assert!(matches!(error, Err(AuthError::SharingConflict)));

    let saved = setup.sharing.save(&setup.ann, key(1, 1)).await;
    assert_eq!(saved.expect("saved").revision, 2);

    let mut unknown = key(2, 1);
    unknown.public_key.scheme = "rsauth/sharing/v9".into();
    let error = setup.sharing.save(&setup.ann, unknown).await;
    assert_eq!(field(&error.expect_err("scheme")), "publicKey.scheme");
}

#[tokio::test]
async fn a_new_vault_and_a_replaced_key_take_no_signature() {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER)).await;
    let caller = harness.root().await;
    let mut first = vault(1);
    first.sharing.public_key.vouch = Some(encode(&[9; 64]));
    let error = harness.auth.vault().create(&caller, first).await;
    assert_eq!(field(&error.expect_err("refused")), "publicKey.vouch");

    let setup = setup().await;
    let mut signed = key(1, 7);
    signed.public_key.vouch = Some(encode(&[9; 64]));
    let error = setup.sharing.save(&setup.ann, signed).await;
    assert_eq!(field(&error.expect_err("refused")), "publicKey.vouch");
    let stored = setup.sharing.get(&setup.ann).await.expect("stored");
    assert_eq!(stored.revision, 1);
}

#[tokio::test]
async fn a_sharing_key_needs_a_vault() {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER)).await;
    let caller = harness.root().await;
    let sharing = harness.auth.sharing();
    let error = sharing.save(&caller, key(0, 1)).await;
    assert!(matches!(error, Err(AuthError::VaultMissing)));
    let error = sharing.get(&caller).await;
    assert!(matches!(error, Err(AuthError::VaultMissing)));
}

#[tokio::test]
async fn people_are_returned_sorted_and_once() {
    let setup = setup().await;
    let mut ids = [setup.ann.user_id, setup.bob.user_id];
    ids.sort();
    let accounts = [ids[1], ids[0], ids[1]].map(|id| id.to_string());
    let keys = setup
        .sharing
        .people(&setup.ann, &accounts)
        .await
        .expect("keys");
    assert_eq!(
        keys.into_iter().map(|key| key.account).collect::<Vec<_>>(),
        ids
    );
}

#[tokio::test]
async fn people_without_an_active_key_are_left_out() {
    let setup = setup().await;
    setup
        .harness
        .admin
        .update(
            &setup.ann,
            setup.bob.user_id,
            UserChanges::new().disabled(true),
        )
        .await
        .expect("disabled");
    let accounts =
        [setup.bob.user_id, UserId::generate(), setup.cy.user_id].map(|id| id.to_string());
    let keys = setup
        .sharing
        .people(&setup.ann, &accounts)
        .await
        .expect("keys");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].account, setup.cy.user_id);
}

#[tokio::test]
async fn people_refuses_an_empty_and_a_long_list() {
    let setup = setup().await;
    let account = setup.ann.user_id.to_string();
    let full = vec![account.clone(); MAX_MEMBERS];
    assert_eq!(
        setup
            .sharing
            .people(&setup.ann, &full)
            .await
            .expect("one key")
            .len(),
        1
    );
    for accounts in [Vec::new(), vec![account; MAX_MEMBERS + 1]] {
        let error = setup
            .sharing
            .people(&setup.ann, &accounts)
            .await
            .expect_err("bad length");
        assert_eq!(field(&error), "accounts");
        assert_eq!(error.public_message(), "Name 1 to 100 accounts.");
    }
}

#[tokio::test]
async fn a_job_reads_people_only_while_it_may() {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER)).await;
    let ann = harness.root().await;
    harness.create(&ann, "bob", Role::User).await;
    let signed = harness.login("bob", PASSWORD).await.expect("signed in");
    let bob = harness.principal(&signed).await;
    let vaults = harness.auth.vault();
    let key_id = Kid::parse(&kid(1), "kid").expect("key id");
    let sealed = crate::testing::FakeTokens::seal_key(
        vaults.server_key(),
        bob.user_id,
        &crate::AccountKey::new(key_id, [1; 32]),
    );
    let mut draft = vault(2).server_key(sealed);
    draft.slots = vec![SlotInput::server("0195a2b4-7c1d-7e3f-8a9b-000000000003")];
    vaults.create(&bob, draft).await.expect("vault");

    vaults
        .open_for_job(bob.user_id, "test people", async |opened| {
            let sharing = harness.auth.sharing().for_job(opened);
            let keys = sharing.people(&[bob.user_id, bob.user_id]).await?;
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0].account, bob.user_id);
            let error = sharing.people(&[]).await.expect_err("empty");
            assert_eq!(field(&error), "accounts");
            let error = sharing
                .people(&vec![bob.user_id; MAX_MEMBERS + 1])
                .await
                .expect_err("too many");
            assert_eq!(field(&error), "accounts");
            harness
                .admin
                .update(&ann, bob.user_id, UserChanges::new().disabled(true))
                .await?;
            assert!(matches!(
                sharing.people(&[bob.user_id]).await,
                Err(AuthError::Unauthorized)
            ));
            Ok::<(), AuthError>(())
        })
        .await
        .expect("initially authorized");
}

#[tokio::test]
async fn pending_accounts_and_disabled_people_are_left_out() {
    let setup = setup().await;
    let pending = setup.ann.clone().pending(true);
    let error = setup.sharing.page(&pending, Since::default()).await;
    assert!(matches!(error, Err(AuthError::AccountPending)));

    let bob = setup.bob.user_id;
    let accounts = [bob.to_string()];
    let keys = setup.sharing.people(&setup.ann, &accounts).await.unwrap();
    assert_eq!(keys[0].public_key.signing.as_str(), encode(&[2; 32]));
    let patch = UserChanges::new().disabled(true);
    setup
        .harness
        .admin
        .update(&setup.ann, bob, patch)
        .await
        .expect("disabled");
    assert!(
        setup
            .sharing
            .people(&setup.ann, &accounts)
            .await
            .unwrap()
            .is_empty()
    );
    let header = header(
        1,
        10,
        &setup.ann,
        &[(&setup.ann, true), (&setup.bob, false)],
    );
    let input = input(header, &[&setup.ann, &setup.bob]);
    let error = setup.add(&setup.ann, input).await.expect_err("disabled");
    assert_eq!(field(&error), "header");
}

#[tokio::test]
async fn members_read_a_group_and_others_do_not_see_it() {
    let setup = setup().await;
    let made = setup.group().await;
    assert_eq!(made.headers.len(), 1);
    let read = setup.sharing.group(&setup.bob, id(), None, None).await;
    assert_eq!(read.expect("member"), made);
    let error = setup.sharing.group(&setup.cy, id(), None, None).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));
    let place = setup.sharing.membership(id(), setup.cy.user_id).await;
    assert_eq!(place.expect("read"), None);
    let place = setup.sharing.membership(id(), setup.bob.user_id).await;
    let place = place.expect("read").expect("member");
    assert!(!place.manager);
    assert_eq!(place.status().kid.as_str(), kid(10));
    let page = setup
        .sharing
        .page(&setup.bob, Since::default())
        .await
        .expect("listed");
    assert_eq!(page.groups, [made]);
}

#[tokio::test]
async fn a_group_id_already_taken_is_a_conflict() {
    let setup = setup().await;
    setup.group().await;
    let bob = &setup.bob;
    let again = input(header(1, 11, bob, &[(bob, true)]), &[bob]);
    assert!(matches!(
        setup.add(bob, again).await,
        Err(AuthError::SharingConflict)
    ));
}

#[tokio::test]
async fn adding_keeps_the_key_and_removing_needs_a_new_one() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    setup.group().await;
    let all = [(ann, true), (bob, false), (cy, false)];

    let extra = input(header(2, 10, ann, &all), &[bob, cy]);
    let error = setup.change(ann, extra).await.expect_err("has the key");
    assert!(matches!(error, AuthError::SharingConflict));
    let added = setup.change(ann, input(header(2, 10, ann, &all), &[cy]));
    assert_eq!(added.await.expect("added").members.len(), 3);
    let joined = setup
        .sharing
        .group(cy, id(), None, None)
        .await
        .expect("joined");
    assert_eq!(joined.headers.len(), 1, "from the epoch that added them");
    let whole = setup
        .sharing
        .group(cy, id(), Some(1), None)
        .await
        .expect("all");
    assert_eq!(whole.headers.len(), 2);

    let without = [(ann, true), (cy, false)];
    let kept = input(header(3, 10, ann, &without), &[]);
    let error = setup.change(ann, kept).await.expect_err("same key");
    assert!(matches!(error, AuthError::SharingConflict));
    let unwrapped = input(header(3, 11, ann, &without), &[ann, cy]);
    let error = setup.change(ann, unwrapped).await.expect_err("no past key");
    assert!(matches!(error, AuthError::SharingConflict));
    let partial = wrapping(input(header(3, 11, ann, &without), &[ann]), 10);
    let error = setup.change(ann, partial).await.expect_err("cy has none");
    assert!(matches!(error, AuthError::SharingConflict));

    let renewed = wrapping(input(header(3, 11, ann, &without), &[ann, cy]), 10);
    let view = setup.change(ann, renewed).await.expect("removed");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&view.headers[0].header).unwrap()["kid"],
        kid(11)
    );
    assert_eq!(view.past.len(), 1);
    let error = setup.sharing.group(bob, id(), None, None).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));

    let reused = wrapping(input(header(4, 10, ann, &without), &[ann, cy]), 11);
    let error = setup.change(ann, reused).await;
    assert!(matches!(error, Err(AuthError::SharingConflict)));
}

#[tokio::test]
async fn only_a_manager_changes_a_group_and_only_the_next_epoch() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    setup.group().await;
    let taken = [(ann, true), (bob, true)];
    let error = setup.change(bob, input(header(2, 10, bob, &taken), &[]));
    assert!(matches!(error.await, Err(AuthError::Forbidden { .. })));
    let error = setup.change(cy, input(header(2, 10, cy, &[(cy, true)]), &[]));
    assert!(matches!(error.await, Err(AuthError::NotFound { .. })));
    let error = setup.change(ann, input(header(3, 10, ann, &taken), &[]));
    assert!(matches!(error.await, Err(AuthError::SharingConflict)));
    setup
        .change(ann, input(header(2, 10, ann, &taken), &[]))
        .await
        .expect("bob manages");
    assert!(
        setup
            .sharing
            .membership(id(), bob.user_id)
            .await
            .unwrap()
            .unwrap()
            .manager
    );
    assert_eq!(setup.sharing.remove(&[id()]).await.unwrap(), 1);
    let error = setup.sharing.group(ann, id(), None, None).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));
}

#[tokio::test]
async fn after_somebody_leaves_the_next_change_needs_a_new_key() {
    let setup = setup().await;
    let (ann, bob) = (&setup.ann, &setup.bob);
    setup.group().await;
    let error = setup.sharing.leave(ann, id()).await;
    assert!(matches!(error, Err(AuthError::LastManager)));
    setup.sharing.leave(bob, id()).await.expect("left");
    let error = setup.sharing.leave(bob, id()).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));

    let alone = [(ann, true)];
    let kept = input(header(2, 10, ann, &alone), &[]);
    let error = setup.change(ann, kept).await.expect_err("bob knows it");
    assert!(matches!(error, AuthError::SharingConflict));
    let renewed = wrapping(input(header(2, 11, ann, &alone), &[ann]), 10);
    setup.change(ann, renewed).await.expect("renewed");
    assert!(matches!(
        setup.sharing.leave(ann, id()).await,
        Err(AuthError::LastManager)
    ));
    assert_eq!(
        setup
            .sharing
            .remove(&[id()])
            .await
            .expect("server removed the group"),
        1,
    );
}

/// Starting over ends every membership, and a group nobody else is in goes with it.
#[tokio::test]
async fn starting_over_leaves_every_group() {
    let setup = setup().await;
    setup.group().await;
    let vaults = setup.harness.auth.vault();
    let over = vaults.start_over(&setup.bob, &kid(1)).await;
    over.expect("bob started over");
    let error = setup.sharing.get(&setup.bob).await;
    assert!(matches!(error, Err(AuthError::VaultMissing)));
    let page = setup.sharing.page(&setup.bob, Since::default()).await;
    assert!(matches!(page, Err(AuthError::VaultMissing)));
    let kept = setup.sharing.group(&setup.ann, id(), None, None).await;
    assert!(!kept.expect("kept").members.is_empty());
    let over = vaults.start_over(&setup.ann, &kid(1)).await;
    over.expect("ann started over");
    assert_eq!(
        setup.sharing.remove(&[id()]).await.expect("gone with ann"),
        0
    );
}

#[tokio::test]
async fn changing_a_group_needs_the_vault_proof() {
    let setup = setup().await;
    let ann = &setup.ann;
    let wrong = encode(&[2; 32]);
    let members = [(ann, true)];
    let mut new = input(header(1, 10, ann, &members), &[ann]);
    new.new = true;
    let request = ChangesInput::new(wrong.clone(), vec![new], Vec::new());
    let error = setup.sharing.change_groups(ann, &request).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));
    setup.group().await;
    let renewed = wrapping(input(header(2, 11, ann, &members), &[ann]), 10);
    let request = ChangesInput::new(wrong, vec![renewed], Vec::new());
    let error = setup.sharing.change_groups(ann, &request).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));
    let kept = setup
        .sharing
        .group(ann, id(), None, None)
        .await
        .expect("kept");
    assert_eq!(kept.headers.len(), 1);
}

#[tokio::test]
async fn a_rotation_carries_the_sharing_key() {
    let setup = setup().await;
    let ann = &setup.ann;
    let vaults = setup.harness.auth.vault();
    let rotation = |sharing: SharingInput| {
        let mut next = vault(1);
        next.kid = kid(2);
        next.verifier = encode(&Fakes::new().tokens.sha256(&[2; 32]));
        let seal = encode(&[5; 32]);
        next.sharing = sharing;
        Rotation::new(1, proof(), next, seal, encode(&[4; 73]), Vec::new())
    };
    let moved = |revision: i64, under: u8| {
        let mut input = key(revision, 1);
        input.kid = kid(under);
        input
    };
    let error = vaults.rotate(ann, rotation(moved(1, 1))).await;
    assert_eq!(field(&error.expect_err("old key")), "sharing.kid");
    let error = vaults.rotate(ann, rotation(moved(0, 2))).await;
    assert!(matches!(error, Err(AuthError::SharingConflict)));
    let stored = setup.sharing.get(ann).await.expect("unchanged");
    assert_eq!((stored.revision, stored.kid.as_str()), (1, kid(1).as_str()));

    let rotated = vaults.rotate(ann, rotation(moved(1, 2))).await;
    assert_eq!(rotated.expect("rotated").kid.as_str(), kid(2));
    let stored = setup.sharing.get(ann).await.expect("moved");
    assert_eq!((stored.revision, stored.kid.as_str()), (2, kid(2).as_str()));
}

#[tokio::test]
async fn an_invitation_gives_nothing_until_it_is_accepted() {
    let setup = setup().await;
    let (ann, bob) = (&setup.ann, &setup.bob);
    let vaults = setup.harness.auth.vault();
    let initial = header(1, 10, ann, &[(ann, true), (bob, true)]);
    let new = input(initial, &[ann, bob]);
    setup.add(ann, new).await.expect("created");

    let listed = setup
        .sharing
        .page(bob, Since::default())
        .await
        .expect("listed")
        .groups;
    assert!(!listed[0].accepted);
    let place = setup.sharing.membership(id(), bob.user_id).await;
    assert_eq!(place.expect("read"), None);
    let signed = input(header(2, 10, bob, &[(ann, true), (bob, true)]), &[]);
    assert!(matches!(
        setup.change(bob, signed).await,
        Err(AuthError::Forbidden { .. })
    ));
    // The invited manager is not one yet.
    let error = setup.sharing.leave(ann, id()).await;
    assert!(matches!(error, Err(AuthError::LastManager)));

    // An invitation does not survive a start over.
    vaults.start_over(bob, &kid(1)).await.expect("started over");
    let error = setup.sharing.accept(bob, id()).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));
}

#[tokio::test]
async fn nobody_is_invited_again_after_leaving_until_they_ask() {
    let setup = setup().await;
    let (ann, bob) = (&setup.ann, &setup.bob);
    setup.group().await;
    let error = setup.sharing.rejoin(bob, id()).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));
    setup.sharing.leave(bob, id()).await.expect("left");

    let both = [(ann, true), (bob, false)];
    let again = || wrapping(input(header(2, 11, ann, &both), &[ann, bob]), 10);
    let error = setup.change(ann, again()).await.expect_err("left");
    assert!(matches!(error, AuthError::LeftGroup));

    setup.sharing.rejoin(bob, id()).await.expect("asked");
    setup.change(ann, again()).await.expect("invited");
    let listed = setup
        .sharing
        .page(bob, Since::default())
        .await
        .expect("listed")
        .groups;
    assert!(!listed[0].accepted);
}

#[tokio::test]
async fn declining_all_leaves_the_accepted_groups_alone() {
    let setup = setup().await;
    let (ann, bob) = (&setup.ann, &setup.bob);
    assert_eq!(setup.sharing.decline_all(bob).await.expect("none"), 0);
    setup.group().await;
    assert_eq!(setup.sharing.decline_all(bob).await.expect("none"), 0);

    let other = GroupId::parse(OTHER_GROUP, "group").expect("group id");
    let invite = crate::testing::sharing_batches::shared(
        other,
        true,
        ann.user_id,
        (1, 10),
        None,
        [(ann, true), (bob, false)]
            .map(|(who, manager)| {
                crate::testing::sharing_batches::member(who.user_id, manager, false)
            })
            .to_vec(),
        &[ann.user_id, bob.user_id],
    );
    setup.add(ann, invite).await.expect("invited");
    let since = setup
        .sharing
        .page(bob, Since::default())
        .await
        .expect("read");
    assert_eq!(setup.sharing.decline_all(bob).await.expect("declined"), 1);
    let page = Since {
        since: since.position,
        ..Since::default()
    };
    let page = setup.sharing.page(bob, page).await.expect("read");
    assert_eq!((page.groups, page.gone), (Vec::new(), vec![other]));
    let place = setup.sharing.membership(id(), bob.user_id).await;
    assert!(place.expect("read").is_some());
    setup.sharing.rejoin(bob, other).await.expect("asked");
}

#[tokio::test]
async fn an_invitation_ends_with_the_last_member() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    let new = input(header(1, 10, bob, &[(bob, true), (cy, false)]), &[bob, cy]);
    setup.add(bob, new).await.expect("created");
    let admin = &setup.harness.admin;
    admin.delete(ann, bob.user_id).await.expect("deleted");

    let page = setup.sharing.page(cy, Since::default()).await;
    let page = page.expect("read");
    assert_eq!((page.groups, page.gone), (Vec::new(), vec![id()]));
}

#[tokio::test]
async fn a_member_can_leave_after_the_last_manager_is_gone() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    let all = [(bob, true), (ann, false), (cy, false)];
    let new = input(header(1, 10, bob, &all), &[ann, bob, cy]);
    setup.add(bob, new).await.expect("created");
    setup.sharing.accept(cy, id()).await.expect("joined");
    let admin = &setup.harness.admin;
    admin.delete(ann, bob.user_id).await.expect("deleted");

    setup.sharing.leave(cy, id()).await.expect("left");
    let groups = setup
        .sharing
        .page(cy, Since::default())
        .await
        .expect("listed")
        .groups;
    assert_eq!(groups, []);
}

#[tokio::test]
async fn a_page_holds_what_changed_after_a_number() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    let initial = setup
        .sharing
        .page(ann, Since::default())
        .await
        .expect("empty");
    let group = setup.group().await;
    let since = Since {
        since: initial.position,
        ..Since::default()
    };
    let page = setup.sharing.page(bob, since).await.expect("changed");
    assert_eq!(
        (page.history, page.revision, page.kid.as_str()),
        (initial.history, 1, kid(1).as_str())
    );
    assert_eq!(page.groups.len(), 1);
    let item = &page.groups[0];
    assert_eq!(item.id, id());
    assert_eq!(item.headers, group.headers);
    assert!(item.accepted);
    assert_eq!(
        item.members
            .iter()
            .map(|member| member.account)
            .collect::<BTreeSet<_>>(),
        [ann.user_id, bob.user_id].into()
    );
    assert!(
        setup
            .sharing
            .page(cy, since)
            .await
            .expect("filtered")
            .groups
            .is_empty()
    );
    let future = Since {
        after: Some(i64::MAX),
        ..since
    };
    let empty = setup.sharing.page(bob, future).await.expect("empty");
    assert_eq!(empty.position, page.position);
    assert!(empty.groups.is_empty());
    assert!(!empty.more);
}

#[tokio::test]
async fn pages_end_between_two_changes() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    setup.group().await;
    let other = header(1, 10, ann, &[(ann, true), (bob, false)]).replace(GROUP, OTHER_GROUP);
    setup
        .add(ann, input(other, &[ann, bob]))
        .await
        .expect("created");
    let fresh = Since::default();
    let mark = setup
        .sharing
        .page(ann, fresh)
        .await
        .expect("listed")
        .position;
    setup
        .sharing
        .save(ann, key(1, 3))
        .await
        .expect("new public key");
    let since = Since {
        since: mark,
        ..fresh
    };
    let repository = &setup.sharing.sharing;
    let tied = repository
        .page(ann.user_id, since, 2)
        .await
        .expect("read")
        .expect("vault");
    assert_eq!(tied.groups.len(), 2);
    assert_eq!(tied.groups[0].id, id());
    assert!(!tied.more);

    let latest = GroupId::parse("0195a2b4-7c1d-7e3f-8a9b-0000000000a3", "id").expect("id");
    let new = header(1, 10, cy, &[(cy, true), (ann, false)]).replace(GROUP, &latest.to_string());
    setup
        .add(cy, input(new, &[cy, ann]))
        .await
        .expect("created");
    let first = repository
        .page(ann.user_id, since, 2)
        .await
        .expect("read")
        .expect("vault");
    assert_eq!(first.groups, tied.groups);
    assert_eq!(first.position, tied.position);
    assert!(first.more);
    let next = repository
        .page(
            ann.user_id,
            Since {
                after: Some(first.position),
                after_group: first.after_group,
                ..since
            },
            1,
        )
        .await
        .expect("read")
        .expect("vault");
    assert_eq!(next.groups.len(), 1);
    assert_eq!(next.groups[0].id, latest);
    assert!(!next.more);
}

#[tokio::test]
async fn a_stale_sharing_key_save_does_not_change_the_page() {
    let setup = setup().await;
    setup.group().await;
    let store = &setup.harness.fakes.store;
    let user = setup.ann.user_id;
    let before = store.page(user, Since::default(), 10).await.expect("page");
    let mut stale = SharingRepository::find(store.as_ref(), user)
        .await
        .expect("read")
        .expect("sharing key");
    stale.revision += 1;
    stale.created_at += jiff::SignedDuration::from_secs(1);
    stale.public_key.signing = SigningKey::parse(&encode(&[9; 32]), "signing").expect("key");
    assert!(!store.save(&stale).await.expect("stale"));
    let after = store.page(user, Since::default(), 10).await.expect("page");
    assert_eq!(before, after);
}

#[tokio::test]
async fn a_page_requires_a_positive_limit() {
    let setup = setup().await;
    let store = &setup.harness.fakes.store;
    let error = store
        .page(setup.ann.user_id, Since::default(), 0)
        .await
        .expect_err("invalid limit");
    assert_eq!(field(&error), "limit");
}

#[tokio::test]
async fn a_new_member_gets_all_past_keys_on_the_second_page_too() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    setup.group().await;
    let seats = [(ann, true), (bob, false)];
    setup
        .change(
            ann,
            wrapping(input(header(2, 11, ann, &seats), &[ann, bob]), 10),
        )
        .await
        .expect("rotated");
    let marker = setup
        .sharing
        .page(cy, Since::default())
        .await
        .expect("page")
        .position;
    let other = header(1, 10, cy, &[(cy, true)]).replace(GROUP, OTHER_GROUP);
    setup.add(cy, input(other, &[cy])).await.expect("created");
    let seats = [(ann, true), (bob, false), (cy, false)];
    setup
        .change(ann, input(header(3, 11, ann, &seats), &[cy]))
        .await
        .expect("invited");
    let latest = setup
        .change(
            ann,
            wrapping(input(header(4, 12, ann, &seats), &[ann, bob, cy]), 11),
        )
        .await
        .expect("rotated");
    let since = Since {
        since: marker,
        ..Since::default()
    };
    let repo = &setup.sharing.sharing;
    let first = repo
        .page(cy.user_id, since, 1)
        .await
        .expect("read")
        .expect("vault");
    assert!(first.more);
    assert_eq!(first.groups[0].id.to_string(), OTHER_GROUP);
    let next = repo
        .page(
            cy.user_id,
            Since {
                after: Some(first.position),
                ..since
            },
            1,
        )
        .await
        .expect("read")
        .expect("vault");
    assert!(!next.more);
    assert_eq!(latest.past.len(), 2);
    assert_eq!(next.groups[0].past, latest.past);
    let known = setup.sharing.page(ann, since).await.expect("page");
    assert_eq!(known.groups[0].past, latest.past[1..]);
}

#[tokio::test]
async fn a_known_group_gets_only_new_headers() {
    let setup = setup().await;
    let (ann, bob) = (&setup.ann, &setup.bob);
    setup.group().await;
    let seats = [(ann, true), (bob, false)];
    let second = setup
        .change(ann, input(header(2, 10, ann, &seats), &[]))
        .await
        .expect("changed");
    let mark = setup
        .sharing
        .page(bob, Since::default())
        .await
        .expect("read")
        .position;
    let third = setup
        .change(ann, input(header(3, 10, ann, &seats), &[]))
        .await
        .expect("changed");
    let since = Since {
        after_group: None,
        since: mark,
        seen: Some(mark),
        after: None,
    };
    let known = setup.sharing.page(bob, since).await.expect("known");
    assert_eq!(
        known.groups[0].headers,
        [second.headers[0].clone(), third.headers[0].clone()]
    );
    let open = setup
        .sharing
        .page(
            bob,
            Since {
                seen: None,
                ..since
            },
        )
        .await
        .expect("latest");
    assert_eq!(open.groups[0].headers, [third.headers[0].clone()]);
    let future = setup
        .sharing
        .group(bob, id(), Some(i64::MAX), None)
        .await
        .expect("current group");
    assert!(future.headers.is_empty());
}

#[tokio::test]
async fn a_lost_group_is_named_once() {
    let setup = setup().await;
    setup.group().await;
    let page = setup
        .sharing
        .page(&setup.bob, Since::default())
        .await
        .expect("initial");
    setup.sharing.leave(&setup.bob, id()).await.expect("left");
    let lost = setup
        .sharing
        .page(
            &setup.bob,
            Since {
                since: page.position,
                ..Since::default()
            },
        )
        .await
        .expect("lost");
    assert_eq!(lost.gone, [id()]);
    assert!(lost.groups.is_empty());
    let next = setup
        .sharing
        .page(
            &setup.bob,
            Since {
                since: lost.position,
                ..Since::default()
            },
        )
        .await
        .expect("caught up");
    assert!(next.gone.is_empty());
}

#[tokio::test]
async fn a_page_requires_a_vault_and_nonnegative_positions() {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER)).await;
    let caller = harness.root().await;
    let sharing = harness.auth.sharing();
    for (since, expected) in [
        (
            Since {
                since: -1,
                ..Since::default()
            },
            "since",
        ),
        (
            Since {
                after: Some(-1),
                ..Since::default()
            },
            "after",
        ),
        (
            Since {
                seen: Some(-1),
                ..Since::default()
            },
            "seen",
        ),
    ] {
        let error = sharing
            .page(&caller, since)
            .await
            .expect_err("bad position");
        assert_eq!(field(&error), expected);
    }
    let pending = caller.clone().pending(true);
    assert!(matches!(
        sharing.page(&pending, Since::default()).await,
        Err(AuthError::AccountPending)
    ));
    assert!(matches!(
        sharing.page(&caller, Since::default()).await,
        Err(AuthError::VaultMissing)
    ));
    assert_eq!(
        sharing
            .sharing
            .page(caller.user_id, Since::default(), 2)
            .await
            .expect("read"),
        None
    );
}
