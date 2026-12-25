use crate::testing::SERVER;
use serde_json::json;

use super::*;
use crate::ports::Digest;
use crate::services::UserChanges;
use crate::services::fixture::{Harness, PASSWORD};
use crate::services::{NewVault, Rotation, SlotInput};
use crate::testing::Fakes;
use crate::values::Role;
use crate::values::base64::encode;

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

fn vault() -> NewVault {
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
    )
}

fn key(revision: i64, byte: u8) -> SharingInput {
    SharingInput::new(
        revision,
        encode(&[1; 32]),
        kid(1),
        (
            SHARING_SCHEME.into(),
            encode(&[byte; 1216]),
            encode(&[byte; 32]),
        ),
        encode(&[byte; 73]),
        encode(&[byte; 80]),
    )
}

async fn setup() -> Setup {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER).vault(true)).await;
    let ann = harness.root().await;
    let mut others = Vec::new();
    for name in ["bob", "cyd"] {
        harness.create(&ann, name, Role::User).await;
        let signed = harness.login(name, PASSWORD).await.expect("signed in");
        others.push(harness.principal(&signed).await);
    }
    let cy = others.pop().expect("cy");
    let bob = others.pop().expect("bob");
    let sharing = harness.auth.sharing().expect("vault on").clone();
    let vaults = harness.auth.vault().expect("vault on");
    for (index, who) in [&ann, &bob, &cy].into_iter().enumerate() {
        vaults.create(who, vault()).await.expect("vault");
        let byte = u8::try_from(index).expect("small") + 1;
        sharing.save(who, key(0, byte)).await.expect("sharing key");
    }
    Setup {
        harness,
        sharing,
        ann,
        bob,
        cy,
    }
}

/// A header signed by `signer`, with managers first in `members`.
fn header(epoch: i64, key: u8, signer: &Principal, members: &[(&Principal, bool)]) -> String {
    json!({
        "scheme": GROUP_SCHEME,
        "group": GROUP,
        "epoch": epoch,
        "kid": kid(key),
        "check": "x",
        "previous": null,
        "signer": signer.user_id.to_string(),
        "members": members
            .iter()
            .map(|(who, manager)| json!({
                "account": who.user_id.to_string(),
                "fingerprint": "x",
                "signing": "x",
                "manager": manager,
            }))
            .collect::<Vec<_>>(),
    })
    .to_string()
}

fn input(header: String, grants: &[&Principal]) -> GroupInput {
    let grants = grants
        .iter()
        .map(|who| (who.user_id.to_string(), encode(&[7; 1193])))
        .collect();
    GroupInput::new(header, encode(&[9; 64]), encode(&[1; 32]), grants)
}

fn proof() -> String {
    encode(&[1; 32])
}

fn past() -> String {
    encode(&[3; 73])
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
    /// Ann's group with Bob.
    async fn group(&self) -> GroupView {
        let header = header(1, 10, &self.ann, &[(&self.ann, true), (&self.bob, false)]);
        self.sharing
            .create(&self.ann, input(header, &[&self.ann, &self.bob]))
            .await
            .expect("created");
        self.sharing.accept(&self.bob, id()).await.expect("joined");
        self.sharing
            .group(&self.ann, id(), Some(1))
            .await
            .expect("read")
    }

    async fn change(&self, who: &Principal, input: GroupInput) -> AuthResult<GroupView> {
        self.sharing.change(who, id(), input).await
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
    unknown.scheme = "rsauth/sharing/v9".into();
    let error = setup.sharing.save(&setup.ann, unknown).await;
    assert_eq!(field(&error.expect_err("scheme")), "publicKey.scheme");
}

#[tokio::test]
async fn a_sharing_key_needs_a_vault() {
    let harness = Harness::with(AuthConfig::builder().public_url(SERVER).vault(true)).await;
    let caller = harness.root().await;
    let sharing = harness.auth.sharing().expect("vault on");
    let error = sharing.save(&caller, key(0, 1)).await;
    assert!(matches!(error, Err(AuthError::VaultMissing)));
    let error = sharing.get(&caller).await;
    assert!(matches!(error, Err(AuthError::SharingMissing)));
}

#[tokio::test]
async fn pending_accounts_and_disabled_people_are_left_out() {
    let setup = setup().await;
    let pending = setup.ann.clone().pending(true);
    let error = setup.sharing.groups(&pending).await;
    assert!(matches!(error, Err(AuthError::AccountPending)));

    let bob = setup.bob.user_id;
    let person = setup.sharing.person(&setup.ann, bob).await;
    assert_eq!(person.expect("bob").signing.as_str(), encode(&[2; 32]));
    let patch = UserChanges::new().disabled(true);
    setup
        .harness
        .admin
        .update(&setup.ann, bob, patch)
        .await
        .expect("disabled");
    let error = setup.sharing.person(&setup.ann, bob).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));
    let header = header(
        1,
        10,
        &setup.ann,
        &[(&setup.ann, true), (&setup.bob, false)],
    );
    let input = input(header, &[&setup.ann, &setup.bob]);
    let error = setup.sharing.create(&setup.ann, input).await;
    assert_eq!(field(&error.expect_err("disabled")), "header");
}

#[tokio::test]
async fn members_read_a_group_and_others_do_not_see_it() {
    let setup = setup().await;
    let made = setup.group().await;
    assert_eq!((made.group.epoch, made.headers.len()), (1, 1));
    let read = setup.sharing.group(&setup.bob, id(), None).await;
    assert_eq!(read.expect("member").group, made.group);
    let error = setup.sharing.group(&setup.cy, id(), None).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));
    let place = setup.sharing.membership(id(), setup.cy.user_id).await;
    assert_eq!(place.expect("read"), None);
    let place = setup.sharing.membership(id(), setup.bob.user_id).await;
    let place = place.expect("read").expect("member");
    assert!(!place.manager);
    assert_eq!(place.status().kid.as_str(), kid(10));
    assert_eq!(
        setup.sharing.groups(&setup.bob).await.expect("listed"),
        [place]
    );
}

#[tokio::test]
async fn a_new_group_is_checked() {
    let setup = setup().await;
    let (ann, bob) = (&setup.ann, &setup.bob);
    let both = [(ann, true), (bob, false)];
    let cases = [
        ("header", input("{}".into(), &[ann])),
        ("header", input(header(2, 10, ann, &both), &[ann, bob])),
        ("header", input(header(1, 10, bob, &both), &[ann, bob])),
        ("header", input(header(1, 10, ann, &[(ann, false)]), &[ann])),
        ("header", input(header(1, 10, ann, &[(bob, true)]), &[bob])),
        (
            "header",
            input(header(1, 10, ann, &[(ann, true), (ann, true)]), &[ann]),
        ),
        ("grants", input(header(1, 10, ann, &both), &[ann])),
        (
            "grants",
            input(header(1, 10, ann, &[(ann, true)]), &[ann, bob]),
        ),
        (
            "grants",
            input(header(1, 10, ann, &[(ann, true)]), &[ann, ann]),
        ),
        (
            "wrap",
            input(header(1, 10, ann, &both), &[ann, bob]).wrap(past()),
        ),
    ];
    for (index, (expected, input)) in cases.into_iter().enumerate() {
        let error = setup.sharing.create(ann, input).await.expect_err("refused");
        assert_eq!(field(&error), expected, "case {index}");
    }
    setup.group().await;
    let again = input(header(1, 11, bob, &[(bob, true)]), &[bob]);
    let error = setup.sharing.create(bob, again).await;
    assert!(matches!(error, Err(AuthError::SharingConflict)));
}

#[tokio::test]
async fn adding_keeps_the_key_and_removing_needs_a_new_one() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    setup.group().await;
    let all = [(ann, true), (bob, false), (cy, false)];

    let extra = input(header(2, 10, ann, &all), &[bob, cy]);
    let error = setup.change(ann, extra).await.expect_err("has the key");
    assert_eq!(field(&error), "grants");
    let added = setup.change(ann, input(header(2, 10, ann, &all), &[cy]));
    assert_eq!(added.await.expect("added").group.members.len(), 3);
    let joined = setup.sharing.group(cy, id(), None).await.expect("joined");
    assert_eq!(joined.headers.len(), 1, "from the epoch that added them");
    let whole = setup.sharing.group(cy, id(), Some(1)).await.expect("all");
    assert_eq!(whole.headers.len(), 2);

    let without = [(ann, true), (cy, false)];
    let kept = input(header(3, 10, ann, &without), &[]);
    let error = setup.change(ann, kept).await.expect_err("same key");
    assert_eq!(field(&error), "header");
    let unwrapped = input(header(3, 11, ann, &without), &[ann, cy]);
    let error = setup.change(ann, unwrapped).await.expect_err("no past key");
    assert_eq!(field(&error), "wrap");
    let partial = input(header(3, 11, ann, &without), &[ann]).wrap(past());
    let error = setup.change(ann, partial).await.expect_err("cy has none");
    assert_eq!(field(&error), "grants");

    let renewed = input(header(3, 11, ann, &without), &[ann, cy]).wrap(past());
    let view = setup.change(ann, renewed).await.expect("removed");
    assert_eq!(view.group.kid.as_str(), kid(11));
    assert_eq!(view.past.len(), 1);
    let error = setup.sharing.group(bob, id(), None).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));

    let reused = input(header(4, 10, ann, &without), &[ann, cy]).wrap(past());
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
    let error = setup.sharing.delete(bob, id(), &proof()).await;
    assert!(matches!(error, Err(AuthError::Forbidden { .. })));
    let error = setup.change(cy, input(header(2, 10, cy, &[(cy, true)]), &[]));
    assert!(matches!(error.await, Err(AuthError::NotFound { .. })));
    let error = setup.change(ann, input(header(3, 10, ann, &taken), &[]));
    assert!(matches!(error.await, Err(AuthError::SharingConflict)));
    let other = GroupId::parse(OTHER_GROUP, "id").expect("valid");
    let error = setup.sharing.delete(ann, other, &proof()).await;
    assert!(matches!(error, Err(AuthError::NotFound { .. })));

    let made = setup.change(ann, input(header(2, 10, ann, &taken), &[]));
    made.await.expect("bob manages");
    setup
        .sharing
        .delete(bob, id(), &proof())
        .await
        .expect("deleted");
    let error = setup.sharing.group(ann, id(), None).await;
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
    assert_eq!(field(&error), "header");
    let renewed = input(header(2, 11, ann, &alone), &[ann]).wrap(past());
    setup.change(ann, renewed).await.expect("renewed");
    setup.sharing.leave(ann, id()).await.expect("the last one");
    assert!(!setup.sharing.remove(id()).await.expect("gone already"));
}

#[tokio::test]
async fn encryption_stays_on_while_sharing() {
    let setup = setup().await;
    setup.group().await;
    let vaults = setup.harness.auth.vault().expect("vault on");
    let disable = |who: Principal| async move {
        vaults
            .disable(&who, 1, &encode(&[1; 32]), &encode(&[5; 32]))
            .await
    };
    let error = vaults.check_disable(&setup.bob).await;
    assert!(matches!(error, Err(AuthError::SharingActive)));
    let error = disable(setup.bob.clone()).await;
    assert!(matches!(error, Err(AuthError::SharingActive)));
    setup.sharing.leave(&setup.bob, id()).await.expect("left");
    vaults.check_disable(&setup.bob).await.expect("free");
    disable(setup.bob.clone()).await.expect("off");
    let error = setup.sharing.get(&setup.bob).await;
    assert!(matches!(error, Err(AuthError::SharingMissing)));
}

#[tokio::test]
async fn changing_a_group_needs_the_vault_proof() {
    let setup = setup().await;
    let ann = &setup.ann;
    let wrong = |mut input: GroupInput| {
        input.proof = encode(&[2; 32]);
        input
    };
    let members = [(ann, true)];
    let new = input(header(1, 10, ann, &members), &[ann]);
    let error = setup.sharing.create(ann, wrong(new)).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));
    setup.group().await;
    let renewed = input(header(2, 11, ann, &members), &[ann]).wrap(past());
    let error = setup.change(ann, wrong(renewed)).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));
    let error = setup.sharing.delete(ann, id(), &encode(&[2; 32])).await;
    assert!(matches!(error, Err(AuthError::ProofInvalid)));
    let kept = setup.sharing.group(ann, id(), None).await.expect("kept");
    assert_eq!(kept.group.epoch, 1);
}

#[tokio::test]
async fn a_rotation_carries_the_sharing_key() {
    let setup = setup().await;
    let ann = &setup.ann;
    let vaults = setup.harness.auth.vault().expect("vault on");
    let rotation = |sharing: Option<SharingInput>| {
        let mut next = vault();
        next.kid = kid(2);
        next.verifier = encode(&Fakes::new().tokens.sha256(&[2; 32]));
        let seal = encode(&[5; 32]);
        let mut rotation = Rotation::new(1, proof(), next, seal, encode(&[4; 73]));
        rotation.sharing = sharing;
        rotation
    };
    let moved = |revision: i64, under: u8| {
        let mut input = key(revision, 1);
        input.kid = kid(under);
        input
    };
    let error = vaults.rotate(ann, rotation(None)).await;
    assert_eq!(field(&error.expect_err("missing")), "sharing");
    let error = vaults.rotate(ann, rotation(Some(moved(1, 1)))).await;
    assert_eq!(field(&error.expect_err("old key")), "sharing.kid");
    let error = vaults.rotate(ann, rotation(Some(moved(0, 2)))).await;
    assert!(matches!(error, Err(AuthError::SharingConflict)));
    let stored = setup.sharing.get(ann).await.expect("unchanged");
    assert_eq!((stored.revision, stored.kid.as_str()), (1, kid(1).as_str()));

    let rotated = vaults.rotate(ann, rotation(Some(moved(1, 2)))).await;
    assert_eq!(rotated.expect("rotated").kid.as_str(), kid(2));
    let stored = setup.sharing.get(ann).await.expect("moved");
    assert_eq!((stored.revision, stored.kid.as_str()), (2, kid(2).as_str()));
}

#[tokio::test]
async fn an_invitation_gives_nothing_until_it_is_accepted() {
    let setup = setup().await;
    let (ann, bob) = (&setup.ann, &setup.bob);
    let vaults = setup.harness.auth.vault().expect("vault on");
    let header = header(1, 10, ann, &[(ann, true), (bob, true)]);
    let new = input(header, &[ann, bob]);
    setup.sharing.create(ann, new).await.expect("created");

    let listed = setup.sharing.groups(bob).await.expect("listed");
    assert!(!listed[0].accepted);
    let place = setup.sharing.membership(id(), bob.user_id).await;
    assert_eq!(place.expect("read"), None);
    let error = setup.sharing.delete(bob, id(), &proof()).await;
    assert!(matches!(error, Err(AuthError::Forbidden { .. })));
    // The invited manager is not one yet.
    let error = setup.sharing.leave(ann, id()).await;
    assert!(matches!(error, Err(AuthError::LastManager)));

    // Without Bob's consent their encryption can still be turned off.
    vaults.check_disable(bob).await.expect("free");
    vaults
        .disable(bob, 1, &proof(), &encode(&[5; 32]))
        .await
        .expect("off");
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
    let again = || input(header(2, 11, ann, &both), &[ann, bob]).wrap(past());
    let error = setup.change(ann, again()).await.expect_err("left");
    assert_eq!(field(&error), "header");

    setup.sharing.rejoin(bob, id()).await.expect("asked");
    setup.change(ann, again()).await.expect("invited");
    let listed = setup.sharing.groups(bob).await.expect("listed");
    assert!(!listed[0].accepted);
}

#[tokio::test]
async fn a_member_can_leave_after_the_last_manager_is_gone() {
    let setup = setup().await;
    let (ann, bob, cy) = (&setup.ann, &setup.bob, &setup.cy);
    let all = [(bob, true), (ann, false), (cy, false)];
    let new = input(header(1, 10, bob, &all), &[ann, bob, cy]);
    setup.sharing.create(bob, new).await.expect("created");
    setup.sharing.accept(cy, id()).await.expect("joined");
    let admin = &setup.harness.admin;
    admin.delete(ann, bob.user_id).await.expect("deleted");

    setup.sharing.leave(cy, id()).await.expect("left");
    let vaults = setup.harness.auth.vault().expect("vault on");
    vaults.check_disable(cy).await.expect("free");
}
