use uuid::Uuid;

use crate::services::sharing::tests::{Setup, id, kid, proof, setup};
use crate::testing::sharing_batches::{input, member, private, shared};
use crate::values::base64::encode;
use crate::values::{GroupId, UserId};
use crate::{
    AuthError, Changed, ChangesInput, GroupChangeInput, GroupPage, PastInput, Since, TrustInput,
};

fn next(offset: u128) -> GroupId {
    GroupId::from(Uuid::from_u128(id().as_uuid().as_u128() + offset))
}

async fn page(setup: &Setup, user: UserId, since: i64) -> GroupPage {
    let principal = if user == setup.ann.user_id {
        &setup.ann
    } else {
        &setup.bob
    };
    setup
        .sharing
        .page(
            principal,
            Since {
                since,
                ..Since::default()
            },
        )
        .await
        .expect("page")
}

async fn start_parent(setup: &Setup) -> Changed {
    let ann = setup.ann.user_id;
    let bob = setup.bob.user_id;
    setup
        .sharing
        .change_groups(
            &setup.ann,
            &input(vec![
                private(id(), true, None),
                private(next(1), true, Some(id())),
            ]),
        )
        .await
        .expect("created private groups");

    setup
        .sharing
        .change_groups(
            &setup.ann,
            &input(vec![
                shared(
                    id(),
                    false,
                    ann,
                    (1, 10),
                    None,
                    vec![member(ann, true, false), member(bob, false, false)],
                    &[ann, bob],
                ),
                shared(
                    next(1),
                    false,
                    ann,
                    (1, 10),
                    Some((id(), 10)),
                    vec![member(ann, true, true)],
                    &[],
                ),
            ]),
        )
        .await
        .expect("shared parent and child")
}

fn rotated(mut change: GroupChangeInput) -> GroupChangeInput {
    change.past = Some(PastInput {
        kid: kid(10),
        wrap: encode(&[3; 73]),
    });
    change
}

#[tokio::test]
async fn a_first_share_with_groups_inside_is_one_number() {
    let setup = setup().await;
    let changed = start_parent(&setup).await;
    let page = page(&setup, setup.ann.user_id, changed.position - 1).await;
    assert_eq!(page.position, changed.position);
    assert_eq!(page.history, changed.history);
    assert_eq!(
        page.groups.iter().map(|group| group.id).collect::<Vec<_>>(),
        [id(), next(1)]
    );
    assert!(page.groups.iter().all(|group| group.own.is_none()));
    assert!(page.gone.is_empty());
}

#[tokio::test]
async fn half_a_request_saves_nothing() {
    let setup = setup().await;
    let before = page(&setup, setup.ann.user_id, 0).await;
    let changes = input(vec![
        private(id(), true, None),
        private(next(1), false, None),
    ]);
    let result = setup.sharing.change_groups(&setup.ann, &changes).await;
    assert!(matches!(result, Err(AuthError::SharingConflict)));
    assert_eq!(page(&setup, setup.ann.user_id, 0).await, before);
}

#[tokio::test]
async fn removing_somebody_replaces_all_keys_and_names_them_gone() {
    let setup = setup().await;
    start_parent(&setup).await;
    setup
        .sharing
        .accept(&setup.bob, id())
        .await
        .expect("accepted");
    let ann = setup.ann.user_id;
    let bob = setup.bob.user_id;
    let before = page(&setup, bob, 0).await;
    assert_eq!(before.groups.len(), 2);
    let root = rotated(shared(
        id(),
        false,
        ann,
        (2, 11),
        None,
        vec![member(ann, true, false)],
        &[ann],
    ));
    let child = rotated(shared(
        next(1),
        false,
        ann,
        (2, 12),
        Some((id(), 11)),
        vec![member(ann, true, true)],
        &[],
    ));
    let changed = setup
        .sharing
        .change_groups(&setup.ann, &input(vec![root, child]))
        .await
        .expect("renewed");
    let page_for_bob = page(&setup, bob, before.position).await;
    assert_eq!(page_for_bob.gone, [id(), next(1)]);
    assert!(page_for_bob.groups.is_empty());
    let owner = page(&setup, ann, changed.position - 1).await;
    assert!(owner.gone.is_empty());
    assert_eq!(owner.groups.len(), 2);
    assert_eq!(owner.groups[0].past[0].next_kid.as_str(), kid(11));
    assert_eq!(owner.groups[1].past[0].next_kid.as_str(), kid(12));
}

#[tokio::test]
async fn moving_an_inner_group_changes_only_it() {
    let setup = setup().await;
    let ann = setup.ann.user_id;
    let before = start_parent(&setup).await;
    let move_out = rotated(shared(
        next(1),
        false,
        ann,
        (2, 11),
        None,
        vec![member(ann, true, false)],
        &[ann],
    ));
    let changed = setup
        .sharing
        .change_groups(&setup.ann, &input(vec![move_out]))
        .await
        .expect("moved");
    let page = page(&setup, ann, before.position).await;
    assert_eq!(page.position, changed.position);
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].id, next(1));
    assert!(page.groups[0].slot.is_none());
    assert!(page.gone.is_empty());
}

#[tokio::test]
async fn a_deleted_private_group_can_come_back() {
    let setup = setup().await;
    let group = input(vec![private(id(), true, None)]);
    setup
        .sharing
        .change_groups(&setup.ann, &group)
        .await
        .expect("created");
    let delete = ChangesInput::new(proof(), Vec::new(), vec![id().to_string()]);
    let deleted = setup
        .sharing
        .change_groups(&setup.ann, &delete)
        .await
        .expect("deleted");
    assert_eq!(page(&setup, setup.ann.user_id, 0).await.gone, [id()]);
    setup
        .sharing
        .change_groups(&setup.ann, &group)
        .await
        .expect("recreated");
    let restored = page(&setup, setup.ann.user_id, deleted.position).await;
    assert_eq!(restored.groups[0].id, id());
    assert!(restored.gone.is_empty());
}

#[tokio::test]
async fn the_caller_becomes_accepted() {
    let setup = setup().await;
    let ann = setup.ann.user_id;
    let bob = setup.bob.user_id;
    let managers = vec![member(ann, true, false), member(bob, true, false)];
    let created = shared(
        id(),
        true,
        ann,
        (1, 10),
        None,
        managers.clone(),
        &[ann, bob],
    );
    setup
        .sharing
        .change_groups(&setup.ann, &input(vec![created]))
        .await
        .expect("invited");
    let standalone = shared(id(), false, bob, (2, 10), None, managers, &[]);
    let refused = setup
        .sharing
        .change_groups(&setup.bob, &input(vec![standalone]))
        .await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));

    setup
        .sharing
        .accept(&setup.bob, id())
        .await
        .expect("accepted parent");
    let members = vec![member(ann, true, true), member(bob, true, false)];
    let child = shared(
        next(1),
        true,
        ann,
        (1, 11),
        Some((id(), 10)),
        members.clone(),
        &[bob],
    );
    let invited = setup
        .sharing
        .change_groups(&setup.ann, &input(vec![child]))
        .await
        .expect("invited to child");
    let invitation = page(&setup, bob, invited.position - 1).await;
    assert!(!invitation.groups[0].accepted);

    let mut changed = shared(next(1), false, bob, (2, 11), Some((id(), 10)), members, &[]);
    changed.slot = None;
    let saved = setup
        .sharing
        .change_groups(&setup.bob, &input(vec![changed]))
        .await
        .expect("changed through accepted parent");
    let accepted = page(&setup, bob, invitation.position).await;
    assert_eq!(accepted.position, saved.position);
    assert!(accepted.groups[0].accepted);
    assert_eq!(accepted.groups[0].slot, invitation.groups[0].slot);
    assert!(accepted.gone.is_empty());
}

#[tokio::test]
async fn a_stale_trust_saves_nothing() {
    let setup = setup().await;
    let before = page(&setup, setup.ann.user_id, 0).await;
    let mut request = input(vec![private(id(), true, None)]);
    request.trust = Some(TrustInput {
        revision: 0,
        sealed: encode(&[1; 90]),
    });
    let error = setup.sharing.change_groups(&setup.ann, &request).await;
    assert!(matches!(error, Err(AuthError::SharingConflict)));
    assert_eq!(page(&setup, setup.ann.user_id, 0).await, before);
}

#[tokio::test]
async fn one_of_two_requests_at_once_is_a_conflict() {
    let setup = setup().await;
    let request = input(vec![private(id(), true, None)]);
    let (first, second) = tokio::join!(
        setup.sharing.change_groups(&setup.ann, &request),
        setup.sharing.change_groups(&setup.bob, &request),
    );
    assert!(matches!(
        (first, second),
        (Ok(_), Err(AuthError::SharingConflict)) | (Err(AuthError::SharingConflict), Ok(_))
    ));
    assert!(page(&setup, setup.ann.user_id, 0).await.gone.is_empty());
    assert!(page(&setup, setup.bob.user_id, 0).await.gone.is_empty());
}

#[tokio::test]
async fn places_include_the_private_owner_and_accepted_parent() {
    let setup = setup().await;
    let ann = setup.ann.user_id;
    let bob = setup.bob.user_id;
    start_parent(&setup).await;
    setup
        .sharing
        .change_groups(&setup.ann, &input(vec![private(next(2), true, None)]))
        .await
        .expect("private group");
    let own = setup
        .sharing
        .membership(next(2), ann)
        .await
        .expect("read")
        .expect("own");
    assert!(own.manager && own.accepted);
    assert_eq!(own.epoch, 0);
    assert!(
        setup
            .sharing
            .membership(next(1), bob)
            .await
            .expect("read")
            .is_none()
    );
    setup
        .sharing
        .accept(&setup.bob, id())
        .await
        .expect("accepted");
    let inherited = setup
        .sharing
        .membership(next(1), bob)
        .await
        .expect("read")
        .expect("parent place");
    assert_eq!(inherited.through, Some(id()));
    assert!(inherited.accepted && !inherited.manager);
}

#[tokio::test]
async fn a_shared_group_is_not_inside_a_private_one() {
    let setup = setup().await;
    let ann = setup.ann.user_id;
    setup
        .sharing
        .change_groups(&setup.ann, &input(vec![private(id(), true, None)]))
        .await
        .expect("created");
    let inner = shared(
        next(1),
        true,
        ann,
        (1, 11),
        Some((id(), 10)),
        vec![member(ann, true, false)],
        &[ann],
    );
    let error = setup
        .sharing
        .change_groups(&setup.ann, &input(vec![inner]))
        .await
        .expect_err("the parent is private");
    assert!(matches!(error, AuthError::SharingConflict), "{error:?}");
}
