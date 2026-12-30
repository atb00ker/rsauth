//! A group that does not open and the server's renewal of everybody's groups.
use rsauth::RsAuth;
use rsauth::vault::{Access, GroupHeader, Operation, People, to_changes};

use crate::ring::device::{Device, Team, group_id};
use crate::ring::{CHILD, OTHER, ROOT};

async fn shared_and_left(auth: &RsAuth, owner: &mut Device, reader: &Device, id: &str) {
    owner
        .act(
            auth,
            &[
                Operation::Create {
                    group: id.to_owned(),
                    parent: None,
                },
                Operation::Share {
                    group: id.to_owned(),
                    people: vec![reader.id()],
                    inside: vec![],
                },
            ],
        )
        .await;
    reader.accept(auth, id).await;
    auth.sharing()
        .leave(&reader.principal, group_id(id))
        .await
        .unwrap();
}

async fn epoch(auth: &RsAuth, owner: &Device, id: &str) -> i64 {
    let item = auth
        .sharing()
        .group(&owner.principal, group_id(id), None, None)
        .await
        .unwrap();
    let head: GroupHeader = serde_json::from_str(&item.headers.last().unwrap().header).unwrap();
    head.epoch
}

#[tokio::test]
async fn an_invitation_that_does_not_open_stops_no_renewal() {
    let mut team = Team::new(Access::Server).await;
    let auth = &team.auth;
    // Bob's and Carol's groups wait for a new key: Dana left both.
    shared_and_left(auth, &mut team.b, &team.d, ROOT).await;
    shared_and_left(auth, &mut team.c, &team.d, OTHER).await;
    let before = (
        epoch(auth, &team.b, ROOT).await,
        epoch(auth, &team.c, OTHER).await,
    );
    // Somebody invites Bob into a group of their own with a grant that does not open.
    let operations = [
        Operation::Create {
            group: CHILD.to_owned(),
            parent: None,
        },
        Operation::Share {
            group: CHILD.to_owned(),
            people: vec![team.b.id()],
            inside: vec![],
        },
    ];
    let plan = team
        .a
        .prepare(auth, &operations, &mut People::new())
        .await
        .unwrap()
        .unwrap();
    let mut request = plan.request().clone();
    let own = request.groups[0]
        .grants
        .iter()
        .find(|grant| grant.account == team.a.id())
        .unwrap()
        .sealed
        .clone();
    for grant in &mut request.groups[0].grants {
        grant.sealed = own.clone();
    }
    auth.sharing()
        .change_groups(&team.a.principal, &to_changes(request))
        .await
        .expect("stored");

    let renewal = auth.renew_shared_groups().await.expect("the job goes on");
    assert_eq!((renewal.saved, renewal.failed), (2, 1));
    let after = (
        epoch(auth, &team.b, ROOT).await,
        epoch(auth, &team.c, OTHER).await,
    );
    assert_eq!(
        after,
        (before.0 + 1, before.1 + 1),
        "both groups got a new key"
    );
    // The account with the failed group is tried on the next two calls, then left alone.
    for _ in 0..2 {
        let renewal = auth.renew_shared_groups().await.expect("the job goes on");
        assert_eq!((renewal.saved, renewal.failed), (0, 1));
    }
    let renewal = auth.renew_shared_groups().await.expect("the job goes on");
    assert_eq!((renewal.saved, renewal.failed), (0, 0));
}
