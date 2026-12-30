//! A group that does not open and the server's renewal of everybody's groups.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use rsauth::ports::SharingRepository;
use rsauth::vault::{Access, GroupHeader, KeyRing, Operation, OsRandom, People, to_changes};
use rsauth::{
    AuthError, AuthResult, Changed, GroupChanges, GroupId, GroupItem, GroupPage, Membership,
    PersonKey, RsAuth, SharingKey, Since, UserId,
};

use crate::ring::device::{Device, Team, group_id};
use crate::ring::{CHILD, OTHER, ROOT, create, make_shared, renew};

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

/// Root (first in `team`) and Carol manage [`ROOT`], in which Carol stores a group whose slot does
/// not open. Dana left [`ROOT`] and [`OTHER`], which Root alone manages.
async fn an_unreadable_inner_group(team: &mut Team) {
    let Team { auth, a, c, d, .. } = team;
    make_shared(auth, a, ROOT, vec![c.id(), d.id()]).await;
    make_shared(auth, a, OTHER, vec![d.id()]).await;
    for (device, group) in [(&*c, ROOT), (d, ROOT), (d, OTHER)] {
        device.accept(auth, group).await;
    }
    let managers = Operation::Managers {
        group: ROOT.to_owned(),
        people: vec![c.id()],
    };
    a.act(auth, &[managers]).await;
    assert!(c.read(auth).await.is_empty());
    let plan = c
        .prepare(auth, &[create(CHILD, Some(ROOT))], &mut People::new())
        .await
        .unwrap()
        .unwrap();
    let mut request = plan.request().clone();
    let slot = request.groups[0].slot.as_mut().unwrap();
    let middle = slot.len() / 2;
    let other = if &slot[middle..=middle] == "A" {
        "B"
    } else {
        "A"
    };
    slot.replace_range(middle..=middle, other);
    auth.sharing()
        .change_groups(&c.principal, &to_changes(request))
        .await
        .expect("stored");
    for group in [ROOT, OTHER] {
        auth.sharing()
            .leave(&d.principal, group_id(group))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn the_job_renews_beside_an_inner_group_that_does_not_open() {
    let access = [
        Access::Server,
        Access::Server,
        Access::EndToEnd,
        Access::Server,
    ];
    let mut team = Team::with_source(access, &mut OsRandom).await;
    an_unreadable_inner_group(&mut team).await;
    let before = epoch(&team.auth, &team.a, OTHER).await;
    let renewal = team.auth.renew_shared_groups().await.unwrap();
    assert_eq!((renewal.saved, renewal.failed), (1, 1));
    assert_eq!(epoch(&team.auth, &team.a, OTHER).await, before + 1);
}

#[tokio::test]
async fn a_new_device_renews_beside_an_inner_group_that_does_not_open() {
    let mut team = Team::new(Access::EndToEnd).await;
    an_unreadable_inner_group(&mut team).await;
    let Team { auth, mut a, .. } = team;
    a.ring = KeyRing::new();
    assert_eq!(a.read(&auth).await.len(), 1);
    let chores = a.ring.chores(a.caller(), &a.trust).unwrap();
    assert_eq!(chores, [renew(OTHER)]);
    // The parent waits with it, also for a change the person asks for.
    let plan = a.prepare(&auth, &[renew(ROOT)], &mut People::new()).await;
    assert!(plan.is_err());
    a.act(&auth, &chores).await;
}

/// The sharing storage with faults on the next calls.
struct Faulty {
    inner: Arc<dyn SharingRepository>,
    reads: Arc<AtomicUsize>,
    conflicts: Arc<AtomicUsize>,
}

fn spend(counter: &AtomicUsize) -> bool {
    let left = counter.load(Ordering::SeqCst);
    counter.store(left.saturating_sub(1), Ordering::SeqCst);
    left > 0
}

#[async_trait]
impl SharingRepository for Faulty {
    async fn find(&self, user: UserId) -> AuthResult<Option<SharingKey>> {
        if spend(&self.reads) {
            return Err(AuthError::internal("test.read.failed", "no connection"));
        }
        self.inner.find(user).await
    }

    async fn save(&self, key: &SharingKey) -> AuthResult<bool> {
        self.inner.save(key).await
    }

    async fn public_keys(&self, users: &[UserId]) -> AuthResult<Vec<PersonKey>> {
        self.inner.public_keys(users).await
    }

    async fn change_groups(&self, changes: &GroupChanges) -> AuthResult<Changed> {
        if spend(&self.conflicts) {
            return Err(AuthError::SharingConflict);
        }
        self.inner.change_groups(changes).await
    }

    async fn page(
        &self,
        user: UserId,
        since: Since,
        limit: usize,
    ) -> AuthResult<Option<GroupPage>> {
        self.inner.page(user, since, limit).await
    }

    async fn due(
        &self,
        since: i64,
        after: Option<UserId>,
        except: &[UserId],
    ) -> AuthResult<(i64, Vec<UserId>)> {
        self.inner.due(since, after, except).await
    }

    async fn membership(&self, group: GroupId, user: UserId) -> AuthResult<Option<Membership>> {
        self.inner.membership(group, user).await
    }

    async fn view(
        &self,
        id: GroupId,
        user: UserId,
        from: Option<i64>,
        past: Option<i64>,
    ) -> AuthResult<Option<GroupItem>> {
        self.inner.view(id, user, from, past).await
    }

    async fn accept(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        self.inner.accept(group, user).await
    }

    async fn leave(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        self.inner.leave(group, user).await
    }

    async fn decline_all(&self, user: UserId) -> AuthResult<usize> {
        self.inner.decline_all(user).await
    }

    async fn rejoin(&self, group: GroupId, user: UserId) -> AuthResult<bool> {
        self.inner.rejoin(group, user).await
    }

    async fn remove(&self, groups: &[GroupId]) -> AuthResult<usize> {
        self.inner.remove(groups).await
    }
}

/// The first call fails, and as many of the next ones as `conflicts` says meet a conflict. Returns
/// whether the third call and the ones after it renewed the group.
async fn renewed_after_conflicts(conflicts: usize) -> bool {
    let (reads, open) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (auth, _) = Team::over(|inner| {
        Arc::new(Faulty {
            inner,
            reads: reads.clone(),
            conflicts: open.clone(),
        })
    })
    .await;
    let mut team = Team::register(auth, [Access::Server; 4], &mut OsRandom).await;
    let auth = &team.auth;
    assert_eq!(auth.renew_shared_groups().await.unwrap().failed, 0);
    shared_and_left(auth, &mut team.a, &team.d, ROOT).await;
    let before = epoch(auth, &team.a, ROOT).await;
    reads.store(1, Ordering::SeqCst);
    assert_eq!(auth.renew_shared_groups().await.unwrap().failed, 1);
    open.store(conflicts, Ordering::SeqCst);
    for _ in 0..4 {
        let renewal = auth.renew_shared_groups().await.unwrap();
        assert_eq!(renewal.failed, 0);
    }
    epoch(auth, &team.a, ROOT).await > before
}

#[tokio::test]
async fn a_conflict_counts_as_one_of_three_tries() {
    assert!(renewed_after_conflicts(1).await);
    assert!(!renewed_after_conflicts(2).await);
}
