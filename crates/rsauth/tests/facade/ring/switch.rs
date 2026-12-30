//! Turning on end-to-end encryption builds only on what the account accepted.
use rsauth::vault::{
    Access, Caller, Familiarity, Identity, KeyRing, OsRandom, People, PublicKey, VaultError,
    to_changes, to_page,
};
use rsauth::{RsAuth, Since};

use crate::ring::device::{Device, Team};
use crate::ring::rotation::rotate_with;
use crate::ring::{OTHER, ROOT, create, make_shared, renew, share};

const THIRD: &str = "0198c3d2-7890-7000-8000-000000000004";

fn familiarity(who: &Device, of: &Device) -> Familiarity {
    who.trust
        .familiarity(&of.id(), &of.identity.public())
        .unwrap()
}

/// `inviter` invites `invited` into `group` with a grant that does not open.
async fn broken_invitation(auth: &RsAuth, inviter: &mut Device, invited: &str, group: &str) {
    inviter.read(auth).await;
    let operations = [
        create(group, None),
        share(group, vec![invited.to_owned()], &[]),
    ];
    let plan = inviter
        .prepare(auth, &operations, &mut People::new())
        .await
        .unwrap()
        .unwrap();
    let mut input = to_changes(plan.request().clone());
    for change in &mut input.groups {
        for rsauth::GrantInput { account, sealed } in &mut change.grants {
            if account == invited {
                let middle = sealed.len() / 2;
                let other = if &sealed[middle..=middle] == "A" {
                    "B"
                } else {
                    "A"
                };
                sealed.replace_range(middle..=middle, other);
            }
        }
    }
    auth.sharing()
        .change_groups(&inviter.principal, &input)
        .await
        .unwrap();
}

/// `inviter` invites `invited` into OTHER and lists `friend` with another key than their own.
async fn invitation_listing_another_key(
    auth: &RsAuth,
    inviter: &mut Device,
    invited: &Device,
    friend: &Device,
) -> Identity {
    let listed_key = Identity::generate(&mut OsRandom, &friend.id()).unwrap();
    invitation_listing_key(auth, inviter, invited, (friend, listed_key.public())).await;
    listed_key
}

async fn invitation_listing_key(
    auth: &RsAuth,
    inviter: &mut Device,
    invited: &Device,
    (friend, listed): (&Device, PublicKey),
) {
    inviter.read(auth).await;
    let mut people = People::from([(friend.id(), Some(listed))]);
    let operations = [
        create(OTHER, None),
        share(OTHER, vec![invited.id(), friend.id()], &[]),
    ];
    let plan = inviter
        .prepare(auth, &operations, &mut people)
        .await
        .unwrap()
        .unwrap();
    inviter.send(auth, *plan).await.unwrap();
}

#[tokio::test]
async fn an_open_invitation_counts_for_nothing() {
    let Team {
        auth,
        a,
        mut b,
        c,
        mut d,
    } = Team::new(Access::Server).await;
    make_shared(&auth, &mut b, ROOT, vec![c.id()]).await;
    c.accept(&auth, ROOT).await;
    make_shared(&auth, &mut d, OTHER, vec![b.id(), a.id()]).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(!b.ring.group(OTHER).unwrap().accepted());

    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    assert_eq!(familiarity(&b, &c), Familiarity::Accepted);
    assert_eq!(familiarity(&b, &d), Familiarity::New);
    assert_eq!(familiarity(&b, &a), Familiarity::New);
    assert!(b.ring.group(OTHER).is_none());
    // Under the account's own trust the inviter is not known yet, so the invitation waits.
    let problems = b.read(&auth).await;
    assert!(matches!(
        problems.get(OTHER),
        Some(VaultError::Untrusted(_))
    ));
    assert!(b.ring.group(ROOT).is_some());

    b.accept(&auth, OTHER).await;
    b.trust
        .accept(&d.id(), &d.identity.public(), false)
        .unwrap();
    b.trust
        .accept(&a.id(), &a.identity.public(), false)
        .unwrap();
    b.save(&auth).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(b.ring.group(OTHER).unwrap().accepted());
}

#[tokio::test]
async fn a_waiting_invitation_does_not_stop_the_switch() {
    let Team {
        auth, mut b, mut d, ..
    } = Team::new(Access::Server).await;
    broken_invitation(&auth, &mut d, &b.id(), OTHER).await;
    assert!(b.read(&auth).await.contains_key(OTHER));
    broken_invitation(&auth, &mut d, &b.id(), THIRD).await;
    assert!(b.read(&auth).await.contains_key(THIRD));

    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    assert_eq!(b.access, Access::EndToEnd);
    assert_eq!(familiarity(&b, &d), Familiarity::New);
}

#[tokio::test]
async fn an_open_invitation_replaces_no_friends_key() {
    let Team {
        auth,
        mut b,
        c,
        mut d,
        ..
    } = Team::new(Access::Server).await;
    make_shared(&auth, &mut b, ROOT, vec![c.id()]).await;
    c.accept(&auth, ROOT).await;
    let listed_key = invitation_listing_another_key(&auth, &mut d, &b, &c).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(!b.ring.group(OTHER).unwrap().accepted());

    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    assert_eq!(familiarity(&b, &c), Familiarity::Accepted);
    assert_eq!(
        b.trust.familiarity(&c.id(), &listed_key.public()).unwrap(),
        Familiarity::Changed
    );
    b.read(&auth).await;
    let chores = b.ring.chores(b.caller(), &b.trust).unwrap();
    let renewed = b.prepare(&auth, &chores, &mut People::new()).await;
    assert!(renewed.is_ok(), "{:?}", renewed.err());
}

#[tokio::test]
async fn of_two_listed_keys_the_current_one_counts() {
    let Team {
        auth,
        mut b,
        c,
        mut d,
        ..
    } = Team::new(Access::Server).await;
    make_shared(&auth, &mut b, ROOT, vec![c.id()]).await;
    c.accept(&auth, ROOT).await;
    let listed_key = invitation_listing_another_key(&auth, &mut d, &b, &c).await;
    b.accept(&auth, OTHER).await;
    assert!(b.read(&auth).await.is_empty());
    assert!(b.ring.group(OTHER).unwrap().accepted());

    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    assert_eq!(familiarity(&b, &c), Familiarity::Accepted);
    assert_eq!(familiarity(&b, &d), Familiarity::Accepted);
    assert_eq!(
        b.trust.familiarity(&c.id(), &listed_key.public()).unwrap(),
        Familiarity::Changed
    );
    assert!(b.read(&auth).await.is_empty());
}

/// Turns on end-to-end encryption while two lists name different keys for `c`.
async fn close_with_two_keys(
    stop: bool,
    change: fn(&mut PublicKey, &Device),
) -> (RsAuth, Device, Device) {
    let Team {
        auth,
        mut b,
        c,
        mut d,
        ..
    } = Team::new(Access::Server).await;
    make_shared(&auth, &mut b, ROOT, vec![c.id()]).await;
    c.accept(&auth, ROOT).await;
    let mut listed = Identity::generate(&mut OsRandom, &c.id()).unwrap().public();
    change(&mut listed, &c);
    invitation_listing_key(&auth, &mut d, &b, (&c, listed)).await;
    b.accept(&auth, OTHER).await;
    b.trust.stop_on_change(stop);
    assert!(b.read(&auth).await.is_empty());
    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    (auth, b, c)
}

#[tokio::test]
async fn with_the_switch_on_neither_of_two_listed_keys_counts() {
    let changes: [fn(&mut PublicKey, &Device); 2] = [
        |_, _| {},
        |key, friend| key.signing = friend.identity.public().signing,
    ];
    for change in changes {
        let (auth, mut b, c) = close_with_two_keys(true, change).await;
        assert_eq!(familiarity(&b, &c), Familiarity::New);
        assert!(b.trust.held(&c.id()));
        assert!(b.read(&auth).await.is_empty());
        assert!(b.ring.writing(&b.keys, &b.trust, ROOT).is_none());
        let renewal = b.prepare(&auth, &[renew(ROOT)], &mut People::new()).await;
        assert!(matches!(renewal, Err(VaultError::KeyChanged(id)) if id == c.id()));

        b.trust.accept(&c.id(), &c.identity.public(), true).unwrap();
        b.save(&auth).await;
        b.act(&auth, &[renew(ROOT)]).await;
        assert!(b.ring.writing(&b.keys, &b.trust, ROOT).is_some());
        assert!(b.ring.writing(&b.keys, &b.trust, OTHER).is_none());
    }
}

#[tokio::test]
async fn with_the_switch_on_an_undisputed_key_still_counts() {
    let Team { auth, mut b, c, .. } = Team::new(Access::Server).await;
    make_shared(&auth, &mut b, ROOT, vec![c.id()]).await;
    c.accept(&auth, ROOT).await;
    b.trust.stop_on_change(true);
    assert!(b.read(&auth).await.is_empty());
    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    assert_eq!(familiarity(&b, &c), Familiarity::Accepted);
    assert!(!b.trust.held(&c.id()));
}

#[tokio::test]
async fn with_the_switch_on_two_listed_keys_hold_without_a_reported_one() {
    let Team {
        auth,
        mut b,
        c,
        mut d,
        ..
    } = Team::new(Access::Server).await;
    make_shared(&auth, &mut b, ROOT, vec![c.id()]).await;
    c.accept(&auth, ROOT).await;
    let listed = Identity::generate(&mut OsRandom, &c.id()).unwrap().public();
    invitation_listing_key(&auth, &mut d, &b, (&c, listed)).await;
    b.accept(&auth, OTHER).await;
    b.trust.stop_on_change(true);
    b.ring = KeyRing::new();
    let since = Since::default();
    let mut page = to_page(&auth.sharing().page(&b.principal, since).await.unwrap());
    for group in &mut page.groups {
        group.members.retain(|member| member.account != c.id());
    }
    let mut round = b.ring.begin(b.access, &b.trust);
    assert!(!round.add(&b.keys, page).unwrap());
    let caller = Caller {
        identity: &b.identity,
        keys: &b.keys,
        access: b.access,
    };
    let waiting = b.ring.apply(caller, &mut b.trust, round).unwrap();
    assert!(waiting.is_empty());

    rotate_with(&auth, &mut b, true, &mut OsRandom)
        .await
        .unwrap();
    assert!(b.trust.held(&c.id()));
    assert_eq!(b.trust.notices().count(), 1);
    assert!(b.read(&auth).await.is_empty());
    for group in [ROOT, OTHER] {
        assert!(b.ring.writing(&b.keys, &b.trust, group).is_none());
    }
}
