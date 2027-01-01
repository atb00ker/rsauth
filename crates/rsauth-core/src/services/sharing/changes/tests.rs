use super::*;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::entities::{
    MAX_GROUPS_INSIDE, MAX_INVITATIONS, MAX_INVITATIONS_FROM_ONE, MAX_MANAGED_GROUPS,
    MAX_PRIVATE_GROUPS,
};
use crate::services::sharing::changes::header::GROUP_SCHEME;
use crate::testing::FakeTokens;
use crate::values::base64::encode;

const ROOT: u128 = 10;
const CHILD: u128 = 11;
const OTHER: u128 = 12;
const ANN: u128 = 1;
const BOB: u128 = 2;
const CAL: u128 = 3;

fn account_id(id: u128) -> UserId {
    UserId::from(Uuid::from_u128(id))
}

fn group_id(id: u128) -> GroupId {
    GroupId::from(Uuid::from_u128(id))
}

fn text(byte: u8, len: usize) -> String {
    encode(&vec![byte; len])
}

fn key(byte: u8) -> Kid {
    Kid::parse(&text(byte, 16), "kid").unwrap()
}

fn grants(users: &[u128]) -> Vec<GrantInput> {
    users
        .iter()
        .map(|&id| GrantInput {
            account: account_id(id).to_string(),
            sealed: text(9, 1136),
        })
        .collect()
}

fn own(user: u128, manager: bool) -> Value {
    json!({ "account": account_id(user).to_string(), "manager": manager, "inherited": false,
        "fingerprint": text(21, 32), "signing": text(22, 32) })
}

fn inherited(user: u128) -> Value {
    let mut entry = own(user, true);
    entry["inherited"] = json!(true);
    entry
}

fn header(id: u128, epoch: i64, kid: u8, parent: Option<(u128, u8)>, people: Vec<Value>) -> Value {
    json!({
        "group": group_id(id).to_string(),
        "scheme": GROUP_SCHEME,
        "epoch": epoch,
        "kid": key(kid).as_str(),
        "check": text(20, 32),
        "signer": account_id(ANN).to_string(),
        "parent": parent.map(|(parent, kid)| json!({ "group": group_id(parent).to_string(), "kid":key(kid).as_str()})),
        "members": people
    })
}

fn signed(header: &Value) -> HeaderInput {
    HeaderInput {
        header: header.to_string(),
        signature: text(5, 64),
    }
}

fn shared(header: &Value, new: bool, recipients: &[u128]) -> GroupChangeInput {
    let mut change = GroupChangeInput::new(header["group"].as_str().unwrap(), new);
    change.headers.push(signed(header));
    change.grants = grants(recipients);
    change
}

fn private(id: u128, kid: u8, new: bool, parent: Option<u128>) -> GroupChangeInput {
    let mut change = GroupChangeInput::new(group_id(id).to_string(), new);
    change.own = Some(OwnSlotInput {
        kid: key(kid).as_str().to_owned(),
        sealed: text(7, 105),
        parent: parent.map(|id| group_id(id).to_string()),
    });
    change
}

fn row(header: &Value, members: &[(u128, bool, bool)]) -> StoredGroup {
    let head = Head::parse(&header.to_string()).unwrap();
    StoredGroup {
        epoch: head.epoch,
        kid: head.kid,
        parent: head.parent.map(|(id, _)| id),
        owner: None,
        header: Some(header.to_string()),
        members: members
            .iter()
            .map(|&(user, manager, accepted)| (account_id(user), (manager, accepted)))
            .collect(),
        left: BTreeSet::new(),
    }
}

fn private_row(kid: u8, owner: u128, parent: Option<u128>) -> StoredGroup {
    StoredGroup {
        epoch: 0,
        kid: key(kid),
        parent: parent.map(group_id),
        owner: Some(account_id(owner)),
        header: None,
        members: BTreeMap::new(),
        left: BTreeSet::new(),
    }
}

fn stored() -> StoredGroups {
    StoredGroups {
        vault: Some(StoredVault {
            kid: key(99),
            epoch: 3,
            verifier: Verifier::parse(&encode(&FakeTokens::default().sha256(&[8; 32])), "verifier")
                .unwrap(),
            server: true,
        }),
        revision: Some(7),
        active: [ANN, BOB, CAL].map(account_id).into_iter().collect(),
        ..StoredGroups::default()
    }
}

fn request(groups: Vec<GroupChangeInput>) -> ChangesInput {
    ChangesInput::new(text(8, 32), groups, Vec::new())
}

fn parse(input: &ChangesInput) -> AuthResult<GroupChanges> {
    GroupChanges::parse(
        input,
        account_id(ANN),
        Timestamp::UNIX_EPOCH,
        &FakeTokens::default(),
        None,
    )
}

fn check(state: &StoredGroups, groups: Vec<GroupChangeInput>) -> AuthResult<GroupWrites> {
    parse(&request(groups))?.check(state)
}

fn refuse(result: AuthResult<GroupWrites>, code: &str) {
    assert_eq!(result.unwrap_err().code(), code);
}

fn validate(input: &ChangesInput, field: &str) {
    assert!(
        matches!(parse(input), Err(AuthError::Validation { field: actual, .. }) if actual == field)
    );
}

fn root_header(epoch: i64, key: u8) -> Value {
    header(ROOT, epoch, key, None, vec![own(ANN, true)])
}

fn child_header(epoch: i64, kid: u8, parent_kid: u8) -> Value {
    header(
        CHILD,
        epoch,
        kid,
        Some((ROOT, parent_kid)),
        vec![inherited(ANN)],
    )
}

fn stored_pair() -> StoredGroups {
    let mut state = stored();
    state.groups.insert(
        group_id(ROOT),
        row(&root_header(1, 1), &[(ANN, true, true)]),
    );
    state
        .groups
        .insert(group_id(CHILD), row(&child_header(1, 2, 1), &[]));
    state
}

fn past(kid: u8) -> Option<PastInput> {
    Some(PastInput {
        kid: key(kid).as_str().to_owned(),
        wrap: text(6, 32),
    })
}

#[test]
fn an_empty_or_too_long_request_is_refused() {
    let mut input = request(
        (1..=MAX_CHANGES)
            .map(|id| private(id.try_into().unwrap(), 1, true, None))
            .collect(),
    );
    parse(&input).unwrap();
    input.delete.push(group_id(10_000).to_string());
    validate(&input, "groups");
    validate(&request(Vec::new()), "groups");
}

#[test]
fn a_group_is_named_once() {
    let mut input = request(vec![private(ROOT, 1, true, None)]);
    parse(&input).unwrap();
    input.delete.push(group_id(ROOT).to_string());
    validate(&input, "groups");
    input.delete.clear();
    input.groups.push(input.groups[0].clone());
    validate(&input, "groups");
    input.groups.clear();
    input.delete = vec![group_id(ROOT).to_string(); 2];
    validate(&input, "groups");
}

#[test]
fn a_group_is_private_or_shared() {
    let mut input = request(vec![private(ROOT, 1, true, None)]);
    parse(&input).unwrap();
    input.groups[0].headers.push(signed(&root_header(1, 1)));
    validate(&input, "groups");
    input.groups[0].headers.clear();
    input.groups[0].grants = grants(&[ANN]);
    validate(&input, "groups");
    input.groups[0].grants.clear();
    input.groups[0].slot = Some(text(7, 73));
    validate(&input, "groups");
    input.groups[0].slot = None;
    input.groups[0].own.as_mut().unwrap().parent = Some(group_id(ROOT).to_string());
    validate(&input, "groups");
    input.groups[0].own = None;
    validate(&input, "groups");
    input.groups[0] = shared(
        &header(ROOT, 1, 1, Some((ROOT, 1)), vec![inherited(ANN)]),
        true,
        &[],
    );
    validate(&input, "groups");
}

#[test]
fn two_headers_fit_together() {
    let mut input = request(vec![shared(&root_header(1, 1), true, &[ANN])]);
    input.groups[0].headers.push(signed(&root_header(2, 1)));
    let writes = parse(&input).unwrap().check(&stored()).unwrap();
    assert_eq!(
        writes.headers.iter().map(|row| row.1).collect::<Vec<_>>(),
        [1, 2]
    );
    for (field, invalid) in [
        ("epoch", json!(3)),
        ("kid", json!(key(2).as_str())),
        ("scheme", json!("wrong")),
        ("group", json!(group_id(OTHER).to_string())),
        ("signer", json!(account_id(BOB).to_string())),
        (
            "parent",
            json!({ "group": group_id(OTHER).to_string(), "kid": key(1).as_str() }),
        ),
        ("members", json!([own(ANN, true), own(ANN, true)])),
        (
            "members",
            json!(
                (1..=101)
                    .map(|person| own(person, true))
                    .collect::<Vec<_>>()
            ),
        ),
    ] {
        let mut altered = root_header(2, 1);
        altered[field] = invalid;
        input.groups[0].headers[1] = signed(&altered);
        validate(&input, "header");
    }
    input.groups[0].headers[1] = signed(&root_header(2, 1));
    input.groups[0].headers.push(signed(&root_header(3, 1)));
    validate(&input, "header");
    input.groups[0].headers.pop();
    let duplicate = input.groups[0].grants[0].clone();
    input.groups[0].grants.push(duplicate);
    validate(&input, "grants");
}

#[test]
fn inherited_needs_a_parent() {
    let mut accepted = child_header(1, 1, 1);
    let mut input = request(vec![shared(&accepted, true, &[])]);
    parse(&input).unwrap();
    accepted["members"][0]["manager"] = json!(false);
    input.groups[0].headers[0] = signed(&accepted);
    validate(&input, "header");
    accepted["members"][0]["manager"] = json!(true);
    accepted["parent"] = Value::Null;
    input.groups[0].headers[0] = signed(&accepted);
    validate(&input, "header");
}

#[test]
fn the_caller_stays_a_manager() {
    let mut input = request(vec![shared(&root_header(1, 1), true, &[ANN])]);
    parse(&input).unwrap();
    input.groups[0].headers[0] = signed(&header(
        ROOT,
        1,
        1,
        None,
        vec![own(ANN, false), own(BOB, true)],
    ));
    validate(&input, "header");
}

#[test]
fn a_wrong_proof_is_refused() {
    let mut state = stored();
    let mut input = request(vec![private(ROOT, 1, true, None)]);
    parse(&input).unwrap().check(&state).unwrap();
    assert!(!format!("{input:?}").contains(&input.proof));
    input.proof = text(9, 32);
    let changes = parse(&input).unwrap();
    refuse(changes.check(&state), "PROOF_INVALID");
    state.vault = None;
    refuse(changes.check(&state), "VAULT_MISSING");
}

#[test]
fn a_job_needs_the_vault_it_opened() {
    let mut state = stored();
    let input = request(vec![private(ROOT, 1, true, None)]);
    let changes = GroupChanges::parse(
        &input,
        account_id(ANN),
        Timestamp::UNIX_EPOCH,
        &FakeTokens::default(),
        Some(VaultStatus::new(key(99), 3)),
    )
    .unwrap();
    changes.check(&state).unwrap();
    state.vault.as_mut().unwrap().server = false;
    refuse(changes.check(&state), "VAULT_CLOSED");
    state.vault.as_mut().unwrap().server = true;
    state.vault.as_mut().unwrap().epoch = 4;
    refuse(changes.check(&state), "VAULT_CONFLICT");
    state.vault.as_mut().unwrap().epoch = 3;
    state.vault.as_mut().unwrap().kid = key(98);
    refuse(changes.check(&state), "VAULT_CONFLICT");
}

#[test]
fn new_has_to_be_true() {
    let mut state = stored();
    check(&state, vec![private(ROOT, 1, true, None)]).unwrap();
    refuse(
        check(&state, vec![private(ROOT, 1, false, None)]),
        "SHARING_CONFLICT",
    );
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    check(&state, vec![private(ROOT, 1, false, None)]).unwrap();
    refuse(
        check(&state, vec![private(ROOT, 1, true, None)]),
        "SHARING_CONFLICT",
    );
}

#[test]
fn only_a_manager_changes_a_group() {
    let mut state = stored_pair();
    let change = shared(&root_header(2, 1), false, &[]);
    check(&state, vec![change.clone()]).unwrap();
    let members = &mut state.groups.get_mut(&group_id(ROOT)).unwrap().members;
    members.insert(account_id(ANN), (true, false));
    refuse(check(&state, vec![change.clone()]), "FORBIDDEN");
    state
        .groups
        .get_mut(&group_id(ROOT))
        .unwrap()
        .members
        .remove(&account_id(ANN));
    refuse(check(&state, vec![change]), "ENTITY_NOT_FOUND");
}

#[test]
fn a_manager_of_the_parent_changes_an_inner_group() {
    let mut state = stored_pair();
    let change = shared(&child_header(2, 2, 1), false, &[]);
    check(&state, vec![change.clone()]).unwrap();
    state
        .groups
        .get_mut(&group_id(ROOT))
        .unwrap()
        .members
        .insert(account_id(ANN), (false, true));
    refuse(check(&state, vec![change]), "FORBIDDEN");
}

#[test]
fn only_three_levels() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    state
        .groups
        .insert(group_id(CHILD), private_row(2, ANN, Some(ROOT)));
    check(&state, vec![private(OTHER, 3, true, Some(CHILD))]).unwrap();
    refuse(
        check(
            &state,
            vec![
                private(OTHER, 3, true, Some(CHILD)),
                private(98, 4, true, Some(OTHER)),
            ],
        ),
        "SHARING_CONFLICT",
    );
    refuse(
        check(&state, vec![private(OTHER, 3, true, Some(98))]),
        "SHARING_CONFLICT",
    );
    refuse(
        check(&state, vec![private(ROOT, 1, false, Some(CHILD))]),
        "SHARING_CONFLICT",
    );
}

#[test]
fn moving_a_subtree_must_keep_every_descendant_within_three_levels() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(OTHER), private_row(4, ANN, None));
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    let moving = private(ROOT, 1, false, Some(OTHER));
    check(&state, vec![moving.clone()]).unwrap();
    state
        .groups
        .insert(group_id(CHILD), private_row(2, ANN, Some(ROOT)));
    check(&state, vec![moving.clone()]).unwrap();
    state
        .groups
        .insert(group_id(98), private_row(3, ANN, Some(CHILD)));
    refuse(check(&state, vec![moving]), "SHARING_CONFLICT");
}

#[test]
fn a_new_place_needs_a_manager_of_the_parent() {
    let mut state = stored();
    let change = private(CHILD, 2, true, Some(ROOT));
    check(&state, vec![change.clone(), private(ROOT, 1, true, None)]).unwrap();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    check(&state, vec![change.clone()]).unwrap();
    state.groups.get_mut(&group_id(ROOT)).unwrap().owner = Some(account_id(BOB));
    refuse(check(&state, vec![change]), "FORBIDDEN");
}

#[test]
fn a_shared_group_stays_shared() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    let change = private(ROOT, 1, false, None);
    check(&state, vec![change.clone()]).unwrap();
    state.groups.insert(
        group_id(ROOT),
        row(&root_header(1, 1), &[(ANN, true, true)]),
    );
    refuse(check(&state, vec![change]), "SHARING_CONFLICT");
}

#[test]
fn a_private_group_lies_only_in_a_private_one() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    let change = private(CHILD, 2, true, Some(ROOT));
    check(&state, vec![change.clone()]).unwrap();
    state.groups.insert(
        group_id(ROOT),
        row(&root_header(1, 1), &[(ANN, true, true)]),
    );
    refuse(check(&state, vec![change]), "SHARING_CONFLICT");
}

#[test]
fn a_new_private_key_names_the_one_before() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    let mut change = private(ROOT, 2, false, None);
    change.past = past(1);
    let writes = check(&state, vec![change.clone()]).unwrap();
    assert_eq!(writes.past[0].1.kid, key(1));
    assert_eq!(writes.past[0].1.next_kid, key(2));
    change.past = past(3);
    refuse(check(&state, vec![change.clone()]), "SHARING_CONFLICT");
    change.past = None;
    refuse(check(&state, vec![change]), "SHARING_CONFLICT");
}

#[test]
fn a_replaced_key_never_comes_back() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    let mut change = private(ROOT, 2, false, None);
    change.past = past(1);
    check(&state, vec![change.clone()]).unwrap();
    state.replaced.insert(group_id(ROOT));
    refuse(check(&state, vec![change]), "SHARING_CONFLICT");
}

#[test]
fn the_epoch_follows() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    check(&state, vec![shared(&root_header(1, 1), false, &[ANN])]).unwrap();
    refuse(
        check(&state, vec![shared(&root_header(2, 1), false, &[ANN])]),
        "SHARING_CONFLICT",
    );
    state.groups.insert(
        group_id(ROOT),
        row(&root_header(1, 1), &[(ANN, true, true)]),
    );
    check(&state, vec![shared(&root_header(2, 1), false, &[])]).unwrap();
    refuse(
        check(&state, vec![shared(&root_header(1, 1), false, &[])]),
        "SHARING_CONFLICT",
    );
}

#[test]
fn an_inner_group_copies_the_managers() {
    let state = stored_pair();
    let mut header = child_header(2, 2, 1);
    check(&state, vec![shared(&header, false, &[])]).unwrap();
    for field in ["fingerprint", "signing"] {
        let mut altered = header.clone();
        altered["members"][0][field] = json!(text(29, 32));
        refuse(
            check(&state, vec![shared(&altered, false, &[])]),
            "SHARING_CONFLICT",
        );
    }
    header["members"] = json!([inherited(ANN), inherited(BOB)]);
    refuse(
        check(&state, vec![shared(&header, false, &[])]),
        "SHARING_CONFLICT",
    );
}

#[test]
fn an_inner_group_names_the_parents_key() {
    let state = stored_pair();
    check(&state, vec![shared(&child_header(2, 2, 1), false, &[])]).unwrap();
    refuse(
        check(&state, vec![shared(&child_header(2, 2, 3), false, &[])]),
        "SHARING_CONFLICT",
    );
}

#[test]
fn a_parent_that_somebody_left_is_renewed_first() {
    let mut state = stored_pair();
    let change = shared(&child_header(2, 2, 1), false, &[]);
    check(&state, vec![change.clone()]).unwrap();
    let old = header(ROOT, 1, 1, None, vec![own(ANN, true), own(BOB, false)]);
    state
        .groups
        .insert(group_id(ROOT), row(&old, &[(ANN, true, true)]));
    refuse(check(&state, vec![change]), "SHARING_CONFLICT");
    let mut parent = shared(&root_header(2, 3), false, &[ANN]);
    parent.past = past(1);
    let mut child = shared(&child_header(2, 4, 3), false, &[]);
    child.past = past(2);
    child.slot = Some(text(7, 73));
    check(&state, vec![child, parent]).unwrap();
}

#[test]
fn a_removed_person_needs_a_new_key() {
    let mut state = stored();
    let old = header(ROOT, 1, 1, None, vec![own(ANN, true), own(BOB, false)]);
    state.groups.insert(
        group_id(ROOT),
        row(&old, &[(ANN, true, true), (BOB, false, false)]),
    );
    let mut renewed = shared(&root_header(2, 2), false, &[ANN]);
    renewed.past = past(1);
    check(&state, vec![renewed]).unwrap();
    refuse(
        check(&state, vec![shared(&root_header(2, 1), false, &[])]),
        "SHARING_CONFLICT",
    );
}

#[test]
fn leaving_a_parent_needs_a_new_key() {
    let state = stored_pair();
    let mut moving = shared(
        &header(CHILD, 2, 3, None, vec![own(ANN, true)]),
        false,
        &[ANN],
    );
    moving.past = past(2);
    check(&state, vec![moving]).unwrap();
    let same = shared(
        &header(CHILD, 2, 2, None, vec![own(ANN, true)]),
        false,
        &[ANN],
    );
    refuse(check(&state, vec![same]), "SHARING_CONFLICT");
}

#[test]
fn somebody_who_left_the_parent_needs_a_new_key() {
    let mut state = stored_pair();
    let old = header(ROOT, 1, 1, None, vec![own(ANN, true), own(BOB, false)]);
    state
        .groups
        .insert(group_id(ROOT), row(&old, &[(ANN, true, true)]));
    let mut parent = shared(&root_header(2, 3), false, &[ANN]);
    parent.past = past(1);
    let mut child = shared(&child_header(2, 4, 3), false, &[]);
    child.past = past(2);
    child.slot = Some(text(7, 73));
    check(&state, vec![parent.clone(), child.clone()]).unwrap();
    child.headers[0] = signed(&child_header(2, 2, 3));
    child.past = None;
    refuse(check(&state, vec![parent, child]), "SHARING_CONFLICT");
}

#[test]
fn adding_keeps_the_key() {
    let state = stored_pair();
    let next = header(ROOT, 2, 1, None, vec![own(ANN, true), own(BOB, false)]);
    let writes = check(&state, vec![shared(&next, false, &[BOB])]).unwrap();
    assert!(writes.past.is_empty());
    assert_eq!(writes.keep[0].user, account_id(ANN));
    assert!(writes.keep[0].grant.is_none());
    assert_eq!(writes.add[0].user, account_id(BOB));
    assert!(writes.add[0].grant.is_some());
    assert!(!writes.back.contains(&(account_id(BOB), group_id(CHILD))));
}

#[test]
fn grants_are_for_those_who_need_one() {
    let state = stored_pair();
    let next = header(ROOT, 2, 1, None, vec![own(ANN, true), own(BOB, false)]);
    check(&state, vec![shared(&next, false, &[BOB])]).unwrap();
    for users in [&[][..], &[ANN, BOB], &[BOB, CAL]] {
        refuse(
            check(&state, vec![shared(&next, false, users)]),
            "SHARING_CONFLICT",
        );
    }
}

#[test]
fn nobody_who_left_is_added() {
    let mut state = stored_pair();
    let next = header(ROOT, 2, 1, None, vec![own(ANN, true), own(BOB, false)]);
    let change = shared(&next, false, &[BOB]);
    check(&state, vec![change.clone()]).unwrap();
    state
        .groups
        .get_mut(&group_id(ROOT))
        .unwrap()
        .left
        .insert(account_id(BOB));
    refuse(check(&state, vec![change]), "LEFT_GROUP");
}

#[test]
fn a_slot_comes_when_something_about_it_changed() {
    let mut state = stored_pair();
    let mut child = shared(&child_header(2, 2, 1), false, &[]);
    check(&state, vec![child.clone()]).unwrap();
    child.slot = Some(text(7, 73));
    refuse(check(&state, vec![child]), "SHARING_CONFLICT");

    state.groups.remove(&group_id(CHILD));
    let mut child = shared(&child_header(1, 2, 1), true, &[]);
    child.slot = Some(text(7, 73));
    check(&state, vec![child.clone()]).unwrap();
    child.slot = None;
    refuse(check(&state, vec![child]), "SHARING_CONFLICT");
}

#[test]
fn what_is_inside_follows_a_first_share() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    state
        .groups
        .insert(group_id(CHILD), private_row(2, ANN, Some(ROOT)));
    let parent = shared(&root_header(1, 1), false, &[ANN]);
    let mut child = shared(&child_header(1, 2, 1), false, &[]);
    child.slot = Some(text(7, 73));
    let writes = check(&state, vec![parent.clone(), child]).unwrap();
    assert_eq!(writes.change.len(), 2);
    assert!(
        writes
            .change
            .iter()
            .all(|row| row.owner.is_none() && row.own.is_none())
    );
    assert!(writes.past.is_empty());
    refuse(check(&state, vec![parent]), "SHARING_CONFLICT");
}

#[test]
fn what_is_inside_follows_a_new_key() {
    let state = stored_pair();
    let mut parent = shared(&root_header(2, 3), false, &[ANN]);
    parent.past = past(1);
    let mut child = shared(&child_header(2, 4, 3), false, &[]);
    child.past = past(2);
    child.slot = Some(text(7, 73));
    check(&state, vec![parent.clone(), child.clone()]).unwrap();
    refuse(check(&state, vec![parent.clone()]), "SHARING_CONFLICT");
    child.headers[0] = signed(&child_header(2, 2, 3));
    child.past = None;
    refuse(check(&state, vec![parent, child]), "SHARING_CONFLICT");
}

#[test]
fn what_is_inside_follows_new_managers() {
    let state = stored_pair();
    let mut parent = root_header(2, 1);
    parent["members"][0]["signing"] = json!(text(23, 32));
    let parent = shared(&parent, false, &[]);
    let mut child = child_header(2, 2, 1);
    child["members"][0]["signing"] = json!(text(23, 32));
    check(&state, vec![parent.clone(), shared(&child, false, &[])]).unwrap();
    refuse(check(&state, vec![parent]), "SHARING_CONFLICT");
}

#[test]
fn what_moves_out_needs_nothing_from_the_parent() {
    let state = stored_pair();
    let mut parent = shared(&root_header(2, 3), false, &[ANN]);
    parent.past = past(1);
    let mut child = shared(
        &header(CHILD, 2, 4, None, vec![own(ANN, true)]),
        false,
        &[ANN],
    );
    child.past = past(2);
    let writes = check(&state, vec![parent, child]).unwrap();
    assert!(writes.change[1].parent.is_none());
    assert!(writes.change[1].slot.is_none());
}

#[test]
fn only_an_empty_private_group_is_deleted() {
    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    let mut input = request(Vec::new());
    input.delete.push(group_id(ROOT).to_string());
    let changes = parse(&input).unwrap();
    let writes = changes.check(&state).unwrap();
    assert_eq!(writes.delete, [group_id(ROOT)]);
    assert_eq!(writes.gone, [(account_id(ANN), group_id(ROOT))]);
    state
        .groups
        .insert(group_id(CHILD), private_row(2, ANN, Some(ROOT)));
    refuse(changes.check(&state), "SHARING_CONFLICT");
    state.groups.remove(&group_id(CHILD));
    state
        .groups
        .insert(group_id(ROOT), private_row(1, BOB, None));
    refuse(changes.check(&state), "ENTITY_NOT_FOUND");
    state.groups.insert(
        group_id(ROOT),
        row(&root_header(1, 1), &[(ANN, true, true)]),
    );
    refuse(changes.check(&state), "SHARING_CONFLICT");
    state.groups.remove(&group_id(ROOT));
    refuse(changes.check(&state), "SHARING_CONFLICT");
}

#[test]
fn added_people_need_an_active_account() {
    let mut state = stored_pair();
    let next = header(ROOT, 2, 1, None, vec![own(ANN, true), own(BOB, false)]);
    let change = shared(&next, false, &[BOB]);
    check(&state, vec![change.clone()]).unwrap();
    state.active.remove(&account_id(BOB));
    let error = check(&state, vec![change]);
    assert!(matches!(error, Err(AuthError::Validation { field, .. }) if field == "header"));
}

#[test]
fn limits_count_only_what_grows() {
    let mut state = stored();
    state.owned = MAX_PRIVATE_GROUPS - 1;
    let new = private(OTHER, 2, true, None);
    check(&state, vec![new.clone()]).unwrap();
    state.owned += 1;
    refuse(check(&state, vec![new.clone()]), "VALIDATION_ERROR");
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    let mut exchange = request(vec![new]);
    exchange.delete.push(group_id(ROOT).to_string());
    state.owned += 2;
    parse(&exchange).unwrap().check(&state).unwrap();

    let mut state = stored_pair();
    state.managed = MAX_MANAGED_GROUPS;
    let existing = shared(&root_header(2, 1), false, &[]);
    check(&state, vec![existing]).unwrap();
    let additional = shared(
        &header(OTHER, 1, 3, None, vec![own(ANN, true)]),
        true,
        &[ANN],
    );
    refuse(check(&state, vec![additional]), "VALIDATION_ERROR");

    let mut state = stored();
    state
        .groups
        .insert(group_id(ROOT), private_row(1, ANN, None));
    state
        .groups
        .extend((100..100 + MAX_GROUPS_INSIDE).map(|id| {
            (
                group_id(id.try_into().unwrap()),
                private_row(2, ANN, Some(ROOT)),
            )
        }));
    let additional = private(OTHER, 2, true, Some(ROOT));
    refuse(check(&state, vec![additional.clone()]), "VALIDATION_ERROR");
    state.groups.remove(&group_id(100));
    check(&state, vec![additional]).unwrap();
}

#[test]
fn invitations_are_limited_until_they_are_answered() {
    let mut state = stored_pair();
    let old = header(ROOT, 1, 1, None, vec![own(ANN, true), own(BOB, false)]);
    let seats = [(ANN, true, true), (BOB, false, false)];
    state.groups.insert(group_id(ROOT), row(&old, &seats));
    let invite = shared(
        &header(
            OTHER,
            1,
            3,
            None,
            vec![own(ANN, true), own(BOB, false), own(CAL, false)],
        ),
        true,
        &[ANN, BOB, CAL],
    );
    state.invited.insert(account_id(BOB), MAX_INVITATIONS - 1);
    check(&state, vec![invite.clone()]).unwrap();
    state.invited.insert(account_id(BOB), MAX_INVITATIONS);
    refuse(check(&state, vec![invite.clone()]), "VALIDATION_ERROR");

    // Of all of them, one account sends only its share.
    let mut many = vec![invite.clone()];
    state.invited.insert(account_id(BOB), 0);
    for (open, fits) in [
        (MAX_INVITATIONS_FROM_ONE - 1, true),
        (MAX_INVITATIONS_FROM_ONE, false),
    ] {
        state.invited_by_caller.insert(account_id(BOB), open);
        assert_eq!(check(&state, many.clone()).is_ok(), fits, "{open}");
    }
    state
        .invited_by_caller
        .insert(account_id(BOB), MAX_INVITATIONS_FROM_ONE - 1);
    many.push(shared(
        &header(OTHER + 1, 1, 4, None, vec![own(ANN, true), own(BOB, false)]),
        true,
        &[ANN, BOB],
    ));
    refuse(check(&state, many), "VALIDATION_ERROR");
    state
        .invited_by_caller
        .insert(account_id(BOB), MAX_INVITATIONS_FROM_ONE);
    state.invited.insert(account_id(BOB), MAX_INVITATIONS);

    // A group that already invited the person goes on.
    let keep = shared(
        &header(ROOT, 2, 1, None, vec![own(ANN, true), own(BOB, false)]),
        false,
        &[],
    );
    check(&state, vec![keep]).unwrap();
}

#[test]
fn a_stale_trust_is_a_conflict() {
    let mut state = stored();
    let mut input = request(vec![private(ROOT, 1, true, None)]);
    input.trust = Some(TrustInput {
        revision: 7,
        sealed: text(1, 40),
    });
    let changes = parse(&input).unwrap();
    assert_eq!(changes.check(&state).unwrap().trust.unwrap().0, 8);
    state.revision = Some(8);
    refuse(changes.check(&state), "SHARING_CONFLICT");
    state.revision = None;
    refuse(changes.check(&state), "SHARING_CONFLICT");
    state.revision = Some(i64::MAX);
    input.trust.as_mut().unwrap().revision = i64::MAX;
    refuse(parse(&input).unwrap().check(&state), "SHARING_CONFLICT");
}

#[test]
fn the_caller_is_accepted() {
    let mut state = stored_pair();
    let old_child = header(CHILD, 1, 2, Some((ROOT, 1)), vec![own(ANN, true)]);
    state
        .groups
        .insert(group_id(CHILD), row(&old_child, &[(ANN, true, false)]));
    state.managed = MAX_MANAGED_GROUPS - 1;
    let change = shared(
        &header(CHILD, 2, 2, Some((ROOT, 1)), vec![own(ANN, true)]),
        false,
        &[],
    );
    let writes = check(&state, vec![change.clone()]).unwrap();
    assert_eq!(writes.keep[0].user, account_id(ANN));
    assert!(writes.keep[0].grant.is_none());
    state.managed += 1;
    refuse(check(&state, vec![change]), "VALIDATION_ERROR");
}

#[test]
fn gone_names_inner_groups_too() {
    let mut state = stored_pair();
    let old = header(
        ROOT,
        1,
        1,
        None,
        vec![own(ANN, true), own(BOB, false), own(CAL, false)],
    );
    state.groups.insert(
        group_id(ROOT),
        row(
            &old,
            &[(ANN, true, true), (BOB, false, true), (CAL, false, false)],
        ),
    );
    let mut parent = shared(&root_header(2, 3), false, &[ANN]);
    parent.past = past(1);
    let mut child = shared(&child_header(2, 4, 3), false, &[]);
    child.past = past(2);
    child.slot = Some(text(7, 73));
    let writes = check(&state, vec![parent, child]).unwrap();
    assert_eq!(
        writes.gone,
        [
            (account_id(BOB), group_id(ROOT)),
            (account_id(CAL), group_id(ROOT)),
            (account_id(BOB), group_id(CHILD)),
        ]
    );
}

#[test]
fn back_names_who_can_see_it_again() {
    let mut state = stored();
    state.groups.insert(
        group_id(ROOT),
        row(
            &header(ROOT, 1, 1, None, vec![own(ANN, true), own(BOB, false)]),
            &[(ANN, true, true), (BOB, false, false)],
        ),
    );
    let mut child = shared(
        &header(
            CHILD,
            1,
            2,
            Some((ROOT, 1)),
            vec![inherited(ANN), own(CAL, false)],
        ),
        true,
        &[CAL],
    );
    child.slot = Some(text(7, 73));
    let writes = check(&state, vec![child]).unwrap();
    assert_eq!(
        writes.back,
        [
            (account_id(ANN), group_id(CHILD)),
            (account_id(CAL), group_id(CHILD))
        ]
    );
}

#[test]
fn an_unreadable_stored_header_fails_closed() {
    let mut state = stored_pair();
    let change = shared(&root_header(2, 1), false, &[]);
    check(&state, vec![change.clone()]).unwrap();
    state.groups.get_mut(&group_id(CHILD)).unwrap().header = Some("{".to_owned());
    assert!(
        matches!(check(&state, vec![change]), Err(AuthError::Internal { key, .. }) if key == "rsauth.sharing.header.unreadable")
    );
}

#[test]
fn repository_selectors_include_both_headers_and_parents() {
    let mut input = request(vec![shared(&child_header(1, 2, 1), true, &[])]);
    let mut second = child_header(2, 2, 1);
    second["members"] = json!([inherited(ANN), own(BOB, false)]);
    input.groups[0].headers.push(signed(&second));
    input.delete.push(group_id(OTHER).to_string());
    let parsed = parse(&input).unwrap();
    assert_eq!(
        parsed.named(),
        [group_id(ROOT), group_id(CHILD), group_id(OTHER)]
    );
    assert_eq!(parsed.accounts(), [account_id(ANN), account_id(BOB)]);
    assert_eq!(parsed.keys(), [(group_id(CHILD), &key(2))]);
}

#[test]
fn losing_an_own_place_keeps_visibility_through_the_parent() {
    let mut state = stored_pair();
    state.groups.insert(
        group_id(ROOT),
        row(
            &header(ROOT, 1, 1, None, vec![own(ANN, true), own(BOB, false)]),
            &[(ANN, true, true), (BOB, false, true)],
        ),
    );
    state.groups.insert(
        group_id(CHILD),
        row(
            &header(
                CHILD,
                1,
                2,
                Some((ROOT, 1)),
                vec![inherited(ANN), own(BOB, false)],
            ),
            &[(BOB, false, true)],
        ),
    );
    let writes = check(&state, vec![shared(&child_header(2, 2, 1), false, &[])]).unwrap();
    assert!(writes.keep.is_empty());
    assert!(writes.add.is_empty());
    assert!(writes.gone.is_empty());
    assert!(writes.past.is_empty());
}

#[test]
fn the_transition_signer_manages_each_header_and_members_are_in_account_order() {
    let first = header(ROOT, 1, 1, None, vec![own(ANN, true), own(BOB, false)]);
    let mut input = request(vec![shared(&first, true, &[ANN])]);
    input.groups[0].headers.push(signed(&root_header(2, 1)));
    parse(&input).unwrap();
    let mut unordered = first.clone();
    unordered["members"].as_array_mut().unwrap().swap(0, 1);
    input.groups[0].headers[0] = signed(&unordered);
    validate(&input, "header");
    let mut non_manager = first;
    non_manager["members"][0]["manager"] = json!(false);
    input.groups[0].headers[0] = signed(&non_manager);
    validate(&input, "header");
}

#[test]
fn a_reader_of_a_child_detached_by_parent_deletion_cannot_change_it() {
    let mut state = stored();
    let mut before = header(
        CHILD,
        1,
        2,
        Some((ROOT, 1)),
        vec![own(ANN, false), inherited(BOB)],
    );
    before["signer"] = json!(account_id(BOB).to_string());
    let mut detached = row(&before, &[(ANN, false, true)]);
    detached.parent = None;
    state.groups.insert(group_id(CHILD), detached);

    let request = header(CHILD, 2, 2, None, vec![own(ANN, true)]);
    refuse(
        check(&state, vec![shared(&request, false, &[])]),
        "FORBIDDEN",
    );
}

#[test]
fn reattaching_a_detached_group_requires_a_new_key() {
    let mut state = stored();
    let before = header(CHILD, 1, 2, Some((ROOT, 1)), vec![own(ANN, true)]);
    let mut detached = row(&before, &[(ANN, true, true)]);
    detached.parent = None;
    state.groups.insert(group_id(CHILD), detached);

    let parent = shared(&root_header(1, 1), true, &[ANN]);
    let renewed = header(CHILD, 2, 3, Some((ROOT, 1)), vec![own(ANN, true)]);
    let mut child = shared(&renewed, false, &[ANN]);
    child.past = past(2);
    child.slot = Some(text(7, 73));
    check(&state, vec![child, parent.clone()]).unwrap();

    let reuse = header(CHILD, 2, 2, Some((ROOT, 1)), vec![own(ANN, true)]);
    refuse(
        check(&state, vec![shared(&reuse, false, &[]), parent]),
        "SHARING_CONFLICT",
    );
}

#[test]
fn submitted_headers_use_the_vaults_wire_shape() {
    let mut valid = child_header(1, 2, 1);
    valid["previous"] = json!(text(23, 32));
    let mut input = request(vec![shared(&valid, true, &[])]);
    parse(&input).unwrap();
    input.groups[0].headers[0].header = "{".to_owned();
    validate(&input, "header");

    let mut duplicate = valid.clone();
    let members = duplicate["members"].as_array_mut().unwrap();
    members.insert(0, members[0].clone());
    input.groups[0].headers[0] = signed(&duplicate);
    validate(&input, "header");
    input.groups[0].headers[0] = signed(&valid);
    let sealed = text(5, 1193);
    input.groups[0].grants = vec![
        GrantInput {
            account: account_id(ANN).to_string(),
            sealed: sealed.clone(),
        },
        GrantInput {
            account: account_id(ANN).to_string(),
            sealed,
        },
    ];
    validate(&input, "grants");
    input.groups[0].grants.clear();

    let mut missing_check = valid.clone();
    missing_check.as_object_mut().unwrap().remove("check");
    input.groups[0].headers[0] = signed(&missing_check);
    validate(&input, "header");
    for pointer in ["/check", "/previous", "/members/0", "/parent"] {
        let mut malformed = valid.clone();
        let field = malformed.pointer_mut(pointer).unwrap();
        if field.is_object() {
            field["unknown"] = json!(true);
        } else {
            *field = json!(true);
        }
        input.groups[0].headers[0] = signed(&malformed);
        validate(&input, "header");
    }
    valid["unknown"] = json!(true);
    input.groups[0].headers[0] = signed(&valid);
    validate(&input, "header");
}

/// Everything in a header that has fields is an object, however a reader would take its values.
#[test]
fn a_submitted_header_and_its_parts_are_json_objects() {
    let valid = child_header(1, 2, 1);
    let mut input = request(vec![shared(&valid, true, &[])]);
    parse(&input).unwrap();
    let fields: [(&str, &[&str]); 3] = [
        (
            "",
            &[
                "scheme", "group", "epoch", "kid", "check", "previous", "parent", "signer",
                "members",
            ],
        ),
        ("/parent", &["group", "kid"]),
        (
            "/members/0",
            &["account", "manager", "inherited", "fingerprint", "signing"],
        ),
    ];
    for (pointer, names) in fields {
        let mut altered = valid.clone();
        let part = altered.pointer_mut(pointer).unwrap();
        *part = names.iter().map(|name| part[*name].clone()).collect();
        input.groups[0].headers[0] = signed(&altered);
        validate(&input, "header");
    }
}

#[test]
fn header_values_are_base64url_of_their_size() {
    let mut valid = child_header(1, 2, 1);
    valid["previous"] = json!(text(23, 32));
    let mut input = request(vec![shared(&valid, true, &[])]);
    parse(&input).unwrap();
    let wrong = [
        json!("\u{0}"),
        json!(""),
        json!(text(23, 31)),
        json!(text(23, 33)),
        json!(format!("{}=", text(23, 32))),
        json!(text(251, 32).replace('-', "+")),
    ];
    for pointer in [
        "/check",
        "/previous",
        "/members/0/fingerprint",
        "/members/0/signing",
    ] {
        for value in &wrong {
            let mut altered = valid.clone();
            *altered.pointer_mut(pointer).unwrap() = value.clone();
            input.groups[0].headers[0] = signed(&altered);
            validate(&input, "header");
        }
    }
}

#[test]
fn a_tree_lists_no_more_people_than_one_request_renews() {
    let crowd = |count: u128| {
        std::iter::once(own(ANN, true))
            .chain((0..count - 1).map(|index| own(1_000 + index, false)))
            .collect::<Vec<_>>()
    };
    // The root lists one person and 30 groups inside it list 2,999.
    let mut state = stored_pair();
    let root = root_header(1, 1);
    state
        .groups
        .insert(group_id(ROOT), row(&root, &[(ANN, true, true)]));
    state.groups.remove(&group_id(CHILD));
    let mut inside = |id: u128, count: u128| {
        let head = header(id, 1, 2, Some((ROOT, 1)), crowd(count));
        state.groups.insert(group_id(id), row(&head, &[]));
    };
    (100..129).for_each(|id| inside(id, 100));
    inside(129, 98);
    let add = |people: &[u128]| {
        let members = people.iter().map(|&id| own(id, false));
        let list = std::iter::once(inherited(ANN)).chain(members).collect();
        let mut change = shared(&header(OTHER, 1, 3, Some((ROOT, 1)), list), true, people);
        change.slot = Some(text(6, 105));
        change
    };
    check(&state, vec![add(&[])]).unwrap();
    refuse(check(&state, vec![add(&[BOB])]), "VALIDATION_ERROR");
    // A tree that is too large already may lose people.
    let mut inside = |id: u128, count: u128| {
        let head = header(id, 1, 2, Some((ROOT, 1)), crowd(count));
        state.groups.insert(group_id(id), row(&head, &[]));
    };
    inside(130, 100);
    check(&state, vec![shared(&root_header(2, 1), false, &[])]).unwrap();
}
