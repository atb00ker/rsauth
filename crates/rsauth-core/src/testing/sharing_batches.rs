//! Synthetic batch requests shared by the memory and PostgreSQL repository tests.

use serde_json::{Value, json};

use crate::values::base64::encode;
use crate::values::{GroupId, UserId};
use crate::{ChangesInput, GrantInput, GroupChangeInput, HeaderInput, OwnSlotInput};

pub fn input(groups: Vec<GroupChangeInput>) -> ChangesInput {
    ChangesInput::new(encode(&[1; 32]), groups, Vec::new())
}

pub fn private(group: GroupId, new: bool, parent: Option<GroupId>) -> GroupChangeInput {
    let mut entry = GroupChangeInput::new(group.to_string(), new);
    entry.own = Some(OwnSlotInput {
        kid: encode(&[10; 16]),
        sealed: encode(&[8; 105]),
        parent: parent.map(|id| id.to_string()),
    });
    entry
}

pub fn member(account: UserId, manager: bool, inherited: bool) -> Value {
    json!({
        "account": account.to_string(),
        "manager": manager,
        "inherited": inherited,
        "fingerprint": encode(&[1; 32]),
        "signing": encode(&[2; 32]),
    })
}

pub fn shared(
    group: GroupId,
    new: bool,
    signer: UserId,
    number: (i64, u8),
    parent: Option<(GroupId, u8)>,
    members: Vec<Value>,
    recipients: &[UserId],
) -> GroupChangeInput {
    let (epoch, key) = number;
    let mut members = members;
    members.sort_by(|left, right| left["account"].as_str().cmp(&right["account"].as_str()));
    let mut entry = GroupChangeInput::new(group.to_string(), new);
    let header = json!({
        "group": group.to_string(),
        "scheme": "rsauth/group/v1",
        "signer": signer.to_string(),
        "epoch": epoch,
        "kid": encode(&[key; 16]),
        "check": encode(&[6; 32]),
        "parent": parent.map(|(group, key)| json!({ "group": group.to_string(), "kid": encode(&[key; 16]) })),
        "members": members,
    });
    entry.headers.push(HeaderInput {
        header: header.to_string(),
        signature: encode(&[3; 64]),
    });
    entry.grants = recipients
        .iter()
        .map(|recipient| GrantInput {
            account: recipient.to_string(),
            sealed: encode(&[4; 1193]),
        })
        .collect();
    if parent.is_some() {
        entry.slot = Some(encode(&[5; 73]));
    }
    entry
}
