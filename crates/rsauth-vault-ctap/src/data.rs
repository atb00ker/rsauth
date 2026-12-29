//! CBOR helpers and the authenticator data of an answer.

use ciborium::Value;
use ring::digest::{SHA256, digest};
use rsauth_vault::VaultError;

use crate::hid::failed;

const PRESENT: u8 = 0x01;
const VERIFIED: u8 = 0x04;
const ATTESTED: u8 = 0x40;
const EXTENDED: u8 = 0x80;
const AAGUID_BYTES: usize = 16;

pub(crate) fn integer(value: i64) -> Value {
    Value::Integer(value.into())
}

pub(crate) fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

/// The value under the integer `key` of a map.
pub(crate) fn field(map: &Value, key: i64) -> Option<&Value> {
    lookup(map, &integer(key))
}

/// The value under the text `key` of a map.
pub(crate) fn named<'a>(map: &'a Value, key: &str) -> Option<&'a Value> {
    lookup(map, &text(key))
}

fn lookup<'a>(map: &'a Value, key: &Value) -> Option<&'a Value> {
    let (_, value) = map.as_map()?.iter().find(|(entry, _)| entry == key)?;
    Some(value)
}

pub(crate) fn write(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing to memory does not fail");
    bytes
}

/// Reads the item at the start of `bytes` and moves past it.
pub(crate) fn read(bytes: &mut &[u8]) -> Result<Value, VaultError> {
    ciborium::from_reader(bytes).map_err(|_| malformed())
}

pub(crate) fn malformed() -> VaultError {
    failed("the security key sent an answer that cannot be read")
}

/// What authenticator data says, once it is known to be for the right site and person.
#[derive(Debug)]
pub(crate) struct Signed {
    /// The id of the credential just made.
    pub(crate) credential: Option<Vec<u8>>,
    pub(crate) hmac_secret: Option<Value>,
}

impl Signed {
    /// Refuses data for another site than `rp_id`, or without touch and user verification.
    pub(crate) fn read(bytes: &[u8], rp_id: &str) -> Result<Self, VaultError> {
        let (site, rest) = bytes.split_at_checked(32).ok_or_else(malformed)?;
        let (&[flags, ..], mut rest) = rest.split_first_chunk::<5>().ok_or_else(malformed)?;
        if site != digest(&SHA256, rp_id.as_bytes()).as_ref() {
            return Err(failed("the security key answered for another site"));
        }
        if flags & PRESENT == 0 || flags & VERIFIED == 0 {
            return Err(failed("the security key did not verify you"));
        }
        let mut credential = None;
        if flags & ATTESTED != 0 {
            let after = rest.get(AAGUID_BYTES..).ok_or_else(malformed)?;
            let (length, after) = after.split_first_chunk().ok_or_else(malformed)?;
            let (id, after) = after
                .split_at_checked(u16::from_be_bytes(*length).into())
                .ok_or_else(malformed)?;
            credential = Some(id.to_vec());
            rest = after;
            read(&mut rest)?;
        }
        let mut hmac_secret = None;
        if flags & EXTENDED != 0 {
            hmac_secret = named(&read(&mut rest)?, "hmac-secret").cloned();
        }
        Ok(Self {
            credential,
            hmac_secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(rp_id: &str, flags: u8, rest: &[u8]) -> Vec<u8> {
        let site = digest(&SHA256, rp_id.as_bytes());
        [site.as_ref(), &[flags, 0, 0, 0, 1], rest].concat()
    }

    #[test]
    fn reads_the_credential_and_the_extension() {
        let mut rest = vec![0; AAGUID_BYTES];
        rest.extend([0, 2, 7, 8]);
        rest.extend(write(&Value::Map(vec![(integer(1), integer(2))])));
        rest.extend(write(&Value::Map(vec![(
            text("hmac-secret"),
            Value::Bool(true),
        )])));
        let signed = Signed::read(&data("a.example", 0xc5, &rest), "a.example").expect("valid");
        assert_eq!(signed.credential, Some(vec![7, 8]));
        assert_eq!(signed.hmac_secret, Some(Value::Bool(true)));
        for end in 0..rest.len() {
            Signed::read(&data("a.example", 0xc5, &rest[..end]), "a.example").expect_err("cut");
        }
    }

    #[test]
    fn refuses_another_site_and_a_missing_check_of_the_person() {
        Signed::read(&data("a.example", 0x05, &[]), "a.example").expect("valid");
        Signed::read(&data("a.example", 0x05, &[]), "b.example").expect_err("another site");
        Signed::read(&data("a.example", 0x01, &[]), "a.example").expect_err("not verified");
        Signed::read(&data("a.example", 0x04, &[]), "a.example").expect_err("not touched");
    }
}
