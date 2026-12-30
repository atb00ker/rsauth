//! `Challenge`: one mailed code and link of email sign-in (or of an address change), with the
//! rule every `EmailRepository` applies when a code is presented, and the code format.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;

use crate::error::AuthError;
use crate::values::{ChallengeId, DeviceId, Email, TokenHash, UserId};

/// The 32 symbols of a code: Crockford base32, without `I`, `L`, `O`, and `U`.
pub const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Characters in a code (40 bits).
pub const CODE_CHARS: usize = 8;
/// Characters of the server tag a mail shows after a code (20 bits, ADR-027).
pub const TAG_CHARS: usize = 4;

/// What a challenge proves when it is redeemed, and what a [`Mail`](crate::ports::Mail) is for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Purpose {
    /// Sign in with the address (`sign_in`): code or link.
    SignIn,
    /// Confirm a new address for a signed-in account (`change`): code only.
    Change,
    /// Tell the previous address of an account that the account's address changed
    /// (`changed`): a notice without a code or link. Mails only, never a stored challenge.
    Changed,
    /// Set a new password for an account that forgot it (`recover`): code or link, mailed only
    /// to the account's verified address.
    Recover,
    /// Ask the administrators to approve or reject a pending account (`signup`): an approve and
    /// a reject link, no code. Mails only (ADR-014).
    Signup,
    /// Tell the person that their account was approved (`approved`): a notice. Mails only.
    Approved,
    /// Tell the person that their request was rejected (`rejected`): a notice. Mails only.
    Rejected,
    /// Tell the account's verified address that an authenticator, security key, or passkey was
    /// added or removed (`security`): a notice without a code or link. Mails only.
    Security,
}

impl Purpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::Change => "change",
            Self::Changed => "changed",
            Self::Recover => "recover",
            Self::Signup => "signup",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Security => "security",
        }
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Reads the purposes a stored challenge can have (`sign_in`, `change`, `recover`).
impl FromStr for Purpose {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sign_in" => Ok(Self::SignIn),
            "change" => Ok(Self::Change),
            "recover" => Ok(Self::Recover),
            _ => Err(AuthError::validation(
                "purpose",
                "Purpose must be sign_in, change, or recover.",
            )),
        }
    }
}

/// Which open challenges a code is checked against: the sign-in challenges of an address, the
/// address change of an account, or the password recoveries of an address.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ChallengeKey {
    SignIn(Email),
    Change(UserId),
    /// By address, with or without an account, so that a code costs the same work for both.
    Recover(Email),
}

impl ChallengeKey {
    /// The text the code hash covers besides the code (and the server secret that keys it), so
    /// one precomputed table of code hashes does not serve every challenge.
    pub fn salt(&self) -> String {
        match self {
            Self::SignIn(email) => format!("sign_in:{}", email.as_str()),
            Self::Change(user) => format!("change:{user}"),
            Self::Recover(email) => format!("recover:{}", email.as_str()),
        }
    }
}

/// A mailed challenge. Only hashes of the code and the token are kept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub id: ChallengeId,
    pub email: Email,
    pub purpose: Purpose,
    /// The account an address change or a password recovery belongs to; `None` for sign-in, and
    /// for a recovery of an address that recovers no account, which is stored and not mailed.
    pub user_id: Option<UserId>,
    /// HMAC-SHA256 of the code with [`ChallengeKey::salt`], keyed by the server secret.
    pub code_hash: TokenHash,
    /// HMAC-SHA256 of the link token, keyed by the server secret.
    pub token_hash: TokenHash,
    /// SHA-256 of the handle that whoever asked for the mail got (`request`).
    pub request_hash: TokenHash,
    /// The known device that asked, whose requests count on their own; `None` for a request that
    /// counts against the mailbox.
    pub device: Option<DeviceId>,
    /// Wrong codes so far.
    pub attempts: u32,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    /// Set once redeemed or spent.
    pub consumed_at: Option<Timestamp>,
}

/// A typed code, as a repository checks it.
#[derive(Clone, Debug)]
pub struct Guess {
    pub key: ChallengeKey,
    /// The hash of the handle the start answered, whose challenge a wrong code counts against.
    /// `None` for an address change, which has one open challenge.
    pub request: Option<TokenHash>,
    /// The code's hashes under each accepted secret: the current one's, then the previous one's
    /// during a rotation.
    pub code_hashes: Vec<TokenHash>,
}

/// What presenting a code does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attempt {
    /// The code is right: this challenge is redeemed (set `consumed_at`).
    Redeemed(ChallengeId),
    /// The code is wrong: count it against this challenge (`attempts + 1`).
    Failed(ChallengeId),
    /// The challenge of the handle is unknown, used, expired, or out of attempts: change nothing.
    Spent,
}

impl Guess {
    /// The rule repositories apply under their lock when a code is presented at `now` to the
    /// `stored` challenges of the key. The challenge of the handle must be open, so every guess
    /// has one to count against; the code may be the one of any open challenge, since a person
    /// who asked twice may type either. Every hash is compared, each in constant time.
    pub fn attempt(&self, stored: &[Challenge], now: Timestamp, max_attempts: u32) -> Attempt {
        let open = || {
            stored
                .iter()
                .filter(|challenge| challenge.is_open(now, max_attempts))
        };
        let asked = match &self.request {
            Some(request) => open().find(|challenge| challenge.request_hash.matches(request)),
            None => open().next(),
        };
        let Some(asked) = asked else {
            return Attempt::Spent;
        };
        let redeemed = open().fold(None, |found, challenge| {
            let matched = self.code_hashes.iter().fold(false, |matched, hash| {
                challenge.code_hash.matches(hash) | matched
            });
            if matched { Some(challenge.id) } else { found }
        });
        redeemed.map_or(Attempt::Failed(asked.id), Attempt::Redeemed)
    }
}

impl Challenge {
    /// Whether the challenge can still be redeemed by code at `now`.
    pub fn is_open(&self, now: Timestamp, max_attempts: u32) -> bool {
        self.consumed_at.is_none() && now < self.expires_at && self.attempts < max_attempts
    }
}

/// A code from 32 random bytes (`random`, for example a fresh token hash): each byte picks a
/// symbol by its low five bits, which keeps the symbols uniform (256 is a multiple of 32).
pub fn code(random: &TokenHash) -> String {
    random
        .as_bytes()
        .iter()
        .take(CODE_CHARS)
        .map(|byte| char::from(CODE_ALPHABET[usize::from(byte & 31)]))
        .collect()
}

/// The server tag of a code (ADR-027), from the SHA-256 (`hash`) of the server's origin, a line
/// feed, and the code: what [`display_code`] shows after the code, and what a client checks
/// before it sends the code.
pub fn code_tag(hash: &TokenHash) -> String {
    let mut tag = code(hash);
    tag.truncate(TAG_CHARS);
    tag
}

/// The code and its server tag as mail shows them: `ABCD-EFGH-JKMN`.
pub fn display_code(code: &str, tag: &str) -> String {
    let (head, tail) = code.split_at(code.len() / 2);
    format!("{head}-{tail}-{tag}")
}

/// A typed code in its stored form (without the server tag), or `None` when it cannot be one:
/// letter case, spaces, and hyphens are ignored, `O` reads as `0`, and `I` and `L` as `1`.
pub fn read_code(input: &str) -> Option<String> {
    read_symbols(input, CODE_CHARS)
}

/// A typed code with its server tag, split into the two in their stored forms, or `None` when
/// the input cannot be a code and a tag. Read as [`read_code`] reads.
pub fn read_tagged_code(input: &str) -> Option<(String, String)> {
    let mut code = read_symbols(input, CODE_CHARS + TAG_CHARS)?;
    let tag = code.split_off(CODE_CHARS);
    Some((code, tag))
}

/// `input` as exactly `count` symbols of [`CODE_ALPHABET`].
fn read_symbols(input: &str, count: usize) -> Option<String> {
    if input.len() > 4 * count {
        return None;
    }
    let mut symbols = String::with_capacity(count);
    for char in input.chars() {
        let char = match char.to_ascii_uppercase() {
            ' ' | '-' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        if !char.is_ascii() || !CODE_ALPHABET.contains(&(char as u8)) {
            return None;
        }
        symbols.push(char);
    }
    (symbols.len() == count).then_some(symbols)
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    /// An open challenge whose code and handle hash to `seed`.
    fn challenge(now: Timestamp, seed: u8) -> Challenge {
        Challenge {
            id: ChallengeId::generate(),
            email: Email::new("jane@example.com").expect("valid"),
            purpose: Purpose::SignIn,
            user_id: None,
            code_hash: hash(seed),
            token_hash: hash(seed + 100),
            request_hash: hash(seed),
            device: None,
            attempts: 0,
            created_at: now,
            expires_at: now + SignedDuration::from_mins(15),
            consumed_at: None,
        }
    }

    fn hash(seed: u8) -> TokenHash {
        TokenHash::new([seed; 32])
    }

    fn guess(request: u8, codes: &[u8]) -> Guess {
        Guess {
            key: ChallengeKey::SignIn(Email::new("jane@example.com").expect("valid")),
            request: Some(hash(request)),
            code_hashes: codes.iter().map(|code| hash(*code)).collect(),
        }
    }

    #[test]
    fn redeems_the_right_code_while_open() {
        let now = Timestamp::UNIX_EPOCH;
        let open = [challenge(now, 1)];
        let id = open[0].id;
        let redeemed = Attempt::Redeemed(id);
        assert_eq!(guess(1, &[1]).attempt(&open, now, 5), redeemed);
        assert_eq!(guess(1, &[3]).attempt(&open, now, 5), Attempt::Failed(id));
        assert_eq!(guess(1, &[]).attempt(&open, now, 5), Attempt::Failed(id));
        // Any accepted secret's hash redeems (a rotation in progress).
        assert_eq!(guess(1, &[3, 1]).attempt(&open, now, 5), redeemed);
        assert_eq!(guess(1, &[1, 3]).attempt(&open, now, 5), redeemed);
        let late = now + SignedDuration::from_mins(15);
        assert_eq!(guess(1, &[1]).attempt(&open, late, 5), Attempt::Spent);
        let mut used = open.clone();
        used[0].consumed_at = Some(now);
        assert_eq!(guess(1, &[1]).attempt(&used, now, 5), Attempt::Spent);
        let mut guessed = open;
        guessed[0].attempts = 5;
        assert_eq!(guess(1, &[1]).attempt(&guessed, now, 5), Attempt::Spent);
    }

    #[test]
    fn a_wrong_code_counts_against_the_challenge_of_the_handle() {
        let now = Timestamp::UNIX_EPOCH;
        let mut stored = [challenge(now, 1), challenge(now, 2)];
        let [first, second] = [stored[0].id, stored[1].id];
        let failed = Attempt::Failed(second);
        assert_eq!(guess(2, &[9]).attempt(&stored, now, 5), failed);
        // The code of another open challenge is right as well.
        let redeemed = Attempt::Redeemed(first);
        assert_eq!(guess(2, &[1]).attempt(&stored, now, 5), redeemed);
        // Without a known handle no code is checked.
        assert_eq!(guess(3, &[1]).attempt(&stored, now, 5), Attempt::Spent);
        // A challenge that is out of attempts is redeemed through no handle.
        stored[0].attempts = 5;
        assert_eq!(guess(2, &[1]).attempt(&stored, now, 5), failed);
        assert_eq!(guess(1, &[2]).attempt(&stored, now, 5), Attempt::Spent);
    }

    #[test]
    fn codes_use_the_alphabet() {
        let code = code(&TokenHash::new([255; 32]));
        assert_eq!(code, "ZZZZZZZZ");
        let code = super::code(&TokenHash::new([33; 32]));
        assert_eq!(code, "11111111");
        assert_eq!(display_code("ABCDEFGH", "JKMN"), "ABCD-EFGH-JKMN");
        // The server takes the code alone, so a client must check and drop the tag.
        assert_eq!(read_code("ABCD-EFGH-JKMN"), None);
    }

    #[test]
    fn reads_typed_codes_leniently() {
        assert_eq!(read_code("abcd-efgh").as_deref(), Some("ABCDEFGH"));
        assert_eq!(read_code(" ab cd ef gh ").as_deref(), Some("ABCDEFGH"));
        assert_eq!(read_code("oOiIlL00").as_deref(), Some("00111100"));
        assert_eq!(read_code("ABCDEFG"), None);
        assert_eq!(read_code("ABCDEFGHJ"), None);
        assert_eq!(read_code("ABCDEFGU"), None);
        assert_eq!(read_code("ABCDEFG!"), None);
        assert_eq!(read_code("ÄBCDEFGH"), None);
        assert_eq!(read_code(&"-".repeat(100)), None);
    }

    #[test]
    fn purposes_round_trip() {
        for purpose in [Purpose::SignIn, Purpose::Change, Purpose::Recover] {
            assert_eq!(purpose.as_str().parse::<Purpose>().expect("known"), purpose);
        }
        assert!("other".parse::<Purpose>().is_err());
        assert!("changed".parse::<Purpose>().is_err());
    }
}
