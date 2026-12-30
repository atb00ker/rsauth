//! The captcha of requests for mails (`AUTH_EMAIL_CAPTCHA`, ADR-006): the proof of work of
//! ALTCHA, version 2, made and checked here, without a server of anyone else. A challenge is a
//! signed set of parameters, so only the used answers are stored.
//!
//! The client tries `counter` 0, 1, and so on until PBKDF2-HMAC-SHA256 of the nonce and the
//! counter (4 bytes, big-endian), with the salt and `cost` rounds, starts with the key prefix. It
//! sends the challenge and what it found back as base64 of JSON, the payload the ALTCHA widget
//! makes.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::config::EmailConfig;
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, KeyedHasher, Ports, ReplayRepository, TokenIssuer};
use crate::values::{TokenHash, base64};

const ALGORITHM: &str = "PBKDF2/SHA-256";
/// PBKDF2 rounds of each try, and of the one check here.
const COST: u32 = 5_000;
/// What the derived key starts with, in hex: one byte, so 256 tries on average.
const KEY_PREFIX: &str = "00";
/// How long a challenge can be answered.
const LIFETIME: SignedDuration = SignedDuration::from_mins(10);
/// Longest answer accepted (the widget's are about 600 characters).
const MAX_ANSWER_CHARS: usize = 2_048;
/// What the signing key is derived from the server secret with.
const KEY_LABEL: &str = "rsauth.email.captcha";

/// A challenge for the ALTCHA widget: serialize it as it is and give it to the widget as its
/// `challenge` ([`EmailService::captcha`](crate::EmailService::captcha)).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CaptchaChallenge {
    pub parameters: CaptchaParameters,
    /// HMAC-SHA256 of the parameters in hex, so the server knows its own challenges.
    pub signature: String,
}

/// What the client works on. The signature covers its JSON, whose fields stay in the order of
/// the alphabet.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptchaParameters {
    pub algorithm: String,
    pub cost: u32,
    /// Seconds since 1970.
    pub expires_at: i64,
    pub key_length: u32,
    pub key_prefix: String,
    pub nonce: String,
    pub salt: String,
}

/// The widget's payload, once decoded. Its other fields do not matter.
#[derive(Deserialize)]
struct Answer {
    challenge: CaptchaChallenge,
    solution: Solution,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Solution {
    counter: u32,
    derived_key: String,
}

/// Makes challenges and checks answers.
pub(super) struct Captcha {
    keyed: Arc<dyn KeyedHasher>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    /// The answers used, until they expire.
    replays: Arc<dyn ReplayRepository>,
    /// Signs new challenges.
    key: TokenHash,
    /// Checks challenges from before a rotation of the secret.
    previous: Option<TokenHash>,
}

impl Captcha {
    /// Needs [`Ports::replays`].
    pub(super) fn new(
        ports: &Ports,
        keyed: Arc<dyn KeyedHasher>,
        settings: &EmailConfig,
    ) -> AuthResult<Self> {
        let Some(replays) = ports.replays.clone() else {
            return Err(AuthError::internal(
                "rsauth.email.ports-missing",
                "the captcha of email sign-in needs Ports::replays",
            ));
        };
        let mut keys = settings
            .secrets()
            .skip(1)
            .map(|secret| keyed.hash(secret, KEY_LABEL));
        let previous = keys.next();
        drop(keys);
        Ok(Self {
            key: keyed.hash(settings.secret(), KEY_LABEL),
            previous,
            keyed,
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            replays,
        })
    }

    pub(super) fn challenge(&self) -> AuthResult<CaptchaChallenge> {
        let (_, random) = self.tokens.issue();
        let (nonce, salt) = random.as_bytes().split_at(16);
        let parameters = CaptchaParameters {
            algorithm: ALGORITHM.to_owned(),
            cost: COST,
            expires_at: (self.clock.now() + LIFETIME).as_second(),
            key_length: 32,
            key_prefix: KEY_PREFIX.to_owned(),
            nonce: hex(nonce),
            salt: hex(salt),
        };
        let signature = self.sign(&self.key, &parameters)?;
        Ok(CaptchaChallenge {
            parameters,
            signature: hex(signature.as_bytes()),
        })
    }

    /// Takes the answer: `InvalidCaptcha` when it is missing, wrong, expired, or used.
    pub(super) async fn check(&self, answer: Option<&str>) -> AuthResult<()> {
        let now = self.clock.now();
        let Some((signature, until)) = answer.and_then(|answer| self.solved(answer, now)) else {
            return Err(AuthError::InvalidCaptcha);
        };
        if self.replays.take(&signature, until, now).await? {
            Ok(())
        } else {
            Err(AuthError::InvalidCaptcha)
        }
    }

    /// Forgets used answers that have expired; returns how many.
    pub(super) async fn purge(&self) -> AuthResult<u64> {
        self.replays.purge(self.clock.now()).await
    }

    /// The signature and the end of the challenge that `answer` solves at `now`.
    fn solved(&self, answer: &str, now: Timestamp) -> Option<(TokenHash, Timestamp)> {
        let Answer {
            challenge,
            solution,
        } = decode(answer)?;
        let parameters = &challenge.parameters;
        let until = Timestamp::from_second(parameters.expires_at).ok()?;
        if now >= until {
            return None;
        }
        // The signature first: only then are the parameters, and the work they ask for, ours.
        let claimed = bytes(&challenge.signature)?;
        let claimed = TokenHash::try_from(claimed.as_slice()).ok()?;
        let signature = [Some(&self.key), self.previous.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|key| self.sign(key, parameters).ok())
            .find(|signature| signature.matches(&claimed))?;
        let mut password = bytes(&parameters.nonce)?;
        password.extend_from_slice(&solution.counter.to_be_bytes());
        let salt = bytes(&parameters.salt)?;
        let derived = self.keyed.stretch(&password, &salt, parameters.cost);
        let solved = derived.starts_with(&bytes(&parameters.key_prefix)?)
            && bytes(&solution.derived_key)? == derived;
        solved.then_some((signature, until))
    }

    fn sign(&self, key: &TokenHash, parameters: &CaptchaParameters) -> AuthResult<TokenHash> {
        let text = serde_json::to_string(parameters)
            .map_err(|error| AuthError::internal("rsauth.email.captcha.encode-failed", error))?;
        Ok(self.keyed.hash(key.as_bytes(), &text))
    }
}

/// The widget's payload is base64 with padding, in the standard alphabet.
fn decode(answer: &str) -> Option<Answer> {
    if answer.len() > MAX_ANSWER_CHARS {
        return None;
    }
    let text = answer
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    serde_json::from_slice(&base64::decode(&text)?).ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of `text` in hex; `None` for anything else.
fn bytes(text: &str) -> Option<Vec<u8>> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    pairs
        .iter()
        .map(|[high, low]| {
            let digit = |symbol: u8| char::from(symbol).to_digit(16);
            u8::try_from(digit(*high)? * 16 + digit(*low)?).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests;
