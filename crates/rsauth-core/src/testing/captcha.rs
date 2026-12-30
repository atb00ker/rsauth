//! Solves the captcha of requests for mails as the ALTCHA widget does.

use serde_json::json;

use crate::ports::KeyedHasher;
use crate::services::CaptchaChallenge;
use crate::values::base64;

/// The payload the widget sends for `challenge`, worked out with `hasher`.
///
/// # Panics
///
/// When the challenge is not one of the server's.
pub fn solve_captcha(hasher: &dyn KeyedHasher, challenge: &CaptchaChallenge) -> String {
    let bytes = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex"))
            .collect()
    };
    let parameters = &challenge.parameters;
    let (nonce, salt) = (bytes(&parameters.nonce), bytes(&parameters.salt));
    let prefix = bytes(&parameters.key_prefix);
    let (counter, derived) = (0u32..)
        .map(|counter| {
            let password = [nonce.as_slice(), &counter.to_be_bytes()].concat();
            let derived = hasher.stretch(&password, &salt, parameters.cost);
            (counter, derived)
        })
        .find(|(_, derived)| derived.starts_with(&prefix))
        .expect("a solution");
    let derived: String = derived.iter().map(|byte| format!("{byte:02x}")).collect();
    let answer = json!({
        "challenge": challenge,
        "solution": { "counter": counter, "derivedKey": derived, "time": 12.5 },
    });
    let text = base64::encode(answer.to_string().as_bytes());
    let padding = "=".repeat((4 - text.len() % 4) % 4);
    format!("{}{padding}", text.replace('-', "+").replace('_', "/"))
}
