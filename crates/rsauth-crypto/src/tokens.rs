//! Implementation of the `TokenIssuer` port: random session tokens and their SHA-256 hashes.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsauth_core::{
    AuthError, AuthResult, SessionToken, TokenHash, TokenIssuer, code_tag, read_tagged_code,
};
use sha2::{Digest as _, Sha256};
use url::Url;

/// Session tokens of 32 bytes (256 bits) from the OS random number generator, encoded as
/// base64url without padding (43 characters). Only their SHA-256 hash is stored, and sessions
/// are looked up by it, so a database leak exposes no usable token.
#[derive(Clone, Copy, Debug, Default)]
pub struct RandomTokens;

impl RandomTokens {
    /// Random bytes per token.
    pub const BYTES: usize = 32;
}

impl TokenIssuer for RandomTokens {
    /// # Panics
    ///
    /// When the operating system's random number generator fails, which `getrandom` reports
    /// only on unsupported or badly broken platforms. Issuing a guessable token instead is not
    /// an option.
    fn issue(&self) -> (SessionToken, TokenHash) {
        let mut bytes = [0u8; Self::BYTES];
        getrandom::fill(&mut bytes).expect("the OS random number generator is available");
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let hash = self.hash(&token);
        (SessionToken::new(token), hash)
    }

    /// SHA-256 of the token text as the client presents it.
    fn hash(&self, token: &str) -> TokenHash {
        TokenHash::new(Sha256::digest(token.as_bytes()).into())
    }
}

/// What a client makes of `value` for the server at `server` (ADR-027): base64url SHA-256 of
/// that server's origin, a line feed, and `value`. `value` is the random value a provider nonce
/// is made from, the `challenge` of a `WebAuthn` ceremony (base64url, as received), or the OPAQUE
/// session key (base64url). `server` is the `http` or `https` address the client sends its
/// requests to, from its own configuration and never from an answer of the server.
///
/// # Errors
///
/// [`AuthError::Validation`] for an address without an origin, such as `auth.example.com`.
pub fn bind_to_server(server: &str, value: &str) -> AuthResult<String> {
    let origin = origin(server)?;
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{origin}\n{value}"))))
}

/// The code to send for what a person typed from a mail (`ABCD-EFGH-JKMN`), or `None` when the
/// mail was not made for the server at `server`, or the code is mistyped (ADR-027). Send only
/// what this returns: a server that only passes on another server's sign-in cannot make the
/// mail carry its own tag. `server` is the same address [`bind_to_server`] takes.
///
/// # Errors
///
/// [`AuthError::Validation`] for an address without an origin.
pub fn code_for_server(server: &str, typed: &str) -> AuthResult<Option<String>> {
    let origin = origin(server)?;
    let Some((code, tag)) = read_tagged_code(typed) else {
        return Ok(None);
    };
    let hash = RandomTokens.hash(&format!("{origin}\n{code}"));
    Ok((code_tag(&hash) == tag).then_some(code))
}

/// The origin of an `http` or `https` address, as a browser's `new URL(address).origin`.
fn origin(address: &str) -> AuthResult<String> {
    Url::parse(address)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .map(|url| url.origin().ascii_serialization())
        .ok_or_else(|| {
            AuthError::validation(
                "server",
                "The server address must start with https:// or http://.",
            )
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn code_of(server: &str, typed: &str) -> Option<String> {
        code_for_server(server, typed).expect("an address with an origin")
    }

    /// The same list as the tests of `bindToServer` in `@rsauth/contracts`.
    #[test]
    fn reads_an_address_as_a_browser_does() {
        let addresses: Vec<(String, Option<String>)> = serde_json::from_str(include_str!(
            "../../../packages/contracts/test/server-addresses.json"
        ))
        .expect("the list");
        for (address, origin) in addresses {
            let expected = origin
                .map(|origin| URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{origin}\nvalue"))));
            assert_eq!(
                bind_to_server(&address, "value").ok(),
                expected,
                "{address:?}"
            );
        }
    }

    #[test]
    fn issues_32_random_bytes_as_unpadded_base64url() {
        let (token, _) = RandomTokens.issue();
        let text = token.expose();
        assert_eq!(text.len(), 43, "{text}");
        assert!(
            text.chars()
                .all(|char| char.is_ascii_alphanumeric() || char == '-' || char == '_'),
            "{text}"
        );
        let bytes = URL_SAFE_NO_PAD.decode(text).expect("base64url");
        assert_eq!(bytes.len(), RandomTokens::BYTES);
    }

    #[test]
    fn issues_unique_tokens_and_hashes() {
        let issued: Vec<_> = (0..1000).map(|_| RandomTokens.issue()).collect();
        let tokens: HashSet<&str> = issued.iter().map(|(token, _)| token.expose()).collect();
        let hashes: HashSet<TokenHash> = issued.iter().map(|(_, hash)| *hash).collect();
        assert_eq!(tokens.len(), issued.len());
        assert_eq!(hashes.len(), issued.len());
    }

    #[test]
    fn returns_the_hash_of_the_issued_token() {
        let (token, hash) = RandomTokens.issue();
        assert_eq!(RandomTokens.hash(token.expose()), hash);
    }

    #[test]
    fn sends_a_code_only_to_the_server_it_was_mailed_for() {
        // The same vector as `codeForServer` of `@rsauth/contracts`.
        let server = "https://auth.example";
        let typed = "abcd efgh TAGX";
        let tag = code_tag(&RandomTokens.hash(&format!("{server}\nABCDEFGH")));
        assert_eq!(tag, "E35D");
        assert_eq!(code_of("https://auth.example/", typed), None);
        let typed = format!("abcd-efgh-{}", tag.to_lowercase());
        assert_eq!(code_of(server, &typed).as_deref(), Some("ABCDEFGH"));
        assert_eq!(code_of("https://other.example", &typed), None);
        assert_eq!(code_of(server, "ABCD-EFGH"), None);
    }

    #[test]
    fn binds_a_value_to_one_server() {
        // The same vector as `bindToServer` of `@rsauth/contracts`.
        let bound = bind_to_server("https://auth.example/", "value").expect("bound");
        assert_eq!(bound, "aAgbm3Ppo5hHcjKB8ZG6kNKYpT9CVV5mk7FFTbzqa80");
        assert_ne!(
            bound,
            bind_to_server("https://other.example", "value").expect("bound")
        );
    }

    #[test]
    fn hashes_with_sha256() {
        // FIPS 180-2 test vector: SHA-256("abc").
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(RandomTokens.hash("abc").as_bytes(), &expected);
        assert_ne!(RandomTokens.hash("abc"), RandomTokens.hash("abd"));
    }
}
