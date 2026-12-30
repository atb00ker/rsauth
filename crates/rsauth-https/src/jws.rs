//! Compact JSON Web Signatures, parsed strictly: the token header checks of both identity
//! verifiers. The header is read before the signature check (it names the algorithm and the key);
//! the claims only after it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// Why a token was refused, for the verifier's debug log. Never includes any part of the token.
pub type Reason = &'static str;

/// The protected header.
#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
    /// Critical extensions; none are understood, so a token that lists any is refused.
    crit: Option<serde_json::Value>,
}

/// A token split into its parts, with the header checked.
#[derive(Debug)]
pub struct Parts<'a> {
    /// The signature algorithm, one of the accepted ones.
    pub alg: String,
    /// The signing key's id.
    pub kid: String,
    /// `header.payload`: the bytes the signature covers.
    pub signed: &'a str,
    /// The base64url payload, decoded only after the signature check.
    pub payload: &'a str,
    pub signature: Vec<u8>,
}

/// Splits `token`, at most `max_bytes` long, and checks its header: exactly three non-empty
/// base64url parts, `alg` one of `algorithms` (`none` and HMAC algorithms are refused even when
/// listed), a `kid`, `typ` absent or `JWT`, and no `crit`.
pub fn split<'a>(
    token: &'a str,
    algorithms: &[impl AsRef<str>],
    max_bytes: usize,
) -> Result<Parts<'a>, Reason> {
    if token.len() > max_bytes {
        return Err("token too long");
    }
    let mut pieces = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (pieces.next(), pieces.next(), pieces.next(), pieces.next())
    else {
        return Err("not three parts");
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err("empty part");
    }
    let signed = &token[..header.len() + 1 + payload.len()];
    let header: Header = decode(header).ok_or("malformed header")?;
    let symmetric = header.alg.eq_ignore_ascii_case("none")
        || header.alg.to_ascii_uppercase().starts_with("HS");
    if symmetric
        || !algorithms
            .iter()
            .any(|algorithm| algorithm.as_ref() == header.alg)
    {
        return Err("algorithm not accepted");
    }
    if header.crit.is_some() {
        return Err("critical header extensions");
    }
    if header
        .typ
        .as_deref()
        .is_some_and(|typ| !typ.eq_ignore_ascii_case("JWT"))
    {
        return Err("not a JWT");
    }
    let kid = header
        .kid
        .filter(|kid| !kid.is_empty() && kid.len() <= 256)
        .ok_or("no key id")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| "malformed signature")?;
    Ok(Parts {
        alg: header.alg,
        kid,
        signed,
        payload,
        signature,
    })
}

/// The `aud` claim: one audience, or a list.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    pub fn contains(&self, client: &str) -> bool {
        match self {
            Self::One(audience) => audience == client,
            Self::Many(audiences) => audiences.iter().any(|audience| audience == client),
        }
    }

    /// Whether it lists any of `clients`.
    pub fn any(&self, clients: &[String]) -> bool {
        clients.iter().any(|client| self.contains(client))
    }

    /// Whether it lists more than one audience (then `azp` must name the client).
    pub fn many(&self) -> bool {
        matches!(self, Self::Many(audiences) if audiences.len() > 1)
    }
}

/// The claims of a token whose signature was checked.
pub fn claims<T: DeserializeOwned>(payload: &str) -> Result<T, Reason> {
    decode(payload).ok_or("malformed claims")
}

/// Decodes base64url (no padding) JSON into `T`.
fn decode<T: DeserializeOwned>(part: &str) -> Option<T> {
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 1024;
    const ACCEPTED: &[&str] = &["RS256", "ES256"];

    fn encode(json: &str) -> String {
        URL_SAFE_NO_PAD.encode(json)
    }

    fn token(header: &str) -> String {
        format!(
            "{}.{}.{}",
            encode(header),
            encode("{}"),
            encode("signature")
        )
    }

    #[test]
    fn splits_a_well_formed_token() {
        let header = r#"{"alg":"ES256","kid":"key-1","typ":"JWT"}"#;
        let token = token(header);
        let parts = split(&token, ACCEPTED, MAX).expect("valid");
        assert_eq!(parts.alg, "ES256");
        assert_eq!(parts.kid, "key-1");
        assert_eq!(parts.signature, b"signature");
        assert_eq!(parts.signed, format!("{}.{}", encode(header), encode("{}")));
        assert_eq!(parts.payload, encode("{}"));
    }

    #[test]
    fn refuses_algorithms_that_are_not_accepted() {
        for alg in ["none", "None", "HS256", "hs256", "RS384", "es256", ""] {
            let header = format!(r#"{{"alg":"{alg}","kid":"key-1"}}"#);
            assert_eq!(
                split(&token(&header), ACCEPTED, MAX).err(),
                Some("algorithm not accepted"),
                "{alg}"
            );
        }
        // Even a misconfigured list never lets `none` or HMAC through.
        for alg in ["none", "HS256"] {
            let header = format!(r#"{{"alg":"{alg}","kid":"key-1"}}"#);
            assert!(
                split(&token(&header), &["none", "HS256"], MAX).is_err(),
                "{alg}"
            );
        }
    }

    #[test]
    fn refuses_malformed_headers() {
        let cases = [
            (r#"{"alg":"RS256"}"#, "no key id"),
            (r#"{"alg":"RS256","kid":""}"#, "no key id"),
            (
                r#"{"alg":"RS256","kid":"k","crit":["exp"]}"#,
                "critical header extensions",
            ),
            (r#"{"alg":"RS256","kid":"k","typ":"at+jwt"}"#, "not a JWT"),
            (
                r#"{"alg":"RS256","alg":"none","kid":"k"}"#,
                "malformed header",
            ),
            (r#"{"kid":"k"}"#, "malformed header"),
            ("not json", "malformed header"),
        ];
        for (header, reason) in cases {
            assert_eq!(
                split(&token(header), ACCEPTED, MAX).err(),
                Some(reason),
                "{header}"
            );
        }
    }

    #[test]
    fn refuses_tokens_that_are_not_three_base64url_parts() {
        let header = encode(r#"{"alg":"RS256","kid":"k"}"#);
        for token in [
            String::from("a.b"),
            format!("{header}.e30.c2ln.extra"),
            format!("{header}..c2ln"),
            format!("{header}.e30."),
            format!("{header}=.e30.c2ln"),
            format!("{header}.e30.c2ln="),
            format!("{header}.e30.c2l+"),
            "x".repeat(MAX + 1),
        ] {
            assert!(split(&token, ACCEPTED, MAX).is_err(), "{token}");
        }
    }

    #[test]
    fn reads_one_or_many_audiences() {
        let accepted = vec!["my-app".to_owned()];
        let one: Audience = serde_json::from_str(r#""my-app""#).expect("valid");
        assert!(one.contains("my-app") && one.any(&accepted) && !one.many());
        let many: Audience = serde_json::from_str(r#"["other","my-app"]"#).expect("valid");
        assert!(many.contains("my-app") && many.any(&accepted) && many.many());
        assert!(!many.contains("my"));
        let none: Audience = serde_json::from_str(r#"["other"]"#).expect("valid");
        assert!(!none.any(&accepted));
    }
}
