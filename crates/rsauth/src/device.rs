//! The device sign-in of a private client over the contract types. The rules are
//! [`DeviceExchange`]'s. The host performs I/O against the selected server, without following
//! redirects, and supplies elapsed seconds from the initial request.

use rsauth_contracts::{
    DeviceCancelRequest, DeviceCodeResponse, DeviceErrorResponse, DeviceTokenRequest,
    DeviceTokenResponse, SignInResponse,
};
use rsauth_core::{
    AuthResult, DeviceClient, DeviceExchange, DeviceGrant, DeviceOffer, SessionToken,
};

/// A single device authorization. Keep it private to the initiating instance. A terminal
/// response, transfer to the wrong server or cancellation ends the exchange.
#[derive(Debug)]
pub struct DeviceAuthorization(DeviceExchange);

impl DeviceAuthorization {
    /// Check the exact registered verification URI and RSAuth server tag before showing a
    /// code. `origin`, `id` and `path` come from the client's own trusted configuration.
    pub fn new(origin: &str, id: &str, path: &str, codes: DeviceCodeResponse) -> AuthResult<Self> {
        let client = DeviceClient::new(origin, id.to_owned(), path)?;
        let matches = rsauth_crypto::code_for_server(origin, &codes.user_code)?.is_some();
        let offer = DeviceOffer {
            device_code: SessionToken::new(codes.device_code),
            user_code: SessionToken::new(codes.user_code),
            verification_uri: codes.verification_uri,
            expires_in: codes.expires_in,
            interval: codes.interval,
        };
        DeviceExchange::new(client, origin, offer, matches).map(Self)
    }

    /// Only this URL and the short user code go to the approval UI.
    pub fn display(&self) -> (&str, &str) {
        self.0.display()
    }

    /// Seconds to wait before requesting another poll. None when the exchange has ended.
    pub fn wait(&self, elapsed: u64) -> Option<u64> {
        self.0.wait(elapsed)
    }

    /// Form fields for the token endpoint, once enough time has passed. Only one poll at a time.
    pub fn poll(&mut self, origin: &str, elapsed: u64) -> Option<DeviceTokenRequest> {
        self.0.poll(origin, elapsed).then(|| DeviceTokenRequest {
            client_id: self.0.client_id().to_owned(),
            device_code: self.0.device_code().expose().to_owned(),
            grant_type: "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
        })
    }

    /// Handle a poll error. Only the two RFC wait states permit another poll.
    pub fn retry(&mut self, error: &DeviceErrorResponse, elapsed: u64) -> bool {
        self.0.retry(&error.error, elapsed)
    }

    /// A poll got no answer, or `429`: doubles the interval and permits the next poll until the
    /// code expires.
    pub fn unanswered(&mut self, elapsed: u64) -> bool {
        self.0.unanswered(elapsed)
    }

    /// End this exchange and submit this form to the original server's cancel endpoint.
    pub fn cancel(self) -> DeviceCancelRequest {
        DeviceCancelRequest {
            client_id: self.0.client_id().to_owned(),
            device_code: self.0.device_code().expose().to_owned(),
        }
    }

    /// Accept a successful answer only for an outstanding poll on the selected server. If the
    /// host cannot commit this result privately, revoke the session at the original server.
    pub fn finish(
        self,
        origin: &str,
        elapsed: u64,
        answer: DeviceTokenResponse,
    ) -> AuthResult<SignInResponse> {
        let grant = DeviceGrant {
            access_token: SessionToken::new(answer.access_token),
            token_type: answer.token_type,
            expires_in: answer.expires_in,
        };
        self.0.finish(origin, elapsed, &grant)?;
        Ok(SignInResponse {
            token: grant.access_token.expose().to_owned(),
            expires_at: answer.expires_at,
            user: answer.user,
            rekey: None,
            device: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: &str = "https://auth.example";

    #[test]
    fn a_code_is_accepted_only_for_its_server_and_cancellation_names_it() {
        let codes = DeviceCodeResponse {
            device_code: "private-device-code".to_owned(),
            // The shared ADR-027 vector from code_for_server and codeForServer.
            user_code: "ABCD-EFGH-E35D".to_owned(),
            verification_uri: format!("{SERVER}/device"),
            expires_in: 300,
            interval: 5,
        };
        let mut wrong = codes.clone();
        wrong.user_code = "ABCD-EFGH-AAAA".to_owned();
        assert!(DeviceAuthorization::new(SERVER, "example", "/device", wrong).is_err());

        let grant = DeviceAuthorization::new(SERVER, "example", "/device", codes)
            .expect("server and code match");
        assert!(!format!("{grant:?}").contains("private-device-code"));
        let cancel = grant.cancel();
        assert_eq!(cancel.client_id, "example");
        assert!(cancel.device_code == "private-device-code");
    }
}
