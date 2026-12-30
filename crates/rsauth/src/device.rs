//! A private client's RFC 8628 exchange. The host performs I/O against the selected server,
//! without following redirects, and supplies elapsed seconds from the initial request.

use rsauth_contracts::{
    DeviceCancelRequest, DeviceCodeResponse, DeviceErrorResponse, DeviceTokenRequest,
    DeviceTokenResponse, SignInResponse,
};
use rsauth_core::{AuthError, AuthResult, DEVICE_CODE_SECS, DEVICE_POLL_SECS, DeviceClient};

/// A single device authorization. Keep it private to the initiating instance. A terminal
/// response, transfer to the wrong server or cancellation ends the exchange.
#[derive(Debug)]
pub struct DeviceAuthorization {
    client: DeviceClient,
    codes: DeviceCodeResponse,
    origin: String,
    interval: u64,
    next: u64,
    waiting: bool,
    ended: bool,
}

impl DeviceAuthorization {
    /// Check the exact registered verification URI and RSAuth server tag before showing a
    /// code. `origin`, `id` and `path` come from the client's own trusted configuration.
    pub fn new(origin: &str, id: &str, path: &str, codes: DeviceCodeResponse) -> AuthResult<Self> {
        let client = DeviceClient::new(origin, id.to_owned(), path)?;
        if codes.verification_uri != client.verification_uri
            || rsauth_crypto::code_for_server(origin, &codes.user_code)?.is_none()
            || codes.device_code.is_empty()
            || codes.interval < DEVICE_POLL_SECS
            || !(1..=DEVICE_CODE_SECS).contains(&codes.expires_in)
        {
            return Err(AuthError::Unauthorized);
        }
        let interval = codes.interval.unsigned_abs().into();
        Ok(Self {
            client,
            codes,
            origin: origin.to_owned(),
            interval,
            next: interval,
            waiting: false,
            ended: false,
        })
    }

    /// Only this URL and the short user code go to the approval UI.
    pub fn display(&self) -> (&str, &str) {
        (&self.client.verification_uri, &self.codes.user_code)
    }

    /// Seconds to wait before requesting another poll. None when the exchange has ended.
    pub fn wait(&self, elapsed: u64) -> Option<u64> {
        if self.ended || self.waiting || self.expired(elapsed.max(self.next)) {
            return None;
        }
        Some(self.next.saturating_sub(elapsed))
    }

    /// Form fields for the token endpoint, once enough time has passed. Only one poll at a time.
    pub fn poll(&mut self, origin: &str, elapsed: u64) -> Option<DeviceTokenRequest> {
        if self.origin != origin {
            self.ended = true;
        }
        if self.wait(elapsed) != Some(0) {
            return None;
        }
        self.waiting = true;
        Some(DeviceTokenRequest {
            client_id: self.client.id.clone(),
            device_code: self.codes.device_code.clone(),
            grant_type: "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
        })
    }

    /// Handle a poll error. Only the two RFC wait states permit another poll.
    pub fn retry(&mut self, error: &DeviceErrorResponse, elapsed: u64) -> bool {
        if !self.waiting || self.ended {
            return false;
        }
        self.waiting = false;
        match error.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => self.interval = self.interval.saturating_add(5),
            _ => self.ended = true,
        }
        self.next = elapsed.saturating_add(self.interval);
        self.wait(elapsed).is_some()
    }

    /// End this exchange and submit this form to the original server's cancel endpoint.
    pub fn cancel(self) -> DeviceCancelRequest {
        DeviceCancelRequest {
            client_id: self.client.id,
            device_code: self.codes.device_code,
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
        if self.ended
            || !self.waiting
            || self.expired(elapsed)
            || self.origin != origin
            || answer.access_token.is_empty()
            || answer.token_type != "Bearer"
            || answer.expires_in <= 0
        {
            return Err(AuthError::Unauthorized);
        }
        Ok(SignInResponse {
            token: answer.access_token,
            expires_at: answer.expires_at,
            user: answer.user,
            rekey: None,
            device: None,
        })
    }

    fn expired(&self, elapsed: u64) -> bool {
        elapsed >= u64::from(self.codes.expires_in.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: &str = "https://auth.example";

    fn start() -> DeviceAuthorization {
        DeviceAuthorization::new(
            SERVER,
            "example",
            "/device",
            DeviceCodeResponse {
                device_code: "private-device-code".to_owned(),
                // The shared ADR-027 vector from code_for_server and codeForServer.
                user_code: "ABCD-EFGH-E35D".to_owned(),
                verification_uri: format!("{SERVER}/device"),
                expires_in: 300,
                interval: 5,
            },
        )
        .expect("server and code match")
    }

    #[test]
    fn the_private_client_stops_for_expiry_mismatch_and_cancellation() {
        let mut grant = start();
        assert!(!format!("{grant:?}").contains("private-device-code"));
        assert!(!format!("{grant:?}").contains("ABCD"));
        assert_eq!(grant.wait(0), Some(5));
        assert!(grant.poll(SERVER, 4).is_none());
        assert!(grant.poll(SERVER, 5).is_some());
        assert!(grant.poll(SERVER, 15).is_none());
        assert!(grant.retry(
            &DeviceErrorResponse {
                error: "slow_down".to_owned()
            },
            15
        ));
        assert_eq!(grant.wait(15), Some(10));
        assert!(grant.poll(SERVER, 300).is_none());

        let mut grant = start();
        assert!(grant.poll("https://elsewhere.example", 5).is_none());
        assert!(grant.poll(SERVER, 6).is_none());
        let cancel = grant.cancel();
        assert_eq!(cancel.client_id, "example");
        assert!(cancel.device_code == "private-device-code");

        let mut grant = start();
        assert!(grant.poll(SERVER, 5).is_some());
        assert!(!grant.retry(
            &DeviceErrorResponse {
                error: "access_denied".to_owned()
            },
            5
        ));
        assert!(grant.poll(SERVER, 10).is_none());
    }
}
