//! The initiating device's side of one RFC 8628 exchange: what it accepts, when it may poll and
//! when the exchange ends. The host does the requests.

use crate::error::{AuthError, AuthResult};
use crate::ports::DeviceClient;
use crate::services::devices::{DEVICE_CODE_SECS, DEVICE_POLL_SECS};
use crate::values::SessionToken;

/// What the server answered to the request for a code.
#[derive(Debug)]
pub struct DeviceOffer {
    pub device_code: SessionToken,
    pub user_code: SessionToken,
    pub verification_uri: String,
    pub expires_in: i32,
    pub interval: i32,
}

/// What the token endpoint answered to a poll, besides the account.
#[derive(Debug)]
pub struct DeviceGrant {
    pub access_token: SessionToken,
    pub token_type: String,
    pub expires_in: i64,
}

/// A single device authorization. Keep it private to the initiating instance. A terminal
/// response, transfer to the wrong server or cancellation ends the exchange.
#[derive(Debug)]
pub struct DeviceExchange {
    client: DeviceClient,
    offer: DeviceOffer,
    origin: String,
    interval: u64,
    next: u64,
    waiting: bool,
    ended: bool,
}

impl DeviceExchange {
    /// Accepts `offer` only for the registered verification URI and a user code made for
    /// `origin` (`code_for_server`), which the caller reports as `code_matches`.
    pub fn new(
        client: DeviceClient,
        origin: &str,
        offer: DeviceOffer,
        code_matches: bool,
    ) -> AuthResult<Self> {
        if offer.verification_uri != client.verification_uri
            || !code_matches
            || offer.device_code.expose().is_empty()
            || offer.interval < DEVICE_POLL_SECS
            || !(1..=DEVICE_CODE_SECS).contains(&offer.expires_in)
        {
            return Err(AuthError::Unauthorized);
        }
        let interval = offer.interval.unsigned_abs().into();
        Ok(Self {
            client,
            offer,
            origin: origin.to_owned(),
            interval,
            next: interval,
            waiting: false,
            ended: false,
        })
    }

    pub fn client_id(&self) -> &str {
        &self.client.id
    }

    pub fn device_code(&self) -> &SessionToken {
        &self.offer.device_code
    }

    /// Only this URL and the short user code go to the approval UI.
    pub fn display(&self) -> (&str, &str) {
        (&self.client.verification_uri, self.offer.user_code.expose())
    }

    /// Seconds to wait before requesting another poll. None when the exchange has ended.
    pub fn wait(&self, elapsed: u64) -> Option<u64> {
        if self.ended || self.waiting || self.expired(elapsed.max(self.next)) {
            return None;
        }
        Some(self.next.saturating_sub(elapsed))
    }

    /// Whether to send a poll now, once enough time has passed. Only one poll at a time.
    pub fn poll(&mut self, origin: &str, elapsed: u64) -> bool {
        if self.origin != origin {
            self.ended = true;
        }
        if self.wait(elapsed) != Some(0) {
            return false;
        }
        self.waiting = true;
        true
    }

    /// Handle a poll error. Only the two RFC wait states permit another poll.
    pub fn retry(&mut self, error: &str, elapsed: u64) -> bool {
        if !self.waiting || self.ended {
            return false;
        }
        self.waiting = false;
        match error {
            "authorization_pending" => {}
            "slow_down" => self.interval = self.interval.saturating_add(5),
            _ => self.ended = true,
        }
        self.next = elapsed.saturating_add(self.interval);
        self.wait(elapsed).is_some()
    }

    /// A poll got no answer, or `429`: doubles the interval and permits the next poll until the
    /// code expires.
    pub fn unanswered(&mut self, elapsed: u64) -> bool {
        if !self.waiting || self.ended {
            return false;
        }
        self.waiting = false;
        self.interval = self.interval.saturating_mul(2);
        self.next = elapsed.saturating_add(self.interval);
        self.wait(elapsed).is_some()
    }

    /// Accept a successful answer only for an outstanding poll on the selected server.
    pub fn finish(self, origin: &str, elapsed: u64, grant: &DeviceGrant) -> AuthResult<()> {
        if self.ended
            || !self.waiting
            || self.expired(elapsed)
            || self.origin != origin
            || grant.access_token.expose().is_empty()
            || grant.token_type != "Bearer"
            || grant.expires_in <= 0
        {
            return Err(AuthError::Unauthorized);
        }
        Ok(())
    }

    fn expired(&self, elapsed: u64) -> bool {
        elapsed >= u64::from(self.offer.expires_in.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: &str = "https://auth.example";

    fn offer() -> DeviceOffer {
        DeviceOffer {
            device_code: SessionToken::new("private-device-code".to_owned()),
            user_code: SessionToken::new("ABCD-EFGH-E35D".to_owned()),
            verification_uri: format!("{SERVER}/device"),
            expires_in: 300,
            interval: 5,
        }
    }

    fn start() -> DeviceExchange {
        let client = DeviceClient::new(SERVER, "example".to_owned(), "/device").expect("client");
        DeviceExchange::new(client, SERVER, offer(), true).expect("accepted")
    }

    #[test]
    fn a_code_made_for_another_server_is_refused() {
        let client = DeviceClient::new(SERVER, "example".to_owned(), "/device").expect("client");
        assert!(DeviceExchange::new(client, SERVER, offer(), false).is_err());
    }

    #[test]
    fn the_private_client_stops_for_expiry_mismatch_and_refusal() {
        let mut exchange = start();
        assert!(!format!("{exchange:?}").contains("private-device-code"));
        assert!(!format!("{exchange:?}").contains("ABCD"));
        assert_eq!(exchange.wait(0), Some(5));
        assert!(!exchange.poll(SERVER, 4));
        assert!(exchange.poll(SERVER, 5));
        assert!(!exchange.poll(SERVER, 15));
        assert!(exchange.retry("slow_down", 15));
        assert_eq!(exchange.wait(15), Some(10));
        assert!(!exchange.poll(SERVER, 300));

        let mut exchange = start();
        assert!(!exchange.unanswered(5), "no poll is under way");
        assert!(exchange.poll(SERVER, 5));
        assert!(exchange.unanswered(6));
        assert_eq!(exchange.wait(6), Some(10));
        assert!(exchange.poll(SERVER, 16));
        assert!(exchange.unanswered(16));
        assert_eq!(exchange.wait(16), Some(20));
        assert!(exchange.poll(SERVER, 290));
        assert!(!exchange.unanswered(290), "the code expires first");

        let mut exchange = start();
        assert!(!exchange.poll("https://elsewhere.example", 5));
        assert!(!exchange.poll(SERVER, 6));

        let mut exchange = start();
        assert!(exchange.poll(SERVER, 5));
        assert!(!exchange.retry("access_denied", 5));
        assert!(!exchange.poll(SERVER, 10));
    }
}
