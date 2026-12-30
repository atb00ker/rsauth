//! CTAPHID (CTAP 2.1, section 11.2): messages in 64-byte reports.

use std::io;
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};
use rsauth_vault::VaultError;
use zeroize::Zeroizing;

use crate::authenticator::Prompt;

/// The size of one HID report of a security key, without the report id.
pub const REPORT_BYTES: usize = 64;

const BROADCAST: [u8; 4] = [0xff; 4];
const INITIAL: u8 = 0x80;
const INIT: u8 = 0x06;
const CBOR: u8 = 0x10;
const CANCEL: u8 = 0x11;
const KEEPALIVE: u8 = 0x3b;
const ERROR: u8 = 0x3f;

const FIRST_DATA: usize = REPORT_BYTES - 7;
const NEXT_DATA: usize = REPORT_BYTES - 5;
/// The largest message that fits in one initial and 128 continuation reports.
const MAX_MESSAGE: usize = FIRST_DATA + 128 * NEXT_DATA;

const CBOR_CAPABILITY: u8 = 0x04;
const TOUCH_NEEDED: u8 = 0x02;
const CHANNEL_BUSY: u8 = 0x06;

const OPEN_TIMEOUT: Duration = Duration::from_secs(1);
/// How often a waiting command looks at [`Prompt::cancelled`].
const SLICE: Duration = Duration::from_millis(50);

/// The reports of one open security key.
pub trait Transport {
    fn send(&mut self, report: &[u8; REPORT_BYTES]) -> io::Result<()>;

    /// The next report, or `None` when none arrives within `timeout`.
    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT_BYTES]>>;
}

pub(crate) fn failed(message: impl Into<String>) -> VaultError {
    VaultError::Authenticator(message.into())
}

fn broken(error: &io::Error) -> VaultError {
    failed(format!(
        "the connection to the security key broke ({error})"
    ))
}

/// A channel of its own on a key.
pub(crate) struct Channel {
    transport: Box<dyn Transport>,
    id: [u8; 4],
}

impl Channel {
    pub(crate) fn open(transport: Box<dyn Transport>) -> Result<Self, VaultError> {
        let mut nonce = [0; 8];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| failed("the system has no random source"))?;
        let mut channel = Self {
            transport,
            id: BROADCAST,
        };
        channel.write(INIT, &nonce)?;
        let deadline = Instant::now() + OPEN_TIMEOUT;
        loop {
            let (command, answer) = channel.read(deadline, &mut || Ok(()))?;
            // Every program that opens the key sees these answers: the nonce tells ours.
            if command != INIT || answer.len() < 17 || answer[..8] != nonce {
                continue;
            }
            if answer[16] & CBOR_CAPABILITY == 0 {
                return Err(failed("this security key does not support FIDO2"));
            }
            channel.id.copy_from_slice(&answer[8..12]);
            return Ok(channel);
        }
    }

    /// Sends one CTAP2 request and returns the answer, its status byte first.
    pub(crate) fn call(
        &mut self,
        request: &[u8],
        deadline: Instant,
        prompt: &mut dyn Prompt,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.write(CBOR, request)?;
        let mut touching = false;
        loop {
            let answer = self.read(deadline, &mut || {
                if prompt.cancelled() {
                    Err(failed("cancelled"))
                } else {
                    Ok(())
                }
            });
            let (command, data) = match answer {
                Ok(answer) => answer,
                Err(error) => {
                    // The key stops blinking; its answer to the cancelled request is not read.
                    let _ = self.write(CANCEL, &[]);
                    return Err(error);
                }
            };
            match (command, data.first()) {
                (CBOR, Some(_)) => return Ok(data),
                (KEEPALIVE, Some(&TOUCH_NEEDED)) if !touching => {
                    touching = true;
                    prompt.touch();
                }
                (KEEPALIVE, _) => {}
                (ERROR, Some(&CHANNEL_BUSY)) => {
                    return Err(failed("the security key is busy with another application"));
                }
                _ => return Err(failed("the security key sent an unexpected answer")),
            }
        }
    }

    fn write(&mut self, command: u8, data: &[u8]) -> Result<(), VaultError> {
        let length = u16::try_from(data.len())
            .ok()
            .filter(|_| data.len() <= MAX_MESSAGE)
            .ok_or_else(|| failed("the request is too long for a security key"))?;
        let (first, rest) = data.split_at(data.len().min(FIRST_DATA));
        let mut report = Zeroizing::new([0; REPORT_BYTES]);
        report[..4].copy_from_slice(&self.id);
        report[4] = command | INITIAL;
        report[5..7].copy_from_slice(&length.to_be_bytes());
        report[7..7 + first.len()].copy_from_slice(first);
        self.transport
            .send(&report)
            .map_err(|error| broken(&error))?;
        for (sequence, part) in (0u8..).zip(rest.chunks(NEXT_DATA)) {
            report[4] = sequence;
            report[5..].fill(0);
            report[5..5 + part.len()].copy_from_slice(part);
            self.transport
                .send(&report)
                .map_err(|error| broken(&error))?;
        }
        Ok(())
    }

    /// The next message on this channel; `check` runs while it waits and may end the wait.
    fn read(
        &mut self,
        deadline: Instant,
        check: &mut dyn FnMut() -> Result<(), VaultError>,
    ) -> Result<(u8, Zeroizing<Vec<u8>>), VaultError> {
        let first = loop {
            let report = self.report(deadline, check)?;
            if report[4] & INITIAL != 0 {
                break report;
            }
        };
        let length = usize::from(u16::from_be_bytes([first[5], first[6]]));
        if length > MAX_MESSAGE {
            return Err(failed("the security key sent an unexpected answer"));
        }
        let mut data = Zeroizing::new(Vec::with_capacity(length));
        data.extend_from_slice(&first[7..7 + length.min(FIRST_DATA)]);
        let mut sequence = 0;
        while data.len() < length {
            let report = self.report(deadline, check)?;
            if report[4] != sequence {
                return Err(failed("the security key sent an unexpected answer"));
            }
            let part = (length - data.len()).min(NEXT_DATA);
            data.extend_from_slice(&report[5..5 + part]);
            sequence += 1;
        }
        Ok((first[4] & !INITIAL, data))
    }

    /// The next report on this channel.
    fn report(
        &mut self,
        deadline: Instant,
        check: &mut dyn FnMut() -> Result<(), VaultError>,
    ) -> Result<Zeroizing<[u8; REPORT_BYTES]>, VaultError> {
        loop {
            check()?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(failed("no answer in time"));
            }
            let report = self
                .transport
                .receive(left.min(SLICE))
                .map_err(|error| broken(&error))?;
            if let Some(report) = report.filter(|report| report[..4] == self.id) {
                return Ok(Zeroizing::new(report));
            }
        }
    }
}

#[cfg(test)]
mod tests;
