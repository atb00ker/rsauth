//! USB security keys on Linux, through the kernel's hidraw nodes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::hid::{REPORT_BYTES, Transport};

const CLASS: &str = "/sys/class/hidraw";
/// The HID usage page of the FIDO alliance.
const FIDO_PAGE: u32 = 0xf1d0;
const POLL: Duration = Duration::from_millis(5);

struct Hidraw(File);

/// Every security key that is plugged in. An error only when none of them could be opened.
pub(crate) fn keys() -> io::Result<Vec<Box<dyn Transport>>> {
    let entries = match fs::read_dir(CLASS) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut keys: Vec<Box<dyn Transport>> = Vec::new();
    let mut refused = None;
    for entry in entries {
        let entry = entry?;
        let descriptor = fs::read(entry.path().join("device/report_descriptor"));
        if !descriptor.is_ok_and(|descriptor| is_security_key(&descriptor)) {
            continue;
        }
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(Path::new("/dev").join(entry.file_name()));
        match opened {
            Ok(file) => keys.push(Box::new(Hidraw(file))),
            Err(error) => refused = Some(error),
        }
    }
    match refused {
        Some(error) if keys.is_empty() => Err(error),
        _ => Ok(keys),
    }
}

/// Whether a HID report descriptor names the FIDO usage page.
fn is_security_key(descriptor: &[u8]) -> bool {
    let mut rest = descriptor;
    while let [head, tail @ ..] = rest {
        let size = match head & 0x03 {
            3 => 4,
            size => usize::from(size),
        };
        let Some((data, next)) = tail.split_at_checked(size) else {
            return false;
        };
        let value = data
            .iter()
            .rev()
            .fold(0, |value, byte| (value << 8) | u32::from(*byte));
        if head & 0xfc == 0x04 && value == FIDO_PAGE {
            return true;
        }
        rest = next;
    }
    false
}

impl Transport for Hidraw {
    fn send(&mut self, report: &[u8; REPORT_BYTES]) -> io::Result<()> {
        // hidraw takes the report id first; security keys number no reports.
        let mut numbered = [0; REPORT_BYTES + 1];
        numbered[1..].copy_from_slice(report);
        self.0.write_all(&numbered)
    }

    fn receive(&mut self, timeout: Duration) -> io::Result<Option<[u8; REPORT_BYTES]>> {
        let deadline = Instant::now() + timeout;
        let mut report = [0; REPORT_BYTES];
        loop {
            match self.0.read(&mut report) {
                Ok(REPORT_BYTES) => return Ok(Some(report)),
                Ok(_) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(POLL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fido_usage_page_is_a_security_key() {
        // Usage Page (FIDO), Usage (CTAPHID), Collection (Application).
        assert!(is_security_key(&[0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01]));
        // A keyboard whose data happens to hold the same bytes.
        assert!(!is_security_key(&[
            0x05, 0x01, 0x27, 0x06, 0xd0, 0xf1, 0x00
        ]));
        assert!(!is_security_key(&[0x06, 0xd0]));
        assert!(!is_security_key(&[]));
    }
}
