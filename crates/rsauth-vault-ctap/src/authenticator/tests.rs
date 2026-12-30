//! The order of the parameters on the wire, and the way to the PIN on a CTAP 2.0 key whose
//! fingerprint reader does not work, against a scripted key.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use rsauth_vault::prf::{Setup, Target, request_options};
use rsauth_vault::{Keys, OsRandom, new_id, new_prf_salt};

use super::*;
use crate::ctap::{OPERATION_DENIED, PIN_REQUIRED};
use crate::data::{read, write};
use crate::hid::REPORT_BYTES;

type Requests = Rc<RefCell<Vec<(u8, Value)>>>;

/// Answers `getInfo` as a CTAP 2.0 key with `uv` and `clientPin`, and `status` to the rest.
struct Fake {
    status: u8,
    requests: Requests,
    pending: Vec<u8>,
    want: usize,
    queue: VecDeque<[u8; REPORT_BYTES]>,
}

impl Fake {
    fn answer(&mut self, channel: [u8; 4], command: u8, data: &[u8]) {
        let mut first = [0; REPORT_BYTES];
        first[..4].copy_from_slice(&channel);
        first[4] = command | 0x80;
        first[5..7].copy_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
        let (head, rest) = data.split_at(data.len().min(REPORT_BYTES - 7));
        first[7..7 + head.len()].copy_from_slice(head);
        self.queue.push_back(first);
        for (sequence, part) in (0u8..).zip(rest.chunks(REPORT_BYTES - 5)) {
            let mut next = [0; REPORT_BYTES];
            next[..4].copy_from_slice(&channel);
            next[4] = sequence;
            next[5..5 + part.len()].copy_from_slice(part);
            self.queue.push_back(next);
        }
    }
}

impl Transport for Fake {
    fn send(&mut self, report: &[u8; REPORT_BYTES]) -> io::Result<()> {
        if report[4] == 0x86 {
            let mut answer = report[7..15].to_vec();
            answer.extend([1, 2, 3, 4, 2, 0, 0, 0, 0x04]);
            self.answer([0xff; 4], 0x06, &answer);
            return Ok(());
        }
        if report[4] == 0x90 {
            self.want = usize::from(u16::from_be_bytes([report[5], report[6]]));
            self.pending = report[7..].to_vec();
        } else {
            self.pending.extend_from_slice(&report[5..]);
        }
        if self.pending.len() < self.want {
            return Ok(());
        }
        self.pending.truncate(self.want);
        let message = std::mem::take(&mut self.pending);
        let command = message[0];
        let body = if message.len() > 1 {
            read(&mut &message[1..]).expect("cbor")
        } else {
            Value::Null
        };
        self.requests.borrow_mut().push((command, body));
        if command == 0x04 {
            let info = Value::Map(vec![
                (integer(1), Value::Array(vec![text("FIDO_2_0")])),
                (integer(2), Value::Array(vec![text("hmac-secret")])),
                (
                    integer(4),
                    map([("uv", Value::Bool(true)), ("clientPin", Value::Bool(true))]),
                ),
            ]);
            let answer = [vec![0], write(&info)].concat();
            self.answer([1, 2, 3, 4], 0x10, &answer);
        } else if command == 0x06 {
            // getKeyAgreement and getPINRetries: any valid point, here the one of a fresh
            // key, and eight tries.
            let point = Shared::agree(Protocol::One, &generator())
                .expect("a key")
                .public;
            let answer = [
                vec![0],
                write(&Value::Map(vec![
                    (integer(1), point),
                    (integer(3), integer(8)),
                ])),
            ]
            .concat();
            self.answer([1, 2, 3, 4], 0x10, &answer);
        } else {
            let status = self.status;
            self.answer([1, 2, 3, 4], 0x10, &[status]);
        }
        Ok(())
    }

    fn receive(&mut self, _: Duration) -> io::Result<Option<[u8; REPORT_BYTES]>> {
        Ok(self.queue.pop_front())
    }
}

/// The generator of P-256 as a COSE key.
fn generator() -> Value {
    let x = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ];
    let y = [
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
        0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf,
        0x51, 0xf5,
    ];
    Value::Map(vec![
        (integer(-2), Value::Bytes(x.to_vec())),
        (integer(-3), Value::Bytes(y.to_vec())),
    ])
}

struct Person(Rc<RefCell<usize>>);

impl Prompt for Person {
    fn pin(&mut self, _: u8, _: bool) -> Option<String> {
        *self.0.borrow_mut() += 1;
        None
    }

    fn touch(&mut self) {}
}

fn keys(status: u8) -> (SecurityKeys<Person>, Requests, Rc<RefCell<usize>>) {
    let requests = Requests::default();
    let pins = Rc::new(RefCell::new(0));
    let sent = requests.clone();
    let find = move || {
        let key: Box<dyn Transport> = Box::new(Fake {
            status,
            requests: sent.clone(),
            pending: Vec::new(),
            want: 0,
            queue: VecDeque::new(),
        });
        Ok(vec![key])
    };
    (
        SecurityKeys::new(find, Person(pins.clone())),
        requests,
        pins,
    )
}

/// CTAP 2.1, section 8: "The keys in every map must be sorted lowest value to highest."
#[test]
fn the_parameters_of_every_command_are_in_canonical_order() {
    let (mut keys, requests, _) = keys(0x27);
    let data = Keys::generate(&mut OsRandom);
    let target = Target::new(&[7; 32], &[1; 32]).expect("target");
    let id = new_id(&mut OsRandom);
    let slot = data
        .security_key(
            &mut OsRandom,
            &id,
            "First",
            &target,
            &[9; 32],
            "vault.example.com",
        )
        .expect("slot");
    let setup = Setup::new("vault.example.com", "Example", "account", "ann").exclude(&[slot]);
    let salt = new_prf_salt(&mut OsRandom);
    let options = setup.options(&mut OsRandom, &salt).expect("options");
    keys.create(&options).expect_err("the scripted key refuses");
    for (command, body) in requests.borrow().iter() {
        let Some(map) = body.as_map() else { continue };
        let order: Vec<i64> = map
            .iter()
            .map(|(key, _)| {
                key.as_integer()
                    .expect("integer")
                    .try_into()
                    .expect("small")
            })
            .collect();
        assert!(
            order.is_sorted(),
            "command {command:#04x} has its keys as {order:?}"
        );
    }
}

#[test]
fn a_reader_that_does_not_work_on_an_older_key_gives_way_to_the_pin() {
    for status in [PIN_REQUIRED, OPERATION_DENIED, UV_BLOCKED, UV_INVALID] {
        let (mut keys, _, pins) = keys(status);
        let target = Target::new(&[7; 32], &[1; 32]).expect("target");
        let options =
            request_options(&mut OsRandom, "vault.example.com", &[target]).expect("options");
        keys.get(&options)
            .expect_err("the scripted person gives no PIN");
        assert_eq!(
            *pins.borrow(),
            1,
            "unlocking asks for the PIN after {status:#04x}"
        );
        let slot = Setup::new("vault.example.com", "Example", "account", "ann");
        let salt = new_prf_salt(&mut OsRandom);
        let options = slot.options(&mut OsRandom, &salt).expect("options");
        keys.create(&options)
            .expect_err("the scripted person gives no PIN");
        assert_eq!(
            *pins.borrow(),
            2,
            "adding a key asks for the PIN after {status:#04x}"
        );
    }
}
