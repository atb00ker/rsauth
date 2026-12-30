use std::collections::VecDeque;

use super::*;

/// A key that answers the handshake, then plays `answers`.
struct Scripted {
    answers: Vec<(u8, Vec<u8>)>,
    queue: VecDeque<[u8; REPORT_BYTES]>,
    sent: std::rc::Rc<std::cell::RefCell<Vec<[u8; REPORT_BYTES]>>>,
}

impl Transport for Scripted {
    fn send(&mut self, report: &[u8; REPORT_BYTES]) -> io::Result<()> {
        self.sent.borrow_mut().push(*report);
        if report[4] == INIT | INITIAL {
            let mut answer = report[7..15].to_vec();
            answer.extend([1, 2, 3, 4, 2, 0, 0, 0, CBOR_CAPABILITY]);
            // Another program's handshake comes first.
            let mut other = answer.clone();
            other[0] ^= 1;
            self.queue.extend(reports(BROADCAST, INIT, &other));
            self.queue.extend(reports(BROADCAST, INIT, &answer));
        } else if report[4] == CBOR | INITIAL {
            for (command, data) in self.answers.drain(..) {
                self.queue
                    .extend(reports([9; 4], command, b"another channel"));
                self.queue.extend(reports([1, 2, 3, 4], command, &data));
            }
        }
        Ok(())
    }

    fn receive(&mut self, _: Duration) -> io::Result<Option<[u8; REPORT_BYTES]>> {
        Ok(self.queue.pop_front())
    }
}

fn after(limit: Duration) -> Instant {
    Instant::now() + limit
}

fn reports(id: [u8; 4], command: u8, data: &[u8]) -> Vec<[u8; REPORT_BYTES]> {
    let mut first = [0; REPORT_BYTES];
    first[..4].copy_from_slice(&id);
    first[4] = command | INITIAL;
    first[5..7].copy_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
    let (head, rest) = data.split_at(data.len().min(FIRST_DATA));
    first[7..7 + head.len()].copy_from_slice(head);
    let mut all = vec![first];
    for (sequence, part) in (0u8..).zip(rest.chunks(NEXT_DATA)) {
        let mut next = [0; REPORT_BYTES];
        next[..4].copy_from_slice(&id);
        next[4] = sequence;
        next[5..5 + part.len()].copy_from_slice(part);
        all.push(next);
    }
    all
}

#[derive(Default)]
struct Person {
    touches: usize,
    gives_up: bool,
}

impl Prompt for Person {
    fn pin(&mut self, _: u8, _: bool) -> Option<String> {
        None
    }

    fn touch(&mut self) {
        self.touches += 1;
    }

    fn cancelled(&mut self) -> bool {
        self.gives_up
    }
}

type Sent = std::rc::Rc<std::cell::RefCell<Vec<[u8; REPORT_BYTES]>>>;

fn open(answers: Vec<(u8, Vec<u8>)>) -> (Channel, Sent) {
    let sent = Sent::default();
    let key = Scripted {
        answers,
        queue: VecDeque::new(),
        sent: sent.clone(),
    };
    (Channel::open(Box::new(key)).expect("channel"), sent)
}

#[test]
fn a_long_message_goes_and_comes_in_parts_while_the_key_waits_for_a_touch() {
    let long: Vec<u8> = (0..300u16).map(|n| n.to_le_bytes()[0]).collect();
    let (mut channel, sent) = open(vec![
        (KEEPALIVE, vec![TOUCH_NEEDED]),
        (KEEPALIVE, vec![TOUCH_NEEDED]),
        (CBOR, long.clone()),
    ]);
    let mut person = Person::default();
    let answer = channel
        .call(&long, after(Duration::from_secs(1)), &mut person)
        .expect("answer");
    assert_eq!(*answer, long);
    assert_eq!(person.touches, 1);
    assert_eq!(sent.borrow()[1..], reports([1, 2, 3, 4], CBOR, &long)[..]);
}

#[test]
fn giving_up_or_waiting_too_long_tells_the_key_to_stop() {
    for (gives_up, message) in [(true, "cancelled"), (false, "no answer in time")] {
        let (mut channel, sent) = open(Vec::new());
        let mut person = Person {
            gives_up,
            ..Person::default()
        };
        let error = channel
            .call(&[4], after(Duration::from_millis(5)), &mut person)
            .expect_err("no answer");
        assert_eq!(error, failed(message));
        assert_eq!(sent.borrow().last().expect("sent")[4], CANCEL | INITIAL);
    }
}

#[test]
fn a_busy_key_and_an_oversized_answer_are_refused() {
    let (mut channel, _) = open(vec![(ERROR, vec![CHANNEL_BUSY])]);
    let error = channel
        .call(&[4], after(Duration::from_secs(1)), &mut Person::default())
        .expect_err("busy");
    assert_eq!(
        error,
        failed("the security key is busy with another application")
    );
    let oversized = vec![0; MAX_MESSAGE + 1];
    channel
        .call(
            &oversized,
            after(Duration::from_secs(1)),
            &mut Person::default(),
        )
        .expect_err("too long");
}
