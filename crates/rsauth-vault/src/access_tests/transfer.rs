use crate::access_tests::{ALICE, open_personal, opened, recovery_slot, stream};
use crate::{
    Access, Header, Identity, Keys, Memory, TransferContext, TransferRequest, VaultError,
    VaultTransfer, approve_transfer, standing, transfer_request_id,
};

const NOW: i64 = 1_800_000_000;

struct Account {
    keys: Keys,
    header: Header,
    memory: Memory,
    empty: Memory,
}

impl Account {
    fn new() -> Self {
        let keys = Keys::generate(&mut stream(1));
        let header = keys.header(vec![recovery_slot(&keys, 50)], 42).unwrap();
        let memory = Memory::of(&header);
        Self {
            keys,
            header,
            memory,
            empty: Memory::new(),
        }
    }

    fn new_device(&self) -> TransferContext<'_> {
        TransferContext {
            origin: "https://vault.example",
            account: ALICE,
            header: &self.header,
            memory: &self.empty,
            retired: &[],
            now: NOW,
        }
    }

    fn open_device(&self) -> TransferContext<'_> {
        TransferContext {
            memory: &self.memory,
            ..self.new_device()
        }
    }

    fn request(&self) -> VaultTransfer {
        VaultTransfer::begin(&mut stream(80), self.new_device()).unwrap()
    }

    fn approve(&self, transfer: &VaultTransfer) -> String {
        let wire = serde_json::to_value(transfer.request()).unwrap();
        assert_eq!(
            wire["requestId"],
            transfer_request_id(&transfer.qr()).unwrap()
        );
        assert_eq!(wire["expiresAt"], NOW + 240);
        assert_eq!(wire["recipientPublic"]["scheme"], crate::SHARING_SCHEME);
        assert_eq!(wire.as_object().unwrap().len(), 7);
        let request: TransferRequest = serde_json::from_value(wire).unwrap();
        approve_transfer(
            &mut stream(180),
            self.open_device(),
            &self.keys,
            &request,
            &transfer.qr(),
        )
        .unwrap()
    }
}

#[test]
fn confirmation_opens_and_remembers_the_epoch() {
    let account = Account::new();
    let transfer = account.request();
    let approval = account.approve(&transfer);
    assert_eq!(approval.len(), 1644);
    let (keys, memory) = transfer.finish(account.new_device(), &approval).unwrap();
    assert_eq!(keys.verifier(), account.keys.verifier());
    assert_eq!(memory.access(), Some(Access::OnlyMyDevices));
    assert_eq!(memory.seen(), Some(42));
    let earlier = keys.header(vec![recovery_slot(&keys, 40)], 41).unwrap();
    assert_eq!(
        standing(Some(&keys), &memory, Some(&earlier), &[]),
        Err(VaultError::Rollback)
    );
    let recovered = open_personal(&account.header).unwrap();
    assert_eq!(keys.verifier(), recovered.verifier());
}

#[test]
fn confirmation_requires_a_scan_and_an_approval() {
    let account = Account::new();
    let transfer = account.request();
    assert!(transfer_request_id("not a QR code").is_err());
    assert!(
        approve_transfer(
            &mut stream(180),
            account.open_device(),
            &account.keys,
            transfer.request(),
            ""
        )
        .is_err()
    );
    assert!(matches!(
        transfer.finish(account.new_device(), ""),
        Err(VaultError::Damaged)
    ));
}

#[test]
fn both_devices_enforce_the_deadline() {
    let account = Account::new();
    let transfer = account.request();
    let deadline = transfer.request().expires_at;
    let late = TransferContext {
        now: deadline,
        ..account.open_device()
    };
    assert!(
        approve_transfer(
            &mut stream(180),
            late,
            &account.keys,
            transfer.request(),
            &transfer.qr()
        )
        .is_err()
    );
    let approval = account.approve(&transfer);
    let late = TransferContext {
        now: deadline,
        ..account.new_device()
    };
    assert!(transfer.finish(late, &approval).is_err());
}

#[test]
fn an_open_device_a_minute_behind_accepts_the_request() {
    let account = Account::new();
    let transfer = account.request();
    let behind = TransferContext {
        now: NOW - 59,
        ..account.open_device()
    };
    let approval = approve_transfer(
        &mut stream(180),
        behind,
        &account.keys,
        transfer.request(),
        &transfer.qr(),
    )
    .unwrap();
    let (keys, _) = transfer.finish(account.new_device(), &approval).unwrap();
    assert_eq!(keys.verifier(), account.keys.verifier());
}

#[test]
fn an_end_more_than_five_minutes_away_is_refused() {
    let account = Account::new();
    let transfer = account.request();
    let behind = TransferContext {
        now: transfer.request().expires_at - 301,
        ..account.open_device()
    };
    assert!(
        approve_transfer(
            &mut stream(180),
            behind,
            &account.keys,
            transfer.request(),
            &transfer.qr()
        )
        .is_err()
    );
}

#[test]
fn an_older_header_cannot_start_a_transfer() {
    let account = Account::new();
    let earlier = account
        .keys
        .header(vec![recovery_slot(&account.keys, 40)], 41)
        .unwrap();
    let local = TransferContext {
        header: &earlier,
        ..account.open_device()
    };
    assert!(matches!(
        VaultTransfer::begin(&mut stream(80), local),
        Err(VaultError::Rollback)
    ));
}

#[test]
fn only_closed_accounts_can_transfer() {
    let account = Account::new();
    let (world, _, _) = opened();
    let local = TransferContext {
        header: world.header(),
        ..account.new_device()
    };
    assert!(VaultTransfer::begin(&mut stream(80), local).is_err());
}

#[test]
fn uses_the_signed_in_server_origin() {
    let account = Account::new();
    let local = TransferContext {
        origin: "https://vault.example/path",
        ..account.new_device()
    };
    assert!(VaultTransfer::begin(&mut stream(80), local).is_err());
}

#[test]
fn a_swapped_recipient_gets_no_key() {
    let account = Account::new();
    let transfer = account.request();
    let mut request = transfer.request().clone();
    request.recipient_public = Identity::generate(&mut stream(90), ALICE).unwrap().public();
    assert_eq!(
        approve_transfer(
            &mut stream(180),
            account.open_device(),
            &account.keys,
            &request,
            &transfer.qr(),
        ),
        Err(VaultError::Damaged)
    );
}

#[test]
fn a_reply_made_without_the_scan_is_refused() {
    let account = Account::new();
    // The server shows the new device a vault that it made up, and answers for it. It can
    // compute everything in the QR code except the secret.
    let keys = Keys::generate(&mut stream(2));
    let header = keys.header(vec![recovery_slot(&keys, 50)], 42).unwrap();
    let memory = Memory::of(&header);
    let shown = TransferContext {
        header: &header,
        ..account.new_device()
    };
    let transfer = VaultTransfer::begin(&mut stream(80), shown).unwrap();
    let qr = transfer.qr();
    let (public, secret) = qr.rsplit_once('.').unwrap();
    let guess = format!("{public}.{}", "A".repeat(secret.len()));
    let server = TransferContext {
        memory: &memory,
        ..shown
    };
    let forged =
        approve_transfer(&mut stream(180), server, &keys, transfer.request(), &guess).unwrap();
    assert!(matches!(
        transfer.finish(shown, &forged),
        Err(VaultError::Damaged)
    ));
}
