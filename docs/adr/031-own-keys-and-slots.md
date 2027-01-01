# ADR-031: Own Keys and Slots for Everything That Can Be Shared

## Status

Accepted ([#217](https://github.com/atb00ker/rsauth/issues/217)). See the [integration guide](../integration.md#sharing-encrypted-data) for the application flow.

## Context

A collection is what an application lets people share, such as a folder. Before this decision, its private records used the account key. Sharing for the first time requires a device to encrypt and upload the records again. Each group has separate requests for reading and changing it, and applications commit their own rows separately from sharing changes. An interrupted operation can leave the collection and its access out of step.

The redesign puts those decisions in RSAuth. For a collection with 10,000 records, the design estimates these costs.

| Operation | Previous design | With this decision |
| --- | --- | --- |
| Share a private collection for the first time | Re-encrypt and send about 50 MB of records | One header and one grant per person, below 10 KB |
| Move a collection between shared parents | Create a group and send the records again | Change one group, about 1 KB |
| Remove one of 10 people from a collection with 100 inner collections | 101 requests | One request of about 130 KB |
| Open an application with 50 shared collections | 50 requests | One request |

## Decision

### Every Group Has Its Own Key

Every shareable collection has a group with the same identity and a separate key from creation. A group starts private unless it is created inside a shared parent. A group can be shared on its own or inside a shared parent. A private group can sit inside another private group owned by the same account. Sharing that parent shares its inner groups in the same change.

The owner manages a private group. Accepted managers who still belong to a standalone shared group manage it under its latest signed header. For an inner shared group, the parent supplies the managers. The group can also have members of its own.

A shared group stays shared in its history. Stopping sharing or deleting its collection leaves only the caller and gives the group a fresh key. Accounts with end-to-end encryption retain their last known header for each shared group, even after they lose access. A trusted server may remove a group whose collection cannot return.

### Slots

The own slot gives the owner access to a private group under the account key. It also binds the group's placement and records which account key was current when the group key was created. Rewrapping an own slot preserves that origin, so the device knows when the group still needs renewal.

A shared group's own members each have a grant. A parent slot gives parent members access to an inner group under the parent's current key. An inherited manager needs no separate grant unless they also have a place of their own.

### When a Key Is Replaced

First sharing, adding members, changing only managers and moving a standalone group into a shared parent retain the current key. Removing members, stopping sharing or deleting a shared collection rotates the group and its inner groups. Moving an inner shared group out rotates its key, so later members of its former parent cannot open new records using the old parent slot. Departures, account deletion and sharing-key replacement also require renewal. The next eligible manager's device or a server job acting for a server-readable manager carries it out.

The new key wraps its predecessor. Current members can read earlier records, which stay under their original keys until edited. Replacing an account key makes its private groups due for renewal and suspends writes to each one until it has a fresh key.

### One Request for Many Changes

A client sends the related group changes in one request. The server applies the entire change atomically. Applications can use the same operations in a transaction that stores their own rows. RSAuth checks and locks groups first, then the application writes its records and commits. Record writes also check membership and the current key while holding the group lock. A concurrent key replacement therefore cannot leave a newly committed record under the old key.

### What a Device Checks

The key ring reads a complete round of changes, keeps the newest version of each group and opens parents first. An account whose server can open its data relies on the newest signed header and retains no shared header history. An account with end-to-end encryption reconciles its remembered headers with the ring before opening the round. Equal versions must agree, because two different headers at the same version indicate inconsistent state.

For a private group, the own slot must open under the current account key and match the group and key identities. A group already seen as shared cannot be presented again as private. On first sight of a shared group, the device starts at the newest header signed by a manager whose key it accepted. Starting at the newest such header lets a new reader open the group after a manager replaces their key. A header the account signed itself must use its current sharing key. An unknown or changed signer is shown for review. A formerly private group instead starts with its first shared header at epoch 1, signed by the account's current key.

For a group the device already knows, the remembered version must match exactly. If the server starts too late, the device requests history from the version it knows. It accepts a following header only when a manager authorized by the preceding header signed it, the version advances by one, and it names the preceding header. These checks preserve continuity across changes in managers and keys.

Whenever the device holds a parent, it verifies the inner group's signer against the parent's current managers and checks that the header names the parent's current key. This check also applies when the server omits the parent slot, so omitting it cannot bypass parent authorization. A private parent is invalid for a shared inner group. When a parent has yet to open, the inner group waits unless the account has a grant.

The key comes from the parent's slot when available or from a grant that opens with a current or earlier sharing key. The key must match the header's check value whichever slot supplied it. When a group fails to open, its previous state stays, writes stop, and the device requests the missing history separately. A later page may omit earlier keys required to open it.

### Records Under an Older Key

After a device already holding the current group key finishes reading the group's records, it stores a mark for that key with the key ring. A record new to that device, or newer than its local copy, must then use the marked key or a later one. Older local records remain readable. The server must refuse writes under an old key while holding the group lock and serve every member all records encrypted with that group's key.

### What an Account Change Does

Rotating the account key rewraps every own slot in the same change and retains each origin so private groups can renew. A sharing-key change or a change to server access makes affected groups visible in the next update. Before closing an account to the server, the device records the shared headers it already holds and their position in its trust. Only what the person agreed to counts. The keys in the headers of groups the account accepted are accepted during the switch without a separate comparison. Of two keys that groups list for one person, only the one the server reports as current counts, which the device already holds from its last read. With "Stop Sharing When a Key Changes" on, none of them counts: nothing goes to that person until the codes are compared. An open invitation counts for nothing: its keys are not accepted, it stays open, and it is read again under the account's own trust, where the person can still accept it. An accepted group still waiting stops the switch. A waiting invitation does not. Other devices discard the ring they obtained under server access and read again using the saved trust.

Starting over or deleting the account makes its departures visible. Private groups follow the account, and shared groups nobody else can reach are removed. A restored backup changes the database history identity. A device also detects a restore when its marker exceeds the server position. A server-readable account starts reading again from the beginning. An account with end-to-end encryption asks the person before discarding the device's remembered state.

## Consequences

### Positive

- Sharing, moving and removing change keys, headers or slots without rewriting records.
- One request can read the initial page of groups or apply many related changes.
- Applications can commit collection rows and the associated sharing change together.

### Negative

- Each private group adds one row and about 300 bytes.
- People keep what they already read. A person who leaves retains the old key until renewal, although the server stops giving them records at departure.
- The server enforces read-only access. The key permits reading and cannot distinguish an editor from a viewer.
- A server can replay older state to a device that has never seen a newer version. A server-readable account trusts its server with the keys.
- The server sees record grouping, group placement, membership and changes. New members can read historical versions available in old backups because the current key leads back to older keys.

### Neutral

- A client keeps shared group history when it deletes the collection or stops sharing.
- Groups have at most three levels. Each inner group names its immediate parent and uses a slot for that parent’s current key. An accepted ancestor membership reaches all descendants. A direct grant starts at the named group and follows its subtree when it moves. The root’s accepted managers administer the subtree.

## Alternatives Considered

| Alternative | Reason for the decision |
| --- | --- |
| One key per record | Every share and removal would require a slot for each record |
| Re-encrypt old records after removal | It costs time on clients, and recipients may already hold those records |
| More than three levels | More levels expand the work and verification required for each ancestor change |
| Derive an inner group's key from its parent | Moving it or sharing it alone would require rewriting records |
| Delete shared groups and retain a marker | Devices would depend on retaining deletion markers indefinitely to recognize old headers |
| Finish a change over several requests | An interruption can leave changes partially applied and visible to readers |
| Messaging Layer Security | This design needs historical record access and an ordering the client can verify across offline changes |

## References

- [ADR-007: End-to-End Encrypted Vault](./007-e2ee-vault.md)
- [ADR-018: Cryptography Baseline](./018-crypto-baseline.md)
- [ADR-023: Shared Record Encryption](./023-shared-record-encryption.md)
- [ADR-024: Sharing Between Encrypted Accounts](./024-sharing-between-encrypted-accounts.md)
- [ADR-029: Server Vault Slot](./029-server-vault-slot.md)
- [RSAuth #217](https://github.com/atb00ker/rsauth/issues/217)
