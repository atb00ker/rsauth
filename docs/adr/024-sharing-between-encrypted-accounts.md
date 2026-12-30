# ADR-024: Sharing Between Encrypted Accounts

## Status

Accepted. Amends [ADR-023](./023-shared-record-encryption.md), which left sharing open, and the inventory of [ADR-018](./018-crypto-baseline.md). Amended by [ADR-029](./029-server-vault-slot.md): the first sharing key comes with the vault, keys are taken without a question while the server can open the account, and closing the account replaces the sharing key and renews the groups it manages. Amended by [ADR-031](./031-own-keys-and-slots.md), which gives private groups their own keys and introduces nested groups and atomic sharing changes. Since then an account manages at most 20,000 groups instead of 1,000, and encryption no longer ends ([ADR-029](./029-server-vault-slot.md)), so memberships do not end with it.

The account sharing key, code comparison, signed group history, and direct grants still apply. [ADR-031](./031-own-keys-and-slots.md) replaces private account-key records that would need resealing on first share, introduces parent access, and replaces the single-group flows below with batch changes and key ring reads.

## Context

One data key belongs to one account ([ADR-007](./007-e2ee-vault.md)), so an encrypted account could not share a record. Applications share lists, projects, and calendars between accounts, and people expect that to work with encryption on.

Password managers solve this with a second key: each shared collection has a key of its own, and that key is encrypted once for each member with the member's public key. Bitwarden's organizations work this way. Two parts of that pattern need care:

- **The server hands out the public keys.** A dishonest server can hand out one of its own and read everything shared with it.
- **Somebody who leaves keeps the key.** Unless it is replaced, they can read what is written later if they get at the database.

## Decision

### A sharing key for each account

- An account that shares has one random 32-byte seed. HKDF-SHA256 derives two key pairs from it: X-Wing (X25519 with ML-KEM-768) for encryption and Ed25519 for signatures.
- The seed is sealed under the account's data key and stored on the server, so every device that unlocks the vault has it. A rotation of the data key carries the seed and the trust, sealed under the new key, and the server stores both with the new vault in one transaction. It refuses a rotation without them while the account has a sharing key. So a state under a replaced key is never needed again: a client opens it only with the vault's current key.
- The public half is `{ scheme, encryption, signing }`. Every signed-in account can read it by account id.
- Every account gets its sharing key with its first vault ([ADR-029](./029-server-vault-slot.md)). Starting over deletes it with the account's groups.

### Checking another person's key

- The code of a key is six groups of five digits, from a hash of the account id and both public keys. Two people compare it over a call or in person.
- A client accepts a key once, and remembers it in the account's **trust**: the accepted keys, and the last header of each group. Trust is sealed under the data key and stored on the server, so all devices of the account share it. The sharing key would not do: it outlives a rotation of the data key. Its revision only grows, and a device refuses one below the highest it stored.
- The library shares nothing new with a key that was never accepted (`Untrusted`). Somebody whom another manager added to a list stays in it when this account renews it.
- A key that differs from the accepted one gives a notice (`Trust::notices`) with the person, the new code and the reason. By default sharing goes on: the device takes the key as not compared, but only the one whose fingerprint and signing key the server reports as current, and renews the lists it manages with it, so the old key, which the server may have had, stops opening them. With "Stop Sharing When a Key Changes" (`Trust::stop_on_change`) on, nothing more goes to that person, in any list, until the codes are compared and the key accepted (`KeyChanged`, `KeyRing::writing`). A group inside another one opens with that one's key, so no group is created in, moved into or renewed inside a list with somebody who is held back. The price is that somebody who left such an inner group keeps a working key until the codes are compared or the person is removed from the outer list. Turned on later, the switch also covers every change whose notice is still open. It is the person's, sealed with the accepted keys, so the server can neither read nor change it.
- Somebody whom another manager added, and whose key this account never accepted, is measured by the signed header instead. By default a renewal gives the list to the key the server reports now, with a notice, and does not accept that key: it introduces no group and nothing new is shared with it. With the switch on, the list gets no new key until the codes are compared and the key accepted.
- The device reads whose key a list is encrypted for from the signed header, not from the server's list of members. A key there that is neither the accepted one nor one that it replaced gives a notice, whatever the server says about the person, and is never taken. A key counts as the reported one only when its fingerprint and its signing key both are. For that the server computes the fingerprint of each public key it stores and reports it for every member. Until a group opens, its header changes no accepted key. Once dismissed, the notice about that key stays away while the switch is off. With the switch on, nothing is written to a list whose header, or whose server, names another key than the accepted one, until the codes are compared and a manager renewed the list.
- A notice also says when somebody turns off end-to-end encryption: the key stays, but the server can now open what is shared with them. This notice stands beside one about the key and never replaces it.
- Accepting without comparing is possible and recorded as such. It protects against a server that turns dishonest later, not against one that was dishonest from the start.

### Groups

A group is a set of accounts with one random key of the same kind as an account's data key. Records and files of the group use the formats of [ADR-023](./023-shared-record-encryption.md) under it.

- **Header.** The group's state is JSON text signed by one of its managers: scheme, group id, epoch, key id, a commitment to the key, the hash of the header before it, the signer, and the members with their key fingerprints. Each header must be signed by a manager of the one before it. A device that checked one header can check all later ones, so the server can neither add a member nor change who manages the group.
- **Grants.** The group key is encrypted for each member's public key, bound to the group, the key id, and the member. The commitment in the header stops a manager or server from giving members different keys.
- **First contact.** A device that never saw the group opens it only when its person accepted the key of the manager who signed. For a header the account signed itself, only its current sharing key counts. Earlier keys continue the groups the account already knows, and open their grants.
- **Adding** a member keeps the key and needs one grant. New members can read what the group wrote before.
- **Removing** a member makes a new key for everybody who stays. The old key is wrapped under the new one, so earlier records stay readable, and records move to the new key as they are next written. The server refuses a change that removes somebody and keeps the key.
- **Leaving** also declines an invitation. The server drops the member at once. The next device of a manager sees that somebody is gone and replaces the key.
- A member whose sharing key changed counts as removed and added: managers take the new key, and the group gets a new one.
- A new key of a parent renews every group inside it in one request, so a group and the groups inside it list at most 3,000 people together. The device and the server refuse what goes past it.
- A group has at most 100 members, one account manages at most 20,000 groups, and the last manager cannot leave others behind. Everybody else can always leave, also when the managers' accounts are gone.

### Invitations

Anybody can name anybody in a header, and membership keeps encryption on. So the server stores everybody but the signer as **invited** until they accept (`accept`). An account has at most 1,000 open invitations, and at most 100 of them from one other account, so nobody takes the room that the invitations of others need. An invitation past either limit is refused, and every other change of the groups goes on. The server records who sent an invitation until it is answered. The invitations of a deleted account no longer count. An invited account can read the group, to decide, but `membership` does not report it, it cannot manage, and it does not keep encryption on. Its memberships end with its encryption.

`leave` also declines, and `decline_all` declines every open invitation at once. The server remembers who left and refuses to invite them again until they ask (`rejoin`), so nobody can be added back over and over. An invitation does not keep a group: once nobody is left who accepted it, the group goes and the invited are told, unless somebody is invited to manage it, who can still take it over. Accepting and leaving need no vault proof: either can be undone by the account itself.

### What the server does

The server stores public keys, headers, grants, and wrapped keys. Creating, changing, and deleting a group need the proof of the caller's data key, so a session alone does none of these. It checks everything that is not cryptography: that the commitment, the previous hash, the fingerprints and the signing keys are base64url of 32 bytes, who may change the group, that the epoch grows by one, that a removal replaces the key, that everybody has the grant they need, and that every new member is an active account with encryption on. It does not check signatures. Clients do, since a server that cheats would not.

An application links each shared collection to a group id. Its server asks who is in the group (`SharingService::membership`) and accepts only records under the group's current key (`admit`), as it does for an account's own records. Roles such as viewer and editor stay with the application.

Every account is encrypted ([ADR-029](./029-server-vault-slot.md)), so every group is. A group is closed to the server only while every member's account is.

A server job can create or change groups for a server-readable account after opening the vault with `VaultService::open_for_job`. The borrowed capability selects the actor. It cannot replace their sharing key, accept an invitation, leave, rejoin, or delete a group on their behalf. A batch of a job that names a group to delete is refused. A change that lists the account in a group it was invited to leaves that invitation open, while the same change from a signed-in person accepts it; a group that the job creates has the account as an accepted member. The same group and proof checks apply as for the signed-in methods. Group writes recheck the account's eligibility and exact vault key and epoch in the same transaction. The application authorizes the work before opening the vault and saves the group before its records. See [Share From a Server Job](../integration.md#share-from-a-server-job).

### A value for one account

`PublicKey::seal` encrypts a value that only one account can open, for a server that receives data on a person's behalf, such as an incoming message. It does not prove who sent it.

### A stolen device

Rotating the data key does not change the sharing key, which the thief has as well. The person replaces the sharing key (`Trust::replace`), rotates the data key with the new state in the same request, and renews every group they manage. The other members see a notice about the changed key.

From the rotation on, the old data key writes no state that a device with the new one opens, proves nothing to the server, and the old sharing key introduces no group.

### Algorithms

- **X-Wing** follows rule 4 of [ADR-018](./018-crypto-baseline.md): grants are stored for years, so an attacker who records them today must not open them with a quantum computer. If ML-KEM or its implementation fails, X25519 still protects them.
- **Ed25519** alone signs headers. A signature is checked when the group is opened, and a recording does not help a forger later. The scheme id is the path to ML-DSA.
- `x-wing` and `ml-kem` come from RustCrypto. Their documentation says that they were not independently audited, which is an exception to rule 5 of [ADR-018](./018-crypto-baseline.md). We accept it because the hybrid does not depend on ML-KEM alone, and because the alternatives are worse: aws-lc-rs does not build for `wasm32-unknown-unknown`, and libcrux had only `0.0.x` releases.

## Consequences

### Positive

- Encrypted accounts share without the server reading anything, and without new cryptography in applications.
- A replaced public key is visible to the people who share with that account.
- A removed member cannot read what is written afterwards, even with a copy of the database.

### Negative

- People whose account only their devices open accept each other's keys. Without a comparison of the code, the first contact trusts the server. While the server can open an account, nothing asks, since the server could open its content anyway.
- Removing a member needs an unlocked device of a manager. Somebody who leaves keeps a working key until such a device was online, although the server gives them nothing more.
- The WebAssembly module grows from about 246 to 363 KB compressed.

### Limits

- A removed member keeps what they already read, and the keys for it.
- The server sees who is in which group, who manages it, and when it changes.
- A removed manager who works together with a dishonest server can show a false continuation of the group to a device that has not seen the removal.
- Until the rotation the thief's data key is the current one. A list of accepted keys that they stored before it, or that a dishonest server serves for them, is carried over. After a theft the person compares the codes again.
- A device that does not have the new data key yet cannot tell the replaced vault from the current one. A dishonest server can show it with a higher epoch, and it opens with the old passphrase or recovery key. After a theft the person chooses new ones with the rotation.
- Until a group is renewed, its last header still lists the replaced sharing key, so whoever has it can, with a dishonest server, continue that group.
- A device that introduces itself to a group whose last header the account signed with an earlier key, refuses it when the trust does not know the group. The account opens all its groups before it replaces the key.
- Accepting and leaving need no proof, so a stolen session can join its account to a group it was invited to, or take it out of one.
- Every member can write with the group key. That a viewer does not write, and who wrote a record, is enforced by the application's server only.
- A device that stored nothing yet cannot notice that the server serves an older trust or an older header.
- The server says which group belongs to a collection. Applications seal the collection's name and id under the group key, so that a swapped group is noticed.
- Every change of a group stores a header, without a limit on their number. Each answer that reads groups is at most 256 KB, so a long history takes several reads. Applications limit requests as for their own routes.
- An account that loses every vault slot loses its groups too, until a manager adds it again with its new key.
- By default a dishonest server can pass off a key of its own for somebody, and the notice is the only sign of it. Nobody can tell a false key from a real one before two people compare their codes.
- When somebody turns on end-to-end encryption, their device signs the new key with the old one, and the server stores that signature beside it. The server takes one only in the rotation that takes its own access away. A friend's device checks it against the key it had accepted and gives the notice `KeyChange::EndToEnd`. A key that the device only took, without a signature and without the person accepting it, confirms no other key, and a change that is not confirmed stays so until the person has seen it, with the code of the newest key. A key replaced after a theft, or after starting over, has no such signature and stays not confirmed. The server cannot make the signature for an account it could not open, but for one it could open it had the old key and can.
- In a list that somebody else manages, their device decides who gets the key of the list. The switch only holds back what this account writes, for as long as the list names another key than the accepted one.
- A new device can be shown an older copy of the switch, as of everything else it has not seen yet.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Encrypting each record for every member | Adding or removing a member rewrites every record, and each one grows with the group |
| Sharing the account's data key | The other person could read everything, and it could not be taken back |
| Trusting the server's public keys, as a plain organization key does | The server could read whatever is shared, which is what encryption is meant to prevent |
| Keeping the group key when somebody is removed | They could read everything written later if they get at the stored records |
| Messaging Layer Security (RFC 9420) | Made for messages that are read once: new members cannot read earlier ones, and every device is a member of its own |
| Signing every record | Proves who wrote what among members, at the cost of a signature and a check for each record. It can be added later |
| Hybrid signatures now | ML-DSA adds about 3.3 KB to every header and no protection until forging Ed25519 becomes practical |

## References

- [ADR-007: End-to-End Encryption Key Vault](./007-e2ee-vault.md)
- [ADR-018: Cryptography Baseline and Post-Quantum Readiness](./018-crypto-baseline.md)
- [ADR-023: Shared Record Encryption and Key Lifecycle](./023-shared-record-encryption.md)
- [Bitwarden Security Whitepaper](https://bitwarden.com/help/bitwarden-security-white-paper/)
- [draft-connolly-cfrg-xwing-kem (X-Wing)](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- [RFC 8032 (Ed25519)](https://www.rfc-editor.org/rfc/rfc8032.html)
- [Sharing Encrypted Data](../integration.md#sharing-encrypted-data)
