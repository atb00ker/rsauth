# ADR-032: Confirm a Vault Transfer on an Open Device

## Status

Accepted for [#197](https://github.com/atb00ker/rsauth/issues/197). Extends [ADR-029](./029-server-vault-slot.md).

## Context

Signing in with an identity provider, an email code or a proxy proves who may use an account. With end-to-end encryption, it gives a new device no secret with which to open that account. The person may already have the vault open on another device. That device knows a checked key and the highest vault epoch it has seen.

## Decision

Let the person scan a QR code from the new device on the open one and confirm once. Both devices must have distinct, active, full sessions on the same account at the same server. Neither session is issued or extended by the transfer. Keep the existing recovery key and passphrase paths available when the person has no open device.

### What the person confirms

The new device makes a fresh recipient key pair for one request. It sends the public request to the server. It displays the QR code locally, without a network QR service. The person must scan it directly from the device they are adding. Both applications take the server origin from their own connection and the account from their own session. The scanner extracts only the request ID for lookup against that server.

The QR code commits to the whole request, including the recipient public key. The open device checks that commitment before releasing anything. The QR code also carries a random 32-byte secret. Anyone who sees the public request can seal a response to it, but only the device that saw the QR code can return that secret. The new device checks it before accepting a key. The QR code stays out of URLs, network requests, logs and persistent storage.

### What the server relays

Allow one short-lived request per account. Both clients and the server refuse a deadline more than five minutes ahead of their own clock. The new device asks for four minutes, so clocks that differ by up to a minute still accept the request. Bound the number of approval attempts and poll frequency. Before accepting a response, require the normal vault proof and applicable step-up from the approving session. Recheck the account, sessions, key ID, epoch and absence of a server slot before releasing the response once to the initiating session. A session ending, a vault change or expiry stops the exchange.

The client format uses the existing public key and sealed box of [ADR-024](./024-sharing-between-encrypted-accounts.md). The recipient is independent of the account's sharing identity. The transfer label is `rsauth/vault/transfer/v1`.

- The public request contains `requestId` (UUIDv4), `recipientPublic`, `account`, `origin`, `kid`, `epoch` and `expiresAt` (Unix seconds).
- The commitment is the base64url SHA-256 digest of the [ADR-007](./007-e2ee-vault.md) frame with the transfer label and those fields in order. Use the recipient fingerprint for this account in place of the public object. Encode text as UTF-8 and both integers as signed 64-bit big-endian values.
- The QR text joins the label, request ID, commitment and base64url secret with dots. Base64url has no padding.
- An account has one open transfer. A new request replaces an expired or collected one, one for another key or epoch, and one of the same session, so a reloaded page shows a new code at once. A request id that is stored is not taken again. While another session has a transfer open, the answer is `VAULT_TRANSFER_PENDING` with `retryAfterSecs`, so one session cannot take a running transfer from another.
- The response is a base64url sealed box using the transfer label and the commitment as its sole additional field. The plaintext holds the 32-byte confirmation secret, the 32-byte account key and the verified epoch in that order. The epoch has the same encoding as in the request.

### What each device remembers

The open device verifies the header against its held key and local memory. The request must match the verified vault and epoch. If either device has seen a newer epoch, stop and read the vault again. The receiving device verifies the sealed response, the current header, the end-to-end encryption setting and any earlier local memory before using the key. It saves the checked epoch under the usual server and username with the rest of its vault memory. [ADR-030](./030-browser-stays-unlocked.md) governs browser key storage and sign-out.

## Consequences

### Positive

- A new device opens an end-to-end encrypted account with one scan and one confirmation.

### Negative

- The person must trust the devices and the application code rendering and scanning the QR. An operator able to replace that code can read local secrets. The protocol cannot protect a compromised device.
- A transfer gives the new device the account key, so ending a session alone cannot take that key back. Rotate the key after a loss.

### Neutral

- The drill for a lost device stays the same.
- The server may delay or drop a request. If the person cannot scan a code privately or the request expires, start again or use a recovery method.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Use the server slot to open the new device | End-to-end encryption excludes the server from key custody. |
| Confirm a public request ID alone | An ID establishes neither the intended recipient nor who approved the reply. |
| Send the secret to the relay as a typed code | The relay would learn the value the receiving device uses to recognize a genuine approval. |

## References

- [#197](https://github.com/atb00ker/rsauth/issues/197)
