# VaultPass: engineering case study

## Problem and user

Someone keeping passwords, recovery codes and developer secrets wants them on more than one device, and possibly shared with a small team, without trusting the server with the plaintext. VaultPass encrypts every item on the client, syncs only ciphertext through a FastAPI service, and must never lose a secret when two devices disagree. The saved result is an encrypted vault that opens the same on web and mobile.

## Decision 1: the server only ever sees ciphertext

Keys are derived on the client with Argon2id and separated with HKDF into an authentication key and a wrapping key; the vault key is random and wrapped, and each item is an AES-256-GCM envelope whose additional authenticated data binds it to its item, vault and revision. The server stores envelopes, wrapped keys, sessions and audit records, and checks authorization and versions; it cannot decrypt anything. The browser tests record every API request body and assert that the master password, the secret and every item title used in the test never appear in them.

**Alternative considered:** server-side encryption at rest, with the server holding the keys. That allows server-side search, password recovery by email and simpler clients, but a database leak together with the keys, or a malicious operator, exposes every vault. The cost of the zero-knowledge design is real: search is local, a forgotten master password without the optional recovery key means the vault is lost, both clients must implement an identical cryptographic protocol, and a compromised web delivery server can still steal secrets after unlock (see the [threat model](THREAT_MODEL.md)).

## Decision 2: reject stale writes instead of merging or last-write-wins

The server cannot read items, so it cannot merge them. Every write sends the version it was based on; a write based on an old version gets 409 and changes neither copy. Repeating exactly the envelope that was already accepted is treated as a retry, so a client can recover from a lost response ([sync protocol](SYNC.md)). The user decides what to keep.

**Alternative considered:** last-write-wins by timestamp. It never shows the user a conflict, but whichever device saved second silently destroys the other edit, and clock skew decides which one. For a password manager, losing a just-changed password is worse than asking. The cost is a conflict path that both clients must handle without discarding the local draft; on mobile, a crash at the wrong moment can leave an extra copy, which is preferred to losing the secret.

## An actual failure: two devices edit the same item

`web/e2e/acceptance.spec.ts` runs in CI with two separate Chromium contexts signed in to the same synthetic account:

1. The second browser opens the item and starts editing it, changing the title. Meanwhile the first browser saves its own edit, which the server accepts as the next revision.
2. The second browser saves. The server answers 409; the editor shows an alert and keeps the unsaved title, instead of discarding it.
3. After closing the editor and syncing, the second browser shows the first browser's version.
4. The user keeps their rejected edit by saving it as a new item. After syncing, both browsers show two items: the winning edit and the preserved one.
5. Neither browser sent the master password, the secret or any of the four titles in plaintext.

The same suite restores an encrypted backup into a different account, refuses a wrong backup password without creating items, and restores both items with the right one. Team-vault tests cover roles, invitations and member removal with key rotation (`backend/tests/test_security.py`).

Limits: the E2E job uses SQLite for the backend; the Flutter client's conflict queue is covered by unit tests, not by a device run; physical biometric testing and an independent cryptography review have not been done. VaultPass is pre-release and not for real secrets ([release readiness](RELEASE_READINESS.md)).
