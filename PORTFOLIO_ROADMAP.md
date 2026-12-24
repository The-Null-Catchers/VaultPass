# VaultPass portfolio roadmap

Baseline reviewed on November 17, 2026. Repository roadmap published on November 18, 2026.

This roadmap applies to this repository and follows the shared Null Catchers portfolio plan. Verify the documented state against the current code and runs before starting work.

**Estimated initial demo effort** 35–60 hours for a developer familiar with the project. The estimate excludes external reviews, store accounts, target environment setup, and later milestones.

## Project priorities

**Documented state** The personal vault implements local encryption, ciphertext synchronization, team protocols, and partial web and mobile parity. Release readiness describes the project as pre-release with independent validation outstanding.

**P0 — Demo** Use synthetic secrets to demonstrate lock and unlock, two-client synchronization, conflicts, and encrypted backup and restore. Document visible server metadata, recovery, old copies, and sharing revocation.

**P1 — Validation and depth** Use two browsers to test invitation, read-only access, member removal, and rekeying. Verify removed members cannot read new ciphertext. Check biometric invalidation, account switching, backgrounding, and clipboard behavior on a physical phone.

**P2 — Later** Consider mobile membership administration and independent cryptography review and security testing before expanding security claims or using real secrets. Assess pinning and protocol changes against the threat model.

**Acceptance criteria** Check API traffic and logs for plaintext, retain conflicts, share cross-client test vectors, and state security limits. Track independent validation separately.

**Demo scenario** Synthetic vault → inspect ciphertext → sync → remove a member and rekey → resolve conflict and restore. [Release Readiness](https://github.com/The-Null-Catchers/VaultPass/blob/main/docs/RELEASE_READINESS.md), [Threat Model](https://github.com/The-Null-Catchers/VaultPass/blob/main/docs/THREAT_MODEL.md).

## Next milestones

[Release readiness](docs/RELEASE_READINESS.md) documents cross-client interoperability, restore, and key rotation. The project remains in pre-release.

1. [x] Create a synthetic vault entry and test lock and unlock. Open it from a second client and check that the value matches. Covered by [`vault.spec.ts`](https://github.com/The-Null-Catchers/VaultPass/blob/main/web/e2e/vault.spec.ts) (register, encrypt, lock, unlock, decrypt, edit, then sync in a second browser session).
2. [x] Edit the same item concurrently, document the conflict, and restore an encrypted backup to a separate test vault. Verify the item count and rejection of invalid decryption credentials. Covered by [`acceptance.spec.ts`](https://github.com/The-Null-Catchers/VaultPass/blob/main/web/e2e/acceptance.spec.ts), merged in [PR #110](https://github.com/The-Null-Catchers/VaultPass/pull/110): two browser contexts edit the same item, the stale write is rejected and both edits are kept; an encrypted backup restores two items into a different synthetic account; a wrong master password shows an error and imports nothing. The API traffic recorded in both tests contains none of the synthetic secrets or the master password.
3. [ ] Record the clients, commit SHA, and verification limits, including physical biometric testing when available.
   Recorded so far: both milestones above passed in [CI run 50032541039](https://github.com/The-Null-Catchers/VaultPass/actions/runs/50032541039) on `main` at `5527fbd7ee09b93d277d596c3010139a8e284fcc`, with two Chromium contexts against the FastAPI backend (SQLite in the E2E job). The Flutter client is covered by its own tests and the cross-client test vectors in [Release readiness](docs/RELEASE_READINESS.md), not by these browser tests. Still open: a mobile-to-web walkthrough, physical biometric testing and a recording.

PR #110 also fixed a defect these tests found: restoring a backup with the wrong master password showed no error, because WebCrypto reports a failed decryption with an empty message. The restore now says the password is incorrect or the backup is damaged.

## Portfolio acceptance checklist

- [x] Another person can reproduce the primary workflow from a clean checkout using the README and test credentials or fixtures. *(A fresh clone of `99e08bc` reproduced the Compose stack and the backend, web, browser and Flutter checks from the README on 2026-12-24; the two gaps it found, Redis for backend tests and fixed E2E ports, are fixed in the same change.)*
- [x] The demo tells one complete story with a defined user, problem, and saved result. *(See [the story](README.md#the-story): an encrypted backup carried into a new account, with each step checked by the browser suite.)*
- [x] Tests cover the main flow, an important failure, and access boundaries when multiple accounts are involved. *(Two-browser sync and a rejected concurrent edit in E2E; team roles, invitations and member removal with rekeying, and refresh-token replay in backend tests.)*
- [x] Demo data is labeled synthetic and reproducible. Review screenshots and recordings for secrets and customer data. *(The fake import template and the E2E fixtures are synthetic and labeled; the [recording](docs/evidence/vaultpass-acceptance-run.mp4) was reviewed frame by frame.)*
- [x] Include four to six real screenshots where appropriate, a 60–120 second recording, and working links. Identify the revision used for capture. *(A 106 s [recording](docs/evidence/vaultpass-acceptance-run.mp4) at `906bcba` and six [screenshots](docs/evidence/screenshots/) at `d6e123f`, linked from the README with browser and date.)*
- [x] The README describes implemented capabilities, setup, architecture, limits, tests, and the demo.
- [x] A short case study explains two engineering decisions, a considered alternative, and how the system handles an actual failure. *(See the [case study](docs/CASE_STUDY.md): ciphertext-only server, stale-write rejection, and two devices editing the same item.)*
- [ ] Release evidence records the commit SHA, CI, prerequisites, and limits. Performance data includes workload, hardware, and method.
- [x] Licensing and contributor attribution are settled before distribution. Choose the license for each repository individually. *([Apache-2.0](LICENSE), chosen by the owner; attribution is in the README's License section.)*

A hosted demo is optional. Code execution, server administration, and secret management can be demonstrated through a recording and a reproducible isolated environment. Keep public demo access scoped to the activities it needs.

## Implementation and follow-up

- Break P0 into tasks with expected behavior, acceptance criteria, and a suitable test.
- Verify existing functionality first. Update this plan when evidence tied to a commit or PR closes a milestone.
- Record the fixture source, the revision used for evidence, and the tested limits.
- Review the final diff and verify required checks for its exact SHA before merging. Follow branch protection.
- For documentation-only changes with no applicable workflow, verify content and links and record the checks actually performed.
- Tie performance, security, and readiness claims to supporting evidence.
