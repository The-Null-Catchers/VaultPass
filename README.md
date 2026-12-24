# VaultPass

A privacy-focused password and secrets workspace with a Next.js web client, Flutter mobile client, and ciphertext-only FastAPI sync service.

**Status: working personal vault plus team-vault protocol foundation, pre-release. Not independently audited or ready for production secrets.** Read [release readiness](docs/RELEASE_READINESS.md) for actual checks and the remaining product/security work. This repository does not claim that the full requested product roadmap is complete.

## Implemented

- Client-side Argon2id, separated HKDF authentication/wrapping keys, random account/vault keys, AES-256-GCM envelopes with contextual authentication.
- Registration, master-password plus passkey MFA login, rotating refresh tokens with replay revocation, session/device revocation, email verification, password change, optional zero-knowledge recovery key, account deletion.
- Login, note, card, identity, API credential, recovery-code and developer-secret records. Specialized fields currently use encrypted notes/custom text.
- Local search, folders/tags, favorites, trash, encrypted revision history, explicit conflict rejection, idempotent retries, paginated sync.
- Password generation, local short/reused-password checks, RFC 6238 TOTP, opt-in k-anonymity breach checking.
- Encrypted JSON backup, local restore into a vault, local JSON import.
- Recipient-encrypted read-only snapshots with expiry and revocation; fingerprint comparison is required before sending.
- Zero-knowledge team-vault API with Owner/Admin/Member/Read-only authorization, seven-day invitations, recipient decline, owner transfer, owner-only deletion, editable ciphertext sync and atomic member-removal key rotation. The web client has management for team creation/switching, encrypted item editing, invitations, roles and client-driven removal rekey. The web client also supports safe self-leave requests with pending-state/cancel UX and Owner/Admin completion of the existing rekey flow. Deeper browser E2E/accessibility polish remains unfinished.
- Responsive light/dark web application with local-only tokens, inactivity/background locking and nonce-based CSP.
- Flutter online registration/login, encrypted personal and account-scoped team caches/edit queues, conflict preservation, local search, TOTP, device management, Android/iOS device-authenticated account-key storage and Android screenshot protection. Mobile account-security parity now includes email verification, master-password rewrap/session revocation, recovery-key enrollment/disable and one-time account recovery. Team Vault mobile supports listing/switching, client-side key unwrap, encrypted item read/edit/trash/sync, team creation for accounts with an existing sharing identity, incoming invitation accept/decline, read-only enforcement and key-epoch mismatch preservation; membership administration and removal rekey remain on the web surface.
- PostgreSQL/Alembic, Redis rate limiting, bounded request/resource quotas including per-vault current-ciphertext byte caps, trusted-host enforcement, Celery transactional email and retention cleanup, Docker Compose, GitHub Actions, CodeQL, dependency scanning.

The mobile client and web client deliberately share an interoperable cryptographic protocol. Flutter still uses the web client for backup/import, sharing-identity enrollment/share management, passkey enrollment/authentication, and advanced Team Vault membership/rekey administration.

## Architecture

```mermaid
flowchart TD
    Web["Next.js / Web Crypto"] -->|Ciphertext and auth proofs over TLS| API["FastAPI"]
    Mobile["Flutter / local encryption"] -->|Ciphertext and auth proofs over TLS| API
    API --> DB["PostgreSQL: ciphertext, sessions, audit"]
    API --> Redis["Redis: limits and jobs"]
    Redis --> Worker["Celery: account email and cleanup"]
    Mobile --> Cache["Encrypted offline cache"]
```

See [security architecture](docs/SECURITY_ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [data classification](docs/DATA_MODEL_SECURITY.md), and [sync protocol](docs/SYNC.md).

## Run locally

Requirements: Docker Engine with Compose v2. Mobile: current Flutter stable and Android SDK/JDK 17.

```bash
git clone https://github.com/The-Null-Catchers/VaultPass.git
cd VaultPass
cp .env.example .env
docker compose up --build -d
```

- Web: http://localhost:3000
- API/OpenAPI: http://localhost:8000/docs
- Development email inbox: http://localhost:8025

Register a new account with a unique master password. Use synthetic data while evaluating. Request verification from Settings and copy its token from Mailpit. PostgreSQL and Redis have no public ports. Services wait for migrations before starting the API.

Passkeys work on `localhost` during local development. For an HTTPS deployment, set `WEBAUTHN_RP_ID` to the bare domain (for example `vault.example.com`) and `WEBAUTHN_ORIGIN` to its exact origin (for example `https://vault.example.com`) before enrolling credentials. Changing either value invalidates authentication with credentials enrolled for the old relying party.

To test Flutter against the host API, temporarily publish the API port to your emulator network (local machine only), then:

```bash
cd mobile
flutter pub get
flutter run --dart-define=API_URL=http://10.0.2.2:8000
```

Android cleartext transport is enabled only in debug builds. Release clients reject non-HTTPS endpoints.

## Develop without Docker

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements-dev.lock
pip install --no-deps -e 'backend[dev]'
pip check
cd backend
# Set DATABASE_URL and REDIS_URL to running local PostgreSQL/Redis instances.
alembic upgrade head
uvicorn app.main:app --reload --no-access-log
```

In a second terminal:

```bash
cd web
npm ci
npm run dev
```

The web proxy uses `API_INTERNAL_URL` (default `http://localhost:8000`). All web API calls are same-origin; mobile calls the API directly, or the deployed web `/api` prefix.

## Tests

Prerequisites: Python 3.12 with the virtual environment from [Develop without Docker](#develop-without-docker) activated, Node 22, and Flutter 3.47.7 (see [Reproducible Flutter toolchain](#reproducible-flutter-toolchain)). The backend tests also need Redis on `localhost:6379`, as in CI. The Compose stack doesn't publish its Redis port, so start a separate one:

```bash
docker run -d --rm --name vaultpass-test-redis -p 127.0.0.1:6379:6379 redis:7-alpine
```

```bash
cd backend
pytest -q
ruff check app tests
ruff format --check app tests
mypy app
pip-audit -r requirements.lock
pip-audit -r requirements-dev.lock
alembic upgrade head
alembic check

cd ../web
npm ci
npm test
npm run typecheck
npm run lint
npm run build
npm audit --omit=dev

cd ../mobile
flutter pub get
dart format --output=none --set-exit-if-changed lib test
flutter analyze
flutter test
```

Backend unit/security tests use an isolated SQLite database and disable the per-request rate limiter, but the per-account login limiter still uses Redis, which is why the tests need it; without Redis, failed logins return 503 because the limiter fails closed. Dedicated rate-limiter tests verify rejection and fail-closed behavior. CI separately runs PostgreSQL migrations. These distinctions matter: unit tests alone do not prove PostgreSQL concurrency behavior.

Browser tests (`cd web && npx playwright install chromium && npm run e2e`, run in CI) start their own backend on a SQLite database and a dev web server, and use two Chromium contexts against them: register, encrypt, lock, unlock and sync between clients; a concurrent edit rejected with 409 and kept as a new item; and an encrypted backup restored into another account, with a wrong password refused. Each checks that no plaintext secret, title or master password crosses the wire. The [case study](docs/CASE_STUDY.md) explains the zero-knowledge and conflict design.

Outside CI, Playwright reuses anything already listening on ports 8000 and 3000. If those ports belong to the Compose stack or another service, choose free ones:

```bash
E2E_API_PORT=8012 E2E_WEB_PORT=3012 E2E_DB=/tmp/vaultpass-e2e-alt.db npm run e2e
```

Pointing `E2E_WEB_PORT` and `E2E_API_PORT` at a running Compose stack (with its API port published) runs every test except the team test, which needs the suite's SQLite database, against PostgreSQL and Redis instead.

Limits: in CI the E2E backend uses SQLite; mobile is covered by unit and widget tests, not device runs; physical biometric testing and an independent security review are outstanding.

## Android artifacts

The Flutter CI job uploads a **debug-signed test APK** and an **unsigned release AAB**. Set repository variable `VAULTPASS_API_URL` to your HTTPS API base (for the web proxy, `https://your-domain/api`). Without it, builds point to `https://vaultpass.example.invalid` and cannot connect; this is deliberately not a fake working backend.

```bash
cd mobile
flutter build apk --debug --dart-define=API_URL=https://your-domain/api
flutter build appbundle --release --dart-define=API_URL=https://your-domain/api
```

AABs require your externally managed production signing pipeline before Play submission. Signing credentials are never committed. Do not mistake a successful artifact build for device/biometric certification or release readiness.

## Repository layout

```text
backend/app/          Models, validated envelopes, authentication, sync and sharing
backend/migrations/   Alembic versioned schema
backend/tests/        Authorization and session-security tests
web/src/app/          Responsive vault UI and same-origin API proxy
web/src/lib/          Crypto, backup, sharing, TOTP and generator tests
mobile/lib/           Flutter UI, interoperable crypto and encrypted offline store
mobile/test/          Crypto, locked-state widget and offline-queue tests
docs/                 Threat model, protocols and release evidence
deploy/               Reverse-proxy configuration
.github/workflows/    Backend, web, Flutter, Docker and CodeQL checks
```

## Configuration and deployment

See [.env.example](.env.example) and [deployment guide](docs/DEPLOYMENT.md). Never deploy development SMTP or database passwords. Do not expose the database, Redis, queue or mail inbox publicly.

## Demo and screenshots

### The story

**User:** an invented freelance developer who keeps client logins in VaultPass and works from a laptop and a desktop. Every account, title and secret below is synthetic.

**Problem:** the logins have to stay readable on both machines while the server sees only ciphertext. Two machines saving at once must never silently lose an edit. And before moving to a new account, the freelancer needs a backup they can carry over without exposing anything in plaintext.

**Walkthrough** (each step is checked by the browser suite in `web/e2e`; the screenshots below are numbered to match):

1. Create an account and save a login. It's encrypted in the browser, and the test checks that no title, secret or master password crosses the wire (screenshot 1).
2. Lock, unlock again, and open the same vault in a second browser session. The item decrypts there, including an edit made in the first session (screenshot 2).
3. Edit the same item on both machines. The first save wins; the second, stale save is rejected with HTTP 409, and its draft is kept as a new item instead of being lost (screenshots 3 and 4).
4. From Settings, download an encrypted backup. The test checks that the file uses the `vaultpass-backup-v1` format, holds both items, and contains none of the titles, secrets or the master password in plaintext.
5. Restore the file into a new account. A wrong backup password restores nothing (screenshot 5). The right one restores both items as new encrypted copies, which decrypt only in that browser.

**Saved result:** the encrypted backup file, and the same logins restored into the new account. Sharing through a team vault (screenshot 6) is covered by a separate test.

A [106-second recording](docs/evidence/vaultpass-acceptance-run.mp4) of the browser acceptance suite shows two sessions of one account, two browsers editing the same item (the stale save is rejected and kept as a new item), and an encrypted backup restored into a second account. It was recorded on 2026-12-21 from `main` at `906bcba` (only the recording option and helper below added) in Chromium 159 against the local FastAPI backend on SQLite. Every account, password and secret in it is synthetic, and every frame was reviewed before publishing. To record it again: `cd web && E2E_RECORD=1 npm run e2e` writes a video per browser to `test-results/` (local only; CI does not record).

Screenshots from the same tests, captured on 2026-12-21 at `d6e123f` in Chromium 159 (1440 × 1000, synthetic data, each reviewed; the round badge in the corner is the Next.js development indicator):

| | |
| --- | --- |
| ![Encrypted item saved](docs/evidence/screenshots/01-encrypted-item-saved.png) Item saved, secret hidden | ![Second session decrypts](docs/evidence/screenshots/02-second-session-decrypts.png) A second session decrypts the edited item |
| ![Stale save rejected](docs/evidence/screenshots/03-stale-save-rejected.png) A stale save is rejected; the draft stays | ![Both edits kept](docs/evidence/screenshots/04-both-edits-kept.png) Both edits kept after resolving |
| ![Wrong backup password](docs/evidence/screenshots/05-backup-wrong-password-refused.png) A wrong backup password restores nothing | ![Team vault item](docs/evidence/screenshots/06-team-vault-item.png) An encrypted team-vault item |

`E2E_SCREENSHOTS=<directory> npm run e2e` saves them again (local only).

Import [the fake JSON template](docs/import-template.json) from web Settings. Every value is synthetic and marked as such. Screenshots should be made with this isolated demo account; never capture real vault data. The UI supports desktop/mobile layouts, dark mode, generator, security activity, device views and the current Team Vault management surface.

## Security reporting

See [SECURITY.md](SECURITY.md). A compromised web delivery server or endpoint can steal secrets after unlock; zero-knowledge database storage cannot prevent malicious JavaScript delivery, OS malware, clipboard observers, or a recipient retaining a shared copy.

## Reproducible Flutter toolchain

CI uses Flutter 3.47.7, the SDK from the last verified successful mobile
run. Keep checks and release builds on that same version. Upgrade the SDK in a
separate change with analyzer/tests and Android/iOS build validation; following
the moving `stable` channel can introduce new diagnostics without a source change.

## License

VaultPass is licensed under the [Apache License 2.0](LICENSE), covering the backend, web app and mobile app in this repository. Dependencies keep their own licenses; the copyleft ones are LGPL or MPL (psycopg; the libvips binaries `@img/sharp-libvips-*` that Next.js uses for images; certifi) and don't change the license of this code.

Apart from automated Dependabot and GitHub Actions commits, all commits are by the repository owner; some carry a `Co-Authored-By` trailer for the AI assistant used to write them.

## Portfolio roadmap

See the [repository-specific portfolio roadmap](PORTFOLIO_ROADMAP.md) for priorities, acceptance criteria, demo scope, and release evidence. This complements the existing implementation and status documentation.
