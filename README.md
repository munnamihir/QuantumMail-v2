# QuantumMail v3 — Security Core Rebuild

QuantumMail encrypts email content locally in the Chrome extension or Outlook add-in, stores ciphertext on the QuantumMail service, and inserts a secure link into the email. V3 replaces the old user-level-key/message-store model with explicit **recipient → trusted device → wrapped DEK** authorization.

> **Status:** private-beta engineering build. It is substantially safer and more internally consistent than V2, but it has not had an independent cryptographic/security audit. Do not market it as audited, certified, post-quantum, or production-hardened until those reviews are complete.

## What changed in V3

- Recipient IDs are now actually enforced by the server.
- Each active trusted recipient device gets its own wrapped message DEK. Browser/add-in device identities and key storage are scoped per organization + user account, so multiple accounts in one client profile do not share operational key material.
- Inbox and message fetches are recipient-scoped.
- Message metadata, recipients, wraps, attachments and V3 audit events use relational tables.
- Only the account's first-ever device can bootstrap as trusted. Later devices are pending and must be approved by a different active device using a short-lived Ed25519-signed challenge; a device cannot trust itself.
- Quorum recovery has one canonical API and a configurable threshold.
- The recovery vault cannot be fetched through the old direct GET path.
- Chrome runs its privileged decrypt bridge only on the exact configured QuantumMail origin.
- Outlook uses the same V3 message/device protocol as Chrome and binds encryption to actual To/CC/BCC recipients.
- JWT handling uses `jsonwebtoken` with issuer, audience, expiry and JTI.
- Password hashing uses bcrypt.
- Portal sessions use tab-scoped `sessionStorage` rather than persistent `localStorage`.
- The committed SuperAdmin credential and obsolete hidden SuperAdmin portal were removed.
- Old V2 message routes and stale crypto client code were removed.
- The unused ML-KEM bundle was removed; V3 makes no post-quantum claim.
- A deployment health endpoint is available at `/healthz`.

## V3 message protocol

```text
Outlook / Gmail client
        |
        | 1. Resolve addressed QuantumMail recipients
        v
Device directory
        |
        | 2. Get every active trusted recipient device key
        v
Client generates random 256-bit DEK
        |
        +-- AES-256-GCM encrypt body
        +-- AES-256-GCM encrypt each attachment
        |
        +-- RSA-OAEP-SHA256 wrap DEK -> Alice laptop
        +-- RSA-OAEP-SHA256 wrap DEK -> Alice phone
        +-- RSA-OAEP-SHA256 wrap DEK -> Bob laptop
        +-- RSA-OAEP-SHA256 wrap DEK -> sender device(s)
        |
        v
QuantumMail API stores ciphertext + authorization metadata
        |
        v
Recipient can fetch only if:
  authenticated user is a message recipient
  AND current device is active/trusted
  AND that exact device has a wrapped DEK
```

The server does not receive the plaintext message or plaintext DEK.

## Repository layout

```text
extension/                  Chrome MV3 client
  background.js             V3 send/decrypt orchestration
  qm.js                     session, device key and crypto helpers
  qmVault.js                recovery-vault/quorum client
  content-mail.js           Gmail/Outlook selected-text bridge
  content-decrypt.js        exact-origin secure-link bridge
  content-vault-bridge.js   exact-origin recovery bridge
  manifest.template.json    deploy-time manifest template

outlook-addin/              Microsoft Outlook web add-in
  manifest.template.xml     deploy-time manifest template
  src/taskpane.js           To/CC/BCC-bound V3 encryption flow
  src/qm-api.js             V3 API client
  src/qm-keys.js            per-device RSA key handling
  src/qm-crypto.js          AES-GCM / RSA-OAEP helpers

portal/                     web portal/admin/inbox/recovery pages
server/
  server.js                 Express app, auth, org/admin APIs
  v3Schema.js               V3 schema bootstrap
  routes/devices.js         trusted-device directory/lifecycle
  routes/messagesV3.js      recipient-scoped V3 message API
  routes/recoveryQuorum.js  threshold recovery approvals
  routes/recoveryVault.js   encrypted recovery vault
  migrations/003_v3_core.sql
scripts/
  check.mjs                 static safety/consistency checks
  configure-clients.mjs     pins Chrome + Outlook to public origin
  migrate-v2-data.mjs       best-effort V2 -> V3 data migration

docs/
  ARCHITECTURE.md
  SECURITY.md
  DEPLOYMENT.md
  MIGRATION-V2.md
  KNOWN-LIMITATIONS.md
  legacy-v2/                archived V2 docs only; not authoritative
```

## Requirements

- Node.js 20+
- PostgreSQL 15+
- HTTPS public origin for browser/Outlook deployment
- Optional Brevo account if transactional email is enabled

## Local setup

```bash
npm ci
cp .env.example .env
```

The app intentionally does not auto-load `.env` itself. Export the variables before starting, or use Node's environment-file option on a Node version that supports it:

```bash
node --env-file=.env server/server.js
```

Or export the values in your shell and run:

```bash
npm start
```

Validate the source before every deployment:

```bash
npm run check
```

The repository also includes `.github/workflows/ci.yml`, which runs `npm ci` and the same source/config checks on pushes to `main` and on pull requests.

## Required production variables

At minimum:

```env
NODE_ENV=production
DATABASE_URL=postgresql://...
QM_TOKEN_SECRET=<long-random-secret-at-least-32-chars>
QM_PLATFORM_ORG_ID=platform
QM_BOOTSTRAP_SECRET=<different-long-random-secret>
PUBLIC_BASE_URL=https://mail.example.com
QM_ALLOWED_WEB_ORIGINS=https://mail.example.com
QM_AUDIT_IP_SALT=<different-long-random-secret>
```

If using Brevo:

```env
QM_EMAIL_PROVIDER=brevo
QM_BREVO_API_KEY=...
QM_FROM_EMAIL=noreply@example.com
QM_FROM_NAME=QuantumMail
```

See `.env.example` and `docs/DEPLOYMENT.md`.

## Configure browser clients for your real domain

Do this **after your final HTTPS origin is known**:

```bash
npm run configure:clients -- https://mail.example.com
npm run check
```

This updates:

- `extension/manifest.json`
- `extension/config.js`
- `outlook-addin/manifest.xml`
- `outlook-addin/src/config.js`
- visible server-base fields in the client UIs

Never restore a wildcard such as `https://*.onrender.com/*` to the Chrome manifest.

## First platform bootstrap

Once the service and database are live:

```bash
curl -X POST "https://mail.example.com/bootstrap/superadmin" \
  -H "Content-Type: application/json" \
  -H "X-QM-Bootstrap: $QM_BOOTSTRAP_SECRET" \
  -d '{"username":"superadmin","password":"replace-with-a-strong-password"}'
```

Then sign in through `/portal/index.html` using org ID equal to `QM_PLATFORM_ORG_ID`.

After the first SuperAdmin is created, rotate `QM_BOOTSTRAP_SECRET` to a new high-entropy value or remove it from the runtime if you do not need bootstrap endpoints.

## V3 API highlights

```text
POST /auth/login
GET  /auth/me
POST /auth/change-password

GET  /org/users

POST /api/devices/register
GET  /api/devices/list
POST /api/devices/directory
POST /api/devices/trust-challenge
POST /api/devices/trust
POST /api/devices/revoke

POST /api/messages
GET  /api/inbox
GET  /api/messages/:id
POST /api/messages/:id/add-device-key

POST /api/recovery/init
PUT  /api/recovery/vault
POST /api/recovery/quorum/start
GET  /api/recovery/quorum/pending
POST /api/recovery/quorum/approve
POST /api/recovery/quorum/fetch
POST /api/recovery/quorum/rebind-wraps

GET  /healthz
```

`GET /api/recovery/vault` is intentionally blocked. Legacy user-level public-key registration and legacy bulk rewrap are intentionally gone.

## Migration from QuantumMail V2

Run only after taking a database backup:

```bash
DATABASE_URL='...' npm run migrate:v2
```

V2 did not reliably persist true recipient identity. The migration therefore preserves recoverable legacy encrypted messages as **sender-copy V3 records** rather than guessing recipients. See `docs/MIGRATION-V2.md`.

## Security boundaries you still need before a public enterprise launch

This repo is not the final security destination. Highest-priority remaining work:

1. Independent cryptographic design review and penetration test.
2. OS/native or hardware-backed private-key protection instead of exportable JWK backup material in browser/add-in storage.
3. Object storage for large encrypted attachments instead of PostgreSQL ciphertext rows.
4. OIDC/SAML/WebAuthn-based enterprise authentication and fresh-user-verification flows.
5. Distributed login/rate limiting at the edge or in Redis instead of process memory.
6. Dedicated secret manager/KMS and formal key-rotation operations.
7. Automated integration, browser E2E, recovery and authorization tests in CI.
8. Formal retention, deletion, DLP, legal/compliance and incident-response controls.

See `docs/KNOWN-LIMITATIONS.md`.

## License

See `LICENSE`.
