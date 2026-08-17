# Deploying QuantumMail V3

This guide uses **GitHub + Neon PostgreSQL + Render** for the web/API service, then installs the Chrome extension and Outlook add-in against the same exact HTTPS origin.

> V3 is a private-beta security build. Complete the acceptance tests below before putting real confidential customer data through it, and obtain an independent security review before a public/regulated launch.

## 0. Prerequisites

- Node.js 20+
- Git + GitHub repository
- Neon PostgreSQL project (or PostgreSQL 15+ elsewhere)
- Render account
- Chrome for extension testing
- Microsoft 365 tenant/admin access if you want centralized Outlook deployment
- Brevo API credentials if you want transactional emails

## 1. Validate locally

From the repository root:

```bash
npm ci
npm run check
```

Create strong secrets locally. Do **not** commit them:

```bash
openssl rand -hex 48   # QM_TOKEN_SECRET
openssl rand -hex 48   # QM_BOOTSTRAP_SECRET
openssl rand -hex 48   # QM_AUDIT_IP_SALT
```

On Windows PowerShell, an equivalent option is:

```powershell
-join ((1..96) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
```

## 2. Create PostgreSQL in Neon

Create a Neon project/database and copy its application connection string. Use it as `DATABASE_URL`.

For a new V3 deployment, the server performs idempotent schema bootstrap at startup.

For an **existing QuantumMail V2 database**, do not migrate the only production copy first. Create a snapshot/clone or staging copy, deploy V3 against it, and follow `docs/MIGRATION-V2.md` before cutover.

## 3. Push the repository to GitHub

For a new repository:

```bash
git init
git add .
git commit -m "QuantumMail v3 security-core rebuild"
git branch -M main
git remote add origin https://github.com/YOUR_ACCOUNT/YOUR_REPOSITORY.git
git push -u origin main
```

For an existing repository:

```bash
git checkout -b quantum-v3-security-rebuild
git add .
git commit -m "QuantumMail v3 security-core rebuild"
git push -u origin quantum-v3-security-rebuild
```

Review/merge that branch intentionally. The included GitHub Actions workflow runs `npm ci` and `npm run check` on pushes to `main` and pull requests.

## 4. Create the Render service

You can either create a **Blueprint** from the included `render.yaml` or create a normal Node Web Service from the GitHub repository.

The expected service settings are:

```text
Build command:  npm ci
Start command:  npm start
Health check:   /healthz
Node:           20+
```

Set these environment variables in Render:

```env
NODE_ENV=production
DATABASE_URL=<Neon/Postgres connection string>
QM_TOKEN_SECRET=<48-byte-or-stronger random secret>
QM_TOKEN_ISSUER=quantummail
QM_TOKEN_AUDIENCE=quantummail-clients
QM_ACCESS_TOKEN_TTL=2h
QM_PLATFORM_ORG_ID=platform
QM_BOOTSTRAP_SECRET=<different strong random secret>
QM_AUDIT_IP_SALT=<different strong random secret>
QM_RECOVERY_THRESHOLD=2
QM_RECOVERY_WINDOW_MINUTES=15
QM_DECRYPT_REAUTH_MINUTES=30
QM_MAX_ATTACHMENT_BYTES=8388608
QM_JSON_LIMIT=16mb
```

For the **first deploy only**, if you do not yet know the generated Render hostname, set temporary non-user-facing values such as:

```env
PUBLIC_BASE_URL=https://placeholder.invalid
QM_ALLOWED_WEB_ORIGINS=https://placeholder.invalid
```

Do not bootstrap users or send messages while those placeholders are set.

For email, set:

```env
QM_EMAIL_PROVIDER=brevo
QM_BREVO_API_KEY=<secret>
QM_FROM_EMAIL=<verified sender>
QM_FROM_NAME=QuantumMail
```

Leave `QM_EXTENSION_ID` blank until Chrome gives you the extension ID.

## 5. Pin the real production origin

After Render creates the service, copy its actual HTTPS origin, for example:

```text
https://YOUR-SERVICE.onrender.com
```

Update Render:

```env
PUBLIC_BASE_URL=https://YOUR-SERVICE.onrender.com
QM_ALLOWED_WEB_ORIGINS=https://YOUR-SERVICE.onrender.com
```

Then, on your local repo:

```bash
npm run configure:clients -- https://YOUR-SERVICE.onrender.com
npm run check
git add extension outlook-addin portal
# include any generated client/config changes shown by git status
git commit -m "Pin QuantumMail clients to production origin"
git push
```

Let Render deploy that commit. Never broaden the extension origin to a shared-hosting wildcard.

If you later switch to a custom domain, repeat this exact step with the custom HTTPS origin and update both Render variables.

## 6. Verify the web/API service

```bash
curl https://YOUR-SERVICE.onrender.com/healthz
```

Expected JSON includes `"ok": true` and a V3 marker.

Also open:

```text
https://YOUR-SERVICE.onrender.com/portal/index.html
```

Do not proceed if Render logs show schema/bootstrap failures.

## 7. Bootstrap the platform SuperAdmin once

```bash
curl -X POST "https://YOUR-SERVICE.onrender.com/bootstrap/superadmin" \
  -H "Content-Type: application/json" \
  -H "X-QM-Bootstrap: YOUR_BOOTSTRAP_SECRET" \
  -d '{"username":"superadmin","password":"A-VERY-STRONG-UNIQUE-PASSWORD"}'
```

The endpoint refuses a second platform SuperAdmin once initialized.

Sign in using:

```text
Org ID: value of QM_PLATFORM_ORG_ID (default: platform)
Username: your SuperAdmin username
Password: your bootstrap password
```

After initial provisioning, **remove `QM_BOOTSTRAP_SECRET` from the running Render service or rotate it to a new inaccessible value** unless you deliberately still need the protected bootstrap endpoint. Removing it causes bootstrap endpoints to return disabled.

## 8. Install the Chrome extension for private beta

First load the configured `extension/` directory unpacked:

1. Open `chrome://extensions`.
2. Enable Developer mode.
3. Select **Load unpacked**.
4. Select the repository's `extension/` folder.
5. Copy the extension ID Chrome displays.

Set this exact value in Render:

```env
QM_EXTENSION_ID=<the Chrome extension ID>
```

Redeploy/restart the service.

Now test extension login. A production server intentionally rejects arbitrary `chrome-extension://` origins.

### Package for Chrome Web Store

Only after `configure:clients` has pinned the **final production origin**, create a ZIP whose root contains `manifest.json`:

macOS/Linux:

```bash
cd extension
zip -r ../quantummail-v3-chrome.zip . -x '*.DS_Store'
cd ..
```

PowerShell:

```powershell
Compress-Archive -Path .\extension\* -DestinationPath .\quantummail-v3-chrome.zip -Force
```

Upload that ZIP through the Chrome Web Store Developer Dashboard. After the store item has its production extension ID, set `QM_EXTENSION_ID` to that ID and redeploy. Re-test the store-installed build before broader release.

## 9. Deploy the Outlook add-in

The file to deploy is:

```text
outlook-addin/manifest.xml
```

It is regenerated by `configure:clients` and therefore must contain your final production HTTPS origin.

For private testing, sideload/deploy the manifest to designated test accounts according to your Microsoft 365 tenant policy.

For organization-wide deployment, use Microsoft 365 Admin Center's integrated-app/add-in deployment flow and assign the custom add-in to a test group first, then expand only after acceptance testing.

Verify that actual Outlook **To/CC/BCC** addresses are resolved. V3 must refuse encryption if any addressed recipient is not an active QuantumMail member with an eligible device key.

## 10. Existing V2 database only: migrate data

For a clean V3 database, skip this section.

For V2:

1. Stop V2 writes / enter maintenance mode.
2. Take a full database backup/snapshot.
3. Start the V3 server once against a staging copy so V3 tables exist.
4. Run:

```bash
DATABASE_URL='postgresql://...' npm run migrate:v2
```

5. Review the migration summary.
6. Run the acceptance tests below.

V2 did not reliably record recipient identities, so the migration intentionally restores recoverable legacy messages as **sender-copy records** rather than guessing authorization.

## 11. Mandatory private-beta acceptance tests

### Authentication/session

- Wrong org ID does not create an organization.
- Disabled user cannot log in.
- Password change succeeds and the old bearer session is rejected afterward.
- Password reset succeeds and previously issued sessions are rejected.

### Device enrollment

- Account's first-ever device becomes active.
- Second device becomes pending.
- Pending device cannot trust itself.
- Merely spoofing an active `x-qm-device-id` does not approve the pending device.
- Active device can approve the pending device through the signed trust challenge.
- Revoked/re-enrolling device does not regain trust merely because no other device is active.
- Last active device cannot be revoked through the normal user revoke endpoint.

### Message authorization

- Sender selects a real recipient with an active device.
- Wrapped DEKs exist for sender + recipient devices.
- Unrelated user cannot see the message in `/api/inbox`.
- Unrelated user cannot fetch `/api/messages/:id`.
- Recipient on a pending/unwrapped device cannot decrypt.
- Revoked device cannot decrypt.
- Attachment round-trip decrypts correctly and respects the configured size limit.

### Outlook

- Actual To/CC/BCC are authoritative.
- Unknown/unkeyed addressed recipient blocks encrypted send.
- Body is replaced with the secure link only after successful server creation.

### Recovery

Use at least the configured number of separate active signing devices:

- requester cannot approve itself;
- fewer than threshold approvals cannot fetch the vault;
- duplicate approver does not increase count;
- expired request cannot be approved/fetched;
- approval signature from an untrusted/revoked device is rejected;
- successful fetch is one-time;
- historical-wrap rebind is limited to the short completion window;
- source device is revoked after rebind.

## 12. Production gates before public/confidential customer launch

Do not treat a successful deployment as a security certification. Before public enterprise/regulated use, complete at least:

1. Independent cryptographic architecture review and penetration test.
2. Hardware/OS/native protected private-key storage instead of exportable browser backup JWK material.
3. Object storage for encrypted attachments rather than large PostgreSQL ciphertext rows.
4. OIDC/SAML + WebAuthn/fresh user-verification for enterprise authentication and sensitive operations.
5. Shared/edge rate limiting instead of process-local maps.
6. Managed secret store/KMS and formal rotation/runbooks.
7. Browser/API/recovery/migration E2E test suite in CI.
8. Retention/deletion, incident response, DLP/compliance and privacy controls appropriate to your users.

See `docs/KNOWN-LIMITATIONS.md` and `docs/SECURITY.md`.
