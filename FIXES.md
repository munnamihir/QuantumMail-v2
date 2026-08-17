# QuantumMail V3 Rebuild — Fix Ledger

## P0 / authorization

- Fixed recipient selection being ignored by the Chrome encryption flow.
- Server now validates wrapped keys against selected recipients plus sender, not sender devices only.
- Message creation is restricted to an active trusted sending device.
- Server derives the complete eligible active-device set and rejects sends that omit any eligible sender/recipient device or include an extra device.
- Fixed organization-wide inbox metadata exposure by making inbox recipient-scoped.
- Message fetch now requires recipient membership + active current device + wrap for that exact device.
- Removed legacy admin recovery mode from the old message endpoint.
- Removed old bulk rewrap path; V3 rewrap is per-recipient/device.

## P0 / browser boundary

- Removed Chrome `*.onrender.com` wildcard.
- Split mail content bridge from secure-link/recovery bridges.
- Privileged bridges run only on the configured QuantumMail origin and verify origin/source.
- Secure-link page no longer asks for a password it does not itself authenticate.

## Device/key lifecycle

- Unified device encryption key directory.
- Client device IDs and RSA/Ed25519 key bundles are scoped per organization + user account; the first upgraded account may claim the legacy global device identity, while additional accounts receive separate identities.
- First-ever device bootstrap + pending subsequent-device/re-enrollment model.
- Active device required to approve a different pending device.
- Device approval now uses a five-minute server challenge verified against the approving device's Ed25519 public key; bearer-token/header spoofing alone cannot promote a device.
- Self-trust blocked.
- Last active device revocation blocked.
- Organization key-rotation-day policy now affects key directory eligibility.
- Outlook moved from user-level SPKI keys to per-device JWK keys.
- Existing active encryption keys are immutable through generic registration; adding/changing an active device signing key requires a one-time RSA private-key proof challenge.
- V2 Outlook RSA bundles (`qm_rsa_<userId>`) are copied into the account-scoped V3 device slot on first upgrade when available.
- New V3 RSA keys are 3072-bit; valid 2048-bit RSA-OAEP keys are accepted only as a V2 migration bridge so old clients are not silently locked out.

## Recovery

- Removed competing client recovery endpoint generations.
- Implemented threshold counting and request expiry.
- Approvals require eligible active signing devices distinct from requester.
- Direct recovery-vault GET blocked.
- One-time recovery fetch.
- Post-recovery historical-wrap rebind constrained to completed recovery window.
- Fixed undefined-session bug in recovery approval client.

## Backend/web

- Moved V3 messages, recipients, wraps, attachments and audit events to relational tables.
- Removed old JSON-org message routes from the live server.
- Replaced custom token implementation with `jsonwebtoken` issuer/audience/expiry/JTI validation.
- Removed duplicate default Express JSON parser.
- Added production `PUBLIC_BASE_URL` enforcement.
- Tightened CORS and added the required `X-QM-Device-Id` header.
- Added security headers and separate Outlook-frame CSP handling.
- Added `/healthz`.
- Added change-password and missing admin membership endpoints.
- Password changes/resets increment a per-user session version so previously issued JWTs are rejected.
- Unknown organization lookups no longer create empty organizations; org creation is explicit and limited to provisioning/bootstrap paths.
- Key coverage metrics now use active device keys rather than the stale user public-key field.

## Repo/config

- Removed committed SuperAdmin credential artifact.
- Removed duplicate hidden SuperAdmin portal.
- Removed obsolete server implementation.
- Removed unused ML-KEM bundle and stale crypto bridge code.
- Added client-origin configurator for Chrome + Outlook.
- Added V2 data migration helper and V3 migration SQL.
- Corrected Brevo environment-variable names.
- Archived V2 documentation under `docs/legacy-v2/`.
- Added static source/config checks.
