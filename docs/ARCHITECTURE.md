# QuantumMail V3 Architecture

## Design objective

V3 makes authorization explicit at the device level. A secure-message link is not itself authority. The server returns ciphertext only when the authenticated user is a recorded recipient and the current active device has an explicit wrapped DEK.

## Trust model

### Organization identity

Account/membership data remains in the transitional `qm_org_store` JSONB document. This is retained to avoid rewriting all onboarding/admin flows at once. New security-sensitive message authorization data is relational.

### Device identity

A device record is scoped by `org_id + user_id + device_id` and can hold separate cryptographic purposes:

- `enc_pub_jwk`: RSA-OAEP public key used to receive wrapped message DEKs.
- `sign_pub_jwk`: Ed25519 public key used for recovery approvals.

The first device for an account can bootstrap active. If another active device exists, a newly registered device is `pending` until approved by a different active device. Self-trust is rejected.

### Message authorization

Relational V3 tables:

- `qm_messages_v3`
- `qm_message_recipients_v3`
- `qm_message_key_wraps_v3`
- `qm_attachments_v3`
- `qm_audit_events_v3`

A message includes sender metadata, ciphertext, IV, AAD, crypto-suite identifier and lifecycle timestamps. Recipients are stored independently. Each device wrap is bound to both user and device.

## Send flow

1. Client authenticates.
2. Client resolves intended recipient user IDs.
3. Client calls `/api/devices/directory` for recipients plus the sender.
4. Server returns only active, non-revoked device encryption keys in the same organization.
5. Client generates a random 256-bit DEK.
6. Body and attachments are encrypted locally with AES-256-GCM and AAD `quantummail:v3`.
7. Client wraps the DEK independently to each returned device using RSA-OAEP-SHA256.
8. Client sends ciphertext, recipient IDs and device wraps to `/api/messages`.
9. Server validates every wrap belongs to an active device of an authorized sender/recipient and verifies each authorized user has at least one wrap.
10. Server inserts message, recipients, wraps and attachment ciphertext transactionally.

## Fetch flow

`GET /api/messages/:id` requires:

- valid JWT;
- non-disabled org user;
- `x-qm-device-id`;
- active, non-revoked current device;
- message-recipient record for that user;
- message-key-wrap record for that exact current device;
- unexpired/non-revoked message;
- fresh login if the organization enables reauthentication policy.

The API returns only the encrypted payload and the one wrapped DEK for the current device.

## Inbox

`GET /api/inbox` joins `qm_message_recipients_v3`. It no longer iterates every message in an organization.

## Recovery

Recovery has three concepts:

1. **Recovery vault** — client-encrypted backup of private recovery material.
2. **Recovery request** — short-lived request bound to a requester device and token.
3. **Recovery approvals** — distinct signatures from eligible existing active devices.

A request reaches `APPROVED` only after the configured threshold is met. Fetch is one-time. After client restoration, `rebind-wraps` copies historical wrapped DEKs from the recovered source device identity to the newly approved requester device only inside the short post-recovery window, then revokes the old source device.

## Browser extension isolation

The Chrome manifest has exact host matching for the configured QuantumMail HTTPS origin. Mail content code runs only on Gmail/Outlook domains. Privileged decrypt/recovery bridges run only on the QuantumMail origin and verify page origin/source.

## Outlook add-in

The Outlook task pane uses the same `/api/devices/directory` and `/api/messages` protocol. Actual compose To/CC/BCC addresses are authoritative. Every addressed email must map to an active QuantumMail member with an active encryption device or the send-encryption action fails.

## Transitional components

`qm_org_store` is still used for organization/member/onboarding/policy data. That should eventually be normalized into organization, user, membership, invite and policy tables. V3 deliberately moves the highest-risk message authorization path first.
