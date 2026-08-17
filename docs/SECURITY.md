# QuantumMail V3 Security Notes

## Cryptography currently used

| Purpose | Construction |
|---|---|
| Message/body encryption | AES-256-GCM |
| Attachment encryption | AES-256-GCM |
| Device DEK wrapping | RSA-OAEP with SHA-256; new V3 keys are 3072-bit, migrated V2 keys may be 2048-bit |
| Recovery approval signatures | Ed25519 |
| Password hashing | bcrypt, cost 12 |
| Session token | JWT HS256 with issuer/audience/expiry/JTI |
| OTP storage | HMAC-SHA256 digest rather than plaintext OTP |

V3 does **not** claim post-quantum security. The unused ML-KEM vendor bundle from V2 was intentionally removed until there is a reviewed, versioned PQ protocol.

## Important properties

- The server does not need plaintext message content or a plaintext message DEK.
- A secure link is an identifier, not an authorization capability by itself.
- Recipient identity is stored server-side and checked on every message fetch.
- Device trust is checked independently of login.
- Wrapped DEKs are device-specific.
- Recovery vault direct GET is blocked.
- Quorum approvals must come from distinct eligible devices other than the requester.
- Recovery requests expire and vault retrieval is one-time.
- V3 audit events are append-only inserts.
- Production secure links use configured `PUBLIC_BASE_URL`; request Host is not trusted in production.
- CORS is origin allowlisted and Chrome-extension origin can be pinned by extension ID.

## Remaining security limitations

### Browser private-key storage

The operational RSA private key is imported non-extractable when used, but a serialized JWK backup remains in browser/Office persistent storage because recovery currently needs exportable key material. Compromise of the local browser profile may therefore expose key material.

Recommended production replacement: a native helper or platform keystore (for example OS-backed key storage), with non-exportable operational keys and a separately designed encrypted recovery secret.

### Web portal token storage

Portal tokens are now tab-scoped `sessionStorage`, not persistent `localStorage`, but they are still readable by same-origin JavaScript. A mature browser portal should use a hardened server-side session or HttpOnly Secure SameSite cookie flow with CSRF protections where appropriate.

### Authentication

Username/password remains available. Enterprise deployments should prefer OIDC/SAML/SSO and WebAuthn/passkeys for high-assurance authentication and fresh user verification on recovery/decryption-sensitive operations.

### In-process rate limiting

Login/bootstrap throttling is process-memory based and should be replaced by edge/API-gateway/Redis-backed controls for multi-instance deployments.

### Attachments

Encrypted attachment bytes are currently stored in PostgreSQL. They are ciphertext, but large-volume production use should move encrypted objects to object storage with short-lived authorized retrieval.

### Transitional organization store

Organization/member state remains in a JSONB document. Security-critical message authorization has been normalized, but organization writes should eventually be normalized/transactional as well.

## Secret handling

Keep these values separate and high entropy:

- `QM_TOKEN_SECRET`
- `QM_BOOTSTRAP_SECRET`
- `QM_AUDIT_IP_SALT`
- mail-provider API key
- database credentials

Never commit them. Rotate any credential that existed in `portal/.qm/superAdmin` in V2 if it was ever used in a real environment, and remove that secret from Git history if the old repo was public or shared.


## Device approval proof of possession

A pending device cannot be promoted merely by presenting an authenticated account token and naming an active device ID. The approving device requests `/api/devices/trust-challenge`; the server binds a random nonce to the approver, target device, account and a short expiry. The extension signs the canonical challenge text with the approver's Ed25519 private key. `/api/devices/trust` verifies that signature against the active device directory before promotion and consumes the challenge once.

Only the account's first-ever device may self-bootstrap as active. If device history already exists, re-registration after revocation is pending and must use approval or recovery.

## Session invalidation

JWTs carry a per-user session-version value. Password changes, password resets and initial admin password setup increment the persisted version; authorization rejects tokens carrying an older version. This prevents previously issued bearer tokens from remaining valid after a credential reset.


## Account-scoped client device identity

Chrome and Outlook store a separate V3 device identifier/key namespace for each `(organization, user)` account. This prevents two QuantumMail accounts signed into the same browser/Office profile from accidentally sharing the same RSA or Ed25519 operational identity. During upgrade, at most one account can claim the old global device identifier so its existing wrapped messages can remain recoverable; later accounts get fresh IDs and key bundles.

## Active-device key immutability and upgrade proof

For an already-active device, the encryption public key cannot be replaced by calling the normal registration endpoint. Historical DEK wraps are bound to that RSA key, and allowing bearer-token-only replacement would permit key hijacking. If an upgraded V2 active device needs to add its V3 Ed25519 signing key, the server issues a short-lived random nonce encrypted to the device's already-registered RSA public key. The client must decrypt that nonce with the existing RSA private key before the signing key update is accepted. The challenge is one-time and expires after five minutes.

New V3 devices generate RSA-3072 keys. Valid RSA-2048 keys are accepted only as a migration bridge for existing V2 browser/Outlook material; they should be rotated through an explicit, reviewed re-enrollment/recovery process rather than silently replaced.
