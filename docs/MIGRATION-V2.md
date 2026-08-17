# Migrating QuantumMail V2 to V3

## Before migration

1. Stop V2 writes or place the service in maintenance mode.
2. Take a full PostgreSQL backup/snapshot.
3. Deploy the V3 code against a staging copy first.
4. Run `npm run check`.
5. Start V3 once so schema bootstrap can create/alter required tables.

## Run migration

```bash
DATABASE_URL='postgresql://...' npm run migrate:v2
```

The script is intentionally conservative.

### Device migration

Existing device rows are associated with their organization when that can be derived from organization membership. RSA `pub_jwk` is copied to the V3 encryption-key column; compatible OKP material is copied to the signing-key column.

### Message migration

V2 stored encrypted message envelopes in an organization JSON document but did not reliably persist the intended recipient identity. The migration therefore does **not guess** who should receive old messages.

Recoverable V2 messages are inserted into V3 as sender-copy records. This preserves the sender's access where possible without creating accidental recipient authorization.

If you need historical recipient reconstruction, do it only from a trustworthy external source and write an explicit one-off migration with reviewable evidence.

## After migration

1. Verify organization counts and active-device counts.
2. Sign in on one trusted device per test user.
3. Send a V3 message to two recipients.
4. Confirm an unrelated org user cannot see it in `/api/inbox`.
5. Confirm a recipient on an unwrapped/pending device cannot fetch it.
6. Approve that device and test the explicit rewrap/recovery behavior.
7. Test revocation.
8. Test quorum recovery with the configured threshold.
9. Keep V2 backup data until acceptance criteria are signed off.

## Outlook V2 key compatibility

V2 Outlook stored its RSA bundle under `qm_rsa_<userId>` and used a user-level wrapping protocol. On first V3 Outlook login, the client copies that legacy RSA bundle into the new account-scoped device key slot when it is present, then registers it as that V3 device. This is a best-effort bridge, not a guarantee that every historic V2 Outlook message can be reconstructed: old database envelopes may contain user-keyed wraps that cannot be unambiguously mapped to a V3 device. Test migration against a backup and keep V2 data read-only until the required historical messages have been verified.

## V2 AES-GCM compatibility

The V2 Chrome client encrypted message bodies and attachments with AES-GCM **without additional authenticated data (AAD)**. Migrated rows are marked `protocol_version = 2`; the V3 fetch endpoint returns that version and the Chrome decryptor intentionally uses the legacy no-AAD algorithm only for those migrated rows. New V3 messages require `quantummail:v3` as AAD. Do not rewrite a migrated row to protocol 3 without re-encrypting it.
