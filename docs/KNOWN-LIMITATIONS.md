# Known Limitations — V3 Private Beta

These are deliberate boundaries of this rebuild, not hidden claims.

1. **No independent security audit yet.** Static consistency checks are included, but they are not a penetration test or cryptographic certification.
2. **Browser/add-in private-key backup material is exportable.** Replace with OS/native/hardware-backed key protection before high-assurance production use.
3. **Attachments remain encrypted PostgreSQL rows.** Move encrypted blobs to object storage for scale.
4. **Organization/member onboarding still uses the legacy JSONB org store.** Message authorization is relational; full identity normalization is future work.
5. **Portal auth is not yet enterprise SSO.** Password/JWT is retained for migration compatibility.
6. **Rate limiting is per process.** Multi-instance production needs shared/edge throttling.
7. **Chrome selected-text UX is still selection based.** Outlook is bound to To/CC/BCC; Chrome Gmail should next resolve compose recipients directly rather than using a separate recipient picker.
8. **No PQC suite is enabled.** RSA-OAEP is the active DEK-wrap mechanism.
9. **No external object-store malware/DLP pipeline exists for encrypted attachments.** Client-side encryption intentionally limits server content inspection; enterprise DLP requires an explicit endpoint/security model.
10. **Automated end-to-end test coverage is not yet sufficient for a regulated production launch.** Add integration, browser, authorization, recovery and migration CI tests.
11. **V2 Outlook history is only best-effort migratable.** The V2 Outlook client used a user-level key/wrap protocol rather than the V3 recipient-device protocol. V3 preserves the old local RSA bundle on first upgrade when available, but historical V2 messages whose stored wraps cannot be mapped to a concrete device may remain inaccessible. Validate migration on a copy of the V2 database/profile before retiring V2.
12. **Migrated RSA-2048 device keys are transitional.** They are accepted to avoid breaking legacy decryptability; newly generated V3 keys are RSA-3072. Rotate migrated keys only through an explicit recovery/re-enrollment process that accounts for historical wraps.
