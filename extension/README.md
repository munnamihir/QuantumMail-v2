# QuantumMail V3 Chrome Extension

This Manifest V3 extension is the browser client for the QuantumMail V3 private beta.

## Security model

- The extension authenticates to one configured QuantumMail HTTPS origin.
- The current device owns a per-device RSA-OAEP encryption key and Ed25519 signing key.
- Message content and attachments are encrypted locally with a fresh AES-256-GCM DEK.
- The DEK is wrapped separately for every active trusted device belonging to the selected recipients plus the sender.
- A second device is pending until an existing trusted device signs a short-lived server challenge approving it.
- Secure-message and recovery page bridges run only on the exact configured QuantumMail origin. Do not add shared-hosting wildcards.

## Configure the production origin

From the repository root:

```bash
npm run configure:clients -- https://YOUR-QUANTUMMAIL-ORIGIN
npm run check
```

The configurator updates `manifest.json` and `config.js` along with the Outlook client files.

## Private-beta loading

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked**.
4. Select this `extension/` directory.
5. Copy the extension ID shown by Chrome.
6. Set the server environment variable `QM_EXTENSION_ID` to that exact ID and redeploy the server.

The production server intentionally rejects extension origins other than the configured ID.

## Current UX limitation

The Chrome Gmail flow still encrypts selected compose text and uses a QuantumMail recipient picker. It does not yet bind automatically to Gmail To/CC/BCC. Verify the picker matches the actual email recipients. The Outlook add-in already uses actual To/CC/BCC as authoritative recipients.

See the repository `README.md`, `docs/SECURITY.md`, and `docs/KNOWN-LIMITATIONS.md` for the authoritative V3 design and remaining production gates.
