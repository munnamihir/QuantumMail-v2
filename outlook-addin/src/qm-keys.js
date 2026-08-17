import { storageGet, storageSet } from "./qm-storage.js";

function rsaStorageKey(deviceId) {
  const id = String(deviceId || "").trim();
  if (!id) throw new Error("Missing deviceId for RSA keypair.");
  return `qm_outlook_rsa_v3_${id}`;
}

function safeJson(raw) {
  try { return JSON.parse(raw); } catch { return null; }
}

export async function getOrCreateRsaKeypair(deviceId, legacyUserId = "") {
  const key = rsaStorageKey(deviceId);
  let existing = safeJson(await storageGet(key));

  // V2 Outlook stored its RSA bundle under qm_rsa_<userId>. On the first V3 login for
  // that account, copy the legacy bundle into the account-scoped device slot instead of
  // silently generating a replacement. This preserves all decryptability that can be
  // preserved from the V2 client. V2 RSA-2048 keys are accepted as migration-only keys;
  // newly generated V3 keys are RSA-3072.
  if (!existing?.privateJwk && String(legacyUserId || "").trim()) {
    const legacyKey = `qm_rsa_${String(legacyUserId).trim()}`;
    const legacy = safeJson(await storageGet(legacyKey));
    if (legacy?.privateJwk && legacy?.publicJwk) {
      existing = { ...legacy, migratedFromV2: true, migratedAt: new Date().toISOString() };
      await storageSet(key, JSON.stringify(existing));
    }
  }

  if (existing?.privateJwk && existing?.publicJwk) {
    const privateKey = await crypto.subtle.importKey(
      "jwk", existing.privateJwk,
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"]
    );
    const publicKey = await crypto.subtle.importKey(
      "jwk", existing.publicJwk,
      { name: "RSA-OAEP", hash: "SHA-256" },
      true,
      ["encrypt"]
    );
    return { privateKey, publicKey, publicJwk: existing.publicJwk };
  }

  const kp = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256"
    },
    true,
    ["encrypt", "decrypt"]
  );
  const privateJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const publicJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
  await storageSet(key, JSON.stringify({ privateJwk, publicJwk, createdAt: new Date().toISOString() }));

  // Operational private key is imported non-extractable after generation.
  const privateKey = await crypto.subtle.importKey(
    "jwk", privateJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"]
  );
  return { privateKey, publicKey: kp.publicKey, publicJwk };
}

export async function getMyPublicJwk(deviceId, legacyUserId = "") {
  const { publicJwk } = await getOrCreateRsaKeypair(deviceId, legacyUserId);
  return publicJwk;
}


function signStorageKey(deviceId) {
  const id = String(deviceId || "").trim();
  if (!id) throw new Error("Missing deviceId for signing keypair.");
  return `qm_outlook_sign_v3_${id}`;
}

export async function getOrCreateSigningKeypair(deviceId) {
  const key = signStorageKey(deviceId);
  const existing = safeJson(await storageGet(key));
  if (existing?.privateJwk && existing?.publicJwk) return existing;
  // Ed25519 is available in modern Chromium-based Office hosts. If an older host lacks it,
  // message encryption still works but that device cannot approve recovery/device-trust challenges.
  try {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const privateJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    const publicJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const out = { privateJwk, publicJwk, createdAt: new Date().toISOString() };
    await storageSet(key, JSON.stringify(out));
    return out;
  } catch {
    return { privateJwk: null, publicJwk: null, unsupported: true };
  }
}
