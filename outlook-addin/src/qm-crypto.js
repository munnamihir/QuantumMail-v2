export function b64ToBytes(value) {
  let b64 = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4) b64 += "=";
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(bytes) {
  let bin = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i += 0x8000) {
    bin += String.fromCharCode(...arr.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

export async function importPublicJwk(publicJwk) {
  if (!publicJwk || publicJwk.kty !== "RSA") throw new Error("Invalid recipient encryption key.");
  return crypto.subtle.importKey(
    "jwk", publicJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"]
  );
}

export async function aesEncrypt(plaintext, aadText = "quantummail:v3") {
  const rawDek = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey("raw", rawDek, { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(String(aadText || "quantummail:v3"));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    key,
    new TextEncoder().encode(String(plaintext || ""))
  );
  return { iv: bytesToB64(iv), ciphertext: bytesToB64(new Uint8Array(ct)), rawDek, aad: aadText };
}

export async function rsaWrapDek(recipientPublicKey, rawDekBytes) {
  const wrapped = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, rawDekBytes);
  return bytesToB64(new Uint8Array(wrapped));
}

export async function encryptBytesWithRawDek(rawDekBytes, plainBytes, aadText = "quantummail:v3") {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey("raw", rawDekBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const aad = new TextEncoder().encode(String(aadText || "quantummail:v3"));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    key,
    plainBytes
  );
  return { iv: bytesToB64(iv), ciphertext: bytesToB64(new Uint8Array(ct)) };
}
