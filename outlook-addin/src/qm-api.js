export function normalizeBase(url) {
  let s = String(url || "").trim();
  if (s && !/^https?:\/\//i.test(s)) s = "https://" + s;
  return s.replace(/\/+$/, "");
}

async function readResponse(res) {
  const raw = await res.text().catch(() => "");
  try { return { raw, data: JSON.parse(raw || "{}") }; }
  catch { return { raw, data: null }; }
}

export async function apiJson(serverBase, path, { method = "GET", token = "", deviceId = "", body = null } = {}) {
  const url = `${normalizeBase(serverBase)}${path}`;
  const headers = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (deviceId) headers["x-qm-device-id"] = deviceId;
  if (body !== null) headers["Content-Type"] = "application/json";

  let res;
  try {
    res = await fetch(url, { method, headers, body: body !== null ? JSON.stringify(body) : undefined });
  } catch (e) {
    throw new Error(`Network error calling ${path}: ${e?.message || e}`);
  }
  const parsed = await readResponse(res);
  if (!res.ok) {
    const msg = parsed.data?.error || parsed.data?.message || parsed.raw || `HTTP ${res.status}`;
    const err = new Error(String(msg).slice(0, 500));
    err.status = res.status; err.data = parsed.data || {};
    throw err;
  }
  return parsed.data ?? { ok: true, raw: parsed.raw };
}

export const login = (base, orgId, username, password) =>
  apiJson(base, "/auth/login", { method: "POST", body: { orgId, username, password } });

export const listOrgUsers = (base, token, deviceId) =>
  apiJson(base, "/org/users", { token, deviceId });

export const registerDevice = (base, token, deviceId, encPubJwk, signPubJwk = null, proof = null) =>
  apiJson(base, "/api/devices/register", {
    method: "POST", token, deviceId,
    body: { device_id: deviceId, label: "Outlook Add-in", device_type: "outlook", enc_pub_jwk: encPubJwk, ...(signPubJwk ? { sign_pub_jwk: signPubJwk } : {}), ...(proof || {}) }
  });

export const keyProofChallenge = (base, token, deviceId) =>
  apiJson(base, "/api/devices/key-proof-challenge", {
    method:"POST", token, deviceId, body:{device_id:deviceId}
  });

export const deviceDirectory = (base, token, deviceId, userIds) =>
  apiJson(base, "/api/devices/directory", {
    method: "POST", token, deviceId,
    body: { user_ids: userIds }
  });

export const createMessage = (base, token, deviceId, payload) =>
  apiJson(base, "/api/messages", { method: "POST", token, deviceId, body: payload });
