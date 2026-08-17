import { getSession, setSession, clearSession, getDeviceId } from "./qm-storage.js";
import { normalizeBase, login, listOrgUsers, registerDevice, keyProofChallenge, deviceDirectory, createMessage } from "./qm-api.js";
import { aesEncrypt, importPublicJwk, rsaWrapDek, encryptBytesWithRawDek } from "./qm-crypto.js";
import { getOrCreateRsaKeypair, getOrCreateSigningKeypair } from "./qm-keys.js";
import { SERVER_BASE } from "./config.js";

const $ = (id) => document.getElementById(id);
let orgUsers = [];
let resolvedRecipients = [];

function setStatus(msg) { $("status").textContent = String(msg || ""); }
function escapeHtml(s) {
  return String(s || "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}
function normalizeEmail(s) { return String(s || "").trim().toLowerCase(); }

function showLoggedInUI(on) {
  $("sessPill").style.display = on ? "inline-block" : "none";
  $("btnLogout").style.display = on ? "inline-block" : "none";
  $("btnReloadUsers").style.display = on ? "block" : "none";
  $("usersList").style.display = on ? "block" : "none";
}

function officeReady() {
  return new Promise((resolve, reject) => Office.onReady(info => info?.host ? resolve(info) : reject(new Error("Office host not ready."))));
}
function getBodyTextAsync() {
  return new Promise((resolve, reject) => {
    const item = Office.context?.mailbox?.item;
    if (!item?.body?.getAsync) return reject(new Error("No Outlook compose body available."));
    item.body.getAsync("text", result => result.status === Office.AsyncResultStatus.Succeeded
      ? resolve(String(result.value || ""))
      : reject(new Error(result.error?.message || "Failed to read email body.")));
  });
}
function setBodyTextAsync(text) {
  return new Promise((resolve, reject) => {
    const item = Office.context?.mailbox?.item;
    if (!item?.body?.setAsync) return reject(new Error("No Outlook compose body available."));
    item.body.setAsync(String(text || ""), { coercionType: "text" }, result => result.status === Office.AsyncResultStatus.Succeeded
      ? resolve(true)
      : reject(new Error(result.error?.message || "Failed to update email body.")));
  });
}
function readRecipientField(field) {
  return new Promise(resolve => {
    const target = Office.context?.mailbox?.item?.[field];
    if (!target?.getAsync) return resolve([]);
    target.getAsync(result => {
      if (result.status !== Office.AsyncResultStatus.Succeeded) return resolve([]);
      resolve((result.value || []).map(x => normalizeEmail(x?.emailAddress || x?.displayName)).filter(Boolean));
    });
  });
}
async function getComposeRecipientEmails() {
  const [to, cc, bcc] = await Promise.all([readRecipientField("to"), readRecipientField("cc"), readRecipientField("bcc")]);
  return [...new Set([...to, ...cc, ...bcc])];
}

async function loadSessionIntoUI() {
  const s = await getSession();
  $("serverBase").value = s.serverBase || SERVER_BASE;
  showLoggedInUI(!!s?.token && !!s?.user?.userId);
  if (s?.token && s?.serverBase) await loadUsers().catch(() => {});
}

async function loadUsers() {
  const s = await getSession();
  if (!s?.token || !s?.serverBase) throw new Error("Please login first.");
  const deviceId = await getDeviceId();
  const out = await listOrgUsers(s.serverBase, s.token, deviceId);
  orgUsers = (Array.isArray(out?.users) ? out.users : [])
    .filter(u => u?.userId && u?.username && String(u.status || "Active").toLowerCase() !== "disabled")
    .map(u => ({
      userId: String(u.userId), username: String(u.username), email: normalizeEmail(u.email),
      hasPublicKey: !!u.hasPublicKey, activeDeviceCount: Number(u.activeDeviceCount || 0), isMe: !!u.isMe
    }))
    .sort((a,b) => a.username.localeCompare(b.username));
  await resolveOutlookRecipients();
}

async function resolveOutlookRecipients() {
  const emails = await getComposeRecipientEmails();
  const byEmail = new Map(orgUsers.filter(u => u.email).map(u => [u.email, u]));
  const missing = [];
  const found = [];
  for (const email of emails) {
    const u = byEmail.get(email);
    if (!u) missing.push(email);
    else found.push({ ...u, addressedAs: email });
  }
  resolvedRecipients = found;
  renderUsers(emails, missing);
  return { emails, missing, found };
}

function renderUsers(addressedEmails = [], missing = []) {
  const q = String($("userSearch").value || "").toLowerCase().trim();
  const list = $("usersList");
  list.innerHTML = "";
  const addressed = new Set(addressedEmails);
  const filtered = orgUsers.filter(u => !q || u.username.toLowerCase().includes(q) || u.email.includes(q));

  for (const u of filtered) {
    const row = document.createElement("div"); row.className = "user";
    const marker = addressed.has(u.email) ? (u.hasPublicKey ? "✓" : "⚠") : "•";
    const text = document.createElement("div");
    text.innerHTML = `<div><strong>${marker} ${escapeHtml(u.username)}</strong></div><small>${escapeHtml(u.email || "no email configured")} · ${u.activeDeviceCount} active encryption device(s)</small>`;
    row.appendChild(text); list.appendChild(row);
  }
  for (const email of missing) {
    const row = document.createElement("div"); row.className = "user";
    row.innerHTML = `<div><strong>⚠ ${escapeHtml(email)}</strong><br><small>Not mapped to an active QuantumMail member</small></div>`;
    list.prepend(row);
  }
  $("recipientsHint").textContent = addressedEmails.length
    ? `${addressedEmails.length} Outlook recipient address(es) detected. To/CC/BCC are authoritative.`
    : "Add recipients to Outlook To/CC/BCC, then refresh.";
}

async function loginFlow() {
  const serverBase = normalizeBase($("serverBase").value || SERVER_BASE);
  const orgId = String($("orgId").value || "").trim();
  const username = String($("username").value || "").trim();
  const password = String($("password").value || "");
  if (!serverBase || !orgId || !username || !password) throw new Error("Server, Org ID, Username and Password are required.");

  setStatus("Signing in…");
  const out = await login(serverBase, orgId, username, password);
  if (!out?.token || !out?.user?.userId) throw new Error("Login failed: missing session data.");

  const deviceId = await getDeviceId(orgId,out.user.userId);
  const rsa = await getOrCreateRsaKeypair(deviceId, out.user.userId);
  const signing = await getOrCreateSigningKeypair(deviceId);
  let reg;
  try {
    reg = await registerDevice(serverBase, out.token, deviceId, rsa.publicJwk, signing.publicJwk);
  } catch (e) {
    if (e?.data?.code !== "key_proof_required") throw e;
    const ch = await keyProofChallenge(serverBase,out.token,deviceId);
    const encrypted = Uint8Array.from(atob(String(ch.encrypted_nonce_b64||"")),c=>c.charCodeAt(0));
    const nonce = await crypto.subtle.decrypt({name:"RSA-OAEP"},rsa.privateKey,encrypted);
    const proof_nonce_b64=btoa(String.fromCharCode(...new Uint8Array(nonce)));
    reg = await registerDevice(serverBase,out.token,deviceId,rsa.publicJwk,signing.publicJwk,{proof_challenge_id:ch.challenge_id,proof_nonce_b64});
  }
  await setSession({ serverBase, token: out.token, user: out.user, deviceId });
  showLoggedInUI(true);
  await loadUsers();
  setStatus(reg?.requiresApproval
    ? "Device registered as pending. Approve this Outlook device from an already-trusted QuantumMail device before encrypting/decrypting."
    : "Signed in. Outlook recipients are ready to resolve.");
}

async function encryptFlow() {
  const s = await getSession();
  if (!s?.token || !s?.serverBase || !s?.user?.userId) throw new Error("Please login first.");
  const deviceId = await getDeviceId();
  const resolved = await resolveOutlookRecipients();
  if (!resolved.emails.length) throw new Error("Add at least one Outlook To/CC/BCC recipient first.");
  if (resolved.missing.length) throw new Error(`These Outlook recipients are not active QuantumMail members: ${resolved.missing.join(", ")}`);
  if (resolved.found.some(u => !u.hasPublicKey)) {
    throw new Error(`Recipient has no trusted encryption device: ${resolved.found.filter(u => !u.hasPublicKey).map(u => u.addressedAs).join(", ")}`);
  }

  const bodyText = (await getBodyTextAsync()).trim();
  if (!bodyText) throw new Error("Email body is empty.");

  const recipientUserIds = [...new Set(resolved.found.map(u => u.userId))];
  const allAuthorizedUsers = [...new Set([...recipientUserIds, String(s.user.userId)])];
  setStatus("Resolving trusted recipient devices…");
  const directory = await deviceDirectory(s.serverBase, s.token, deviceId, allAuthorizedUsers);
  const entries = Array.isArray(directory?.users) ? directory.users : [];
  for (const uid of allAuthorizedUsers) {
    const e = entries.find(x => String(x.userId) === uid);
    if (!e?.devices?.length) throw new Error(`No active encryption device available for user ${uid}.`);
  }

  const aad = "quantummail:v3";
  const encrypted = await aesEncrypt(bodyText, aad);
  const wrappedKeys = {};
  for (const entry of entries) {
    for (const device of entry.devices || []) {
      const pub = await importPublicJwk(device.enc_pub_jwk);
      wrappedKeys[String(device.device_id)] = await rsaWrapDek(pub, encrypted.rawDek);
    }
  }

  const files = Array.from($("filePicker").files || []);
  const totalBytes = files.reduce((n, f) => n + Number(f.size || 0), 0);
  if (totalBytes > 8 * 1024 * 1024) throw new Error("Encrypted attachments are limited to 8 MB total in this beta build.");
  const attachments = [];
  for (const file of files) {
    const enc = await encryptBytesWithRawDek(encrypted.rawDek, new Uint8Array(await file.arrayBuffer()), aad);
    attachments.push({
      name: file.name || "attachment", mimeType: file.type || "application/octet-stream",
      size: Number(file.size || 0), iv: enc.iv, ciphertext: enc.ciphertext
    });
  }

  setStatus("Uploading ciphertext…");
  const out = await createMessage(s.serverBase, s.token, deviceId, {
    protocolVersion: 3,
    cryptoSuite: "AES-256-GCM+RSA-OAEP-SHA256",
    recipientUserIds,
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    aad,
    wrappedKeys,
    attachments
  });
  if (!out?.url) throw new Error("Server did not return a secure-message URL.");

  await setBodyTextAsync(`QuantumMail secure message:\n${out.url}\n\nEncrypted for the addressed QuantumMail recipients. Do not forward this link as a substitute for adding a recipient.`);
  setStatus(`Encrypted successfully for ${recipientUserIds.length} recipient account(s) across ${Object.keys(wrappedKeys).length} trusted device(s).`);
}

function wireUI() {
  $("btnLogin").addEventListener("click", () => loginFlow().catch(e => setStatus(`❌ ${e?.message || e}`)));
  $("btnLogout").addEventListener("click", async () => { await clearSession(); orgUsers=[]; resolvedRecipients=[]; showLoggedInUI(false); $("usersList").innerHTML=""; setStatus("Logged out."); });
  $("btnReloadUsers").addEventListener("click", () => loadUsers().then(() => setStatus("Recipient directory refreshed.")).catch(e => setStatus(`❌ ${e?.message || e}`)));
  $("userSearch").addEventListener("input", () => resolveOutlookRecipients().catch(() => {}));
  $("filePicker").addEventListener("change", () => { const files=Array.from($("filePicker").files||[]); $("filesHint").textContent=`Selected: ${files.length}`; });
  $("btnEncrypt").addEventListener("click", () => encryptFlow().catch(e => setStatus(`❌ ${e?.message || e}`)));
}

(async function main() {
  try { await officeReady(); wireUI(); await loadSessionIntoUI(); if (!$("status").textContent) setStatus("Ready."); }
  catch (e) { setStatus(`Office not ready: ${e?.message || e}`); }
})();
