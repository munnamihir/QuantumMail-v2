import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const root = process.cwd();
const failures = [];
const skipDirs = new Set(["node_modules", ".git", "legacy-v2"]);
function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    if (e.isDirectory() && skipDirs.has(e.name)) return [];
    return e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)];
  });
}
const files = walk(root);
for (const f of files.filter(f => f.endsWith(".js") || f.endsWith(".mjs"))) {
  const r = spawnSync(process.execPath, ["--check", f], { encoding: "utf8" });
  if (r.status !== 0) failures.push(`${path.relative(root, f)}: ${r.stderr || r.stdout}`);
}

function text(rel) { return fs.readFileSync(path.join(root, rel), "utf8"); }
try { JSON.parse(text("extension/manifest.json")); } catch (e) { failures.push(`extension/manifest.json invalid: ${e.message}`); }
const manifest = text("extension/manifest.json");
if (manifest.includes("*.onrender.com")) failures.push("Chrome manifest contains forbidden *.onrender.com wildcard");
if (!manifest.includes("content-decrypt.js")) failures.push("Chrome decrypt bridge missing from manifest");
if (fs.existsSync(path.join(root, "portal", ".qm", "superAdmin"))) failures.push("Committed SuperAdmin credential still exists");
if (fs.existsSync(path.join(root, "portal", ".qm"))) failures.push("Legacy hidden SuperAdmin portal still exists");
for (const rel of ["portal/index.html","portal/index.js","portal/companies.html"]) {
  if (text(rel).includes("/portal/.qm/")) failures.push(`${rel} still links to the removed hidden SuperAdmin console`);
}
if (text("portal/index.html").includes("/portal/components/qie.js")) failures.push("Landing page still references removed qie.js component");
if (!text("portal/index.js").includes("password.length < 12") || !text("portal/index.js").includes("!email || !password")) failures.push("Portal signup validation is out of sync with server password/email requirements");

const orgStore = text("server/orgStore.js");
const getOrgBody = orgStore.match(/export async function getOrg\(orgId\) \{([\s\S]*?)\n\}/)?.[1] || "";
if (/insert into qm_org_store/i.test(getOrgBody)) failures.push("getOrg still auto-creates unknown organizations");
if (!orgStore.includes("export async function createOrg")) failures.push("Explicit createOrg helper missing");

const bg = text("extension/background.js");
if (!bg.includes("recipientUserIds")) failures.push("Recipient IDs are not wired into Chrome encryption");
if (!bg.includes("/api/devices/directory")) failures.push("Chrome encryption does not resolve recipient devices");
if (!bg.includes("/api/devices/trust-challenge") || !bg.includes("signDeviceText")) failures.push("Chrome device approval is not signed challenge based");
const chromeQm = text("extension/qm.js");
if (!chromeQm.includes("getOrCreateDeviceIdForAccount") || !chromeQm.includes("qm_legacy_device_claimed_by")) failures.push("Chrome device identity is not account-scoped/migration-safe");
const outlookStorage = text("outlook-addin/src/qm-storage.js");
if (!outlookStorage.includes("qm_outlook_device_account_v3_") || !outlookStorage.includes("LEGACY_CLAIM_KEY")) failures.push("Outlook device identity is not account-scoped/migration-safe");
const outlook = text("outlook-addin/src/taskpane.js");
if (!outlook.includes("recipientUserIds") || !outlook.includes("deviceDirectory")) failures.push("Outlook add-in is not using the V3 recipient/device protocol");
if (!outlook.includes("getComposeRecipientEmails")) failures.push("Outlook recipients are not bound to To/CC/BCC");

const server = text("server/server.js");
if (server.includes("app.use(express.json())")) failures.push("Duplicate default JSON parser detected");
if (!server.includes('"X-QM-Device-Id"')) failures.push("CORS does not allow X-QM-Device-Id");
if (!server.includes('healthz')) failures.push("Health endpoint missing");
if (!server.includes("Session revoked. Sign in again.")) failures.push("Session-version revocation check missing");
if (!server.includes('PUBLIC_BASE_URL is required in production')) failures.push("Production PUBLIC_BASE_URL enforcement missing");
const devicesRoute = text("server/routes/devices.js");
if (!devicesRoute.includes("qm_device_trust_challenges_v3") || !devicesRoute.includes("crypto.verify")) failures.push("Server device-trust proof-of-possession verification missing");
if (!text("server/v3Schema.js").includes("qm_device_trust_challenges_v3")) failures.push("Device trust challenge schema missing");
if (!devicesRoute.includes("/key-proof-challenge") || !devicesRoute.includes("key_proof_required") || !devicesRoute.includes("active_encryption_key_immutable")) failures.push("Active-device key proof/immutability protection missing");
if (!text("server/v3Schema.js").includes("qm_device_key_proof_challenges_v3")) failures.push("Device key proof challenge schema missing");
const messagesRoute = text("server/routes/messagesV3.js");
if (!messagesRoute.includes("Sending requires an active trusted device")) failures.push("Message send is not restricted to active trusted devices");
if (!messagesRoute.includes("wrappedKeys must cover exactly every eligible trusted device")) failures.push("Server does not enforce complete recipient-device key coverage");
if (!messagesRoute.includes("m.protocol_version") || !bg.includes("isLegacyV2") || !chromeQm.includes("useAad=true")) failures.push("V2 no-AAD decrypt compatibility is missing or protocol version is not returned");
if (!chromeQm.includes("key_proof_required") || !chromeQm.includes("/api/devices/key-proof-challenge")) failures.push("Chrome active-device key proof migration flow missing");
const outlookKeys = text("outlook-addin/src/qm-keys.js");
if (!outlookKeys.includes("qm_rsa_${String(legacyUserId).trim()}") || !outlook.includes("getOrCreateRsaKeypair(deviceId, out.user.userId)")) failures.push("Outlook V2 RSA key migration bridge missing");

for (const rel of ["extension/manifest.json","extension/config.js","outlook-addin/manifest.xml","outlook-addin/src/config.js"]) {
  if (text(rel).includes("quantummail-v2")) failures.push(`${rel} still targets the V2 deployment`);
}

const activeJs = files.filter(f => /\.(js|mjs)$/.test(f) && !f.includes(`${path.sep}docs${path.sep}`));
for (const f of activeJs) {
  const t = fs.readFileSync(f, "utf8");
  if (/\/api\/recovery\/(start|pending|approve|finish)/.test(t)) failures.push(`${path.relative(root,f)} uses a legacy recovery endpoint`);
}

for (const f of files.filter(f => f.includes(`${path.sep}portal${path.sep}`) && /\.js$/.test(f))) {
  if (fs.readFileSync(f,"utf8").includes("localStorage")) failures.push(`${path.relative(root,f)} persists portal auth data in localStorage`);
}

const secretLike = [
  /(?:QM_TOKEN_SECRET|QM_BOOTSTRAP_SECRET|QM_BREVO_API_KEY)\s*[=:]\s*["'](?!replace|your|<)[A-Za-z0-9_\-]{24,}["']/i,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/
];
for (const f of files.filter(f => !f.endsWith("package-lock.json") && !f.includes(`${path.sep}docs${path.sep}legacy-v2${path.sep}`))) {
  let t; try { t=fs.readFileSync(f,"utf8"); } catch { continue; }
  if (secretLike.some(re=>re.test(t))) failures.push(`${path.relative(root,f)} contains secret-like committed material`);
}

if (failures.length) {
  console.error("QuantumMail checks FAILED");
  for (const f of failures) console.error("-", f);
  process.exit(1);
}
console.log(`QuantumMail checks passed (${files.length} files scanned)`);
