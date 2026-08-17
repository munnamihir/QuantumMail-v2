// server/server.js
import express from "express";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";
import { nanoid } from "nanoid";
import cors from "cors";
import { pool } from "./db.js"; // Neon/PG pool
import { peekOrg, getOrg, createOrg, saveOrg } from "./orgStore.js"; // JSONB org store
import { sendMail } from "./mailer.js"; // single source of truth for email sending
import { approvalEmail, rejectionEmail } from "./emailTemplates.js";
import { recoveryRoutes } from "./routes/recovery.js";
import jwt from "jsonwebtoken";
import { ensureV3Tables } from "./v3Schema.js";
import { messagesV3Routes } from "./routes/messagesV3.js";
import { createDeviceRoutes } from "./routes/devices.js";
import { recoveryQuorumRoutes } from "./routes/recoveryQuorum.js";
import { recoveryVaultRoutes } from "./routes/recoveryVault.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set("trust proxy", 1);
/* =========================================================
   ENV (Render / Neon)
========================================================= */
const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PROD = NODE_ENV === "production";
import bcrypt from 'bcrypt'
const SALT_ROUNDS = 12
const PLATFORM_ORG_ID = process.env.QM_PLATFORM_ORG_ID;
if (!PLATFORM_ORG_ID) throw new Error("QM_PLATFORM_ORG_ID is required.");

const TOKEN_SECRET = process.env.QM_TOKEN_SECRET;
if (!TOKEN_SECRET || TOKEN_SECRET.length < 32) {
  throw new Error("QM_TOKEN_SECRET is required and must be >= 32 chars.");
}

const EXTENSION_ID = process.env.QM_EXTENSION_ID || ""; // optional in dev, recommended in prod

const ALLOWED_WEB_ORIGINS = (process.env.QM_ALLOWED_WEB_ORIGINS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

if (IS_PROD && ALLOWED_WEB_ORIGINS.length === 0) {
  throw new Error("QM_ALLOWED_WEB_ORIGINS is required in production (comma-separated).");
}
if (IS_PROD && !String(process.env.PUBLIC_BASE_URL || "").trim()) {
  throw new Error("PUBLIC_BASE_URL is required in production.");
}

const BOOTSTRAP_SECRET = process.env.QM_BOOTSTRAP_SECRET || "";
const BOOTSTRAP_ENABLED = BOOTSTRAP_SECRET.length >= 32;

/* =========================================================
   Helpers
========================================================= */
/*function getDeviceFromOrg(org, userId, deviceId) {
  if (!org?.devices) return null;
  return org.devices.find(
    d => d.deviceId === deviceId && 
         d.userId === userId &&
         d.status === "active" &&
         d.revoked !== true
  );
}*/

/*function ensureDevicesArray(org) {
  if (!org.devices) org.devices = [];
}*/

function nowIso() {
  return new Date().toISOString();
}

function timingSafeEq(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (aa.length !== bb.length) return false;
  return crypto.timingSafeEqual(aa, bb);
}

function sha256Hex(s) {
  return crypto.createHash("sha256").update(String(s)).digest("hex");
}

function sha256(s) {
  return sha256Hex(s);
}

function b64urlEncode(bufOrStr) {
  const buf = Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(String(bufOrStr), "utf8");
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlDecodeToString(s) {
  const str = String(s || "");
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  return Buffer.from(b64, "base64").toString("utf8");
}

function bytesToB64(buf) {
  return Buffer.from(buf).toString("base64");
}
function b64ToBytes(b64) {
  return Buffer.from(String(b64 || ""), "base64");
}

function getPublicBase(req) {
  const configured = String(process.env.PUBLIC_BASE_URL || "").trim().replace(/\/+$/, "");
  if (configured) return configured;
  if (IS_PROD) throw new Error("PUBLIC_BASE_URL is required in production");
  const proto = req.headers["x-forwarded-proto"] || "http";
  const host = req.headers["x-forwarded-host"] || req.headers.host;
  return `${proto}://${host}`;
}

function defaultPolicies() {
  return {
    forceAttachmentEncryption: true,
    disablePassphraseMode: true,
    enforceKeyRotationDays: 0,
    requireReauthForDecrypt: false,
  };
}

/* =========================================================
   OTP helpers (email verification)
========================================================= */
function genOtp6() {
  const n = crypto.randomInt(0, 1000000);
  return String(n).padStart(6, "0");
}

function otpHash(code) {
  // HMAC with TOKEN_SECRET so OTP isn't reversible if DB leaked
  return crypto.createHmac("sha256", TOKEN_SECRET).update(String(code)).digest("hex");
}


app.disable("x-powered-by");
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  if (req.path.startsWith("/outlook-addin/")) {
    // Outlook task panes run inside a Microsoft-owned frame and load Office.js.
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' https://appsforoffice.microsoft.com; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors https://outlook.office.com https://outlook.office365.com https://outlook.live.com https://*.office.com https://*.microsoft365.com"
    );
  } else {
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' https://cdn.jsdelivr.net; frame-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    );
  }
  next();
});

/* =========================================================
   CORS (strict)
========================================================= */
function isAllowedOrigin(origin) {
  if (!origin) return true; // curl/server-to-server
  if (EXTENSION_ID && origin === `chrome-extension://${EXTENSION_ID}`) return true;
  if (ALLOWED_WEB_ORIGINS.includes(origin)) return true;
  return false;
}

app.use(
  cors({
    origin: (origin, cb) => {
      if (isAllowedOrigin(origin)) return cb(null, true);
      return cb(new Error(`CORS blocked origin: ${origin}`));
    },
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "X-QM-Bootstrap", "X-QM-Device-Id"],
    credentials: false,
  })
);

app.use(express.json({ limit: process.env.QM_JSON_LIMIT || "16mb" }));

async function hashPassword(pw) {
  return await bcrypt.hash(String(pw || ""), SALT_ROUNDS)
}

async function verifyPassword(pw, hash) {
  return await bcrypt.compare(String(pw || ""), hash)
}

app.use(recoveryRoutes({
  getOrg,
  saveOrg,
  sendMail,
  tokenSecret: TOKEN_SECRET,
  hashPassword,
  publicBaseUrl: process.env.PUBLIC_BASE_URL || ""
}));

app.use("/api/devices", createDeviceRoutes(requireAuth));

// ✅ vault routes: /api/recovery/init, /api/recovery/vault
app.use("/api/recovery", requireAuth, recoveryVaultRoutes);

// ✅ quorum routes: /api/recovery/quorum/start, approve, fetch
app.use("/api/recovery", requireAuth, recoveryQuorumRoutes);

// Device recovery (your file)

/* =========================================================
   No-cache for portal + /m
========================================================= */
app.use((req, res, next) => {
  if (req.path.startsWith("/portal") || req.path.startsWith("/m/")) {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
    res.setHeader("Surrogate-Control", "no-store");
  }
  next();
});

/* =========================================================
   Token (standards-based JWT / HS256)
========================================================= */
function signToken(payload) {
  return jwt.sign(payload, TOKEN_SECRET, {
    algorithm: "HS256",
    issuer: process.env.QM_TOKEN_ISSUER || "quantummail",
    audience: process.env.QM_TOKEN_AUDIENCE || "quantummail-clients",
    expiresIn: process.env.QM_ACCESS_TOKEN_TTL || "2h",
    jwtid: crypto.randomUUID()
  });
}

function verifyToken(token) {
  try {
    return jwt.verify(String(token || ""), TOKEN_SECRET, {
      algorithms: ["HS256"],
      issuer: process.env.QM_TOKEN_ISSUER || "quantummail",
      audience: process.env.QM_TOKEN_AUDIENCE || "quantummail-clients"
    });
  } catch {
    return null;
  }
}

/* =========================================================
   Auth middleware (Postgres-backed org)
========================================================= */
export async function requireAuth(req, res, next) {
  try {
    const auth = String(req.headers.authorization || "");
    const m = auth.match(/^Bearer\s+(.+)$/i);
    if (!m) return res.status(401).json({ error: "Missing Bearer token" });

    const payload = verifyToken(m[1]);
    if (!payload) return res.status(401).json({ error: "Invalid/expired token" });

    const org = await getOrg(payload.orgId);
    if (!org) return res.status(401).json({ error: "Unknown org" });

    const user = (org.users || []).find((u) => u.userId === payload.userId);
    if (!user) return res.status(401).json({ error: "Unknown user" });

    if (String(user.status || "Active").toLowerCase() === "disabled") {
      return res.status(403).json({ error: "User disabled" });
    }
    const currentSessionVersion = Number(user.sessionVersion || 1);
    if (Number(payload.sv || 1) !== currentSessionVersion) {
      return res.status(401).json({ error: "Session revoked. Sign in again." });
    }

    req.qm = { tokenPayload: payload, org, user };
    next();
  } catch (e) {
    console.error("requireAuth failed:", e);
    return res.status(401).json({ error: "Unauthorized" });
  }
}

function requireAdmin(req, res, next) {
  if (!req.qm?.user) return res.status(401).json({ error: "Unauthorized" });
  if (req.qm.user.role !== "Admin") return res.status(403).json({ error: "Admin only" });
  next();
}

function requireSuperAdmin(req, res, next) {
  if (!req.qm?.user) return res.status(401).json({ error: "Unauthorized" });
  if (req.qm.tokenPayload.orgId !== PLATFORM_ORG_ID) {
    return res.status(403).json({ error: "Super admin only (platform org)" });
  }
  if (req.qm.user.role !== "SuperAdmin") {
    return res.status(403).json({ error: "Super admin only" });
  }
  next();
}

// AUTH: who am I?
// GET /auth/me
app.get("/auth/me", requireAuth, async (req, res) => {
  const { user } = req.qm;
  const orgId = req.qm.tokenPayload.orgId;
  const { rows } = await pool.query(
    `select count(*)::int as n, max(coalesce(approved_at,created_at)) as last_key_at
       from qm_devices where org_id=$1 and user_id=$2 and status='active' and revoked=false and enc_pub_jwk is not null`,
    [orgId, user.userId]
  );
  const activeDeviceCount = Number(rows[0]?.n || 0);
  res.json({
    ok: true,
    user: {
      userId: user.userId,
      orgId,
      username: user.username,
      role: user.role,
      status: user.status || "Active",
      hasPublicKey: activeDeviceCount > 0,
      activeDeviceCount,
      lastLoginAt: user.lastLoginAt || null,
      publicKeyRegisteredAt: rows[0]?.last_key_at || null,
    },
  });
});

app.post("/auth/change-password", requireAuth, async (req, res) => {
  try {
    const orgId = req.qm.tokenPayload.orgId;
    const { org, user } = req.qm;
    const currentPassword = String(req.body?.currentPassword || "");
    const newPassword = String(req.body?.newPassword || "");
    if (!currentPassword || !newPassword) return res.status(400).json({ error: "currentPassword and newPassword required" });
    if (newPassword.length < 12) return res.status(400).json({ error: "New password must be at least 12 characters" });
    if (!(await verifyPassword(currentPassword, user.passwordHash))) return res.status(403).json({ error: "Current password is incorrect" });
    if (currentPassword === newPassword) return res.status(400).json({ error: "New password must be different" });
    user.passwordHash = await hashPassword(newPassword);
    user.passwordChangedAt = nowIso();
    user.sessionVersion = Number(user.sessionVersion || 1) + 1;
    await saveOrg(orgId, org);
    await audit(req, orgId, user.userId, "password_change", {});
    return res.json({ ok: true });
  } catch (e) {
    console.error("change-password failed:", e);
    return res.status(500).json({ error: "Password change failed" });
  }
});

/* =========================================================
   Bootstrap protection (header secret)
========================================================= */
function requireBootstrapSecret(req, res, next) {
  if (!BOOTSTRAP_ENABLED) {
    return res.status(503).json({ error: "Bootstrap disabled (QM_BOOTSTRAP_SECRET not set or <32)" });
  }
  const provided = String(req.headers["x-qm-bootstrap"] || "");
  if (!provided) return res.status(401).json({ error: "Missing X-QM-Bootstrap header" });
  if (!timingSafeEq(provided, BOOTSTRAP_SECRET)) return res.status(403).json({ error: "Bootstrap denied" });
  next();
}

// lightweight in-process rate limits; use Redis/edge rate limiting when horizontally scaled.
const LOGIN_RATE = new Map();
function rateLimitLogin(req, res, next) {
  const ip = req.ip || req.socket?.remoteAddress || "unknown";
  const key = `${ip}:${String(req.body?.orgId || "")}:${String(req.body?.username || "").toLowerCase()}`;
  const now = Date.now(), windowMs = 10 * 60 * 1000, limit = 12;
  const cur = LOGIN_RATE.get(key);
  if (!cur || now > cur.resetAt) { LOGIN_RATE.set(key, { count: 1, resetAt: now + windowMs }); return next(); }
  cur.count += 1;
  if (cur.count > limit) return res.status(429).json({ error: "Too many login attempts. Try again later." });
  next();
}

// rate limit only bootstrap routes
const RATE = new Map(); // ip -> {count, resetAt}
function rateLimitBootstrap(req, res, next) {
  const ip = req.headers["x-forwarded-for"]?.split(",")[0]?.trim() || req.socket?.remoteAddress || "unknown";
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const limit = 10;

  const cur = RATE.get(ip);
  if (!cur || now > cur.resetAt) {
    RATE.set(ip, { count: 1, resetAt: now + windowMs });
    return next();
  }
  cur.count++;
  if (cur.count > limit) return res.status(429).json({ error: "Too many bootstrap attempts" });
  next();
}

/* =========================================================
   Audit (durable via saveOrg)
========================================================= */
async function audit(req, orgId, userId, action, details = {}) {
  const org = await getOrg(orgId);
  if (!org) return;

  const entry = {
    id: nanoid(10),
    at: nowIso(),
    orgId,
    userId: userId || null,
    action,
    ip: req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "",
    ua: req.headers["user-agent"] || "",
    ...details,
  };

  org.audit = Array.isArray(org.audit) ? org.audit : [];
  org.audit.unshift(entry);
  if (org.audit.length > 2000) org.audit.length = 2000;

  await saveOrg(orgId, org);
}


/* =========================================================
   KEK keyring (server-side at-rest encryption)
========================================================= */
function randomKey32() {
  return crypto.randomBytes(32);
}

function sealWithKek(kekBytes, obj) {
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from("quantummail:kek:v1", "utf8");

  const cipher = crypto.createCipheriv("aes-256-gcm", kekBytes, iv);
  cipher.setAAD(aad);

  const pt = Buffer.from(JSON.stringify(obj), "utf8");
  const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
  const tag = cipher.getAuthTag();

  return { ivB64: bytesToB64(iv), ctB64: bytesToB64(ct), tagB64: bytesToB64(tag) };
}

function openWithKek(kekBytes, sealed) {
  const iv = b64ToBytes(sealed.ivB64);
  const ct = b64ToBytes(sealed.ctB64);
  const tag = b64ToBytes(sealed.tagB64);
  const aad = Buffer.from("quantummail:kek:v1", "utf8");

  const decipher = crypto.createDecipheriv("aes-256-gcm", kekBytes, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(pt.toString("utf8"));
}

function ensureKeyring(org) {
  org.keyring = org.keyring || null;
  if (!org.keyring) {
    const kek = randomKey32();
    org.keyring = {
      active: "1",
      keys: {
        "1": {
          version: "1",
          status: "active",
          createdAt: nowIso(),
          activatedAt: nowIso(),
          retiredAt: null,
          kekB64: bytesToB64(kek),
        },
      },
    };
  }
}

function getActiveKek(org) {
  ensureKeyring(org);
  const v = String(org.keyring.active);
  const k = org.keyring.keys[v];
  return { version: v, kekBytes: b64ToBytes(k.kekB64), meta: k };
}

function getKekByVersion(org, version) {
  ensureKeyring(org);
  const v = String(version);
  const k = org.keyring.keys[v];
  if (!k) return null;
  return { version: v, kekBytes: b64ToBytes(k.kekB64), meta: k };
}

/* =========================================================
   Invite helper
========================================================= */
function genInviteCode() {
  // ~144 bits of entropy; unlike the old six-digit code this is not realistically enumerable.
  return `qm-inv-${crypto.randomBytes(18).toString("base64url")}`;
}

/* =========================================================
   DB bootstrap (tables)
========================================================= */
async function ensureTables() {
  await pool.query(`
    create table if not exists qm_org_store (
      org_id text primary key,
      data jsonb not null,
      updated_at timestamptz not null default now()
    );
  `);

  await pool.query(`create index if not exists idx_qm_org_store_updated on qm_org_store(updated_at desc);`);

  await pool.query(`
    create table if not exists qm_org_requests (
      id text primary key,
      org_name text not null,
      requester_name text not null,
      requester_email text not null,
      notes text,
      status text not null default 'pending', -- pending|approved|rejected
      created_at timestamptz not null default now(),
      updated_at timestamptz not null default now(),
      reviewed_by_user_id text,
      reviewed_at timestamptz,
      reject_reason text,
      approved_org_id text,
      approved_admin_user_id text
    );
  `);

  await pool.query(`
    create table if not exists qm_setup_tokens (
      id text primary key,
      org_id text not null,
      user_id text not null,
      token_hash text not null,
      purpose text not null,
      expires_at timestamptz not null,
      used_at timestamptz,
      created_at timestamptz not null default now()
    );
  `);

  await pool.query(`create index if not exists idx_qm_setup_tokens_org_hash on qm_setup_tokens(org_id, token_hash);`);
  await pool.query(`create index if not exists idx_qm_org_requests_status on qm_org_requests(status, created_at);`);

  await pool.query(`
    alter table qm_org_requests
      add column if not exists email_sent_at timestamptz,
      add column if not exists email_last_error text,
      add column if not exists email_last_type text;
  `);

  // ---- columns for email verification / setup context
  await pool.query(`alter table qm_setup_tokens add column if not exists email text;`);
  await pool.query(`alter table qm_setup_tokens add column if not exists org_name text;`);
  await pool.query(`alter table qm_setup_tokens add column if not exists admin_username text;`);

  await pool.query(`alter table qm_setup_tokens add column if not exists email_verified_at timestamptz;`);

  await pool.query(`alter table qm_setup_tokens add column if not exists otp_hash text;`);
  await pool.query(`alter table qm_setup_tokens add column if not exists otp_expires_at timestamptz;`);
  await pool.query(`alter table qm_setup_tokens add column if not exists otp_sent_at timestamptz;`);
  await pool.query(`alter table qm_setup_tokens add column if not exists otp_attempts int not null default 0;`);
  await pool.query(`alter table qm_setup_tokens add column if not exists otp_last_attempt_at timestamptz;`);
     // Companies table (SuperAdmin can list companies cleanly)
  await pool.query(`
    create table if not exists qm_companies (
      company_id text primary key,
      company_name text not null,
      created_at timestamptz not null default now(),
      updated_at timestamptz not null default now()
    );
  `);

  // Store company on org requests
  await pool.query(`
    alter table qm_org_requests
      add column if not exists company_id text,
      add column if not exists company_name text;
  `);

await pool.query(`
    create table if not exists qm_recovery_vault (
      user_id text primary key,
      token_id text not null,
      token_verifier_hash text not null,
      enc_wk_b64 text not null,
      iv_b64 text not null,
      wk_version int not null default 2,
      updated_at timestamptz not null default now()
    );
  `);

  await pool.query(`
    create index if not exists idx_qm_recovery_vault_token_id
    on qm_recovery_vault(token_id);
  `);

  await pool.query(`
    create table if not exists qm_devices (
      user_id text not null,
      device_id text not null,
      label text not null default '',
      device_type text not null default 'desktop',
      pub_jwk jsonb not null,
      created_at timestamptz not null default now(),
      last_seen_at timestamptz not null default now(),
      revoked boolean not null default false,
      primary key (user_id, device_id)
    );
  `);
  await pool.query(`
    alter table qm_devices
      add column if not exists status text not null default 'pending'
  `);
  await pool.query(`
    create table if not exists qm_recovery_requests (
      request_id text primary key,
      user_id text not null,
      token_id text not null,
      requester_device_id text not null,
      nonce_b64 text not null,
      status text not null default 'PENDING',
      created_at timestamptz not null default now(),
      approved_at timestamptz null
    );
  `);

  await pool.query(`
    create table if not exists qm_recovery_approvals (
      request_id text not null,
      user_id text not null,
      device_id text not null,
      sig_b64 text not null,
      approved_at timestamptz not null default now(),
      primary key (request_id, device_id)
    );
  `);
   
  await pool.query(`create index if not exists idx_qm_org_requests_company on qm_org_requests(company_id, created_at);`);
     // Query orgs by companyId stored inside JSONB
  await pool.query(`
    create index if not exists idx_qm_org_store_company_id_json
    on qm_org_store ((data->>'companyId'));
  `);
}

await ensureTables();
await ensureV3Tables();

/* =========================================================
   AUTH: signup via invite code (Member/Admin)
   POST /auth/signup { orgId, inviteCode, username, password }
========================================================= */
app.post("/auth/signup", async (req, res) => {
   const orgId = String(req.body?.orgId || "").trim();
   const inviteCode = String(req.body?.inviteCode || "").trim();
   const username = String(req.body?.username || "").trim();
   const email = String(req.body?.email || "").trim().toLowerCase();
   const password = String(req.body?.password || "");

   if (!orgId || !inviteCode || !username || !email || !password) {
      return res.status(400).json({ error: "orgId, inviteCode, username, email, password required" });
   }
   if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
     return res.status(400).json({ error: "Invalid email format" });
   }
  if (password.length < 12) {
    return res.status(400).json({ error: "Password must be at least 12 characters" });
  }

  const org = await getOrg(orgId);
  if (!org) return res.status(403).json({ error: "Invalid organization or invite" });
  org.users = org.users || [];
  org.audit = org.audit || [];
  org.invites = org.invites || {};
  org.policies = org.policies || defaultPolicies();
  ensureKeyring(org);

  const inv = org.invites[inviteCode];
  if (!inv) return res.status(403).json({ error: "Invalid invite code" });

  if (inv.email && inv.email.toLowerCase() !== email.toLowerCase()) {
     return res.status(403).json({ error: "Invite is designated to a different email" });
  }
   
  if (inv.usedAt) return res.status(403).json({ error: "Invite already used" });
  if (Date.parse(inv.expiresAt || "") < Date.now()) return res.status(403).json({ error: "Invite expired" });

  const taken = org.users.some((u) => String(u.username || "").toLowerCase() === username.toLowerCase());
  if (taken) return res.status(409).json({ error: "Username already exists" });

  const userId = nanoid(10);
  const role = inv.role === "Admin" ? "Admin" : "Member";

  org.users.push({
    userId,
    username,
    email,
    passwordHash: await hashPassword(password),
    role,
    status: "Active",
    publicKeySpkiB64: null,
    publicKeyRegisteredAt: null,
    createdAt: nowIso(),
    lastLoginAt: null,
  });

  inv.usedAt = nowIso();
  inv.usedByUserId = userId;

  await audit(req, orgId, userId, "signup_via_invite", { username, role, inviteCode });
  await saveOrg(orgId, org);

  res.json({ ok: true, orgId, userId, username, role });
});

/* =========================================================
   LEGACY DEVICE REVOKE REMOVED
========================================================= */
app.post("/org/revoke-device", requireAuth, (_req, res) => {
  return res.status(410).json({ error: "Legacy route removed. Use /api/devices/revoke." });
});

/* =========================================================
   ORG: get my org info (for Profile UI)
   GET /org/me
========================================================= */
app.get("/org/me", requireAuth, async (req, res) => {
  const orgId = req.qm.tokenPayload.orgId;
  const org = await getOrg(orgId);

  res.json({
    ok: true,
    org: {
      orgId,
      orgName: org.orgName || org.name || orgId,
      companyId: org.companyId || null,
      companyName: org.companyName || null,
    },
  });
});

/* =========================================================
   SUPERADMIN: companies overview
   GET /super/companies/overview
========================================================= */
app.get("/super/companies/overview", requireAuth, requireSuperAdmin, async (req, res) => {
  // 1) Pull approved orgs + company mapping from Postgres
  const { rows } = await pool.query(`
    select
      company_id,
      company_name,
      approved_org_id as org_id
    from qm_org_requests
    where status='approved'
      and approved_org_id is not null
    order by company_name asc, approved_org_id asc
  `);

  // Group: company -> orgIds
  const companiesMap = new Map();
  for (const r of rows) {
    const cid = String(r.company_id || "unknown").trim() || "unknown";
    const cname = String(r.company_name || "Unknown Company").trim() || "Unknown Company";
    const orgId = String(r.org_id || "").trim();
    if (!orgId) continue;

    if (!companiesMap.has(cid)) {
      companiesMap.set(cid, { companyId: cid, companyName: cname, orgs: [] });
    }
    companiesMap.get(cid).orgs.push({ orgId });
  }

  // 2) For each org, read JSONB org and compute metrics
  for (const c of companiesMap.values()) {
    for (const o of c.orgs) {
      let org;
      try {
        org = await getOrg(o.orgId);
      } catch {
        org = null;
      }

      const users = Array.isArray(org?.users) ? org.users : [];
      const totalUsers = users.length;
      const admins = users.filter(u => u.role === "Admin").length;
      const members = users.filter(u => u.role === "Member").length;

      const keyRows = totalUsers ? await pool.query(
        `select count(distinct user_id)::int as n from qm_devices where org_id=$1 and status='active' and revoked=false and enc_pub_jwk is not null`,
        [o.orgId]
      ) : { rows: [{ n: 0 }] };
      const usersWithKeys = Number(keyRows.rows[0]?.n || 0);
      const keyCoveragePct = totalUsers ? Math.round((usersWithKeys / totalUsers) * 100) : 0;

      // last activity (best-effort): max(lastLoginAt) or latest audit item
      const lastLoginAt = users
        .map(u => Date.parse(u.lastLoginAt || ""))
        .filter(Number.isFinite)
        .sort((a,b)=>b-a)[0];

      const audit = Array.isArray(org?.audit) ? org.audit : [];
      const lastAuditAt = audit.length ? Date.parse(audit[0]?.at || "") : NaN;

      const lastActivityAtMs = Math.max(
        Number.isFinite(lastLoginAt) ? lastLoginAt : 0,
        Number.isFinite(lastAuditAt) ? lastAuditAt : 0
      );

      o.orgName = org?.orgName || org?.name || o.orgId;
      o.seats = { totalUsers, admins, members, usersWithKeys, keyCoveragePct };
      o.lastActivityAt = lastActivityAtMs ? new Date(lastActivityAtMs).toISOString() : null;
    }
  }

  const companies = Array.from(companiesMap.values()).map(c => ({
    ...c,
    totals: {
      orgs: c.orgs.length,
      seats: c.orgs.reduce((s, o) => s + (o.seats?.totalUsers || 0), 0),
      admins: c.orgs.reduce((s, o) => s + (o.seats?.admins || 0), 0),
      keysPctAvg: c.orgs.length
        ? Math.round(c.orgs.reduce((s, o) => s + (o.seats?.keyCoveragePct || 0), 0) / c.orgs.length)
        : 0
    }
  }));

  res.json({ ok: true, companies });
});


/* =========================================================
   SUPERADMIN: org overview (for /portal/org.js)
   GET /super/orgs/:orgId/overview
========================================================= */
app.get("/super/orgs/:orgId/overview", requireAuth, requireSuperAdmin, async (req, res) => {
  const orgId = String(req.params.orgId || "").trim();
  if (!orgId) return res.status(400).json({ error: "orgId required" });

  let org;
  try {
    org = await getOrg(orgId);
  } catch (e) {
    return res.status(503).json({ error: "Org store unavailable", detail: String(e?.message || e) });
  }
  if (!org) return res.status(404).json({ error: "Org not found" });

  const users = Array.isArray(org.users) ? org.users : [];
  const auditItems = Array.isArray(org.audit) ? org.audit : [];

  const totalUsers = users.length;
  const admins = users.filter(u => u.role === "Admin").length;
  const members = users.filter(u => u.role === "Member").length;

  const keyRows = totalUsers ? await pool.query(
    `select count(distinct user_id)::int as n from qm_devices where org_id=$1 and status='active' and revoked=false and enc_pub_jwk is not null`,
    [orgId]
  ) : { rows: [{ n: 0 }] };
  const usersWithKeys = Number(keyRows.rows[0]?.n || 0);
  const usersMissingKeys = Math.max(0, totalUsers - usersWithKeys);
  const keyCoveragePct = totalUsers ? Math.round((usersWithKeys / totalUsers) * 100) : 0;

  // last activity: max(lastLoginAt) vs latest audit
  const lastLoginAtMs = users
    .map(u => Date.parse(u.lastLoginAt || ""))
    .filter(Number.isFinite)
    .sort((a, b) => b - a)[0];

  const lastAuditAtMs = auditItems.length ? Date.parse(auditItems[0]?.at || "") : NaN;

  const lastActivityAtMs = Math.max(
    Number.isFinite(lastLoginAtMs) ? lastLoginAtMs : 0,
    Number.isFinite(lastAuditAtMs) ? lastAuditAtMs : 0
  );

  // ----- security/policy (best-effort: map from your org.policies)
  const pol = org.policies || defaultPolicies();
  const security = {
    recoveryEnabled: true,            // you have recovery routes enabled globally; if you store per-org switch later, change here
    linkTtlMinutes: 60,               // if you store TTL later, change here
    requireDeviceKey: !!pol.requireReauthForDecrypt,
    allowedDomains: Array.isArray(org.allowedDomains) ? org.allowedDomains : [], // optional future field
    lastKeyRotationAt: org.keyring?.keys?.[org.keyring?.active]?.activatedAt || null,
  };

  // ----- activity last 30d from audit (matches your org.js expectation)
  const since30d = Date.now() - 30 * 24 * 60 * 60 * 1000;
  let encrypts30d = 0, decrypts30d = 0, failures30d = 0;
  let setupEmails30d = 0, rejectEmails30d = 0;

  // avg decrypt time (if you later log decryptMs in audit)
  let decryptMsSum = 0, decryptMsCount = 0;

  for (const a of auditItems) {
    const atMs = Date.parse(a.at || "");
    if (!Number.isFinite(atMs) || atMs < since30d) continue;

    if (a.action === "encrypt_store") encrypts30d++;
    if (a.action === "decrypt_payload") {
      decrypts30d++;
      const ms = Number(a.decryptMs);
      if (Number.isFinite(ms) && ms >= 0) { decryptMsSum += ms; decryptMsCount++; }
    }
    if (a.action === "decrypt_denied" || a.action === "login_failed") failures30d++;
    if (a.action === "super_email_approved") setupEmails30d++;   // optional if you add audit entries later
    if (a.action === "super_email_rejected") rejectEmails30d++;  // optional if you add audit entries later
  }

  const activity = {
    encrypts30d,
    decrypts30d,
    failures30d,
    avgDecryptMs: decryptMsCount ? Math.round(decryptMsSum / decryptMsCount) : null,
    setupEmails30d,
    rejectEmails30d,
  };

  // ----- admins list
  const adminsList = users
    .filter(u => u.role === "Admin")
    .map(u => ({
      userId: u.userId,
      username: u.username,
      email: u.email || "",
      status: u.status || "Active",
    }));

  res.json({
    ok: true,
    org: {
      orgId,
      orgName: org.orgName || org.name || orgId,
      companyId: org.companyId || null,
      companyName: org.companyName || null,
      createdAt: org.createdAt || null,
      lastActivityAt: lastActivityAtMs ? new Date(lastActivityAtMs).toISOString() : null,
      notes: org.notes || "",
    },
    counts: {
      totalUsers,
      admins,
      members,
      usersWithKeys,
      usersMissingKeys,
      keyCoveragePct,
    },
    security,
    activity,
    admins: adminsList,
  });
});




/* =========================================================
   ADMIN: SECURITY ALERTS
   GET /admin/alerts?minutes=60
========================================================= */
app.get("/admin/alerts", requireAuth, requireAdmin, async (req, res) => {
  try {
    const orgId=req.qm.tokenPayload.orgId;
    const minutes=Math.min(Math.max(parseInt(req.query.minutes||"60",10)||60,1),7*24*60);
    const since=new Date(Date.now()-minutes*60*1000);
    const org=await getOrg(orgId);
    const alerts=[];
    for(const a of (Array.isArray(org.audit)?org.audit:[])){
      const at=Date.parse(a.at||""); if(!Number.isFinite(at)||at<since.getTime()) continue;
      if(a.action==="login_failed") alerts.push({code:"LOGIN_FAILED",severity:"high",at:a.at,message:`Failed login for ${a.username||"unknown"}`});
      if(a.action==="admin_force_reenroll") alerts.push({code:"DEVICE_KEYS_REVOKED",severity:"medium",at:a.at,message:`Admin forced device re-enrollment for user ${a.targetUserId||"?"}`});
    }
    const {rows}=await pool.query(`select created_at,action,resource_id,outcome,reason,actor_user_id,actor_device_id from qm_audit_events_v3 where org_id=$1 and created_at >= $2 order by created_at desc limit 500`,[orgId,since]);
    for(const a of rows){
      if(a.action==="message_decrypt"&&a.outcome==="denied") alerts.push({code:"DECRYPT_DENIED",severity:"critical",at:a.created_at,message:`Denied decrypt for ${a.resource_id||"message"} on device ${a.actor_device_id||"unknown"}`});
    }
    alerts.sort((a,b)=>new Date(b.at)-new Date(a.at));
    return res.json({ok:true,orgId,minutes,summary:{denied:alerts.filter(x=>x.code==="DECRYPT_DENIED").length,failedLogins:alerts.filter(x=>x.code==="LOGIN_FAILED").length},alerts:alerts.slice(0,200)});
  } catch(e){console.error("alerts failed:",e);return res.status(500).json({error:"Failed to load alerts"});}
});

app.get("/admin/audit", requireAuth, requireAdmin, async (req, res) => {
  try {
    const orgId=req.qm.tokenPayload.orgId;
    const limit=Math.min(Math.max(parseInt(req.query.limit||"200",10)||200,10),2000);
    const org=await getOrg(orgId);
    const legacy=(Array.isArray(org.audit)?org.audit:[]).map(a=>({...a,source:"legacy"}));
    const {rows}=await pool.query(`select event_id,created_at,actor_user_id,actor_device_id,action,resource_type,resource_id,outcome,reason,details from qm_audit_events_v3 where org_id=$1 order by created_at desc limit $2`,[orgId,limit]);
    const v3=rows.map(a=>({id:a.event_id,at:a.created_at,userId:a.actor_user_id,deviceId:a.actor_device_id,action:a.action,resourceType:a.resource_type,resourceId:a.resource_id,outcome:a.outcome,reason:a.reason,...(a.details||{}),source:"v3"}));
    const items=[...legacy,...v3].sort((a,b)=>new Date(b.at)-new Date(a.at)).slice(0,limit);
    return res.json({ok:true,orgId,items});
  } catch(e){console.error("audit failed:",e);return res.status(500).json({error:"Failed to load audit"});}
});

/* =========================================================
   ADMIN: POLICIES
   GET /admin/policies
   POST /admin/policies
========================================================= */
app.get("/admin/policies", requireAuth, requireAdmin, async (req, res) => {
  const orgId = req.qm.tokenPayload.orgId;
  const org = await getOrg(orgId);

  org.policies = org.policies || defaultPolicies();
  res.json({ ok: true, orgId, policies: org.policies });
});

app.post("/admin/policies", requireAuth, requireAdmin, async (req, res) => {
  const orgId = req.qm.tokenPayload.orgId;
  const org = await getOrg(orgId);

  org.policies = org.policies || defaultPolicies();

  const b = req.body || {};
  // V3 always encrypts attachments and has no passphrase fallback.
  org.policies.forceAttachmentEncryption = true;
  org.policies.disablePassphraseMode = true;
  org.policies.requireReauthForDecrypt = !!b.requireReauthForDecrypt;
  org.policies.enforceKeyRotationDays = Math.max(0, parseInt(b.enforceKeyRotationDays || "0", 10) || 0);

  await audit(req, orgId, req.qm.user.userId, "policies_update", { policies: org.policies });
  await saveOrg(orgId, org);

  res.json({ ok: true, orgId, policies: org.policies });
});

/* =========================================================
   ADMIN: ANALYTICS  (FULL SHAPE FOR portal/analytics.js)
   GET /admin/analytics?days=7&staleKeyDays=90
========================================================= */
app.get("/admin/analytics", requireAuth, requireAdmin, async (req, res) => {
  try {
    const orgId=req.qm.tokenPayload.orgId,org=await getOrg(orgId);
    const days=Math.min(Math.max(parseInt(req.query.days||"30",10)||30,1),365);
    const staleKeyDays=Math.min(Math.max(parseInt(req.query.staleKeyDays||"90",10)||90,7),3650);
    const since=new Date(Date.now()-days*86400000), since7=new Date(Date.now()-7*86400000);
    const users=Array.isArray(org.users)?org.users:[];
    const msgCount=await pool.query(`select count(*)::int n from qm_messages_v3 where org_id=$1`,[orgId]);
    const events=await pool.query(`select created_at,actor_user_id,action,outcome,details from qm_audit_events_v3 where org_id=$1 and created_at >= $2 order by created_at`,[orgId,since]);
    const devices=await pool.query(`select user_id,count(*) filter(where status='active' and revoked=false and enc_pub_jwk is not null)::int active_devices,max(coalesce(approved_at,created_at)) filter(where status='active' and revoked=false and enc_pub_jwk is not null) last_key_at from qm_devices where org_id=$1 group by user_id`,[orgId]);
    const deviceMap=new Map(devices.rows.map(r=>[String(r.user_id),r]));
    const totalUsers=users.length,usersWithKeys=users.filter(u=>Number(deviceMap.get(String(u.userId))?.active_devices||0)>0).length;
    const invs=Object.values(org.invites||{}),now=Date.now();let invActive=0,invUsed=0,invExpired=0;
    for(const inv of invs){const exp=Date.parse(inv.expiresAt||"");if(inv.usedAt)invUsed++;else if(Number.isFinite(exp)&&exp<now)invExpired++;else invActive++;}
    const series=new Map(),userAgg=new Map();let decrypts=0,denied=0;const active=new Set(),active7=new Set();
    function bucket(day){if(!series.has(day))series.set(day,{day,encrypted:0,decrypts:0,denied:0,failedLogins:0,attachmentsBytes:0});return series.get(day);}
    function agg(uid){if(!userAgg.has(uid))userAgg.set(uid,{encrypts:0,decrypts:0,denied:0,logins:0});return userAgg.get(uid);}
    for(const e of events.rows){const day=new Date(e.created_at).toISOString().slice(0,10),b=bucket(day),uid=e.actor_user_id?String(e.actor_user_id):null;if(uid){active.add(uid);if(new Date(e.created_at)>=since7)active7.add(uid);}
      if(e.action==="message_store"){b.encrypted++;b.attachmentsBytes+=Number(e.details?.attachmentBytes||0);if(uid)agg(uid).encrypts++;}
      if(e.action==="message_decrypt"&&e.outcome==="success"){decrypts++;b.decrypts++;if(uid)agg(uid).decrypts++;}
      if(e.action==="message_decrypt"&&e.outcome==="denied"){denied++;b.denied++;if(uid)agg(uid).denied++;}
    }
    let failedLogins=0;for(const a of (org.audit||[])){const t=Date.parse(a.at||"");if(!Number.isFinite(t)||t<since.getTime())continue;const day=new Date(t).toISOString().slice(0,10),b=bucket(day);if(a.userId){active.add(String(a.userId));if(t>=since7.getTime())active7.add(String(a.userId));}
      if(a.action==="login_failed"){failedLogins++;b.failedLogins++;}if(a.action==="login"&&a.userId)agg(String(a.userId)).logins++;}
    const activitySeries=[];for(let i=days-1;i>=0;i--){const d=new Date();d.setUTCDate(d.getUTCDate()-i);const k=d.toISOString().slice(0,10);activitySeries.push(series.get(k)||{day:k,encrypted:0,decrypts:0,denied:0,failedLogins:0,attachmentsBytes:0});}
    const missingKeys=users.filter(u=>Number(deviceMap.get(String(u.userId))?.active_devices||0)===0).map(u=>({userId:u.userId,username:u.username,role:u.role,lastLoginAt:u.lastLoginAt||null}));
    const staleKeys=users.map(u=>{const at=deviceMap.get(String(u.userId))?.last_key_at;const age=at?Math.floor((Date.now()-new Date(at).getTime())/86400000):null;return{userId:u.userId,username:u.username,role:u.role,publicKeyRegisteredAt:at||null,keyAgeDays:age};}).filter(x=>x.keyAgeDays!=null&&x.keyAgeDays>=staleKeyDays).sort((a,b)=>b.keyAgeDays-a.keyAgeDays);
    const topUsers=[...userAgg.entries()].map(([uid,c])=>{const u=users.find(x=>String(x.userId)===uid);return{userId:uid,username:u?.username||uid,role:u?.role||"Member",...c};}).sort((a,b)=>(b.encrypts+b.decrypts+b.denied+b.logins)-(a.encrypts+a.decrypts+a.denied+a.logins)).slice(0,25);
    return res.json({ok:true,orgId,days,staleKeyDays,counts:{encryptedMessages:Number(msgCount.rows[0]?.n||0),decrypts,deniedDecrypts:denied,failedLogins},seats:{totalUsers,activeUsers:active.size,activeUsers7d:active7.size,keyCoveragePct:totalUsers?Math.round(usersWithKeys/totalUsers*100):0},rates:{decryptSuccessRatePct:(decrypts+denied)?Math.round(decrypts/(decrypts+denied)*100):0},invites:{active:invActive,used:invUsed,expired:invExpired},keyHealth:{staleKeyDays,missingKeysCount:missingKeys.length,staleKeysCount:staleKeys.length,missingKeys,staleKeys},topUsers,activitySeries});
  }catch(e){console.error("analytics failed:",e);return res.status(500).json({error:"Failed to load analytics"});}
});

/* =========================================================
   ORG: check + check-username (peek-only)
========================================================= */
app.get("/org/check", async (req, res) => {
  const orgId = String(req.query.orgId || "").trim();
  if (!orgId) return res.status(400).json({ error: "orgId required" });

  const rec = await peekOrg(orgId);

  // rec might be {data:{...}} or the actual org
  const org = rec?.data && !rec?.users ? rec.data : rec;

  const exists = !!org;
  const userCount = exists ? (org.users?.length || 0) : 0;
  const hasPrivilegedUser = exists
    ? !!(org.users || []).find(u => u.role === "Admin" || u.role === "SuperAdmin")
    : false;

  res.json({
    ok: true,
    orgId,
    exists,
    initialized: exists && userCount > 0 && hasPrivilegedUser,
    userCount,
    hasAdmin: hasPrivilegedUser
  });
});

app.get("/org/check-username", async (req, res) => {
  const orgId = String(req.query.orgId || "").trim();
  const username = String(req.query.username || "").trim();
  if (!orgId || !username) return res.status(400).json({ error: "orgId and username required" });

  const org = await peekOrg(orgId);
  if (!org) return res.json({ ok: true, orgId, username, orgExists: false, available: false, reason: "org_not_found" });

  const taken = !!(org.users || []).find((u) => String(u.username || "").toLowerCase() === username.toLowerCase());
  res.json({ ok: true, orgId, username, orgExists: true, available: !taken });
});

/* =========================================================
   BOOTSTRAP: create first SuperAdmin in PLATFORM org
   POST /bootstrap/superadmin
========================================================= */
app.post("/bootstrap/superadmin", rateLimitBootstrap, requireBootstrapSecret, async (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  if (!username || !password || password.length < 12) {
    return res.status(400).json({ error: "username + password (>=12 chars) required" });
  }

  // SAFE: org may not exist yet
  let org = await peekOrg(PLATFORM_ORG_ID);
  if (!org) {
    org = {
      orgId: PLATFORM_ORG_ID,
      orgName: "QuantumMail Platform",
      users: [],
      audit: [],
      policies: defaultPolicies(),
      createdAt: nowIso(),
    };
  }

  org.users = Array.isArray(org.users) ? org.users : [];
  org.audit = Array.isArray(org.audit) ? org.audit : [];
  org.policies = org.policies || defaultPolicies();

  const existingSuperAdmin = org.users.find((u) => u.role === "SuperAdmin");
  if (existingSuperAdmin) return res.status(409).json({ error: "Platform SuperAdmin is already initialized. Disable the bootstrap secret." });
  const exists = org.users.find((u) => String(u.username || "").toLowerCase() === username.toLowerCase());
  if (exists) return res.status(409).json({ error: "User already exists" });

  const userId = nanoid(10);
  org.users.push({
    userId,
    username,
    passwordHash: await hashPassword(password),
    role: "SuperAdmin",
    status: "Active",
    publicKeySpkiB64: null,
    publicKeyRegisteredAt: null,
    createdAt: nowIso(),
    lastLoginAt: null,
  });

  org.audit.unshift({ id: nanoid(10), at: nowIso(), action: "bootstrap_superadmin", userId, username });
  if (org.audit.length > 2000) org.audit.length = 2000;

  await saveOrg(PLATFORM_ORG_ID, org);

  res.json({ ok: true, platformOrgId: PLATFORM_ORG_ID, userId, username });
});
/* =========================================================
   BOOTSTRAP: seed first Admin for an org
   POST /dev/seed-admin
========================================================= */
app.post("/dev/seed-admin", rateLimitBootstrap, requireBootstrapSecret, async (req, res) => {
  const orgId = String(req.body?.orgId || "").trim();
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");

  if (!orgId || !username || !password) return res.status(400).json({ error: "orgId, username, password required" });
  if (password.length < 12) return res.status(400).json({ error: "Password must be at least 12 characters" });

  const existing = await peekOrg(orgId);
  if (existing) {
    const admins = (existing.users || []).filter((u) => u.role === "Admin");
    if (admins.length > 0) {
      return res.status(403).json({ error: "Org already initialized. Use invites or an existing admin." });
    }
  }

  const org = (await getOrg(orgId)) || (await createOrg(orgId));
  org.users = org.users || [];
  org.audit = org.audit || [];
  org.policies = org.policies || defaultPolicies();
  ensureKeyring(org);

  const taken = org.users.some((u) => String(u.username || "").toLowerCase() === username.toLowerCase());
  if (taken) return res.status(409).json({ error: "Username already exists" });

  const newAdmin = {
    userId: nanoid(10),
    username,
    passwordHash: await hashPassword(password),
    role: "Admin",
    status: "Active",
    publicKeySpkiB64: null,
    publicKeyRegisteredAt: null,
    createdAt: nowIso(),
    lastLoginAt: null,
  };

  org.users.push(newAdmin);
  org.audit.unshift({ id: nanoid(10), at: nowIso(), orgId, userId: newAdmin.userId, action: "bootstrap_seed_admin", username });
  if (org.audit.length > 2000) org.audit.length = 2000;

  await saveOrg(orgId, org);
  res.json({ ok: true, orgId, userId: newAdmin.userId, username });
});

app.get("/healthz", async (_req, res) => {
  try { await pool.query("select 1"); return res.json({ ok: true, service: "quantummail", version: "3" }); }
  catch { return res.status(503).json({ ok: false }); }
});

/* =========================================================
   PUBLIC: org request
   POST /public/org-requests
========================================================= */
app.post("/public/org-requests", async (req, res) => {
  const companyName = String(req.body?.companyName || "").trim();
  const companyIdRaw = String(req.body?.companyId || "").trim();

  const orgName = String(req.body?.orgName || "").trim();
  const requesterName = String(req.body?.requesterName || "").trim();
  const requesterEmail = String(req.body?.requesterEmail || "").trim().toLowerCase();
  const notes = String(req.body?.notes || "").trim();

  if (!companyName || !orgName || !requesterName || !requesterEmail) {
    return res.status(400).json({ error: "companyName, orgName, requesterName, requesterEmail required" });
  }

  // If caller doesn’t supply companyId, auto-generate stable one
  const companyId = companyIdRaw || `comp_${nanoid(10)}`;

  const id = nanoid(12);
  await pool.query(
    `insert into qm_org_requests (id, company_id, company_name, org_name, requester_name, requester_email, notes, status)
     values ($1,$2,$3,$4,$5,$6,$7,'pending')`,
    [id, companyId, companyName, orgName, requesterName, requesterEmail, notes || null]
  );

  res.json({ ok: true, requestId: id, companyId });
});

/* =========================================================
   AUTH: login / me / change-password
========================================================= */
app.post("/auth/login", rateLimitLogin, async (req, res) => {
  // show reason only in dev (or explicitly enabled)
  const SHOW_REASON = (process.env.QM_DEBUG_AUTH === "1") || !IS_PROD;

  const deny = (status, error, reason, extra = {}) => {
    const payload = { error };
    if (SHOW_REASON) payload.reason = reason;
    // avoid leaking sensitive info in prod
    if (SHOW_REASON && Object.keys(extra).length) payload.debug = extra;
    return res.status(status).json(payload);
  };

  try {
    const orgId = String(req.body?.orgId || "").trim();
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");

    if (!orgId || !username || !password) {
      return deny(400, "orgId, username, password required", "missing_fields", { orgId, usernamePresent: !!username });
    }

    let org;
    try {
      org = await getOrg(orgId);
    } catch (e) {
      console.error("LOGIN getOrg failed:", { orgId, err: e?.message || e });
      return deny(503, "Org store unavailable. Try again.", "org_store_unavailable", { orgId });
    }

    if (!org || !Array.isArray(org.users)) {
      try { await audit(req, orgId, null, "login_failed", { username, reason: "org_not_found" }); } catch {}
      return deny(401, "Invalid creds", "org_not_found", { orgId });
    }

    const unameLower = username.toLowerCase();
    const user = (org.users || []).find((u) => String(u.username || "").toLowerCase() === unameLower);

    if (!user) {
      try { await audit(req, orgId, null, "login_failed", { username, reason: "unknown_user" }); } catch {}
      return deny(401, "Invalid creds", "unknown_user", { orgId, username });
    }

    const loginStatus = String(user.status || "Active").toLowerCase();
    if (loginStatus === "pendingsetup") {
      return deny(403, "Account pending setup. Use setup link.", "pending_setup", {
        orgId,
        username: user.username
      });
    }
    if (loginStatus === "disabled") {
      return deny(403, "Account disabled.", "account_disabled", { orgId, username: user.username });
    }

    let okPassword = false;
    try {
      okPassword = await verifyPassword(password, user.passwordHash);
    } catch (e) {
      console.error("LOGIN password verify failed:", { orgId, username, err: e?.message || e });
      return deny(500, "Password verification failed", "password_verify_error");
    }

    if (!okPassword) {
      try { await audit(req, orgId, user.userId, "login_failed", { username: user.username, reason: "bad_password" }); } catch {}
      return deny(401, "Invalid creds", "bad_password", { orgId, username: user.username });
    }

    user.lastLoginAt = nowIso();

    const payload = {
      userId: user.userId,
      orgId,
      role: user.role,
      username: user.username,
      sv: Number(user.sessionVersion || 1)
    };

    const token = signToken(payload);

    try { await audit(req, orgId, user.userId, "login", { username: user.username, role: user.role }); } catch {}

    try {
      await saveOrg(orgId, org);
    } catch (e) {
      console.error("LOGIN saveOrg failed:", { orgId, username, err: e?.message || e });
      return deny(503, "Could not persist login state. Try again.", "save_org_failed", { orgId });
    }

    const keyStatus = await pool.query(
      `select count(*)::int n, max(coalesce(approved_at,created_at)) last_key_at
         from qm_devices where org_id=$1 and user_id=$2 and status='active' and revoked=false and enc_pub_jwk is not null`,
      [orgId,user.userId]
    );
    const activeDeviceCount = Number(keyStatus.rows[0]?.n || 0);
    return res.json({
      token,
      user: {
        userId: user.userId,
        orgId,
        username: user.username,
        role: user.role,
        status: user.status || "Active",
        hasPublicKey: activeDeviceCount > 0,
        activeDeviceCount,
        lastLoginAt: user.lastLoginAt,
        publicKeyRegisteredAt: keyStatus.rows[0]?.last_key_at || null,
      },
    });
  } catch (e) {
    console.error("LOGIN handler crashed:", e);
    return res.status(500).json({ error: "Internal Server Error" });
  }
});

/* =========================================================
   SETUP ADMIN (NEW FLOW)
   1) GET  /public/setup-admin-info?orgId&token
   2) POST /auth/setup-admin/send-code { orgId, token }
   3) POST /auth/setup-admin/verify-code { orgId, token, code }
   4) POST /auth/setup-admin { orgId, token, newPassword }  (requires verified)
========================================================= */
app.get("/public/setup-admin-info", async (req, res) => {
  const orgId = String(req.query.orgId || "").trim();
  const token = String(req.query.token || "").trim();
  if (!orgId || !token) return res.status(400).json({ error: "orgId and token required" });

  const tokenHash = sha256Hex(token);

  const { rows } = await pool.query(
    `select org_id, user_id, email, org_name, admin_username, expires_at, used_at, email_verified_at
       from qm_setup_tokens
      where org_id=$1 and token_hash=$2 and purpose='initial_admin_setup'
      limit 1`,
    [orgId, tokenHash]
  );
  if (!rows.length) return res.status(403).json({ error: "Invalid token" });

  const t = rows[0];
  if (t.used_at) return res.status(403).json({ error: "Token already used" });
  if (Date.parse(t.expires_at) < Date.now()) return res.status(403).json({ error: "Token expired" });

  return res.json({
    ok: true,
    orgId: t.org_id,
    email: t.email || "",
    orgName: t.org_name || "",
    adminUsername: t.admin_username || "",
    emailVerified: !!t.email_verified_at,
    expiresAt: t.expires_at,
  });
});

app.post("/auth/setup-admin/send-code", async (req, res) => {
  const orgId = String(req.body?.orgId || "").trim();
  const token = String(req.body?.token || "").trim();
  if (!orgId || !token) return res.status(400).json({ error: "orgId and token required" });

  const tokenHash = sha256Hex(token);

  const { rows } = await pool.query(
    `select * from qm_setup_tokens
      where org_id=$1 and token_hash=$2 and purpose='initial_admin_setup'
      limit 1`,
    [orgId, tokenHash]
  );
  if (!rows.length) return res.status(403).json({ error: "Invalid token" });

  const t = rows[0];
  if (t.used_at) return res.status(403).json({ error: "Token already used" });
  if (Date.parse(t.expires_at) < Date.now()) return res.status(403).json({ error: "Token expired" });

  const email = String(t.email || "").trim();
  if (!email) return res.status(400).json({ error: "Missing email for this setup token" });

  if (t.email_verified_at) return res.json({ ok: true, alreadyVerified: true });

  // throttle resend (30 seconds)
  if (t.otp_sent_at && Date.parse(t.otp_sent_at) > Date.now() - 30 * 1000) {
    return res.status(429).json({ error: "Please wait before requesting another code." });
  }

  const code = genOtp6();
  const codeHash = otpHash(code);
  const otpExpiresAt = new Date(Date.now() + 10 * 60 * 1000);

  await pool.query(
    `update qm_setup_tokens
        set otp_hash=$3,
            otp_expires_at=$4,
            otp_sent_at=now(),
            otp_attempts=0,
            otp_last_attempt_at=null
      where id=$1 and org_id=$2`,
    [t.id, orgId, codeHash, otpExpiresAt.toISOString()]
  );

  const subject = `QuantumMail Admin Setup Code (${code})`;
  const text = `Your QuantumMail verification code is ${code}. It expires in 10 minutes.`;
  const html = `
    <div style="font-family:system-ui,Segoe UI,Roboto,Arial;line-height:1.4">
      <h2 style="margin:0 0 8px 0">QuantumMail Verification</h2>
      <p style="margin:0 0 10px 0">Use this code to verify your email for admin setup:</p>
      <div style="font-size:28px;font-weight:800;letter-spacing:2px;margin:10px 0">${code}</div>
      <p style="color:#6b7280;margin:10px 0 0 0">Expires in 10 minutes.</p>
    </div>
  `;

  try {
    await sendMail({ to: email, subject, text, html });
  } catch (e) {
    console.error("send-code email failed:", e);
    return res.status(500).json({ error: "Failed to send email. Try again." });
  }

  return res.json({ ok: true });
});

app.post("/auth/setup-admin/verify-code", async (req, res) => {
  const orgId = String(req.body?.orgId || "").trim();
  const token = String(req.body?.token || "").trim();
  const code = String(req.body?.code || "").trim();

  if (!orgId || !token || !code) return res.status(400).json({ error: "orgId, token, code required" });
  if (!/^\d{6}$/.test(code)) return res.status(400).json({ error: "Invalid code format" });

  const tokenHash = sha256Hex(token);

  const { rows } = await pool.query(
    `select * from qm_setup_tokens
      where org_id=$1 and token_hash=$2 and purpose='initial_admin_setup'
      limit 1`,
    [orgId, tokenHash]
  );
  if (!rows.length) return res.status(403).json({ error: "Invalid token" });

  const t = rows[0];
  if (t.used_at) return res.status(403).json({ error: "Token already used" });
  if (Date.parse(t.expires_at) < Date.now()) return res.status(403).json({ error: "Token expired" });

  if (t.email_verified_at) return res.json({ ok: true, alreadyVerified: true });

  if (t.otp_attempts >= 8) {
    return res.status(429).json({ error: "Too many attempts. Request a new code." });
  }

  if (!t.otp_hash || !t.otp_expires_at) {
    return res.status(400).json({ error: "No code requested yet. Click Send Code." });
  }

  if (Date.parse(t.otp_expires_at) < Date.now()) {
    return res.status(403).json({ error: "Code expired. Request a new code." });
  }

  const incomingHash = otpHash(code);
  const ok = timingSafeEq(incomingHash, t.otp_hash);

  await pool.query(
    `update qm_setup_tokens
        set otp_attempts = otp_attempts + 1,
            otp_last_attempt_at = now()
      where id=$1`,
    [t.id]
  );

  if (!ok) return res.status(403).json({ error: "Incorrect code" });

  await pool.query(
    `update qm_setup_tokens
        set email_verified_at=now(),
            otp_hash=null,
            otp_expires_at=null
      where id=$1`,
    [t.id]
  );

  return res.json({ ok: true });
});

app.post("/auth/setup-admin", async (req, res) => {
  const orgId = String(req.body?.orgId || "").trim();
  const token = String(req.body?.token || "").trim();
  const newPassword = String(req.body?.newPassword || "");

  if (!orgId || !token || !newPassword) return res.status(400).json({ error: "orgId, token, newPassword required" });
  if (newPassword.length < 12) return res.status(400).json({ error: "Password must be >= 12 characters" });

  const tokenHash = sha256Hex(token);

  const { rows } = await pool.query(
    `select * from qm_setup_tokens
      where org_id=$1 and token_hash=$2 and purpose='initial_admin_setup'
      limit 1`,
    [orgId, tokenHash]
  );
  if (!rows.length) return res.status(403).json({ error: "Invalid token" });

  const t = rows[0];
  if (t.used_at) return res.status(403).json({ error: "Token already used" });
  if (Date.parse(t.expires_at) < Date.now()) return res.status(403).json({ error: "Token expired" });

  if (!t.email_verified_at) {
    return res.status(403).json({ error: "Email not verified. Please verify first." });
  }

  const org = await getOrg(orgId);
  if (!org) return res.status(404).json({ error: "Organization not found" });
  const u = (org.users || []).find((x) => x.userId === t.user_id);
  if (!u) return res.status(404).json({ error: "User not found" });

  u.passwordHash = await hashPassword(newPassword);
  u.passwordChangedAt = nowIso();
  u.sessionVersion = Number(u.sessionVersion || 1) + 1;
  u.status = "Active";

  await saveOrg(orgId, org);
  await pool.query(`update qm_setup_tokens set used_at=now() where id=$1`, [t.id]);

  res.json({ ok: true });
});

/* =========================================================
   ORG: register key + list users
========================================================= */
app.post("/org/register-key", requireAuth, (_req, res) => {
  return res.status(410).json({ error: "Legacy user-level key registration was removed. Use /api/devices/register." });
});

app.get("/org/users", requireAuth, async (req, res) => {
  try {
    const { org, user } = req.qm;
    const orgId = req.qm.tokenPayload.orgId;
    const ids = (org.users || []).map(u => String(u.userId));
    const { rows } = ids.length ? await pool.query(
      `select user_id, count(*) filter (where status='active' and revoked=false and enc_pub_jwk is not null)::int as active_key_devices
         from qm_devices where org_id=$1 and user_id=any($2::text[]) group by user_id`,
      [orgId, ids]
    ) : { rows: [] };
    const counts = new Map(rows.map(r => [String(r.user_id), Number(r.active_key_devices || 0)]));
    return res.json({
      users: (org.users || []).map(u => ({
        userId: u.userId, username: u.username, email: u.email || null, role: u.role,
        status: u.status || "Active", hasPublicKey: (counts.get(String(u.userId)) || 0) > 0,
        activeDeviceCount: counts.get(String(u.userId)) || 0, isMe: u.userId === user.userId
      }))
    });
  } catch (e) {
    console.error("org/users failed:", e);
    return res.status(500).json({ error: "Failed to load organization users" });
  }
});

/* =========================================================
   ADMIN: invites + users
========================================================= */
app.post("/admin/invites/generate", requireAuth, requireAdmin, async (req, res) => {
  const orgId = req.qm.tokenPayload.orgId;
  const { org, user: admin } = req.qm;

  const role = String(req.body?.role || "Member") === "Admin" ? "Admin" : "Member";
  const expiresMinutes = Math.min(Math.max(parseInt(req.body?.expiresMinutes || "60", 10) || 60, 5), 7 * 24 * 60);

  // NEW: optional email stored with invite
  const email = String(req.body?.email || "").trim().toLowerCase();
  const emailOk = !email || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  if (!emailOk) return res.status(400).json({ error: "Invalid email format" });

  let code;
  for (let i = 0; i < 5; i++) {
    code = genInviteCode();
    if (!org.invites?.[code]) break;
  }

  org.invites = org.invites || {};
  if (!code || org.invites[code]) return res.status(500).json({ error: "Could not generate code" });

  const createdAt = nowIso();
  const expiresAt = new Date(Date.now() + expiresMinutes * 60 * 1000).toISOString();

  // NEW: save email on invite
  org.invites[code] = {
    code,
    role,
    email: email || null,
    createdAt,
    expiresAt,
    createdByUserId: admin.userId,
    usedAt: null,
    usedByUserId: null
  };

  await audit(req, orgId, admin.userId, "invite_generate", { invitePrefix: String(code).slice(0, 16), role, email: email || null, expiresAt });
  await saveOrg(orgId, org);

  res.json({ ok: true, code, role, email: email || null, expiresAt });
});
app.get("/admin/invites", requireAuth, requireAdmin, (req, res) => {
  const { org } = req.qm;
  const items = Object.values(org.invites || {})
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
    .slice(0, 50);
  res.json({ items });
});

app.get("/admin/users", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { org } = req.qm;
    const orgId = req.qm.tokenPayload.orgId;
    const ids = (org.users || []).map(u => String(u.userId));
    const { rows } = ids.length ? await pool.query(
      `select user_id, count(*) filter (where status='active' and revoked=false and enc_pub_jwk is not null)::int as active_devices,
              max(approved_at) as last_key_registered_at
         from qm_devices where org_id=$1 and user_id=any($2::text[]) group by user_id`, [orgId, ids]
    ) : { rows: [] };
    const dev = new Map(rows.map(r => [String(r.user_id), r]));
    return res.json({ users: (org.users || []).map(u => ({
      userId:u.userId, username:u.username, email:u.email||null, role:u.role, status:u.status||"Active",
      hasPublicKey:Number(dev.get(String(u.userId))?.active_devices||0)>0,
      activeDeviceCount:Number(dev.get(String(u.userId))?.active_devices||0),
      lastLoginAt:u.lastLoginAt||null, publicKeyRegisteredAt:dev.get(String(u.userId))?.last_key_registered_at||null
    })) });
  } catch (e) { console.error("admin users failed:", e); return res.status(500).json({ error:"Failed to load users" }); }
});

app.post("/admin/users", requireAuth, requireAdmin, async (req, res) => {
  try {
    const orgId=req.qm.tokenPayload.orgId; const {org,user:admin}=req.qm;
    const username=String(req.body?.username||"").trim();
    const email=String(req.body?.email||"").trim().toLowerCase();
    const password=String(req.body?.password||"");
    const role=String(req.body?.role||"Member")==="Admin"?"Admin":"Member";
    if(!username||!email||!password) return res.status(400).json({error:"username, email and password required"});
    if(password.length<12) return res.status(400).json({error:"Password must be at least 12 characters"});
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"Invalid email"});
    if((org.users||[]).some(u=>String(u.username||"").toLowerCase()===username.toLowerCase())) return res.status(409).json({error:"Username already exists"});
    if((org.users||[]).some(u=>String(u.email||"").toLowerCase()===email)) return res.status(409).json({error:"Email already exists"});
    const created={userId:nanoid(10),username,email,role,status:"Active",passwordHash:await hashPassword(password),createdAt:nowIso()};
    org.users=Array.isArray(org.users)?org.users:[]; org.users.push(created);
    await saveOrg(orgId,org); await audit(req,orgId,admin.userId,"admin_user_create",{targetUserId:created.userId,role});
    return res.status(201).json({ok:true,user:{userId:created.userId,username,email,role,status:"Active"}});
  } catch(e){console.error("admin create user failed:",e);return res.status(500).json({error:"Failed to create user"});}
});

app.delete("/admin/users/:userId", requireAuth, requireAdmin, async (req,res)=>{
  try{
    const orgId=req.qm.tokenPayload.orgId; const {org,user:admin}=req.qm; const targetId=String(req.params.userId||"");
    if(targetId===String(admin.userId)) return res.status(400).json({error:"You cannot disable your own account"});
    const target=(org.users||[]).find(u=>String(u.userId)===targetId); if(!target) return res.status(404).json({error:"User not found"});
    target.status="Disabled"; target.disabledAt=nowIso(); target.disabledByUserId=admin.userId;
    await pool.query(`update qm_devices set status='revoked',revoked=true where org_id=$1 and user_id=$2`,[orgId,targetId]);
    await saveOrg(orgId,org); await audit(req,orgId,admin.userId,"admin_user_disable",{targetUserId:targetId});
    return res.json({ok:true});
  }catch(e){console.error("admin disable user failed:",e);return res.status(500).json({error:"Failed to disable user"});}
});

app.post("/admin/users/:userId/clear-key", requireAuth, requireAdmin, async (req,res)=>{
  try{
    const orgId=req.qm.tokenPayload.orgId; const {org,user:admin}=req.qm; const targetId=String(req.params.userId||"");
    const target=(org.users||[]).find(u=>String(u.userId)===targetId); if(!target) return res.status(404).json({error:"User not found"});
    await pool.query(`update qm_devices set status='revoked',revoked=true where org_id=$1 and user_id=$2`,[orgId,targetId]);
    await audit(req,orgId,admin.userId,"admin_force_reenroll",{targetUserId:targetId});
    return res.json({ok:true,message:"All devices revoked; user must re-enroll a device."});
  }catch(e){console.error("admin force reenroll failed:",e);return res.status(500).json({error:"Failed to revoke devices"});}
});

/* =========================================================
   SUPERADMIN: org requests + approve/reject + resend emails
========================================================= */
function makeSetupToken() {
  return crypto.randomBytes(32).toString("base64url"); // url-safe
}

async function markRequestEmailStatus({ requestId, type, ok, err }) {
  if (ok) {
    await pool.query(
      `update qm_org_requests
         set email_sent_at = now(),
             email_last_error = null,
             email_last_type = $2
       where id=$1`,
      [requestId, type]
    );
  } else {
    await pool.query(
      `update qm_org_requests
         set email_sent_at = null,
             email_last_error = $2,
             email_last_type = $3
       where id=$1`,
      [requestId, String(err || "unknown"), type]
    );
  }
}

app.get("/super/org-requests", requireAuth, requireSuperAdmin, async (req, res) => {
  const status = String(req.query.status || "pending").trim().toLowerCase();
  const allowed = new Set(["pending", "approved", "rejected"]);
  const s = allowed.has(status) ? status : "pending";

  const { rows } = await pool.query(`select * from qm_org_requests where status = $1 order by created_at desc limit 200`, [s]);
  res.json({ ok: true, status: s, items: rows });
});

app.post("/super/org-requests/:id/reject", requireAuth, requireSuperAdmin, async (req, res) => {
  const requestId = String(req.params.id || "").trim();
  const reason = String(req.body?.reason || "").trim();

  const r1 = await pool.query(`select * from qm_org_requests where id=$1`, [requestId]);
  if (!r1.rows.length) return res.status(404).json({ error: "Request not found" });
  const reqRow = r1.rows[0];
  if (reqRow.status !== "pending") return res.status(409).json({ error: "Request is not pending" });

  await pool.query(
    `update qm_org_requests
       set status='rejected',
           updated_at=now(),
           reviewed_by_user_id=$2,
           reviewed_at=now(),
           reject_reason=$3
     where id=$1`,
    [requestId, req.qm.user.userId, reason || null]
  );

  let emailSent = false;
  let emailError = null;

  try {
    const { subject, text, html } = rejectionEmail({
      orgName: reqRow.org_name,
      requesterName: reqRow.requester_name,
      reason: reason || reqRow.reject_reason || "",
    });

    const out = await sendMail({ to: reqRow.requester_email, subject, text, html });
    emailSent = (out?.accepted || []).length > 0;

    await markRequestEmailStatus({ requestId, type: "rejected", ok: true });
  } catch (e) {
    emailError = String(e?.message || e);
    await markRequestEmailStatus({ requestId, type: "rejected", ok: false, err: emailError });
  }

  return res.json({ ok: true, emailSent, emailError });
});

app.post("/super/org-requests/:id/approve", requireAuth, requireSuperAdmin, async (req, res) => {
  const requestId = String(req.params.id || "").trim();
  const orgId = String(req.body?.orgId || "").trim();
  const adminUsername = String(req.body?.adminUsername || "").trim();

  if (!requestId || !orgId || !adminUsername) {
    return res.status(400).json({ error: "requestId, orgId, adminUsername required" });
  }

  const r1 = await pool.query(`select * from qm_org_requests where id=$1`, [requestId]);
  if (!r1.rows.length) return res.status(404).json({ error: "Request not found" });
  const reqRow = r1.rows[0];
  if (reqRow.status !== "pending") return res.status(409).json({ error: "Request is not pending" });

  const org = (await getOrg(orgId)) || (await createOrg(orgId));
  org.users = org.users || [];
  org.audit = org.audit || [];
  org.policies = org.policies || defaultPolicies();
  ensureKeyring(org);

  const taken = org.users.some((u) => String(u.username || "").toLowerCase() === adminUsername.toLowerCase());
  if (taken) return res.status(409).json({ error: "adminUsername already exists in org" });

  const adminUserId = nanoid(10);
  org.users.push({
    userId: adminUserId,
    username: adminUsername,
    passwordHash: null,
    role: "Admin",
    status: "PendingSetup",
    publicKeySpkiB64: null,
    publicKeyRegisteredAt: null,
    createdAt: nowIso(),
    lastLoginAt: null,
  });
  
  const companyId = String(reqRow.company_id || "").trim() || `comp_${nanoid(10)}`;
  const companyName = String(reqRow.company_name || "").trim() || "Unknown Company";

  await pool.query(
    `insert into qm_companies (company_id, company_name, created_at)
     values ($1, $2, now())
     on conflict (company_id)
     do update set company_name = excluded.company_name, created_at = now()`,
    [companyId, companyName]
  );

  org.companyId = companyId;
  org.companyName = companyName;
  org.orgName = reqRow.org_name || org.orgName || orgId;
  
  await saveOrg(orgId, org);

  // Create setup token (store context columns so setup-admin-info can prefill)
  const rawToken = makeSetupToken();
  const tokenHash = sha256Hex(rawToken);
  const tokenId = nanoid(12);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

  await pool.query(
    `insert into qm_setup_tokens (id, org_id, user_id, token_hash, purpose, expires_at, email, org_name, admin_username)
     values ($1,$2,$3,$4,'initial_admin_setup',$5,$6,$7,$8)`,
    [
      tokenId,
      orgId,
      adminUserId,
      tokenHash,
      expiresAt.toISOString(),
      reqRow.requester_email,
      reqRow.org_name,
      adminUsername,
    ]
  );

  // Update request as approved
    await pool.query(
    `update qm_org_requests
       set status='approved',
           updated_at=now(),
           reviewed_by_user_id=$2,
           reviewed_at=now(),
           approved_org_id=$3,
           approved_admin_user_id=$4,
           company_id=$5,
           company_name=$6
     where id=$1`,
    [requestId, req.qm.user.userId, orgId, adminUserId, companyId, companyName]
  );

  const base = getPublicBase(req);
  const setupLink = `${base}/portal/setup-admin.html?orgId=${encodeURIComponent(orgId)}&token=${encodeURIComponent(rawToken)}`;

  let emailSent = false;
  let emailError = null;

  try {
    const { subject, text, html } = approvalEmail({
      orgName: reqRow.org_name,
      orgId,
      adminUsername,
      setupLink,
      expiresAt: expiresAt.toISOString(),
    });

    const out = await sendMail({ to: reqRow.requester_email, subject, text, html });
    emailSent = (out?.accepted || []).length > 0;

    await markRequestEmailStatus({ requestId, type: "approved", ok: true });
  } catch (e) {
    emailError = String(e?.message || e);
    await markRequestEmailStatus({ requestId, type: "approved", ok: false, err: emailError });
  }

  return res.json({
    ok: true,
    orgId,
    adminUserId,
    adminUsername,
    setupLink,
    expiresAt: expiresAt.toISOString(),
    emailSent,
    emailError,
  });
});

// Resend approval email (ALWAYS mints a fresh setup token + link; cannot recover raw token from hash)
app.post("/super/org-requests/:id/resend-approval-email", requireAuth, requireSuperAdmin, async (req, res) => {
  const requestId = String(req.params.id || "").trim();

  const r1 = await pool.query(`select * from qm_org_requests where id=$1`, [requestId]);
  if (!r1.rows.length) return res.status(404).json({ error: "Request not found" });
  const row = r1.rows[0];

  if (row.status !== "approved") return res.status(409).json({ error: "Request must be approved to resend approval email" });
  if (!row.approved_org_id || !row.approved_admin_user_id) {
    return res.status(409).json({ error: "Approved request missing org/admin mapping" });
  }

  const orgId = row.approved_org_id;
  const adminUserId = row.approved_admin_user_id;

  const org = await getOrg(orgId);
  if (!org) return res.status(404).json({ error: "Approved organization no longer exists" });
  const admin = (org.users || []).find((u) => u.userId === adminUserId);
  const adminUsername = admin?.username || "admin";

  const rawToken = makeSetupToken();
  const tokenHash = sha256Hex(rawToken);
  const tokenId = nanoid(12);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

  await pool.query(
    `insert into qm_setup_tokens (id, org_id, user_id, token_hash, purpose, expires_at, email, org_name, admin_username)
     values ($1,$2,$3,$4,'initial_admin_setup',$5,$6,$7,$8)`,
    [
      tokenId,
      orgId,
      adminUserId,
      tokenHash,
      expiresAt.toISOString(),
      row.requester_email,
      row.org_name,
      adminUsername,
    ]
  );

  const base = getPublicBase(req);
  const setupLink = `${base}/portal/setup-admin.html?orgId=${encodeURIComponent(orgId)}&token=${encodeURIComponent(rawToken)}`;

  let emailSent = false;
  let emailError = null;

  try {
    const { subject, text, html } = approvalEmail({
      orgName: row.org_name,
      orgId,
      adminUsername,
      setupLink,
      expiresAt: expiresAt.toISOString(),
    });

    const out = await sendMail({ to: row.requester_email, subject, text, html });
    emailSent = (out?.accepted || []).length > 0;

    await markRequestEmailStatus({ requestId, type: "approved", ok: true });
  } catch (e) {
    emailError = String(e?.message || e);
    await markRequestEmailStatus({ requestId, type: "approved", ok: false, err: emailError });
  }

  res.json({ ok: true, requestId, orgId, adminUsername, setupLink, expiresAt: expiresAt.toISOString(), emailSent, emailError });
});

app.post("/super/org-requests/:id/resend-reject-email", requireAuth, requireSuperAdmin, async (req, res) => {
  const requestId = String(req.params.id || "").trim();

  const r1 = await pool.query(`select * from qm_org_requests where id=$1`, [requestId]);
  if (!r1.rows.length) return res.status(404).json({ error: "Request not found" });
  const row = r1.rows[0];
  if (row.status !== "rejected") return res.status(409).json({ error: "Request is not rejected" });

  let emailSent = false;
  let emailError = null;

  try {
    const { subject, text, html } = rejectionEmail({
      orgName: row.org_name,
      requesterName: row.requester_name,
      reason: row.reject_reason || "",
    });

    const out = await sendMail({ to: row.requester_email, subject, text, html });
    emailSent = (out?.accepted || []).length > 0;

    await markRequestEmailStatus({ requestId, type: "rejected", ok: true });
  } catch (e) {
    emailError = String(e?.message || e);
    await markRequestEmailStatus({ requestId, type: "rejected", ok: false, err: emailError });
  }

  res.json({ ok: true, emailSent, emailError });
});

/* =========================================================
   V3 message protocol (recipient-scoped relational storage)
========================================================= */
app.use("/api", messagesV3Routes({ requireAuth, getPublicBase }));


app.get("/super/companies", requireAuth, requireSuperAdmin, async (_req, res) => {
  const { rows } = await pool.query(`
    SELECT
      c.company_id,
      c.company_name,
      COUNT(DISTINCT o.org_id) as org_count
    FROM qm_companies c
    LEFT JOIN qm_org_requests o
      ON o.company_id = c.company_id
      AND o.status = 'approved'
    GROUP BY c.company_id, c.company_name
    ORDER BY c.company_name ASC
    LIMIT 500
  `);

  res.json({
    ok: true,
    items: rows.map(r => ({
      companyId: r.company_id,
      companyName: r.company_name,
      orgCount: Number(r.org_count || 0)
    }))
  });
});

app.get("/super/companies/:companyId/orgs", requireAuth, requireSuperAdmin, async (req, res) => {
  const companyId = String(req.params.companyId || "").trim();
  if (!companyId) return res.status(400).json({ error: "companyId required" });

  const { rows } = await pool.query(`
    select
      org_id,
      coalesce(data->>'orgName', data->>'name', org_id) as org_name,
      data->>'companyName' as company_name,
      updated_at
    from qm_org_store
    where (data->>'companyId') = $1
    order by updated_at desc
    limit 500
  `, [companyId]);

  res.json({
    ok: true,
    companyId,
    items: rows.map(r => ({
      orgId: r.org_id,
      orgName: r.org_name,
      companyName: r.company_name || null,
      updatedAt: r.updated_at
    }))
  });
});

   
/* =========================================================
   Portal static + routes + outlook addin 
========================================================= */
const portalDir = path.join(__dirname, "..", "portal");

app.use("/portal", express.static(portalDir, { extensions: ["html"], etag: false, maxAge: 0 }));

app.get("/m/:id", (_req, res) => res.sendFile(path.join(portalDir, "decrypt.html")));
app.get("/portal/m/:id", (req, res) => res.redirect(`/m/${req.params.id}`));
app.get("/", (_req, res) => res.redirect("/portal/index.html"));

const outlookAddinDir = path.join(__dirname, "..", "outlook-addin");
app.use("/outlook-addin", express.static(outlookAddinDir, { etag: false, maxAge: 0 }));

/* =========================================================
   Start (Render compatible)
========================================================= */
const PORT = Number(process.env.PORT || "10000");
app.listen(PORT, () => console.log(`QuantumMail server running on port ${PORT}`));
