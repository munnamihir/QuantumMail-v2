import express from "express";
import crypto from "crypto";
import { nanoid } from "nanoid";
import { pool } from "../db.js";

const MAX_ATTACHMENT_BYTES = Number(process.env.QM_MAX_ATTACHMENT_BYTES || 8 * 1024 * 1024);
const MAX_MESSAGE_CIPHERTEXT_CHARS = Number(process.env.QM_MAX_MESSAGE_CIPHERTEXT_CHARS || 4 * 1024 * 1024);

function decodedB64Length(value) {
  const s=String(value||"").trim();
  if(!s || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 === 1) return -1;
  try { return Buffer.from(s,"base64").length; } catch { return -1; }
}
function validIv(value){ return decodedB64Length(value) === 12; }
function rsaModulusBytes(jwk){
  try { return Buffer.from(String(jwk?.n||""),"base64url").length; } catch { return 0; }
}

function hashIp(req) {
  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "").split(",")[0].trim();
  const salt = process.env.QM_AUDIT_IP_SALT || process.env.QM_TOKEN_SECRET || "quantummail";
  return crypto.createHmac("sha256", salt).update(ip).digest("hex");
}

async function auditV3(req, { action, resourceType = null, resourceId = null, outcome = "success", reason = null, details = {} }) {
  const orgId = req.qm?.tokenPayload?.orgId || "";
  const userId = req.qm?.user?.userId || null;
  const deviceId = String(req.headers["x-qm-device-id"] || "") || null;
  if (!orgId) return;
  await pool.query(
    `insert into qm_audit_events_v3
      (event_id, org_id, actor_user_id, actor_device_id, action, resource_type, resource_id, outcome, reason, ip_hash, user_agent, details)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)`,
    [
      `ae_${nanoid(18)}`, orgId, userId, deviceId, action, resourceType, resourceId,
      outcome, reason, hashIp(req), String(req.headers["user-agent"] || ""), JSON.stringify(details || {})
    ]
  );
}

async function activeDevice(req, deviceId) {
  const orgId = req.qm.tokenPayload.orgId;
  const userId = req.qm.user.userId;
  const { rows } = await pool.query(
    `select device_id, enc_pub_jwk, sign_pub_jwk, status, revoked
       from qm_devices
      where org_id=$1 and user_id=$2 and device_id=$3
      limit 1`,
    [orgId, userId, deviceId]
  );
  const d = rows[0];
  if (!d || d.revoked || d.status !== "active") return null;
  return d;
}

export function messagesV3Routes({ requireAuth, getPublicBase }) {
  const router = express.Router();

  router.post("/messages", requireAuth, async (req, res) => {
    const client = await pool.connect();
    try {
      const orgId = req.qm.tokenPayload.orgId;
      const sender = req.qm.user;
      const body = req.body || {};
      const recipientUserIds = [...new Set((Array.isArray(body.recipientUserIds) ? body.recipientUserIds : []).map(String).filter(Boolean))];
      const wrappedKeys = body.wrappedKeys && typeof body.wrappedKeys === "object" ? body.wrappedKeys : {};
      const attachments = Array.isArray(body.attachments) ? body.attachments : [];
      const currentDeviceId = String(req.headers["x-qm-device-id"] || "");
      if (!currentDeviceId || !(await activeDevice(req,currentDeviceId))) {
        return res.status(403).json({ error: "Sending requires an active trusted device" });
      }
      if (Number(body.protocolVersion || 3) !== 3 || String(body.cryptoSuite || "") !== "AES-256-GCM+RSA-OAEP-SHA256" || String(body.aad || "") !== "quantummail:v3") {
        return res.status(400).json({ error: "Unsupported or invalid V3 crypto protocol" });
      }

      if (!body.iv || !body.ciphertext || !wrappedKeys || !Object.keys(wrappedKeys).length) {
        return res.status(400).json({ error: "iv, ciphertext and wrappedKeys are required" });
      }
      if (!recipientUserIds.length) {
        return res.status(400).json({ error: "Select at least one recipient" });
      }
      if (String(body.ciphertext).length > MAX_MESSAGE_CIPHERTEXT_CHARS) {
        return res.status(413).json({ error: "Encrypted message is too large" });
      }
      if (!validIv(body.iv) || decodedB64Length(body.ciphertext) < 16) {
        return res.status(400).json({ error: "Invalid AES-GCM message encoding" });
      }

      const orgUsers = Array.isArray(req.qm.org?.users) ? req.qm.org.users : [];
      const activeOrgUserIds = new Set(orgUsers.filter(u => String(u.status || "Active").toLowerCase() !== "disabled").map(u => String(u.userId)));
      for (const uid of recipientUserIds) {
        if (!activeOrgUserIds.has(uid)) return res.status(400).json({ error: `Unknown or disabled recipient: ${uid}` });
      }

      // Sender is always a recipient too, so Sent messages remain decryptable on sender devices.
      const authorizedUserIds = [...new Set([...recipientUserIds, String(sender.userId)])];
      const deviceIds = Object.keys(wrappedKeys);
      const rotationDays=Math.max(0,parseInt(req.qm.org?.policies?.enforceKeyRotationDays||"0",10)||0);

      // The server derives the complete eligible device set itself. A client cannot silently omit a
      // trusted recipient device or use a stale/revoked key that the directory policy would exclude.
      const { rows: deviceRows } = await client.query(
        `select device_id,user_id,enc_pub_jwk,status,revoked
           from qm_devices
          where org_id=$1 and user_id=any($2::text[])
            and status='active' and revoked=false and enc_pub_jwk is not null
            and ($3::int = 0 or coalesce(approved_at,created_at) >= now() - ($3::text || ' days')::interval)
          order by user_id,created_at`,
        [orgId,authorizedUserIds,rotationDays]
      );
      const devicesById=new Map();
      for(const d of deviceRows){
        const did=String(d.device_id);
        if(devicesById.has(did) && String(devicesById.get(did).user_id)!==String(d.user_id)){
          return res.status(409).json({error:`Ambiguous legacy device identifier: ${did}. Re-enroll one affected account.`});
        }
        devicesById.set(did,d);
      }
      const expectedByUser=new Map(authorizedUserIds.map(uid=>[uid,0]));
      for(const d of deviceRows) expectedByUser.set(String(d.user_id),(expectedByUser.get(String(d.user_id))||0)+1);
      for(const uid of authorizedUserIds){
        if((expectedByUser.get(uid)||0)<1) return res.status(409).json({error:`Recipient has no eligible trusted encryption device: ${uid}`});
      }
      if(deviceIds.length!==devicesById.size || deviceIds.some(did=>!devicesById.has(String(did)))){
        return res.status(409).json({error:"wrappedKeys must cover exactly every eligible trusted device for the sender and recipients"});
      }
      for(const [did,wrappedDek] of Object.entries(wrappedKeys)){
        const d=devicesById.get(String(did));
        if(!d) return res.status(400).json({error:`Invalid encryption device: ${did}`});
        const expectedWrapBytes=rsaModulusBytes(d.enc_pub_jwk);
        if(expectedWrapBytes<256 || decodedB64Length(wrappedDek)!==expectedWrapBytes) return res.status(400).json({error:`Invalid wrapped DEK encoding for device: ${did}`});
      }

      let totalAttachmentBytes = 0;
      for (const a of attachments) {
        if (!a?.iv || !a?.ciphertext || !a?.name) return res.status(400).json({ error: "Each attachment requires name, iv and ciphertext" });
        const n = Number(a.size || 0);
        if (!Number.isSafeInteger(n) || n < 0) return res.status(400).json({ error: "Invalid attachment size" });
        if(!validIv(a.iv) || decodedB64Length(a.ciphertext)!==n+16) return res.status(400).json({error:`Invalid AES-GCM attachment encoding: ${String(a.name).slice(0,80)}`});
        totalAttachmentBytes += n;
      }
      if (totalAttachmentBytes > MAX_ATTACHMENT_BYTES) {
        return res.status(413).json({ error: `Attachments exceed ${Math.floor(MAX_ATTACHMENT_BYTES / 1024 / 1024)}MB total limit` });
      }

      const messageId = `m_${nanoid(16)}`;
      await client.query("begin");
      await client.query(
        `insert into qm_messages_v3
          (message_id, org_id, sender_user_id, sender_username, protocol_version, crypto_suite, iv, ciphertext, aad)
         values ($1,$2,$3,$4,3,$5,$6,$7,$8)`,
        [messageId, orgId, sender.userId, sender.username, "AES-256-GCM+RSA-OAEP-SHA256", String(body.iv), String(body.ciphertext), "quantummail:v3"]
      );

      for (const uid of authorizedUserIds) {
        await client.query(
          `insert into qm_message_recipients_v3(message_id, org_id, user_id, recipient_kind)
           values ($1,$2,$3,$4)`,
          [messageId, orgId, uid, uid === String(sender.userId) ? "sender-copy" : "to"]
        );
      }

      for (const [did, wrappedDek] of Object.entries(wrappedKeys)) {
        const d = devicesById.get(String(did));
        await client.query(
          `insert into qm_message_key_wraps_v3(message_id, org_id, user_id, device_id, wrapped_dek)
           values ($1,$2,$3,$4,$5)`,
          [messageId, orgId, d.user_id, did, String(wrappedDek)]
        );
      }

      for (const a of attachments) {
        await client.query(
          `insert into qm_attachments_v3(attachment_id, message_id, name, mime_type, byte_size, iv, ciphertext)
           values ($1,$2,$3,$4,$5,$6,$7)`,
          [`att_${nanoid(16)}`, messageId, String(a.name).slice(0, 300), String(a.mimeType || "application/octet-stream").slice(0, 200), Number(a.size || 0), String(a.iv), String(a.ciphertext)]
        );
      }
      await client.query("commit");

      await auditV3(req, { action: "message_store", resourceType: "message", resourceId: messageId, details: { recipientCount: recipientUserIds.length, deviceWrapCount: deviceIds.length, attachmentCount: attachments.length, attachmentBytes: totalAttachmentBytes } });
      const base = getPublicBase(req);
      return res.json({ ok: true, id: messageId, url: `${base}/m/${messageId}`, protocolVersion: 3, wrappedCount: deviceIds.length });
    } catch (e) {
      try { await client.query("rollback"); } catch {}
      console.error("V3 message store failed:", e);
      return res.status(500).json({ error: "Failed to store encrypted message" });
    } finally {
      client.release();
    }
  });

  router.get("/inbox", requireAuth, async (req, res) => {
    try {
      const orgId = req.qm.tokenPayload.orgId;
      const userId = req.qm.user.userId;
      const { rows } = await pool.query(
        `select m.message_id as id, m.created_at, m.sender_username as "from",
                count(distinct a.attachment_id)::int as attachment_count
           from qm_messages_v3 m
           join qm_message_recipients_v3 r on r.message_id=m.message_id
           left join qm_attachments_v3 a on a.message_id=m.message_id
          where r.org_id=$1 and r.user_id=$2 and m.revoked_at is null
            and (m.expires_at is null or m.expires_at > now())
          group by m.message_id
          order by m.created_at desc
          limit 500`,
        [orgId, userId]
      );
      return res.json({ items: rows.map(r => ({ id: r.id, createdAt: r.created_at, from: r.from, attachmentCount: r.attachment_count })) });
    } catch (e) {
      console.error("V3 inbox failed:", e);
      return res.status(500).json({ error: "Failed to load inbox" });
    }
  });

  router.get("/messages/:id", requireAuth, async (req, res) => {
    try {
      const orgId = req.qm.tokenPayload.orgId;
      const userId = req.qm.user.userId;
      const policy = req.qm.org?.policies || {};
      if (policy.requireReauthForDecrypt) {
        const issuedAtMs = Number(req.qm.tokenPayload?.iat || 0) * 1000;
        const maxAgeMinutes = Math.max(5, Number(process.env.QM_DECRYPT_REAUTH_MINUTES || 30));
        if (!issuedAtMs || Date.now() - issuedAtMs > maxAgeMinutes * 60 * 1000) {
          return res.status(401).json({ error: "Fresh sign-in required by organization policy" });
        }
      }
      const deviceId = String(req.headers["x-qm-device-id"] || "");
      if (!deviceId) return res.status(400).json({ error: "Missing x-qm-device-id" });
      if (!(await activeDevice(req, deviceId))) return res.status(403).json({ error: "Device not trusted" });

      const { rows } = await pool.query(
        `select m.message_id, m.protocol_version, m.iv, m.ciphertext, m.aad, m.crypto_suite,
                w.wrapped_dek
           from qm_messages_v3 m
           join qm_message_recipients_v3 r on r.message_id=m.message_id and r.user_id=$3
           join qm_message_key_wraps_v3 w on w.message_id=m.message_id and w.user_id=$3 and w.device_id=$4
          where m.message_id=$1 and m.org_id=$2 and m.revoked_at is null
            and (m.expires_at is null or m.expires_at > now())
          limit 1`,
        [req.params.id, orgId, userId, deviceId]
      );
      if (!rows.length) {
        await auditV3(req, { action: "message_decrypt", resourceType: "message", resourceId: req.params.id, outcome: "denied", reason: "not_recipient_or_device_not_wrapped" });
        return res.status(403).json({ error: "No access to this message on this device" });
      }
      const m = rows[0];
      const att = await pool.query(
        `select name, mime_type, byte_size, iv, ciphertext from qm_attachments_v3 where message_id=$1 order by created_at asc`,
        [req.params.id]
      );
      await auditV3(req, { action: "message_decrypt", resourceType: "message", resourceId: req.params.id, outcome: "success" });
      return res.json({
        protocolVersion: Number(m.protocol_version || 3),
        cryptoSuite: m.crypto_suite,
        iv: m.iv,
        ciphertext: m.ciphertext,
        aad: m.aad,
        wrappedDek: m.wrapped_dek,
        attachments: att.rows.map(a => ({ name: a.name, mimeType: a.mime_type, size: Number(a.byte_size), iv: a.iv, ciphertext: a.ciphertext }))
      });
    } catch (e) {
      console.error("V3 message fetch failed:", e);
      return res.status(500).json({ error: "Failed to fetch encrypted message" });
    }
  });

  // Rewrap is allowed only from an already-active device owned by the same recipient.
  router.post("/messages/:id/add-device-key", requireAuth, async (req, res) => {
    try {
      const orgId = req.qm.tokenPayload.orgId;
      const userId = req.qm.user.userId;
      const approvingDeviceId = String(req.headers["x-qm-device-id"] || "");
      const targetDeviceId = String(req.body?.targetDeviceId || "");
      const wrappedKey = String(req.body?.wrappedKey || "");
      if (!approvingDeviceId || !targetDeviceId || !wrappedKey) return res.status(400).json({ error: "targetDeviceId and wrappedKey required" });
      if (!(await activeDevice(req, approvingDeviceId))) return res.status(403).json({ error: "Approving device is not trusted" });
      if (approvingDeviceId === targetDeviceId) return res.status(403).json({ error: "A device cannot authorize itself" });

      const target = await pool.query(
        `select device_id, status, revoked, enc_pub_jwk from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,
        [orgId, userId, targetDeviceId]
      );
      if (!target.rows.length || target.rows[0].revoked || target.rows[0].status!=="active") return res.status(404).json({ error: "Target active device not found" });
      const expectedWrapBytes=rsaModulusBytes(target.rows[0].enc_pub_jwk);
      if(expectedWrapBytes<256 || decodedB64Length(wrappedKey)!==expectedWrapBytes) return res.status(400).json({error:"Invalid RSA-OAEP wrapped key encoding"});

      const recipient = await pool.query(
        `select 1 from qm_message_recipients_v3 where message_id=$1 and org_id=$2 and user_id=$3`,
        [req.params.id, orgId, userId]
      );
      if (!recipient.rows.length) return res.status(403).json({ error: "Not a recipient" });

      await pool.query(
        `insert into qm_message_key_wraps_v3(message_id, org_id, user_id, device_id, wrapped_dek)
         values ($1,$2,$3,$4,$5)
         on conflict (message_id, device_id) do update set wrapped_dek=excluded.wrapped_dek`,
        [req.params.id, orgId, userId, targetDeviceId, wrappedKey]
      );
      await auditV3(req, { action: "message_rewrap", resourceType: "message", resourceId: req.params.id, details: { targetDeviceId } });
      return res.json({ ok: true });
    } catch (e) {
      console.error("V3 add device key failed:", e);
      return res.status(500).json({ error: "Failed to add device key" });
    }
  });

  router.post("/messages/:id/rewrap", requireAuth, (_req, res) => {
    return res.status(410).json({ error: "Legacy bulk rewrap endpoint removed. Use per-device authorization." });
  });

  return router;
}
