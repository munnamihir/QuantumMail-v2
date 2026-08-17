import express from "express";
import crypto from "crypto";
import { pool } from "../db.js";

export function createDeviceRoutes(requireAuth) {
const deviceRoutes = express.Router();

function rsaModulusBytes(jwk){
  try { return Buffer.from(String(jwk?.n||""),"base64url").length; } catch { return 0; }
}
function validateEncKey(jwk) {
  return !!(jwk && typeof jwk === "object" && jwk.kty === "RSA" && jwk.n && jwk.e && !jwk.d && rsaModulusBytes(jwk) >= 256);
}
function validateSignKey(jwk) {
  return !!(jwk && typeof jwk === "object" && jwk.kty === "OKP" && jwk.crv === "Ed25519" && jwk.x && !jwk.d);
}
function sameEncKey(a,b){ return !!(a&&b&&a.kty==="RSA"&&b.kty==="RSA"&&a.n===b.n&&a.e===b.e); }
function sameSignKey(a,b){ return !!(a&&b&&a.kty==="OKP"&&b.kty==="OKP"&&a.crv===b.crv&&a.x===b.x); }
function sha256Hex(buf){ return crypto.createHash("sha256").update(buf).digest("hex"); }
function timingSafeHexEq(a,b){
  const aa=Buffer.from(String(a||""),"hex"),bb=Buffer.from(String(b||""),"hex");
  return aa.length===bb.length&&aa.length>0&&crypto.timingSafeEqual(aa,bb);
}

async function getDevice(orgId, userId, deviceId) {
  const { rows } = await pool.query(
    `select * from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,
    [orgId, userId, deviceId]
  );
  return rows[0] || null;
}

async function isActive(orgId, userId, deviceId) {
  const d = await getDevice(orgId, userId, deviceId);
  return !!(d && !d.revoked && d.status === "active");
}

async function consumeKeyProof(orgId,userId,deviceId,challengeId,nonceB64){
  if(!challengeId||!nonceB64) return false;
  let nonce;
  try { nonce=Buffer.from(String(nonceB64),"base64"); } catch { return false; }
  if(nonce.length!==32) return false;
  const {rows}=await pool.query(
    `select nonce_hash,expires_at,used_at from qm_device_key_proof_challenges_v3
      where challenge_id=$1 and org_id=$2 and user_id=$3 and device_id=$4 limit 1`,
    [challengeId,orgId,userId,deviceId]
  );
  const ch=rows[0];
  if(!ch||ch.used_at||Date.now()>Date.parse(ch.expires_at)||!timingSafeHexEq(ch.nonce_hash,sha256Hex(nonce))) return false;
  const used=await pool.query(
    `update qm_device_key_proof_challenges_v3 set used_at=now()
      where challenge_id=$1 and used_at is null and expires_at>now() returning challenge_id`,
    [challengeId]
  );
  return used.rows.length===1;
}

deviceRoutes.post("/key-proof-challenge", requireAuth, async (req,res)=>{
  try{
    const userId=String(req.qm.user.userId),orgId=String(req.qm.tokenPayload.orgId);
    const deviceId=String(req.body?.device_id||""),callerId=String(req.headers["x-qm-device-id"]||"");
    if(!deviceId||!callerId||deviceId!==callerId) return res.status(400).json({error:"Current device_id and x-qm-device-id must match"});
    const d=await getDevice(orgId,userId,deviceId);
    if(!d||d.revoked||d.status!=="active"||!validateEncKey(d.enc_pub_jwk)) return res.status(403).json({error:"Active encryption device required"});
    const nonce=crypto.randomBytes(32),challengeId=crypto.randomUUID(),expiresAt=new Date(Date.now()+5*60*1000);
    const pub=crypto.createPublicKey({key:d.enc_pub_jwk,format:"jwk"});
    const encrypted=crypto.publicEncrypt({key:pub,padding:crypto.constants.RSA_PKCS1_OAEP_PADDING,oaepHash:"sha256"},nonce);
    await pool.query(
      `insert into qm_device_key_proof_challenges_v3(challenge_id,org_id,user_id,device_id,nonce_hash,expires_at)
       values($1,$2,$3,$4,$5,$6)`,
      [challengeId,orgId,userId,deviceId,sha256Hex(nonce),expiresAt]
    );
    return res.json({ok:true,challenge_id:challengeId,encrypted_nonce_b64:encrypted.toString("base64"),expires_at:expiresAt.toISOString()});
  }catch(e){console.error("KEY PROOF CHALLENGE ERROR:",e);return res.status(500).json({error:"key_proof_challenge_failed"});}
});

/* Register or refresh key material. The first device for an account bootstraps as active;
   additional devices are pending until an already-active device approves them. */
deviceRoutes.post("/register", requireAuth, async (req, res) => {
  try {
    const userId = String(req.qm.user.userId);
    const orgId = String(req.qm.tokenPayload.orgId);
    const { device_id, label, device_type } = req.body || {};
    const enc_pub_jwk = req.body?.enc_pub_jwk || (req.body?.pub_jwk?.kty === "RSA" ? req.body.pub_jwk : null);
    const sign_pub_jwk = req.body?.sign_pub_jwk || (req.body?.pub_jwk?.kty === "OKP" ? req.body.pub_jwk : null);

    if (!device_id) return res.status(400).json({ error: "device_id required" });
    if (!enc_pub_jwk && !sign_pub_jwk) return res.status(400).json({ error: "enc_pub_jwk or sign_pub_jwk required" });
    if (enc_pub_jwk && !validateEncKey(enc_pub_jwk)) return res.status(400).json({ error: "Invalid RSA encryption public key" });
    if (sign_pub_jwk && !validateSignKey(sign_pub_jwk)) return res.status(400).json({ error: "Invalid Ed25519 signing public key" });

    const existing = await pool.query(
      `select status, revoked, enc_pub_jwk, sign_pub_jwk from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,
      [orgId, userId, device_id]
    );
    const old = existing.rows[0] || null;

    const history = await pool.query(
      `select count(*)::int as total from qm_devices where org_id=$1 and user_id=$2 and device_id<>$3`,
      [orgId, userId, device_id]
    );
    const hasOtherHistory = Number(history.rows[0]?.total || 0) > 0;
    const preserveActive = old && old.status === "active" && !old.revoked;
    let effectiveEnc = enc_pub_jwk || old?.enc_pub_jwk || null;
    let effectiveSign = sign_pub_jwk || old?.sign_pub_jwk || null;

    if(preserveActive){
      // An active encryption key cannot be replaced through generic registration: historical DEK wraps
      // are bound to it. That also prevents a stolen bearer token from hijacking an active identity.
      if(enc_pub_jwk && old.enc_pub_jwk && !sameEncKey(enc_pub_jwk,old.enc_pub_jwk)){
        return res.status(409).json({error:"Active encryption key is immutable. Use explicit recovery/re-enrollment for key replacement.",code:"active_encryption_key_immutable"});
      }
      if(enc_pub_jwk && !old.enc_pub_jwk){
        return res.status(409).json({error:"Active legacy device has no encryption proof key; re-enroll this device.",code:"active_key_missing"});
      }
      effectiveEnc=old.enc_pub_jwk || enc_pub_jwk || null;
      const signChanged=!!sign_pub_jwk && (!old.sign_pub_jwk || !sameSignKey(sign_pub_jwk,old.sign_pub_jwk));
      if(signChanged){
        const proofOk=await consumeKeyProof(orgId,userId,String(device_id),String(req.body?.proof_challenge_id||""),String(req.body?.proof_nonce_b64||""));
        if(!proofOk){
          return res.status(409).json({error:"Existing private-key proof required before updating the active signing key.",code:"key_proof_required"});
        }
        effectiveSign=sign_pub_jwk;
      }else{
        effectiveSign=old.sign_pub_jwk || sign_pub_jwk || null;
      }
    }

    // Only the account's first-ever device can bootstrap itself. Once device history exists,
    // every non-active registration requires approval/recovery even if all old devices were revoked.
    const status = preserveActive || (!old && !hasOtherHistory) ? "active" : "pending";
    // Re-registration is a fresh enrollment attempt. A previously revoked identifier becomes pending,
    // never trusted automatically, and still needs proof-of-possession approval.
    const revoked = false;
    const fallbackPub = effectiveEnc || effectiveSign;

    const { rows } = await pool.query(
      `insert into qm_devices
        (org_id,user_id,device_id,label,device_type,pub_jwk,enc_pub_jwk,sign_pub_jwk,status,revoked,created_at,last_seen_at,approved_at,approved_by_device_id)
       values ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10,now(),now(),case when $9='active' then now() else null end,case when $9='active' then 'bootstrap' else null end)
       on conflict (user_id,device_id) do update set
         org_id=excluded.org_id,
         label=coalesce(nullif(excluded.label,''),qm_devices.label),
         device_type=coalesce(nullif(excluded.device_type,''),qm_devices.device_type),
         pub_jwk=coalesce(excluded.enc_pub_jwk,excluded.sign_pub_jwk,qm_devices.pub_jwk),
         enc_pub_jwk=coalesce(excluded.enc_pub_jwk,qm_devices.enc_pub_jwk),
         sign_pub_jwk=coalesce(excluded.sign_pub_jwk,qm_devices.sign_pub_jwk),
         status=case when qm_devices.status='active' and qm_devices.revoked=false then 'active' else excluded.status end,
         revoked=false,
         last_seen_at=now(),
         approved_at=case when qm_devices.status='active' and qm_devices.revoked=false then qm_devices.approved_at when excluded.status='active' then now() else qm_devices.approved_at end
       returning device_id,label,device_type,status,revoked,enc_pub_jwk,sign_pub_jwk,created_at,approved_at`,
      [orgId,userId,String(device_id),String(label||""),String(device_type||"desktop"),JSON.stringify(fallbackPub),effectiveEnc?JSON.stringify(effectiveEnc):null,effectiveSign?JSON.stringify(effectiveSign):null,status,revoked]
    );

    return res.json({ ok: true, device: rows[0], requiresApproval: rows[0].status !== "active" });
  } catch (e) {
    console.error("REGISTER ERROR:", e);
    return res.status(500).json({ error: "device_register_failed" });
  }
});

/* Device approval is a two-step proof-of-possession flow. A stolen bearer token alone
   cannot approve a new device: the already-trusted device must sign a short-lived challenge. */
deviceRoutes.post("/trust-challenge", requireAuth, async (req, res) => {
  try {
    const userId = String(req.qm.user.userId);
    const orgId = String(req.qm.tokenPayload.orgId);
    const targetId = String(req.body?.device_id || "");
    const approverId = String(req.headers["x-qm-device-id"] || "");
    if (!targetId) return res.status(400).json({ error: "device_id required" });
    if (!approverId) return res.status(400).json({ error: "x-qm-device-id required" });
    if (approverId === targetId) return res.status(403).json({ error: "A device cannot trust itself" });

    const approver = await getDevice(orgId,userId,approverId);
    if (!approver || approver.revoked || approver.status !== "active") {
      return res.status(403).json({ error: "Approval must come from an active trusted device" });
    }
    if (!validateSignKey(approver.sign_pub_jwk)) {
      return res.status(409).json({ error: "Trusted device has no signing key. Sign in again on that device first." });
    }
    const target = await getDevice(orgId,userId,targetId);
    if (!target) return res.status(404).json({ error: "device_not_found" });
    if (target.revoked) return res.status(409).json({ error: "Revoked device must be re-enrolled before approval" });
    if (target.status === "active") return res.json({ ok:true, alreadyActive:true, device_id:targetId });

    const challengeId = crypto.randomUUID();
    const nonceB64 = crypto.randomBytes(32).toString("base64");
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    await pool.query(
      `insert into qm_device_trust_challenges_v3
       (challenge_id,org_id,user_id,approver_device_id,target_device_id,nonce_b64,expires_at)
       values($1,$2,$3,$4,$5,$6,$7)`,
      [challengeId,orgId,userId,approverId,targetId,nonceB64,expiresAt]
    );
    const signingText = `qm-device-trust-v3|${challengeId}|${nonceB64}|${approverId}|${targetId}`;
    return res.json({ ok:true, challenge_id:challengeId, nonce_b64:nonceB64, device_id:targetId, expires_at:expiresAt.toISOString(), signing_text:signingText });
  } catch (e) {
    console.error("TRUST CHALLENGE ERROR:", e);
    return res.status(500).json({ error:"device_trust_challenge_failed" });
  }
});

deviceRoutes.post("/trust", requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    const userId = String(req.qm.user.userId);
    const orgId = String(req.qm.tokenPayload.orgId);
    const targetId = String(req.body?.device_id || "");
    const challengeId = String(req.body?.challenge_id || "");
    const signatureB64 = String(req.body?.signature_b64 || "");
    const approverId = String(req.headers["x-qm-device-id"] || "");
    if (!targetId || !challengeId || !signatureB64) return res.status(400).json({ error: "device_id, challenge_id and signature_b64 required" });
    if (!approverId) return res.status(400).json({ error: "x-qm-device-id required" });
    if (approverId === targetId) return res.status(403).json({ error: "A device cannot trust itself" });

    await client.query("begin");
    const { rows } = await client.query(
      `select * from qm_device_trust_challenges_v3 where challenge_id=$1 and org_id=$2 and user_id=$3 for update`,
      [challengeId,orgId,userId]
    );
    const ch = rows[0];
    if (!ch || ch.used_at || Date.now() > Date.parse(ch.expires_at) || ch.approver_device_id !== approverId || ch.target_device_id !== targetId) {
      await client.query("rollback");
      return res.status(403).json({ error: "Invalid or expired device approval challenge" });
    }
    const approverRows = await client.query(
      `select sign_pub_jwk,status,revoked from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,
      [orgId,userId,approverId]
    );
    const approver = approverRows.rows[0];
    if (!approver || approver.revoked || approver.status !== "active" || !validateSignKey(approver.sign_pub_jwk)) {
      await client.query("rollback");
      return res.status(403).json({ error: "Approving device is no longer trusted" });
    }
    const targetRows = await client.query(
      `select status,revoked from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,
      [orgId,userId,targetId]
    );
    const target = targetRows.rows[0];
    if (!target || target.revoked) {
      await client.query("rollback");
      return res.status(409).json({ error: "Target device is unavailable or revoked" });
    }
    const signingText = `qm-device-trust-v3|${challengeId}|${ch.nonce_b64}|${approverId}|${targetId}`;
    let verified = false;
    try {
      const pub = crypto.createPublicKey({ key: approver.sign_pub_jwk, format:"jwk" });
      verified = crypto.verify(null, Buffer.from(signingText,"utf8"), pub, Buffer.from(signatureB64,"base64"));
    } catch { verified = false; }
    if (!verified) {
      await client.query("rollback");
      return res.status(403).json({ error: "Device approval signature is invalid" });
    }
    await client.query(`update qm_device_trust_challenges_v3 set used_at=now() where challenge_id=$1`,[challengeId]);
    await client.query(
      `update qm_devices set status='active',revoked=false,approved_at=now(),approved_by_device_id=$4,last_seen_at=now()
       where org_id=$1 and user_id=$2 and device_id=$3`,
      [orgId,userId,targetId,approverId]
    );
    await client.query("commit");
    return res.json({ ok:true, device_id:targetId, approved_by_device_id:approverId });
  } catch (e) {
    try { await client.query("rollback"); } catch {}
    console.error("TRUST ERROR:", e);
    return res.status(500).json({ error:"device_trust_failed" });
  } finally {
    client.release();
  }
});

deviceRoutes.post("/revoke", requireAuth, async (req,res) => {
  try {
    const userId=String(req.qm.user.userId), orgId=String(req.qm.tokenPayload.orgId);
    const targetId=String(req.body?.device_id||"");
    if(!targetId) return res.status(400).json({error:"device_id required"});
    const target=await getDevice(orgId,userId,targetId);
    if(!target) return res.status(404).json({error:"device_not_found"});
    if(target.status === "active" && !target.revoked){
      const {rows}=await pool.query(`select count(*)::int n from qm_devices where org_id=$1 and user_id=$2 and status='active' and revoked=false`,[orgId,userId]);
      if(Number(rows[0]?.n||0)<=1) return res.status(409).json({error:"Cannot revoke the last active device. Enroll another trusted device first."});
    }
    await pool.query(`update qm_devices set status='revoked',revoked=true,last_seen_at=now() where org_id=$1 and user_id=$2 and device_id=$3`,[orgId,userId,targetId]);
    return res.json({ok:true});
  } catch(e){ console.error("REVOKE ERROR:",e); return res.status(500).json({error:"device_revoke_failed"}); }
});

deviceRoutes.get("/list", requireAuth, async (req,res)=>{
  try{
    const userId=String(req.qm.user.userId), orgId=String(req.qm.tokenPayload.orgId);
    const {rows}=await pool.query(
      `select device_id,label,device_type,enc_pub_jwk,sign_pub_jwk,status,revoked,created_at,last_seen_at,approved_at,approved_by_device_id
         from qm_devices where org_id=$1 and user_id=$2 order by created_at desc`,[orgId,userId]);
    return res.json({devices:rows.map(r=>({
      device_id:r.device_id,label:r.label,device_type:r.device_type,
      pub_jwk:r.enc_pub_jwk,enc_pub_jwk:r.enc_pub_jwk,sign_pub_jwk:r.sign_pub_jwk,
      status:r.revoked?"revoked":(r.status||"pending"),createdAt:r.created_at,lastSeenAt:r.last_seen_at,
      approvedAt:r.approved_at,approvedByDeviceId:r.approved_by_device_id
    }))});
  }catch(e){console.error("LIST ERROR:",e);return res.status(500).json({error:"device_list_failed"});}
});

/* Recipient key directory. Only returns active devices for active members in the caller's org. */
deviceRoutes.post("/directory", requireAuth, async (req,res)=>{
  try{
    const orgId=String(req.qm.tokenPayload.orgId);
    const requested=[...new Set((Array.isArray(req.body?.user_ids)?req.body.user_ids:[]).map(String).filter(Boolean))];
    if(!requested.length) return res.json({users:[]});
    if(requested.length>100) return res.status(400).json({error:"Too many recipients"});
    const validMembers=new Set((req.qm.org?.users||[]).filter(u=>String(u.status||"Active").toLowerCase()!=="disabled").map(u=>String(u.userId)));
    for(const uid of requested) if(!validMembers.has(uid)) return res.status(400).json({error:`Unknown recipient: ${uid}`});
    const rotationDays=Math.max(0,parseInt(req.qm.org?.policies?.enforceKeyRotationDays||"0",10)||0);
    const {rows}=await pool.query(
      `select user_id,device_id,label,enc_pub_jwk from qm_devices
        where org_id=$1 and user_id=any($2::text[]) and status='active' and revoked=false and enc_pub_jwk is not null
          and ($3::int = 0 or coalesce(approved_at,created_at) >= now() - ($3::text || ' days')::interval)
        order by user_id,created_at`,[orgId,requested,rotationDays]);
    const byUser=new Map(requested.map(id=>[id,[]]));
    for(const r of rows) byUser.get(String(r.user_id))?.push({device_id:r.device_id,label:r.label,enc_pub_jwk:r.enc_pub_jwk});
    return res.json({users:requested.map(userId=>({userId,devices:byUser.get(userId)||[]}))});
  }catch(e){console.error("DIRECTORY ERROR:",e);return res.status(500).json({error:"device_directory_failed"});}
});

return deviceRoutes;
}
