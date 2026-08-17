import express from "express";
import crypto, { webcrypto } from "crypto";
import { pool } from "../db.js";

export const recoveryQuorumRoutes = express.Router();
const DEFAULT_THRESHOLD = Math.max(1, Number(process.env.QM_RECOVERY_THRESHOLD || 2));
const WINDOW_MINUTES = Math.max(5, Number(process.env.QM_RECOVERY_WINDOW_MINUTES || 15));

function b64(buf){ return Buffer.from(buf).toString("base64"); }
function fromB64(s){ return Buffer.from(String(s||""),"base64"); }
function timingSafeStringEqual(a,b){
  const aa=Buffer.from(String(a||"")), bb=Buffer.from(String(b||""));
  return aa.length===bb.length && crypto.timingSafeEqual(aa,bb);
}
async function importEd25519PublicJwk(jwk){ return webcrypto.subtle.importKey("jwk",jwk,{name:"Ed25519"},true,["verify"]); }
async function verifySignature(jwk,message,sigB64){
  const key=await importEd25519PublicJwk(jwk);
  return webcrypto.subtle.verify({name:"Ed25519"},key,fromB64(sigB64),new TextEncoder().encode(message));
}

recoveryQuorumRoutes.post("/quorum/start", async (req,res)=>{
  try{
    const userId=String(req.qm.user.userId), orgId=String(req.qm.tokenPayload.orgId);
    const {token_id,token_verifier_hash,requester_device_id}=req.body||{};
    if(!token_id||!token_verifier_hash||!requester_device_id) return res.status(400).json({error:"missing_fields"});

    const vault=await pool.query(`select token_id,token_verifier_hash from qm_recovery_vault where user_id=$1`,[userId]);
    if(!vault.rows.length) return res.status(404).json({error:"vault_not_found"});
    const v=vault.rows[0];
    if(!timingSafeStringEqual(v.token_id,token_id)||!timingSafeStringEqual(v.token_verifier_hash,token_verifier_hash)) return res.status(403).json({error:"bad_recovery_token"});

    const requester=await pool.query(`select device_id,revoked from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,[orgId,userId,requester_device_id]);
    if(!requester.rows.length||requester.rows[0].revoked) return res.status(403).json({error:"requester_device_not_registered"});

    const approvers=await pool.query(`select count(*)::int n from qm_devices where org_id=$1 and user_id=$2 and device_id<>$3 and status='active' and revoked=false and sign_pub_jwk is not null`,[orgId,userId,requester_device_id]);
    if(Number(approvers.rows[0]?.n||0)<DEFAULT_THRESHOLD) return res.status(409).json({error:"insufficient_trusted_devices",required:DEFAULT_THRESHOLD,available:Number(approvers.rows[0]?.n||0)});

    await pool.query(`update qm_recovery_requests set status='EXPIRED' where user_id=$1 and status='PENDING' and created_at < now() - ($2::text || ' minutes')::interval`,[userId,String(WINDOW_MINUTES)]);
    const request_id="rq_"+crypto.randomBytes(12).toString("hex"), nonce_b64=b64(crypto.randomBytes(32));
    const expiresAt=new Date(Date.now()+WINDOW_MINUTES*60*1000);
    await pool.query(`insert into qm_recovery_requests(request_id,user_id,token_id,requester_device_id,nonce_b64,status,threshold_required,created_at,expires_at) values($1,$2,$3,$4,$5,'PENDING',$6,now(),$7)`,[request_id,userId,token_id,requester_device_id,nonce_b64,DEFAULT_THRESHOLD,expiresAt]);
    return res.json({ok:true,request_id,nonce_b64,threshold:DEFAULT_THRESHOLD,expires_at:expiresAt.toISOString()});
  }catch(e){console.error("recovery start failed:",e);return res.status(500).json({error:"recovery_start_failed"});}
});

recoveryQuorumRoutes.get("/quorum/pending", async (req,res)=>{
  try{
    const userId=String(req.qm.user.userId);
    const {rows}=await pool.query(`
      select r.request_id,r.requester_device_id,r.nonce_b64,r.status,r.created_at,r.expires_at,r.threshold_required,
             count(a.device_id)::int as approvals
        from qm_recovery_requests r
        left join qm_recovery_approvals a on a.request_id=r.request_id
       where r.user_id=$1 and r.status in ('PENDING','APPROVED')
       group by r.request_id
       order by r.created_at desc limit 25`,[userId]);
    return res.json({ok:true,requests:rows});
  }catch(e){console.error("recovery pending failed:",e);return res.status(500).json({error:"recovery_pending_failed"});}
});

recoveryQuorumRoutes.post("/quorum/approve", async (req,res)=>{
  try{
    const userId=String(req.qm.user.userId),orgId=String(req.qm.tokenPayload.orgId);
    const {request_id,device_id,sig_b64}=req.body||{};
    if(!request_id||!device_id||!sig_b64) return res.status(400).json({error:"missing_fields"});
    const rq=await pool.query(`select * from qm_recovery_requests where request_id=$1 and user_id=$2 limit 1`,[request_id,userId]);
    if(!rq.rows.length) return res.status(404).json({error:"request_not_found"});
    const r=rq.rows[0];
    if(r.status!=="PENDING"&&r.status!=="APPROVED") return res.status(409).json({error:"not_pending"});
    if(new Date(r.expires_at||0).getTime()<=Date.now()){await pool.query(`update qm_recovery_requests set status='EXPIRED' where request_id=$1`,[request_id]);return res.status(410).json({error:"expired"});}
    if(String(device_id)===String(r.requester_device_id)) return res.status(403).json({error:"requester_cannot_approve"});

    const dev=await pool.query(`select sign_pub_jwk,status,revoked,created_at from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,[orgId,userId,device_id]);
    const d=dev.rows[0];
    if(!d||d.revoked||d.status!=="active"||!d.sign_pub_jwk) return res.status(403).json({error:"approver_not_trusted"});
    if(new Date(d.created_at).getTime()>new Date(r.created_at).getTime()) return res.status(403).json({error:"device_enrolled_after_recovery_started"});
    const message=`qm-recover-v3|${request_id}|${r.nonce_b64}|${r.requester_device_id}`;
    if(!(await verifySignature(d.sign_pub_jwk,message,sig_b64))) return res.status(403).json({error:"bad_signature"});

    await pool.query(`insert into qm_recovery_approvals(request_id,user_id,device_id,sig_b64,approved_at) values($1,$2,$3,$4,now()) on conflict(request_id,device_id) do nothing`,[request_id,userId,device_id,sig_b64]);
    const c=await pool.query(`select count(*)::int n from qm_recovery_approvals a join qm_devices d on d.user_id=$2 and d.device_id=a.device_id where a.request_id=$1 and d.org_id=$3 and d.status='active' and d.revoked=false`,[request_id,userId,orgId]);
    const approvals=Number(c.rows[0]?.n||0), threshold=Number(r.threshold_required||DEFAULT_THRESHOLD);
    if(approvals>=threshold) await pool.query(`update qm_recovery_requests set status='APPROVED',approved_at=coalesce(approved_at,now()) where request_id=$1`,[request_id]);
    return res.json({ok:true,approvals,threshold,status:approvals>=threshold?"APPROVED":"PENDING"});
  }catch(e){console.error("recovery approve failed:",e);return res.status(500).json({error:"recovery_approve_failed"});}
});

recoveryQuorumRoutes.post("/quorum/fetch", async (req,res)=>{
  const client=await pool.connect();
  try{
    const userId=String(req.qm.user.userId),orgId=String(req.qm.tokenPayload.orgId);
    const {request_id,token_id,token_verifier_hash}=req.body||{};
    if(!request_id||!token_id||!token_verifier_hash) return res.status(400).json({error:"missing_fields"});
    await client.query("begin");
    const rq=await client.query(`select * from qm_recovery_requests where request_id=$1 and user_id=$2 for update`,[request_id,userId]);
    if(!rq.rows.length){await client.query("rollback");return res.status(404).json({error:"request_not_found"});}
    const r=rq.rows[0];
    if(r.status==="COMPLETED"){await client.query("rollback");return res.status(410).json({error:"already_consumed"});}
    if(r.status!=="APPROVED"){await client.query("rollback");return res.status(403).json({error:"not_approved"});}
    if(new Date(r.expires_at||0).getTime()<=Date.now()){await client.query(`update qm_recovery_requests set status='EXPIRED' where request_id=$1`,[request_id]);await client.query("commit");return res.status(410).json({error:"expired"});}

    const c=await client.query(`select count(*)::int n from qm_recovery_approvals a join qm_devices d on d.user_id=$2 and d.device_id=a.device_id where a.request_id=$1 and d.org_id=$3 and d.status='active' and d.revoked=false`,[request_id,userId,orgId]);
    if(Number(c.rows[0]?.n||0)<Number(r.threshold_required||DEFAULT_THRESHOLD)){await client.query("rollback");return res.status(403).json({error:"quorum_no_longer_valid"});}
    const vault=await client.query(`select token_id,token_verifier_hash,enc_wk_b64,iv_b64,wk_version from qm_recovery_vault where user_id=$1`,[userId]);
    if(!vault.rows.length){await client.query("rollback");return res.status(404).json({error:"vault_not_found"});}
    const v=vault.rows[0];
    if(!timingSafeStringEqual(v.token_id,token_id)||!timingSafeStringEqual(v.token_verifier_hash,token_verifier_hash)){await client.query("rollback");return res.status(403).json({error:"bad_recovery_token"});}

    await client.query(`update qm_recovery_requests set status='COMPLETED',completed_at=now() where request_id=$1`,[request_id]);
    // Recovery approval is also sufficient to activate the requester device identity.
    await client.query(`update qm_devices set status='active',revoked=false,approved_at=now(),approved_by_device_id='recovery-quorum' where org_id=$1 and user_id=$2 and device_id=$3`,[orgId,userId,r.requester_device_id]);
    await client.query("commit");
    return res.json({ok:true,vault:{token_id:v.token_id,enc_wk_b64:v.enc_wk_b64,iv_b64:v.iv_b64,wk_version:v.wk_version}});
  }catch(e){try{await client.query("rollback");}catch{} console.error("recovery fetch failed:",e);return res.status(500).json({error:"recovery_fetch_failed"});}
  finally{client.release();}
});

recoveryQuorumRoutes.post("/quorum/rebind-wraps", async (req,res)=>{
  const client=await pool.connect();
  try{
    const userId=String(req.qm.user.userId),orgId=String(req.qm.tokenPayload.orgId);
    const currentDeviceId=String(req.headers["x-qm-device-id"]||"");
    const requestId=String(req.body?.request_id||""),sourceDeviceId=String(req.body?.source_device_id||"");
    if(!currentDeviceId||!requestId||!sourceDeviceId) return res.status(400).json({error:"missing_fields"});
    await client.query("begin");
    const rq=await client.query(`select requester_device_id,status,completed_at from qm_recovery_requests where request_id=$1 and user_id=$2 for update`,[requestId,userId]);
    if(!rq.rows.length||rq.rows[0].status!=="COMPLETED") { await client.query("rollback"); return res.status(403).json({error:"completed_recovery_required"}); }
    if(String(rq.rows[0].requester_device_id)!==currentDeviceId){await client.query("rollback");return res.status(403).json({error:"requester_device_mismatch"});}
    if(Date.now()-new Date(rq.rows[0].completed_at||0).getTime()>10*60*1000){await client.query("rollback");return res.status(410).json({error:"rebind_window_expired"});}
    const source=await client.query(`select device_id from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,[orgId,userId,sourceDeviceId]);
    if(!source.rows.length){await client.query("rollback");return res.status(404).json({error:"source_device_not_found"});}
    const copied=await client.query(`
      insert into qm_message_key_wraps_v3(message_id,org_id,user_id,device_id,wrapped_dek,key_algorithm,created_at)
      select message_id,org_id,user_id,$4,wrapped_dek,key_algorithm,now()
        from qm_message_key_wraps_v3
       where org_id=$1 and user_id=$2 and device_id=$3
      on conflict(message_id,device_id) do update set wrapped_dek=excluded.wrapped_dek
      returning message_id`,[orgId,userId,sourceDeviceId,currentDeviceId]);
    if(sourceDeviceId!==currentDeviceId){
      await client.query(`update qm_devices set status='revoked',revoked=true where org_id=$1 and user_id=$2 and device_id=$3`,[orgId,userId,sourceDeviceId]);
    }
    await client.query("commit");
    return res.json({ok:true,rewrappedMessages:copied.rowCount,sourceDeviceRevoked:sourceDeviceId!==currentDeviceId});
  }catch(e){try{await client.query("rollback");}catch{}console.error("recovery rebind failed:",e);return res.status(500).json({error:"recovery_rebind_failed"});}
  finally{client.release();}
});
