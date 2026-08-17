import express from "express";
import crypto from "crypto";
import { pool } from "../db.js";

export const recoveryVaultRoutes = express.Router();

async function requireActiveDevice(req,res){
  const deviceId=String(req.headers["x-qm-device-id"]||"");
  if(!deviceId){res.status(400).json({error:"x-qm-device-id required"});return false;}
  const {rows}=await pool.query(`select status,revoked from qm_devices where org_id=$1 and user_id=$2 and device_id=$3 limit 1`,[req.qm.tokenPayload.orgId,req.qm.user.userId,deviceId]);
  if(!rows.length||rows[0].revoked||rows[0].status!=="active"){res.status(403).json({error:"Active trusted device required"});return false;}
  return true;
}
function safeEq(a,b){const aa=Buffer.from(String(a||"")),bb=Buffer.from(String(b||""));return aa.length===bb.length&&crypto.timingSafeEqual(aa,bb);}

recoveryVaultRoutes.post("/init", async (req,res)=>{
  try{
    if(!(await requireActiveDevice(req,res))) return;
    const userId=req.qm.user.userId, token_id="rrt_"+crypto.randomBytes(16).toString("hex");
    await pool.query(`insert into qm_recovery_vault(user_id,token_id,token_verifier_hash,enc_wk_b64,iv_b64,wk_version,updated_at) values($1,$2,'pending','pending','pending',3,now()) on conflict(user_id) do update set token_id=excluded.token_id,token_verifier_hash='pending',enc_wk_b64='pending',iv_b64='pending',wk_version=3,updated_at=now()`,[userId,token_id]);
    return res.json({ok:true,token_id});
  }catch(e){console.error("recovery init failed:",e);return res.status(500).json({error:"init_failed"});}
});

recoveryVaultRoutes.put("/vault", async (req,res)=>{
  try{
    if(!(await requireActiveDevice(req,res))) return;
    const userId=req.qm.user.userId;
    const {token_id,token_verifier_hash,enc_wk_b64,iv_b64,wk_version}=req.body||{};
    if(!token_id||!token_verifier_hash||!enc_wk_b64||!iv_b64) return res.status(400).json({error:"missing_fields"});
    if([token_verifier_hash,enc_wk_b64,iv_b64].some(x=>String(x)==="pending")) return res.status(400).json({error:"invalid_vault_content"});
    const existing=await pool.query(`select token_id from qm_recovery_vault where user_id=$1`,[userId]);
    if(!existing.rows.length||!safeEq(existing.rows[0].token_id,token_id)) return res.status(403).json({error:"token_id_mismatch"});
    const {rows}=await pool.query(`update qm_recovery_vault set token_verifier_hash=$2,enc_wk_b64=$3,iv_b64=$4,wk_version=$5,updated_at=now() where user_id=$1 returning user_id,token_id,wk_version,updated_at`,[userId,String(token_verifier_hash),String(enc_wk_b64),String(iv_b64),Number(wk_version||3)]);
    return res.json({ok:true,vault:rows[0]});
  }catch(e){console.error("recovery vault write failed:",e);return res.status(500).json({error:"vault_write_failed"});}
});

// Deliberately no normal GET /vault: recovery material is released only by quorum/fetch.
recoveryVaultRoutes.get("/vault", (_req,res)=>res.status(403).json({error:"Recovery vault can only be fetched through an approved quorum request"}));
