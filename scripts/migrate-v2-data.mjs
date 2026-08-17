import crypto from "node:crypto";
import { nanoid } from "nanoid";
import { pool } from "../server/db.js";
import { ensureV3Tables } from "../server/v3Schema.js";

function b64ToBytes(v){return Buffer.from(String(v||""),"base64");}
function openWithKek(kekBytes,sealed){
  const decipher=crypto.createDecipheriv("aes-256-gcm",kekBytes,b64ToBytes(sealed.ivB64));
  decipher.setAAD(Buffer.from("quantummail:kek:v1","utf8"));
  decipher.setAuthTag(b64ToBytes(sealed.tagB64));
  return JSON.parse(Buffer.concat([decipher.update(b64ToBytes(sealed.ctB64)),decipher.final()]).toString("utf8"));
}

await ensureV3Tables();
const {rows:orgRows}=await pool.query(`select org_id,data from qm_org_store order by org_id`);
let migrated=0,skipped=0,failed=0,deviceAssignments=0;
for(const row of orgRows){
  const orgId=String(row.org_id),org=row.data||{};
  const userIds=(org.users||[]).map(u=>String(u.userId)).filter(Boolean);
  if(userIds.length){const r=await pool.query(`update qm_devices set org_id=$1 where org_id is null and user_id=any($2::text[])`,[orgId,userIds]);deviceAssignments+=r.rowCount;}
  for(const [messageId,msg] of Object.entries(org.messages||{})){
    const exists=await pool.query(`select 1 from qm_messages_v3 where message_id=$1`,[messageId]);
    if(exists.rows.length){skipped++;continue;}
    try{
      const version=String(msg.kekVersion||org.keyring?.active||"1"),k=org.keyring?.keys?.[version];
      if(!k?.kekB64||!msg?.sealed) throw new Error('missing legacy KEK/sealed envelope');
      const env=openWithKek(b64ToBytes(k.kekB64),msg.sealed),senderId=String(msg.createdByUserId||"");
      if(!senderId) throw new Error('legacy message has no sender');
      const sender=(org.users||[]).find(u=>String(u.userId)===senderId);
      const client=await pool.connect();
      try{
        await client.query('begin');
        await client.query(`insert into qm_messages_v3(message_id,org_id,sender_user_id,sender_username,protocol_version,crypto_suite,iv,ciphertext,aad,created_at) values($1,$2,$3,$4,2,'AES-256-GCM+RSA-OAEP-SHA256',$5,$6,$7,$8)`,[messageId,orgId,senderId,msg.createdByUsername||sender?.username||'unknown',env.iv,env.ciphertext,env.aad||'legacy-v2-no-aad',msg.createdAt||new Date()]);
        await client.query(`insert into qm_message_recipients_v3(message_id,org_id,user_id,recipient_kind) values($1,$2,$3,'legacy-sender-copy')`,[messageId,orgId,senderId]);
        for(const [deviceId,wrapped] of Object.entries(env.wrappedKeys||{})){
          const d=await client.query(`select user_id from qm_devices where device_id=$1 and user_id=$2 limit 1`,[deviceId,senderId]);
          if(!d.rows.length) continue;
          await client.query(`insert into qm_message_key_wraps_v3(message_id,org_id,user_id,device_id,wrapped_dek) values($1,$2,$3,$4,$5) on conflict do nothing`,[messageId,orgId,senderId,deviceId,String(wrapped)]);
        }
        for(const a of env.attachments||[]){await client.query(`insert into qm_attachments_v3(attachment_id,message_id,name,mime_type,byte_size,iv,ciphertext) values($1,$2,$3,$4,$5,$6,$7)`,[`att_${nanoid(16)}`,messageId,String(a.name||'attachment'),String(a.mimeType||'application/octet-stream'),Number(a.size||0),String(a.iv),String(a.ciphertext)]);}
        await client.query('commit'); migrated++;
      }catch(e){await client.query('rollback');throw e;}finally{client.release();}
    }catch(e){failed++;console.error(`Failed ${orgId}/${messageId}:`,e.message);}
  }
}
console.log(JSON.stringify({migrated,skipped,failed,deviceAssignments,note:'Legacy V2 did not reliably store recipient identity, so migrated legacy messages are sender-copy only.'},null,2));
await pool.end();
