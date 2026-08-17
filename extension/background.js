import {
  normalizeBase,getSession,setSession,clearSession,apiJson,aesEncrypt,aesDecrypt,rsaWrapDek,getOrCreateRsaKeypair,
  ensureDeviceRegistered,getDeviceId,getOrCreateDeviceIdForAccount,signDeviceText
} from "./qm.js";
import {
  setupRecoveryVault,startRecoveryRequest,getPendingRecovery,approveRecoveryRequest,finishRecoveryFetch
} from "./qmVault.js";

function b64(bytes){return btoa(String.fromCharCode(...new Uint8Array(bytes)));}
function unb64(s){return Uint8Array.from(atob(String(s||"")),c=>c.charCodeAt(0));}
function isMailUrl(url){return /^https:\/\/mail\.google\.com\//.test(url)||/^https:\/\/outlook\.(office\.com|live\.com)\//.test(url);}

async function loginAndStoreSession({serverBase,orgId,username,password}){
  const base=normalizeBase(serverBase);
  const res=await fetch(`${base}/auth/login`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({orgId,username,password})});
  const data=await res.json().catch(()=>({}));
  if(!res.ok||!data.token) throw new Error(data.error||"Login failed");
  const deviceId=await getOrCreateDeviceIdForAccount(data.user.orgId||orgId,data.user.userId);
  await setSession({serverBase:base,token:data.token,user:data.user,deviceId});
  try {
    const registration=await ensureDeviceRegistered(base,data.token,deviceId);
    return {user:data.user,device:registration.device,requiresApproval:!!registration.requiresApproval};
  } catch (e) {
    await clearSession();
    throw e;
  }
}

async function recipientDirectory(session,userIds){
  return apiJson(session.serverBase,"/api/devices/directory",{method:"POST",token:session.token,body:{user_ids:userIds}});
}

async function encryptSelection(msg){
  const s=await getSession();
  if(!s?.token||!s?.user) throw new Error("Please sign in first");
  const recipients=[...new Set((Array.isArray(msg.recipientUserIds)?msg.recipientUserIds:[]).map(String).filter(Boolean))];
  if(!recipients.length) throw new Error("Select at least one recipient");

  const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
  if(!tab?.id||!isMailUrl(String(tab.url||""))) throw new Error("Open Gmail or Outlook before encrypting");
  const sel=await chrome.tabs.sendMessage(tab.id,{type:"QM_GET_SELECTION"});
  const text=String(sel?.text||"").trim();
  if(!text) throw new Error("Select message text in the compose window first");

  const aad="quantummail:v3";
  const {ctB64,ivB64,rawDek}=await aesEncrypt(text,aad);
  const directoryIds=[...new Set([...recipients,String(s.user.userId)])];
  const dir=await recipientDirectory(s,directoryIds);
  const byUser=new Map((dir.users||[]).map(u=>[String(u.userId),u.devices||[]]));
  for(const uid of directoryIds){
    if(!(byUser.get(uid)||[]).length){
      const label=uid===String(s.user.userId)?"Your account":`Recipient ${uid}`;
      throw new Error(`${label} has no active trusted encryption device`);
    }
  }

  const wrappedKeys={};
  for(const uid of directoryIds){
    for(const d of byUser.get(uid)||[]){
      const jwk=d.enc_pub_jwk;
      if(!jwk) continue;
      const pub=await crypto.subtle.importKey("jwk",jwk,{name:"RSA-OAEP",hash:"SHA-256"},true,["encrypt"]);
      wrappedKeys[d.device_id]=await rsaWrapDek(pub,rawDek);
    }
  }

  const encryptedAttachments=[];
  let total=0;
  for(const file of msg.attachments||[]){
    total+=Number(file.size||0);
    if(total>8*1024*1024) throw new Error("Attachments exceed the 8MB encrypted beta limit");
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const key=await crypto.subtle.importKey("raw",rawDek,"AES-GCM",false,["encrypt"]);
    const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:new TextEncoder().encode(aad)},key,new Uint8Array(file.bytes));
    encryptedAttachments.push({name:String(file.name||"attachment"),mimeType:String(file.mimeType||"application/octet-stream"),size:Number(file.size||0),iv:b64(iv),ciphertext:b64(ct)});
  }

  const out=await apiJson(s.serverBase,"/api/messages",{method:"POST",token:s.token,body:{
    protocolVersion:3,cryptoSuite:"AES-256-GCM+RSA-OAEP-SHA256",aad,iv:ivB64,ciphertext:ctB64,
    recipientUserIds:recipients,wrappedKeys,attachments:encryptedAttachments
  }});
  await chrome.tabs.sendMessage(tab.id,{type:"QM_REPLACE_SELECTION_WITH_LINK",url:out.url});
  return {...out,wrappedCount:Object.keys(wrappedKeys).length};
}

async function decryptMessage(msg){
  const s=await getSession();
  if(!s?.token||!s?.serverBase||!s?.user) throw new Error("Sign in to the QuantumMail extension first");
  if(msg.expectedOrigin&&normalizeBase(msg.expectedOrigin)!==normalizeBase(s.serverBase)) throw new Error("This secure link belongs to a different QuantumMail server");
  const payload=await apiJson(s.serverBase,`/api/messages/${encodeURIComponent(msg.msgId)}`,{token:s.token});
  const kp=await getOrCreateRsaKeypair();
  const rawDek=await crypto.subtle.decrypt({name:"RSA-OAEP"},kp.privateKey,unb64(payload.wrappedDek));
  const dek=new Uint8Array(rawDek);
  const isLegacyV2=Number(payload.protocolVersion||3)===2;
  const plaintext=await aesDecrypt(payload.iv,payload.ciphertext,payload.aad,dek,!isLegacyV2);
  const attachments=[];
  for(const a of payload.attachments||[]){
    const key=await crypto.subtle.importKey("raw",dek,"AES-GCM",false,["decrypt"]);
    const algorithm=isLegacyV2
      ? {name:"AES-GCM",iv:unb64(a.iv)}
      : {name:"AES-GCM",iv:unb64(a.iv),additionalData:new TextEncoder().encode(String(payload.aad||"quantummail:v3"))};
    const pt=await crypto.subtle.decrypt(algorithm,key,unb64(a.ciphertext));
    attachments.push({name:a.name,mimeType:a.mimeType,size:a.size,bytes:Array.from(new Uint8Array(pt))});
  }
  return {plaintext,attachments};
}

chrome.runtime.onMessage.addListener((msg,_sender,sendResponse)=>{
  (async()=>{
    try{
      if(msg.type==="QM_LOGIN") return sendResponse({ok:true,...await loginAndStoreSession(msg)});
      if(msg.type==="QM_RECIPIENTS"){
        const s=await getSession(); if(!s?.token) throw new Error("Not logged in");
        const out=await apiJson(s.serverBase,"/org/users",{token:s.token});
        return sendResponse({ok:true,users:(out.users||[]).filter(u=>String(u.status||"Active").toLowerCase()!=="disabled").map(u=>({userId:u.userId,username:u.username,email:u.email||"",hasKey:!!u.hasPublicKey,activeDeviceCount:Number(u.activeDeviceCount||0),isMe:!!u.isMe}))});
      }
      if(msg.type==="QM_GET_DEVICE_ID") return sendResponse({ok:true,deviceId:await getDeviceId()});
      if(msg.type==="load_devices"){
        const s=await getSession(); return sendResponse({ok:true,payload:await apiJson(s.serverBase,"/api/devices/list",{token:s.token})});
      }
      if(msg.type==="trust_this_device"){
        const s=await getSession();
        const target=String(msg.payload?.device_id||"");
        if(!target) throw new Error("device_id required");
        const challenge=await apiJson(s.serverBase,"/api/devices/trust-challenge",{method:"POST",token:s.token,body:{device_id:target}});
        if(challenge.alreadyActive) return sendResponse({ok:true,payload:challenge});
        const signature_b64=await signDeviceText(challenge.signing_text);
        const payload=await apiJson(s.serverBase,"/api/devices/trust",{method:"POST",token:s.token,body:{device_id:target,challenge_id:challenge.challenge_id,signature_b64}});
        return sendResponse({ok:true,payload});
      }
      if(msg.type==="revoke_device"){
        const s=await getSession(); return sendResponse({ok:true,payload:await apiJson(s.serverBase,"/api/devices/revoke",{method:"POST",token:s.token,body:{device_id:msg.payload?.device_id}})});
      }
      if(msg.type==="QM_ENCRYPT_SELECTION") return sendResponse({ok:true,...await encryptSelection(msg)});
      if(msg.type==="QM_DECRYPT") return sendResponse({ok:true,...await decryptMessage(msg)});

      const s=await getSession();
      if(msg.type==="QM_RECOVERY_SETUP") return sendResponse({ok:true,payload:await setupRecoveryVault(s.serverBase)});
      if(msg.type==="QM_START_RECOVERY") return sendResponse({ok:true,payload:await startRecoveryRequest(s.serverBase,msg.tokenString||msg.payload?.tokenString)});
      if(msg.type==="QM_LOAD_RECOVERY_PENDING") return sendResponse({ok:true,payload:await getPendingRecovery(s.serverBase)});
      if(msg.type==="QM_APPROVE_RECOVERY") return sendResponse({ok:true,payload:await approveRecoveryRequest(s.serverBase,msg.requestId||msg.payload?.requestId,msg.nonceB64||msg.payload?.nonceB64)});
      if(msg.type==="QM_FINISH_RECOVERY") return sendResponse({ok:true,payload:await finishRecoveryFetch(s.serverBase,msg.requestId||msg.payload?.requestId,msg.tokenId||msg.payload?.tokenId,msg.tokenSecret||msg.payload?.tokenSecret,msg.tokenPrefix||msg.payload?.tokenPrefix)});

      return sendResponse({ok:false,error:"Unknown extension message"});
    }catch(e){console.error("QuantumMail background error:",e);return sendResponse({ok:false,error:e?.message||String(e)});}
  })();
  return true;
});
