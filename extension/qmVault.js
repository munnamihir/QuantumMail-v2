import { apiJson,getSession,getDeviceId,getOrCreateRsaKeypair,getOrCreateSigningKeypair,ensureDeviceRegistered } from "./qm.js";

function b64(bytes){return btoa(String.fromCharCode(...new Uint8Array(bytes)));}
function unb64(s){return Uint8Array.from(atob(String(s||"")),c=>c.charCodeAt(0));}
async function sha256Hex(str){const h=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(str));return [...new Uint8Array(h)].map(x=>x.toString(16).padStart(2,"0")).join("");}
async function hkdfKeyFromToken(tokenId,tokenSecret){
  const ikm=new TextEncoder().encode(tokenSecret),salt=await crypto.subtle.digest("SHA-256",new TextEncoder().encode("qm-recovery|"+tokenId));
  const base=await crypto.subtle.importKey("raw",ikm,"HKDF",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"HKDF",hash:"SHA-256",salt,info:new TextEncoder().encode("qm-vault-wrap-v3")},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
async function getLocal(key){return (await chrome.storage.local.get(key))[key]??null;}
async function setLocal(o){await chrome.storage.local.set(o);}

async function ensureSigningIdentity(apiBase){
  const deviceId=await getDeviceId();
  const session=await getSession();
  if(!session?.token) throw new Error("Not logged in");
  const signing=await getOrCreateSigningKeypair();
  await ensureDeviceRegistered(apiBase,session.token);
  return {device_id:deviceId,priv_jwk:signing.privateJwk,pub_jwk:signing.publicJwk};
}

export async function setupRecoveryVault(apiBase){
  const session=await getSession(); if(!session?.token) throw new Error("Not logged in");
  const deviceId=await getDeviceId();
  await ensureSigningIdentity(apiBase);
  await getOrCreateRsaKeypair();
  const rsaKey=`qm_rsa_${deviceId}`,rsaBundle=await getLocal(rsaKey);
  if(!rsaBundle?.privateJwk||!rsaBundle?.publicJwk) throw new Error("Encryption keypair not found");
  const init=await apiJson(apiBase,"/api/recovery/init",{method:"POST",token:session.token,body:{}}),token_id=init.token_id;
  const token_secret=b64(crypto.getRandomValues(new Uint8Array(32))).replace(/=+$/,"");
  const payload={version:3,source_device_id:deviceId,rsa_bundle:rsaBundle};
  const key=await hkdfKeyFromToken(token_id,token_secret),iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(JSON.stringify(payload)));
  const token_verifier_hash=await sha256Hex(`qm|v3|${token_id}|${token_secret}`);
  await apiJson(apiBase,"/api/recovery/vault",{method:"PUT",token:session.token,body:{token_id,token_verifier_hash,enc_wk_b64:b64(ct),iv_b64:b64(iv),wk_version:3}});
  return {token_id,token_secret,display:`qm-rrt-3|${token_id}|${token_secret}`};
}

export async function startRecoveryRequest(apiBase,tokenString){
  const parts=String(tokenString||"").split("|");
  if(parts.length!==3||parts[0]!=="qm-rrt-3") throw new Error("Bad recovery token format");
  const [prefix,token_id,token_secret]=parts,ident=await ensureSigningIdentity(apiBase),session=await getSession();
  const token_verifier_hash=await sha256Hex(`qm|v3|${token_id}|${token_secret}`);
  const out=await apiJson(apiBase,"/api/recovery/quorum/start",{method:"POST",token:session.token,body:{token_id,token_verifier_hash,requester_device_id:ident.device_id}});
  return {...out,token_id,token_secret,token_prefix:prefix};
}

export async function getPendingRecovery(apiBase){const s=await getSession();const out=await apiJson(apiBase,"/api/recovery/quorum/pending",{token:s.token});return out.requests||[];}
async function sign(privJwk,msg){const key=await crypto.subtle.importKey("jwk",privJwk,{name:"Ed25519"},false,["sign"]);return b64(await crypto.subtle.sign({name:"Ed25519"},key,new TextEncoder().encode(msg)));}
export async function approveRecoveryRequest(apiBase,requestId,nonceB64){
  const ident=await ensureSigningIdentity(apiBase),s=await getSession();
  if(!requestId||!nonceB64) throw new Error("Recovery request and nonce required");
  const sig_b64=await sign(ident.priv_jwk,`qm-recover-v3|${requestId}|${nonceB64}|${(await getPendingRecovery(apiBase)).find(r=>r.request_id===requestId)?.requester_device_id||""}`);
  return apiJson(apiBase,"/api/recovery/quorum/approve",{method:"POST",token:s.token,body:{request_id:requestId,device_id:ident.device_id,sig_b64}});
}

export async function finishRecoveryFetch(apiBase,requestId,tokenId,tokenSecret){
  const s=await getSession(),currentDeviceId=await getDeviceId();
  const verifier=await sha256Hex(`qm|v3|${tokenId}|${tokenSecret}`);
  const out=await apiJson(apiBase,"/api/recovery/quorum/fetch",{method:"POST",token:s.token,body:{request_id:requestId,token_id:tokenId,token_verifier_hash:verifier}});
  const key=await hkdfKeyFromToken(out.vault.token_id,tokenSecret);
  const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(out.vault.iv_b64)},key,unb64(out.vault.enc_wk_b64));
  const vault=JSON.parse(new TextDecoder().decode(pt));
  if(!vault?.source_device_id||!vault?.rsa_bundle?.privateJwk||!vault?.rsa_bundle?.publicJwk) throw new Error("Recovered vault is incomplete");
  await setLocal({[`qm_rsa_${currentDeviceId}`]:vault.rsa_bundle});
  await apiJson(apiBase,"/api/devices/register",{method:"POST",token:s.token,body:{device_id:currentDeviceId,enc_pub_jwk:vault.rsa_bundle.publicJwk,label:"Recovered Chrome Extension",device_type:"desktop"}});
  const rebind=await apiJson(apiBase,"/api/recovery/quorum/rebind-wraps",{method:"POST",token:s.token,body:{request_id:requestId,source_device_id:vault.source_device_id}});
  return {ok:true,rewrappedMessages:rebind.rewrappedMessages||0};
}
