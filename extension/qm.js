export const DEFAULTS = { serverBase:"", token:"", user:null, deviceId:"" };

function sessionArea(){ return chrome.storage.session || chrome.storage.local; }
export async function getSession(){
  const area=sessionArea();
  const v=await area.get(DEFAULTS);
  return {...DEFAULTS,...v};
}
export async function setSession(patch){ await sessionArea().set(patch); }
export async function clearSession(){ await sessionArea().set({...DEFAULTS}); }

function accountDeviceStorageKey(orgId,userId){
  return `qm_device_account_v3_${encodeURIComponent(String(orgId||""))}_${encodeURIComponent(String(userId||""))}`;
}

export async function getOrCreateDeviceIdForAccount(orgId,userId){
  const org=String(orgId||"").trim(), user=String(userId||"").trim();
  if(!org||!user) throw new Error("orgId and userId are required for device identity");
  const account=`${org}|${user}`;
  const key=accountDeviceStorageKey(org,user);
  const state=await chrome.storage.local.get([key,"deviceId","qm_legacy_device_claimed_by"]);
  if(state[key]) return String(state[key]);

  // Migration compatibility: exactly one account may claim the pre-V3 global device ID/key bundle.
  // Any additional account in the same Chrome profile receives a fresh identity and separate keys.
  const legacy=String(state.deviceId||"").trim();
  const claimed=String(state.qm_legacy_device_claimed_by||"").trim();
  let id;
  if(legacy && (!claimed || claimed===account)){
    id=legacy;
    await chrome.storage.local.set({[key]:id,qm_legacy_device_claimed_by:account});
  }else{
    id="d_"+crypto.randomUUID().replace(/-/g,"");
    await chrome.storage.local.set({[key]:id});
  }
  return id;
}

export async function getDeviceId(){
  const s=await getSession();
  if(s?.deviceId) return String(s.deviceId);
  // Only retained so an upgrade can discover the legacy identity before the first V3 login claims it.
  const {deviceId}=await chrome.storage.local.get("deviceId");
  return String(deviceId||"");
}

export function normalizeBase(url){
  let s=String(url||"").trim();
  if(s&&!/^https?:\/\//i.test(s)) s="https://"+s;
  return s.replace(/\/+$/,"");
}

export async function apiJson(serverBase,path,{method="GET",token="",body=null,headers={},deviceId=""}={}){
  const base=normalizeBase(serverBase);
  const currentDeviceId=String(deviceId || (await getDeviceId()) || "");
  const h={"Content-Type":"application/json",...headers};
  if(token) h.Authorization=`Bearer ${token}`;
  if(currentDeviceId) h["x-qm-device-id"]=currentDeviceId;
  const res=await fetch(base+path,{method,headers:h,body:body==null?undefined:JSON.stringify(body)});
  const raw=await res.text();
  let data={}; try{data=raw?JSON.parse(raw):{};}catch{data={error:"Invalid server response"};}
  if(!res.ok){
    const err=new Error(data?.error||`HTTP ${res.status}`);
    err.status=res.status; err.data=data;
    throw err;
  }
  return data;
}

function rsaStorageKey(deviceId){ return `qm_rsa_${deviceId}`; }
function signPrivateStorageKey(deviceId){ return `qm_sign_priv_${deviceId}`; }
function signPublicStorageKey(deviceId){ return `qm_sign_pub_${deviceId}`; }

export async function getOrCreateRsaKeypair(explicitDeviceId=""){
  const deviceId=String(explicitDeviceId || (await getDeviceId()) || "");
  if(!deviceId) throw new Error("No active QuantumMail device identity");
  const key=rsaStorageKey(deviceId);
  const stored=(await chrome.storage.local.get(key))[key];
  if(stored?.privateJwk&&stored?.publicJwk){
    const privateKey=await crypto.subtle.importKey("jwk",stored.privateJwk,{name:"RSA-OAEP",hash:"SHA-256"},false,["decrypt"]);
    const publicKey=await crypto.subtle.importKey("jwk",stored.publicJwk,{name:"RSA-OAEP",hash:"SHA-256"},true,["encrypt"]);
    return {privateKey,publicKey,privateJwk:stored.privateJwk,publicJwk:stored.publicJwk};
  }
  const kp=await crypto.subtle.generateKey({name:"RSA-OAEP",modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},true,["encrypt","decrypt"]);
  const privateJwk=await crypto.subtle.exportKey("jwk",kp.privateKey), publicJwk=await crypto.subtle.exportKey("jwk",kp.publicKey);
  await chrome.storage.local.set({[key]:{privateJwk,publicJwk}});
  // Operational private key is immediately re-imported non-extractable. Exportable backup JWK remains
  // a documented private-beta limitation for recovery until native/hardware key storage is implemented.
  const privateKey=await crypto.subtle.importKey("jwk",privateJwk,{name:"RSA-OAEP",hash:"SHA-256"},false,["decrypt"]);
  return {privateKey,publicKey:kp.publicKey,privateJwk,publicJwk};
}

export async function getOrCreateSigningKeypair(explicitDeviceId=""){
  const deviceId=String(explicitDeviceId || (await getDeviceId()) || "");
  if(!deviceId) throw new Error("No active QuantumMail device identity");
  const privName=signPrivateStorageKey(deviceId), pubName=signPublicStorageKey(deviceId);
  const stored=await chrome.storage.local.get([privName,pubName]);
  let privateJwk=stored[privName], publicJwk=stored[pubName];
  if(!privateJwk||!publicJwk){
    const kp=await crypto.subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
    privateJwk=await crypto.subtle.exportKey("jwk",kp.privateKey);
    publicJwk=await crypto.subtle.exportKey("jwk",kp.publicKey);
    await chrome.storage.local.set({[privName]:privateJwk,[pubName]:publicJwk});
  }
  const privateKey=await crypto.subtle.importKey("jwk",privateJwk,{name:"Ed25519"},false,["sign"]);
  const publicKey=await crypto.subtle.importKey("jwk",publicJwk,{name:"Ed25519"},true,["verify"]);
  return {privateKey,publicKey,privateJwk,publicJwk};
}

export async function signDeviceText(text,explicitDeviceId=""){
  const {privateKey}=await getOrCreateSigningKeypair(explicitDeviceId);
  const sig=await crypto.subtle.sign({name:"Ed25519"},privateKey,new TextEncoder().encode(String(text||"")));
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

export async function aesEncrypt(plaintext,aadText="quantummail:v3"){
  const key=await crypto.subtle.generateKey({name:"AES-GCM",length:256},true,["encrypt","decrypt"]);
  const iv=crypto.getRandomValues(new Uint8Array(12)), encoded=new TextEncoder().encode(plaintext);
  const ciphertext=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:new TextEncoder().encode(aadText)},key,encoded);
  const rawDek=new Uint8Array(await crypto.subtle.exportKey("raw",key));
  return {ivB64:btoa(String.fromCharCode(...iv)),ctB64:btoa(String.fromCharCode(...new Uint8Array(ciphertext))),rawDek,aad:aadText};
}
export async function aesDecrypt(ivB64,ctB64,aad,rawKey,useAad=true){
  const iv=Uint8Array.from(atob(ivB64),c=>c.charCodeAt(0)),ct=Uint8Array.from(atob(ctB64),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey("raw",rawKey,{name:"AES-GCM"},false,["decrypt"]);
  const algorithm=useAad
    ? {name:"AES-GCM",iv,additionalData:new TextEncoder().encode(String(aad||"quantummail:v3"))}
    : {name:"AES-GCM",iv};
  const pt=await crypto.subtle.decrypt(algorithm,key,ct);
  return new TextDecoder().decode(pt);
}
export async function rsaWrapDek(publicKey,rawDek){
  const wrapped=await crypto.subtle.encrypt({name:"RSA-OAEP"},publicKey,rawDek);
  return btoa(String.fromCharCode(...new Uint8Array(wrapped)));
}

export async function ensureDeviceRegistered(serverBase,token,explicitDeviceId=""){
  const deviceId=String(explicitDeviceId || (await getDeviceId()) || "");
  if(!deviceId) throw new Error("No active QuantumMail device identity");
  const rsa=await getOrCreateRsaKeypair(deviceId), signing=await getOrCreateSigningKeypair(deviceId);
  const enc_pub_jwk=await crypto.subtle.exportKey("jwk",rsa.publicKey);
  const body={device_id:deviceId,enc_pub_jwk,sign_pub_jwk:signing.publicJwk,label:"Chrome Extension",device_type:"desktop"};
  try {
    return await apiJson(serverBase,"/api/devices/register",{method:"POST",token,deviceId,body});
  } catch(e) {
    if(e?.data?.code!=="key_proof_required") throw e;
    const ch=await apiJson(serverBase,"/api/devices/key-proof-challenge",{method:"POST",token,deviceId,body:{device_id:deviceId}});
    const encrypted=Uint8Array.from(atob(String(ch.encrypted_nonce_b64||"")),c=>c.charCodeAt(0));
    const nonce=await crypto.subtle.decrypt({name:"RSA-OAEP"},rsa.privateKey,encrypted);
    const proof_nonce_b64=btoa(String.fromCharCode(...new Uint8Array(nonce)));
    return apiJson(serverBase,"/api/devices/register",{method:"POST",token,deviceId,body:{...body,proof_challenge_id:ch.challenge_id,proof_nonce_b64}});
  }
}

// Compatibility helpers retained for recovery-era local code. Do not use as an auth/session secret store.
export async function deriveKek(password){
  const enc=new TextEncoder(),base=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveKey"]);
  return crypto.subtle.deriveKey({name:"PBKDF2",salt:enc.encode("quantummail-local-v3"),iterations:310000,hash:"SHA-256"},base,{name:"AES-GCM",length:256},true,["encrypt","decrypt"]);
}
export async function storeKek(kek){const raw=await crypto.subtle.exportKey("raw",kek);await chrome.storage.local.set({qm_kek:Array.from(new Uint8Array(raw))});}
export async function getKek(){const {qm_kek}=await chrome.storage.local.get("qm_kek");if(!qm_kek)throw new Error("No local recovery KEK");return crypto.subtle.importKey("raw",new Uint8Array(qm_kek),"AES-GCM",false,["decrypt"]);}
