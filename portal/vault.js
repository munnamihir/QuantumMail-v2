const $=id=>document.getElementById(id);
const ORIGIN=window.location.origin;
let currentDeviceId="";
let requests=[];
let recoveryContext=null;

function status(msg,isError=false){$("recoveryStatusText").textContent=msg;$("recoveryStatusText").style.color=isError?"#ff5d5d":"";}
function setStep(n){for(let i=1;i<=3;i++){const e=$(`step${i}`);e.classList.toggle("active",i===n);e.classList.toggle("done",i<n);}}
function uid(){return crypto.randomUUID();}
function extRequest(action,payload={}){
  return new Promise((resolve,reject)=>{
    const requestId=uid(),timer=setTimeout(()=>{cleanup();reject(new Error("No response from QuantumMail extension"));},15000);
    const handler=(event)=>{if(event.source!==window||event.origin!==ORIGIN)return;const d=event.data||{};if(d.source!=="qm-ext"||d.type!=="QM_VAULT_RESPONSE"||d.requestId!==requestId)return;cleanup();d.result?.ok?resolve(d.result):reject(new Error(d.result?.error||"Extension action failed"));};
    function cleanup(){clearTimeout(timer);window.removeEventListener("message",handler);}
    window.addEventListener("message",handler);window.postMessage({source:"qm-portal",type:"QM_VAULT_REQUEST",requestId,action,payload},ORIGIN);
  });
}
function getDeviceId(){return new Promise((resolve,reject)=>{const requestId=uid(),timer=setTimeout(()=>{cleanup();reject(new Error("Extension not detected"));},8000);const h=e=>{if(e.source!==window||e.origin!==ORIGIN)return;const d=e.data||{};if(d.source==="qm-ext"&&d.type==="QM_DEVICE_ID_RESPONSE"&&d.requestId===requestId){cleanup();resolve(d.deviceId||"");}};function cleanup(){clearTimeout(timer);window.removeEventListener("message",h);}window.addEventListener("message",h);window.postMessage({source:"qm-portal",type:"QM_DEVICE_ID_REQUEST",requestId},ORIGIN);});}

async function loadDevices(){
  const out=await extRequest("load_devices");const devices=out.payload?.devices||[];const host=$("devicesList");host.innerHTML="";
  const me=devices.find(d=>d.device_id===currentDeviceId);$("currentDeviceBox").innerHTML=me?`<b>${escapeHtml(me.label||"This device")}</b><br>${escapeHtml(me.device_id)}<br><span style="color:${me.status==='active'?'#2bd576':'#f8c15c'}">${escapeHtml(me.status.toUpperCase())}</span>`:"Device is not registered. Sign in through the extension first.";
  for(const d of devices){const div=document.createElement("div");div.className="device";const canTrust=d.status==="pending"&&d.device_id!==currentDeviceId&&me?.status==="active";const canRevoke=d.status==="active"&&d.device_id!==currentDeviceId;div.innerHTML=`<b>${escapeHtml(d.label||"Device")}</b><br><code>${escapeHtml(d.device_id)}</code><br>Status: ${escapeHtml(d.status)}<br><br>${canTrust?`<button class="success" data-trust="${escapeAttr(d.device_id)}">Approve device</button>`:""}${canRevoke?`<button class="danger" data-revoke="${escapeAttr(d.device_id)}">Revoke</button>`:""}`;host.appendChild(div);}
  host.querySelectorAll("[data-trust]").forEach(b=>b.onclick=async()=>{try{await extRequest("trust_this_device",{device_id:b.dataset.trust});status("Device approved ✅");await loadDevices();}catch(e){status(e.message,true);}});
  host.querySelectorAll("[data-revoke]").forEach(b=>b.onclick=async()=>{try{await extRequest("revoke_device",{device_id:b.dataset.revoke});status("Device revoked.");await loadDevices();}catch(e){status(e.message,true);}});
}
function escapeHtml(s){return String(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));}function escapeAttr(s){return escapeHtml(s).replace(/`/g,"&#096;");}

async function refreshRequests(){
  const out=await extRequest("QM_LOAD_RECOVERY_PENDING");requests=out.payload||[];
  const active=recoveryContext?requests.find(r=>r.request_id===recoveryContext.request_id):requests[0];
  if(active){$("approvalCount").textContent=String(active.approvals||0);$("approvalThreshold").textContent=String(active.threshold_required||2);status(`${active.status} • request ${active.request_id}`);setStep(active.status==="APPROVED"?3:2);}else{status("No active recovery request");$("approvalCount").textContent="0";setStep(1);}
  await loadDevices();
  // Add approval buttons for requests that belong to another requester device.
  const host=$("devicesList");for(const r of requests.filter(x=>x.status==="PENDING"&&x.requester_device_id!==currentDeviceId)){const box=document.createElement("div");box.className="device";box.innerHTML=`<b>Recovery approval requested</b><br><code>${escapeHtml(r.request_id)}</code><br>Requester: ${escapeHtml(r.requester_device_id)}<br><button class="success">Approve recovery</button>`;box.querySelector("button").onclick=async()=>{try{const resp=await extRequest("QM_APPROVE_RECOVERY",{requestId:r.request_id,nonceB64:r.nonce_b64});status(`Approval recorded (${resp.payload?.approvals||"?"}/${resp.payload?.threshold||"?"}) ✅`);await refreshRequests();}catch(e){status(e.message,true);}};host.prepend(box);}
}

$("setupRecoveryBtn").onclick=async()=>{try{status("Creating encrypted recovery vault…");const out=await extRequest("QM_RECOVERY_SETUP");$("recoveryTokenInput").value=out.payload.display;status("Recovery token created. Store it offline; it will not be shown by the server again. ✅");}catch(e){status(e.message,true);}};
$("startRecoveryBtn").onclick=async()=>{try{const token=$("recoveryTokenInput").value.trim();if(!token)throw new Error("Paste your recovery token first");const out=await extRequest("QM_START_RECOVERY",{tokenString:token});recoveryContext=out.payload;sessionStorage.setItem("qm_recovery_context",JSON.stringify(recoveryContext));setStep(2);status(`Recovery started. Need ${out.payload.threshold} trusted-device approvals.`);await refreshRequests();}catch(e){status(e.message,true);}};
$("checkRecoveryBtn").onclick=async()=>{try{await refreshRequests();}catch(e){status(e.message,true);}};
$("finishRecoveryBtn").onclick=async()=>{try{if(!recoveryContext){try{recoveryContext=JSON.parse(sessionStorage.getItem("qm_recovery_context")||"null");}catch{}}if(!recoveryContext)throw new Error("Start recovery on this device first");const out=await extRequest("QM_FINISH_RECOVERY",{requestId:recoveryContext.request_id,tokenId:recoveryContext.token_id,tokenSecret:recoveryContext.token_secret,tokenPrefix:recoveryContext.token_prefix});status(`Recovery completed ✅ ${out.payload?.rewrappedMessages||0} historical message key(s) rebound to this device.`);sessionStorage.removeItem("qm_recovery_context");recoveryContext=null;setStep(3);await loadDevices();}catch(e){status(e.message,true);}};

(async()=>{try{currentDeviceId=await getDeviceId();try{recoveryContext=JSON.parse(sessionStorage.getItem("qm_recovery_context")||"null");}catch{}await loadDevices();await refreshRequests();}catch(e){status(`${e.message}. Open the QuantumMail extension and sign in, then refresh this page.`,true);}})();
