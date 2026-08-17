const $=(id)=>document.getElementById(id);
function getMsgIdFromPath(){const p=location.pathname.split("/").filter(Boolean);return p[0]==="m"&&p[1]?p[1]:"";}
function ok(m){$("ok").textContent=m||"";} function err(m){$("err").textContent=m||"";}
function setBusy(v){const b=$("btnDecrypt");b.disabled=!!v;b.textContent=v?"Opening…":"Open Secure Message";}
function bytesToBlobUrl(bytes,mime){return URL.createObjectURL(new Blob([new Uint8Array(bytes||[])],{type:mime||"application/octet-stream"}));}
function renderAttachments(list){
  const wrap=$("attachments"),host=$("attList");host.innerHTML="";
  if(!Array.isArray(list)||!list.length){wrap.style.display="none";return;} wrap.style.display="";
  for(const a of list){
    const url=bytesToBlobUrl(a.bytes,a.mimeType),row=document.createElement("div");row.className="attItem";
    const title=document.createElement("div");title.style.fontWeight="bold";title.textContent=`${a.name} (${Math.round(Number(a.size||0)/1024)} KB)`;row.appendChild(title);
    if(a.mimeType==="application/pdf"){const f=document.createElement("iframe");f.src=url;f.style.width="100%";f.style.height="420px";f.style.border="1px solid rgba(255,255,255,.1)";f.style.borderRadius="10px";row.appendChild(f);}
    else if(String(a.mimeType||"").startsWith("image/")){const i=document.createElement("img");i.src=url;i.style.maxWidth="100%";i.style.borderRadius="10px";i.style.marginTop="6px";row.appendChild(i);}
    const link=document.createElement("a");link.href=url;link.download=a.name||"attachment";link.textContent="⬇ Download";link.style.display="inline-block";link.style.marginTop="8px";row.appendChild(link);host.appendChild(row);
  }
}
const msgId=getMsgIdFromPath();$("msgId").textContent=msgId||"-";
let hardTimer=null;
function requestDecrypt(){
  ok("");err("");$("out").value="";renderAttachments([]);
  if(!msgId){err("No message id in URL.");return;}
  setBusy(true);ok("Contacting the QuantumMail extension…");
  if(hardTimer) clearTimeout(hardTimer);
  hardTimer=setTimeout(()=>{setBusy(false);err("No response from the QuantumMail extension. Install/enable it, sign in from the extension, refresh this page, and try again.");},15000);
  window.postMessage({source:"quantummail-portal",type:"QM_DECRYPT_REQUEST",msgId},window.location.origin);
}
window.addEventListener("message",event=>{
  if(event.source!==window||event.origin!==window.location.origin)return;
  const d=event.data||{}; if(d.source!=="quantummail-extension"||d.type!=="QM_DECRYPT_RESULT")return;
  if(hardTimer){clearTimeout(hardTimer);hardTimer=null;} setBusy(false);
  if(d.ok){ok("Decrypted locally ✅ Access was authorized for this device.");$("out").value=d.plaintext||"";renderAttachments(d.attachments||[]);}else{err(d.error||"Decrypt failed");}
});
$("btnDecrypt").addEventListener("click",requestDecrypt);
