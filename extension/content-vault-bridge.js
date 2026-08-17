// Bridge for /portal/vault.html. Loaded only on the configured QuantumMail origin.
(() => {
  const ORIGIN=window.location.origin;
  window.addEventListener("message",(event)=>{
    if(event.source!==window||event.origin!==ORIGIN)return;
    const msg=event.data||{};
    if(msg.source!=="qm-portal"||msg.type!=="QM_VAULT_REQUEST")return;
    const requestId=msg.requestId;
    chrome.runtime.sendMessage({type:msg.action,...(msg.payload||{})},(resp)=>{
      const result=chrome.runtime.lastError?{ok:false,error:chrome.runtime.lastError.message}:(resp||{ok:false,error:"No response from extension"});
      window.postMessage({source:"qm-ext",type:"QM_VAULT_RESPONSE",requestId,result},ORIGIN);
    });
  });

  window.addEventListener("message",(event)=>{
    if(event.source!==window||event.origin!==ORIGIN)return;
    const msg=event.data||{};
    if(msg.source!=="qm-portal"||msg.type!=="QM_DEVICE_ID_REQUEST")return;
    chrome.runtime.sendMessage({type:"QM_GET_DEVICE_ID"},resp=>window.postMessage({source:"qm-ext",type:"QM_DEVICE_ID_RESPONSE",requestId:msg.requestId,deviceId:resp?.deviceId||""},ORIGIN));
  });
})();
