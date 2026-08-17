// QuantumMail secure-message bridge. Loaded ONLY on the configured QuantumMail origin.
(() => {
  const ORIGIN = window.location.origin;
  function messageIdFromPath() {
    const p = location.pathname.split("/").filter(Boolean);
    return p[0] === "m" && p[1] ? p[1] : "";
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== ORIGIN) return;
    const data = event.data || {};
    if (data.source !== "quantummail-portal" || data.type !== "QM_DECRYPT_REQUEST") return;
    const msgId = String(data.msgId || messageIdFromPath());
    if (!msgId) return;

    chrome.runtime.sendMessage({ type: "QM_DECRYPT", msgId, expectedOrigin: ORIGIN }, (resp) => {
      const out = chrome.runtime.lastError
        ? { ok:false, error:chrome.runtime.lastError.message }
        : (resp || { ok:false, error:"No response from extension" });
      window.postMessage({
        source:"quantummail-extension",
        type:"QM_DECRYPT_RESULT",
        ok:!!out.ok,
        plaintext:out.plaintext || "",
        attachments:out.attachments || [],
        error:out.error || ""
      }, ORIGIN);
    });
  });
})();
