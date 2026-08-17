const $ = (id) => document.getElementById(id);
    const setErr = (m) => $("err").textContent = m || "";
    const setOk = (m) => $("ok").textContent = m || "";

    async function postJson(path, body) {
      const res = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      const data = await res.json().catch(()=>({}));
      if (!res.ok) throw new Error(data?.error || `Request failed (${res.status})`);
      return data;
    }

    $("btn").addEventListener("click", async () => {
      try {
        setErr(""); setOk("");
        const orgName = $("orgName").value.trim();
        const requesterName = $("requesterName").value.trim();
        const requesterEmail = $("requesterEmail").value.trim();
        const notes = $("notes").value.trim();

        const out = await postJson("/public/org-requests", { orgName, requesterName, requesterEmail, notes });
        setOk(`Submitted ✅\nRequest ID: ${out.requestId}`);
      } catch (e) {
        setErr(e.message);
      }
    });
