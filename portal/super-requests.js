const $ = (id) => document.getElementById(id);

    // Store superadmin token in sessionStorage
    // You will set this when you login as SuperAdmin using your existing login page
    let token = sessionStorage.getItem("qm_token") || "";

    function setErr(msg) { $("err").textContent = msg || ""; }
    function esc(s){return String(s||"").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;");}

    async function api(path, opts={}) {
      const headers = Object.assign({}, opts.headers || {});
      if (token) headers.Authorization = `Bearer ${token}`;
      const res = await fetch(path, { ...opts, headers });
      const data = await res.json().catch(()=>({}));
      if (!res.ok) throw new Error(data?.error || `Request failed (${res.status})`);
      return data;
    }

    async function loadMe() {
      const me = await api("/auth/me");
      $("who").textContent = `${me.user.username} • ${me.user.role}`;
    }

    let currentRequestId = null;

    function openModal(row) {
      currentRequestId = row.id;
      $("modalMeta").textContent = `Request ${row.id} • ${row.org_name} • ${row.requester_email}`;
      $("orgId").value = row.approved_org_id || "";
      $("adminUsername").value = "";
      $("modalErr").textContent = "";
      $("setupLink").textContent = "";
      $("modalBack").style.display = "flex";
    }
    function closeModal() {
      $("modalBack").style.display = "none";
      currentRequestId = null;
    }

    $("closeModal").addEventListener("click", closeModal);

    async function refresh() {
      setErr("");
      if (!token) throw new Error("No authenticated session. Sign in as the platform SuperAdmin first.");

      const status = $("status").value;
      const out = await api(`/super/org-requests?status=${encodeURIComponent(status)}`);

      const items = out.items || [];
      const tbody = $("tbody");
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="muted">No data.</td></tr>`;
        return;
      }

      tbody.innerHTML = items.map(r => `
        <tr>
          <td>${esc(r.created_at)}</td>
          <td><b>${esc(r.org_name)}</b><div class="muted">${esc(r.approved_org_id || "")}</div></td>
          <td>${esc(r.requester_name)}<div class="muted">${esc(r.requester_email)}</div></td>
          <td class="muted">${esc(r.notes || "")}</td>
          <td><span class="pill">${esc(r.status)}</span></td>
          <td>
            ${r.status === "pending"
              ? `<button data-approve="${esc(r.id)}">Approve</button>
                 <button data-reject="${esc(r.id)}">Reject</button>`
              : `<span class="muted">—</span>`
            }
          </td>
        </tr>
      `).join("");

      // wire buttons
      tbody.querySelectorAll("[data-approve]").forEach(btn => {
        btn.addEventListener("click", () => {
          const id = btn.getAttribute("data-approve");
          const row = items.find(x => x.id === id);
          openModal(row);
        });
      });

      tbody.querySelectorAll("[data-reject]").forEach(btn => {
        btn.addEventListener("click", async () => {
          const id = btn.getAttribute("data-reject");
          const reason = prompt("Reject reason (optional):") || "";
          try {
            await api(`/super/org-requests/${encodeURIComponent(id)}/reject`, {
              method: "POST",
              headers: {"Content-Type":"application/json"},
              body: JSON.stringify({ reason })
            });
            await refresh();
          } catch(e) { setErr(e.message); }
        });
      });
    }

    $("approveNow").addEventListener("click", async () => {
      try {
        $("modalErr").textContent = "";
        $("setupLink").textContent = "";

        const orgId = $("orgId").value.trim();
        const adminUsername = $("adminUsername").value.trim();
        if (!currentRequestId) throw new Error("No request selected");
        if (!orgId || !adminUsername) throw new Error("orgId and adminUsername required");

        const out = await api(`/super/org-requests/${encodeURIComponent(currentRequestId)}/approve`, {
          method: "POST",
          headers: {"Content-Type":"application/json"},
          body: JSON.stringify({ orgId, adminUsername })
        });

        $("setupLink").textContent = out.setupLink;
      } catch (e) {
        $("modalErr").textContent = e.message;
      }
    });

    $("refresh").addEventListener("click", () => refresh().catch(e => setErr(e.message)));

    // init
    loadMe().catch(()=>{});
    refresh().catch(e => setErr(e.message));
