import { requireAuth, logout } from "./guard.js";

    (async () => {
      const user = await requireAuth({ role: "Admin" }); // Admin or SuperAdmin allowed in guard.js
      if (!user) return;

      // Fill session pill + top identity
      const who = document.getElementById("whoText");
      const dot = document.getElementById("sessionDot");
      if (who) who.textContent = `${user.username} (${user.role})`;
      if (dot) dot.classList.add("good");

      // Show nav/buttons that were previously hidden
      const nav = document.getElementById("authedNav");
      const actions = document.getElementById("authedActions");
      if (nav) nav.style.display = "";
      if (actions) actions.style.display = "";

      // Wire logout buttons
      document.getElementById("btnLogoutTop")?.addEventListener("click", logout);
      document.getElementById("btnLogout")?.addEventListener("click", logout);

      // ✅ IMPORTANT: load your existing admin logic AFTER auth
      await import("./admin.js");
    })();
