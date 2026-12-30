(function () {
  "use strict";

  const API_BASE = window.WATCHTOWER_API_BASE || "";
  function isStaticHost() {
    return location.hostname.endsWith("github.io") || location.port === "8080";
  }

  function showDrawer(title, obj) {
    const d = document.getElementById("evidence-drawer");
    const t = document.getElementById("drawer-title");
    const b = document.getElementById("drawer-body");
    if (!d || !t || !b) return;
    t.textContent = title;
    b.textContent = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
    d.classList.remove("hidden");
  }

  function wireOverdrive() {
    if (isStaticHost()) return;

    // B4 SAR dossier + B9 Expected-loss buttons inside Verdict actions
    const va = document.querySelector(".verdict-actions");
    if (va && !document.getElementById("btn-od-sar")) {
      const btnSar = document.createElement("button");
      btnSar.id = "btn-od-sar";
      btnSar.className = "btn btn-sm";
      btnSar.textContent = "SAR dossier";
      btnSar.addEventListener("click", async () => {
        const amtText = document.getElementById("v-amount")?.textContent || "2500";
        const amt = Number(String(amtText).replace(/[^0-9.]/g, "")) || 2500;
        const verdict = document.getElementById("verdict-word")?.textContent || "BLOCK";
        const r = await fetch(`${API_BASE}/api/decisions/live_latest/sar`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            verdict: verdict === "READY" ? "BLOCK" : verdict,
            amount: amt,
            account: "acct_0001",
            evidence_event_ids: ["evt_sim_01"],
            agents: ["login_agent", "device_agent", "lead_investigator"],
          }),
        });
        const d = await r.json();
        showDrawer(r.ok ? "Grounded SAR Dossier" : `SAR HTTP ${r.status}`, r.ok ? d.markdown : d);
      });
      va.appendChild(btnSar);

      const btnLoss = document.createElement("button");
      btnLoss.id = "btn-od-loss";
      btnLoss.className = "btn btn-sm";
      btnLoss.textContent = "Expected loss";
      btnLoss.addEventListener("click", async () => {
        const amtText = document.getElementById("v-amount")?.textContent || "2500";
        const amt = Number(String(amtText).replace(/[^0-9.]/g, "")) || 2500;
        const r = await fetch(`${API_BASE}/api/decisions/live_latest/expected-loss`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ amount: amt, score: 0.9 }),
        });
        showDrawer("Advisory Expected-Loss Matrix", await r.json());
      });
      va.appendChild(btnLoss);
    }

    // B8 Director caption bar synced to active beat pill
    const dirBtn = document.getElementById("btn-director");
    if (dirBtn) {
      dirBtn.addEventListener("click", () => {
        let cap = document.getElementById("od-director-caption");
        if (document.body.classList.contains("director")) {
          if (!cap) {
            cap = document.createElement("div");
            cap.id = "od-director-caption";
            cap.className = "tl-bar active";
            cap.style.marginTop = "0.5rem";
            const stage = document.querySelector(".stage-panel");
            if (stage) stage.appendChild(cap);
          }
          const v = document.getElementById("verdict-sentence")?.textContent || "Director mode active. Press Run 60s demo.";
          cap.textContent = `Caption: ${v}`;
        } else if (cap) {
          cap.remove();
        }
      });
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", wireOverdrive);
  else wireOverdrive();
})();
