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

    // B4 SAR dossier + B9 Expected-loss + S11-S14 grouped under #prove-actions-body
    const va = document.getElementById("prove-actions-body") || document.querySelector(".verdict-actions");
    if (va && !document.getElementById("btn-od-sar")) {
      const btnSar = document.createElement("button");
      btnSar.id = "btn-od-sar";
      btnSar.type = "button";
      btnSar.textContent = "SAR dossier";
      btnSar.addEventListener("click", async () => {
        let bundle = {
          decision_id: "live_latest",
          verdict: document.getElementById("verdict-word")?.textContent || "BLOCK",
          amount: Number(String(document.getElementById("verdict-amount")?.textContent || "0").replace(/[^0-9.]/g, "")) || 0,
          account: "acct_unknown",
          evidence_event_ids: [],
          agents: ["lead_investigator"],
        };
        try {
          const sr = await fetch(`${API_BASE}/api/live/state`);
          if (sr.ok) {
            const st = await sr.json();
            const last = (st.recent_events || [])[0];
            if (last) {
              bundle = {
                decision_id: String(last.id || "live_latest"),
                verdict: String(last.verdict || bundle.verdict),
                amount: Number(last.amount || bundle.amount),
                account: String(last.account || "acct_unknown"),
                evidence_event_ids: [String(last.id || "live_evt")],
                agents: Array.isArray(last.caught_by) && last.caught_by.length ? last.caught_by : ["lead_investigator"],
              };
            }
          }
        } catch (_) {}
        const r = await fetch(`${API_BASE}/api/decisions/${encodeURIComponent(bundle.decision_id)}/sar`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(bundle),
        });
        const d = await r.json();
        if (r.ok) {
          const artLine = d.artifact?.stored ? `\nStored in ${d.artifact.backend}: ${d.artifact.artifact_id}` : "";
          showDrawer(`Grounded SAR (${bundle.decision_id})`, `${d.markdown}${artLine}`);
        } else {
          showDrawer(`SAR HTTP ${r.status}`, d.error || d);
        }
      });
      va.appendChild(btnSar);

      const btnScen = document.createElement("button");
      btnScen.id = "btn-od-scenarios";
      btnScen.type = "button";
      btnScen.textContent = "Run S11-S14 checks";
      btnScen.addEventListener("click", async () => {
        const r = await fetch(`${API_BASE}/api/overdrive/scenarios`);
        const d = await r.json();
        const lines = (d.scenarios || []).map((s) => `${s.id} [${s.passed ? "PASS" : "FAIL"}] ${s.name} -> ${s.verdict} (${s.signal})`);
        showDrawer("Overdrive Scenarios (S11-S14)", lines.join("\n"));
      });
      va.appendChild(btnScen);

      const btnLoss = document.createElement("button");
      btnLoss.id = "btn-od-loss";
      btnLoss.type = "button";
      btnLoss.textContent = "Expected loss";
      btnLoss.addEventListener("click", async () => {
        const amtText = document.getElementById("verdict-amount")?.textContent || "2500";
        const amt = Number(String(amtText).replace(/[^0-9.]/g, "")) || 2500;
        const r = await fetch(`${API_BASE}/api/decisions/live_latest/expected-loss`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ amount: amt, score: 0.9 }),
        });
        const d = await r.json();
        const summary = [
          `Amount: $${d.amount_usd} | Conformal p: ${d.conformal_p} | Fraud prob: ${Math.round((d.estimated_fraud_prob || 0) * 100)}%`,
          `Expected loss ALLOW: $${d.expected_loss_usd?.ALLOW}`,
          `Expected loss STEP_UP: $${d.expected_loss_usd?.STEP_UP}`,
          `Expected loss BLOCK: $${d.expected_loss_usd?.BLOCK}`,
          `Recommended (advisory only): ${d.recommended_action}`,
        ].join("\n");
        showDrawer("Advisory Expected-Loss Matrix", summary);
      });
      va.appendChild(btnLoss);
      if (typeof window.setVerdictActionsEnabled === "function") {
        window.setVerdictActionsEnabled(Boolean(window.__wtHasDecision));
      }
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
