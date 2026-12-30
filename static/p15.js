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

  function wireP15() {
    if (isStaticHost()) return;

    // 1. Group proof-grade rigor buttons under #prove-actions-body
    const va = document.getElementById("prove-actions-body") || document.querySelector(".verdict-actions");
    if (va && !document.getElementById("btn-p15-shapley")) {
      const btnShap = document.createElement("button");
      btnShap.id = "btn-p15-shapley";
      btnShap.type = "button";
      btnShap.textContent = "Shapley proof";
      btnShap.addEventListener("click", async () => {
        const verdict = document.getElementById("verdict-word")?.textContent || "BLOCK";
        const r = await fetch(`${API_BASE}/api/explain/shapley`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            features: { sim_swap: 1, velocity_5m: 1, new_device: 1 },
            verdict: verdict === "READY" ? "BLOCK" : verdict,
          }),
        });
        showDrawer("Exact Shapley Attribution", await r.json());
      });
      va.appendChild(btnShap);

      const btnMerkle = document.createElement("button");
      btnMerkle.id = "btn-p15-merkle";
      btnMerkle.type = "button";
      btnMerkle.textContent = "Verify ledger proof";
      btnMerkle.addEventListener("click", async () => {
        const headR = await fetch(`${API_BASE}/api/ledger/tree-head`);
        const head = await headR.json();
        if (!head.size) {
          showDrawer("Merkle Tree Head (empty)", head);
          return;
        }
        const prR = await fetch(`${API_BASE}/api/ledger/proof`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ index: head.size - 1 }),
        });
        const proof = await prR.json();
        const vrR = await fetch(`${API_BASE}/api/ledger/verify-proof`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(proof),
        });
        showDrawer("Merkle Inclusion Proof (RFC 9162)", { proof, verification: await vrR.json() });
      });
      va.appendChild(btnMerkle);
      if (typeof window.setVerdictActionsEnabled === "function") {
        window.setVerdictActionsEnabled(Boolean(window.__wtHasDecision));
      }
    }

    // 2. Inject Conformal, Stability, Evasion & Capability Token buttons inside What-if box
    const wi = document.getElementById("whatif-box");
    if (wi && !document.getElementById("btn-p15-conformal")) {
      const bar = document.createElement("div");
      bar.style.display = "flex";
      bar.style.flexWrap = "wrap";
      bar.style.gap = "0.25rem";
      bar.style.marginTop = "0.35rem";

      const bConf = document.createElement("button");
      bConf.id = "btn-p15-conformal";
      bConf.className = "btn btn-sm";
      bConf.textContent = "Conformal FPR";
      bConf.addEventListener("click", async () => {
        const r = await fetch(`${API_BASE}/api/conformal/report`);
        showDrawer("Mondrian Conformal Report (Shadow)", await r.json());
      });

      const bStab = document.createElement("button");
      bStab.id = "btn-p15-stability";
      bStab.className = "btn btn-sm";
      bStab.textContent = "Stability %";
      bStab.addEventListener("click", async () => {
        const r = await fetch(`${API_BASE}/api/robustness/stability`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            sim_changed: Boolean(document.getElementById("wi-sim")?.checked),
            new_device: Boolean(document.getElementById("wi-dev")?.checked),
            memory_active: Boolean(document.getElementById("wi-mem")?.checked),
            vel_5m: Number(document.getElementById("wi-vel")?.value || 3),
          }),
        });
        const d = await r.json();
        const out = document.getElementById("wi-output");
        if (out) out.textContent = d.label;
        showDrawer("Verdict Perturbation Stability", d);
      });

      const bEv = document.createElement("button");
      bEv.id = "btn-p15-evasion";
      bEv.className = "btn btn-sm";
      bEv.textContent = "Evasion cost";
      bEv.addEventListener("click", async () => {
        const r = await fetch(`${API_BASE}/api/robustness/evasion`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            sim_changed: Boolean(document.getElementById("wi-sim")?.checked),
            new_device: Boolean(document.getElementById("wi-dev")?.checked),
            memory_active: Boolean(document.getElementById("wi-mem")?.checked),
            vel_5m: Number(document.getElementById("wi-vel")?.value || 4),
          }),
        });
        showDrawer("Minimal-Cost Evasion Frontier", await r.json());
      });

      bar.appendChild(bConf);
      bar.appendChild(bStab);
      bar.appendChild(bEv);
      wi.appendChild(bar);
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", wireP15);
  else wireP15();
})();
