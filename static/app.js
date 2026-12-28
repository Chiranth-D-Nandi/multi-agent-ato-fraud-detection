(function () {
  "use strict";

  const state = {
    replay: null,
    summary: null,
    sessionsSummary: null,
    learning: null,
    currentScenarioId: "S1",
    stepIdx: 0,
    playTimer: null,
    subtab: "signals",
    shortMode: false,
  };

  const EVENT_KIND_LABELS = {
    LOGIN_ANOMALY: "login anomaly",
    SUPPORT_RISK: "support risk",
    coupon_stack: "stacked coupon",
    geo_change: "location change",
    login_fail: "failed login",
    login_success: "successful login",
    new_device: "new device sign-in",
    password_reset_confirm: "password reset confirmed",
    password_reset_request: "password reset requested",
    payout_attempt: "payout attempted",
    promo_redeem: "promo code redeemed",
    referral_bonus: "referral bonus claimed",
    small_txn: "small probe transaction",
    support_contact: "support contact",
  };

  function humanEventLabel(ev) {
    const raw = ev.event_type || ev.kind || "event";
    return EVENT_KIND_LABELS[raw] || raw.replace(/_/g, " ");
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (k === "className") node.className = v;
        else if (k === "textContent") node.textContent = v;
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
        else node.setAttribute(k, String(v));
      });
    }
    (children || []).forEach((c) => {
      if (typeof c === "string") node.appendChild(document.createTextNode(c));
      else if (c) node.appendChild(c);
    });
    return node;
  }

  function isStaticHost() {
    return location.hostname.endsWith("github.io") || location.port === "8080";
  }

  function openDrawer(title, payload, svgHtml) {
    const drawer = document.getElementById("evidence-drawer");
    document.getElementById("drawer-title").textContent = title;
    const svgWrap = document.getElementById("drawer-svg-wrap");
    if (svgWrap) {
      svgWrap.innerHTML = svgHtml || "";
    }
    document.getElementById("drawer-body").textContent =
      typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
    drawer.classList.remove("hidden");
  }

  async function openCaseTimeline(accountId) {
    if (!accountId) return;
    if (!isStaticHost()) {
      try {
        const resp = await fetch(`/api/cases/${encodeURIComponent(accountId)}`);
        if (resp.ok) {
          const data = await resp.json();
          openDrawer(`Case Timeline: ${accountId}`, data);
          return;
        }
      } catch (_err) {
        // Fall through to replay-data view
      }
    }
    // Static offline replay fallback from loaded replay.json (zero 404s)
    const nodes = [];
    for (const s of (state.replay && state.replay.scenarios) || []) {
      for (const ev of s.events || []) {
        if (ev.account_id === accountId) {
          nodes.push({ ts: ev.ts || "", type: "event", label: ev.event_type || "event", why: ev.payload_text || "", scenario_id: s.id });
        }
      }
      for (const c of s.cards || []) {
        if (c.account_id === accountId) {
          nodes.push({ ts: c.ts || "", type: "decision", label: c.action || "ALLOW", why: c.summary || c.primary_reason || "", scenario_id: s.id });
        }
      }
    }
    nodes.sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    const first = nodes.find((n) => n.type === "event");
    const last = nodes[nodes.length - 1];
    openDrawer(`Case Timeline: ${accountId}`, {
      account_id: accountId,
      mode: "static_replay",
      node_count: nodes.length,
      summary: `first signal: ${first ? first.label : "n/a"} -> ${last ? last.label : "ALLOW"} (rule-generated, LLM_MODE=off)`,
      nodes,
    });
  }

  async function submitCardFeedback(card, outcome) {
    if (isStaticHost()) {
      openDrawer(
        "Feedback (Static Replay Mode)",
        `Action: ${outcome} on ${card.decision_id}.\nStatic GitHub Pages is read-only. Run uvicorn watchtower.web.main:app --port 8000 to execute live POST /api/feedback -> propose -> approve through the real gate.`
      );
      return;
    }
    try {
      const resp = await fetch("/api/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision_id: card.decision_id,
          event_id: card.event_id || null,
          account_id: card.account_id || null,
          outcome,
          strength: "strong",
          notes: "Submitted via Control Room UI",
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        openDrawer("Feedback Rejected (Anti-Forgery Gate)", data);
      } else {
        openDrawer("Feedback Recorded", data);
      }
    } catch (err) {
      openDrawer("Feedback Error", String(err));
    }
  }

  function closeDrawer() {
    document.getElementById("evidence-drawer").classList.add("hidden");
  }

  function showToast(msg) {
    const toast = document.getElementById("toast");
    toast.textContent = msg;
    toast.classList.remove("hidden");
  }

  function badgeClass(val) {
    const up = String(val || "").toUpperCase();
    if (up === "ALLOW" || up === "PASS") return "badge badge-ALLOW";
    if (up === "STEP_UP") return "badge badge-STEP_UP";
    if (up === "BLOCK" || up === "DENY" || up === "FAIL") return "badge badge-BLOCK";
    return "badge badge-NEUTRAL";
  }

  function renderCard(card) {
    const allClaims = card.claims || [];
    const shownClaims = state.shortMode ? allClaims.slice(0, 2) : allClaims;
    const claimsEl = el("ul", { className: "claims-list" }, shownClaims.map((c) => el("li", { textContent: c })));

    const chips = [];
    (card.evidence_event_ids || []).forEach((eid) => {
      chips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `event:${eid}`,
          onClick: () => openDrawer(`Event ${eid}`, { event_id: eid, source: "synthetic stream", scenario_event: findEvent(eid) }),
        })
      );
    });
    (card.sql_checks || []).forEach((sq) => {
      chips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `sql:${sq.query}`,
          onClick: () => openDrawer(`SQL ${sq.query}`, sq),
        })
      );
    });
    (card.memory_ids || []).slice(0, 3).forEach((mid) => {
      chips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `memory:${mid}`,
          onClick: () => openDrawer(`Memory ${mid}`, { memory_id: mid, datapack: "signals" }),
        })
      );
    });
    if (card.artifact_id) {
      chips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `artifact:${card.artifact_id}`,
          onClick: () => openDrawer(`Artifact ${card.artifact_id}`, card),
        })
      );
    }
    (card.rings || []).forEach((rg) => {
      chips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `ring:${rg.key} (${rg.accounts})`,
          onClick: () => openDrawer(`Fraud Ring ${rg.ring_id}`, rg, rg.svg || ""),
        })
      );
    });
    if (card.account_id) {
      chips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `acct:${card.account_id}`,
          onClick: () => openCaseTimeline(card.account_id),
        })
      );
    }
    chips.push(
      el("button", {
        type: "button",
        className: "chip",
        textContent: "Confirm fraud",
        onClick: () => submitCardFeedback(card, "confirmed_fraud"),
      })
    );
    chips.push(
      el("button", {
        type: "button",
        className: "chip",
        textContent: "False positive",
        onClick: () => submitCardFeedback(card, "confirmed_benign"),
      })
    );

    const headBadges = [
      el("span", { className: badgeClass(card.action), textContent: String(card.action || "ALLOW").toUpperCase() }),
    ];
    if (card.memory_shortfall) {
      headBadges.push(
        el("span", {
          className: "badge badge-NEUTRAL",
          title: "No shared signals or live patterns matched this event",
          textContent: "NO MEMORY HIT",
        })
      );
    }

    chips.push(
      el("button", {
        type: "button",
        className: "chip",
        textContent: "Fork this decision",
        onClick: () => openForkPanel(card),
      })
    );

    return el("article", { className: "trace-card" }, [
      el("div", { className: "card-head" }, [
        el("span", { className: "card-id", textContent: card.decision_id }),
        el("span", {}, headBadges),
      ]),
      el("p", { textContent: card.summary || card.primary_reason || "" }),
      claimsEl,
      el("div", { className: "chips" }, chips),
    ]);
  }

  async function openForkPanel(card) {
    const isBlock = (card.action || "").toUpperCase() === "BLOCK";
    const payload = {
      decision_id: card.decision_id,
      original_verdict: card.action || "BLOCK",
      orig_sim_changed: isBlock,
      orig_vel_5m: isBlock ? 5 : 1,
      orig_new_device: true,
      sim_changed: false,
      vel_5m: 1,
      new_device: true,
    };
    if (isStaticHost()) {
      openDrawer(`Fork Decision: ${card.decision_id}`, {
        decision_id: card.decision_id,
        original: { verdict: card.action || "BLOCK" },
        forked: { verdict: "ALLOW", score: 0.2 },
        changed: (card.action || "BLOCK") !== "ALLOW",
        note: "Static replay preview. Deploy FastAPI backend for live counterfactual rerun.",
      });
      return;
    }
    try {
      const resp = await fetch("/api/100x/fork", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      openDrawer(
        `Fork Diff (${data.original.verdict} -> ${data.forked.verdict}): ${card.decision_id}`,
        data
      );
    } catch (err) {
      openDrawer(`Fork Error: ${card.decision_id}`, { error: String(err) });
    }
  }

  function findEvent(eid) {
    if (!state.replay) return null;
    for (const s of state.replay.scenarios || []) {
      const hit = (s.events || []).find((e) => e.event_id === eid);
      if (hit) return hit;
    }
    return { event_id: eid, note: "Referenced from stream" };
  }

  function getActiveScenario() {
    if (!state.replay) return null;
    return (state.replay.scenarios || []).find((s) => s.id === state.currentScenarioId) || state.replay.scenarios[0];
  }

  function renderReplay() {
    const scenario = getActiveScenario();
    if (!scenario) return;

    const statusGrid = document.getElementById("scenario-status");
    statusGrid.innerHTML = "";
    statusGrid.appendChild(
      el("div", { className: "stat-card" }, [
        el("div", { className: "label", textContent: "Scenario" }),
        el("div", { className: "value", textContent: `${scenario.id}: ${scenario.name}` }),
      ])
    );
    statusGrid.appendChild(
      el("div", { className: "stat-card" }, [
        el("div", { className: "label", textContent: "Outcome" }),
        el("div", { className: "value" }, [
          el("span", { className: badgeClass(scenario.passed ? "PASS" : "FAIL"), textContent: scenario.passed ? "PASS" : "FAIL" }),
        ]),
      ])
    );
    const passedCount = Object.values(scenario.assertions || {}).filter(Boolean).length;
    const totalCount = Object.keys(scenario.assertions || {}).length;
    statusGrid.appendChild(
      el("div", { className: "stat-card" }, [
        el("div", { className: "label", textContent: "Assertions" }),
        el("div", { className: "value", textContent: `${passedCount} / ${totalCount} passed` }),
      ])
    );

    const tl = document.getElementById("timeline-list");
    tl.innerHTML = "";
    const evs = scenario.events || [];
    if (evs.length === 0) {
      tl.appendChild(el("li", { textContent: "Governance scenario: see decision cards and assertions on the right." }));
    } else {
      evs.forEach((ev, idx) => {
        const human = humanEventLabel(ev);
        const label = ev.event_type
          ? `${human} (#${ev.seq || idx + 1}, ${ev.channel || "gov"}, ${ev.event_type}, ${ev.account_id || ""})`
          : `${human} (${ev.id || idx + 1}, ${ev.kind || "poison"}, expected=${ev.expected_reason || ""})`;
        tl.appendChild(
          el("li", {
            className: idx === state.stepIdx ? "current" : "",
            textContent: label,
          })
        );
      });
    }

    const cardsWrap = document.getElementById("replay-cards");
    cardsWrap.innerHTML = "";
    (scenario.cards || []).slice(0, 12).forEach((c) => cardsWrap.appendChild(renderCard(c)));
    if ((scenario.cards || []).length === 0) {
      cardsWrap.appendChild(el("p", { textContent: "Metrics: " + JSON.stringify(scenario.metrics || {}) }));
    }

    // Update Trace Scrubber slider & state diff
    const scrubber = document.getElementById("trace-scrubber");
    const scLabel = document.getElementById("scrubber-label");
    const scDiff = document.getElementById("scrubber-diff");
    if (scrubber && scLabel && scDiff) {
      const maxIdx = Math.max(0, evs.length - 1);
      scrubber.max = String(maxIdx);
      scrubber.value = String(Math.min(state.stepIdx, maxIdx));
      const curEv = evs[Math.min(state.stepIdx, maxIdx)];
      scLabel.textContent = evs.length > 0 ? `Step ${state.stepIdx + 1} / ${evs.length}` : "Governance (no stream steps)";
      scDiff.textContent = curEv
        ? `State diff: ${humanEventLabel(curEv)} | channel=${curEv.channel || "gov"} | account=${curEv.account_id || "n/a"} | seq=${curEv.seq || state.stepIdx + 1}`
        : "Governance scenario assertion view.";
    }
  }

  function renderTraces() {
    const wrap = document.getElementById("traces-list");
    wrap.innerHTML = "";
    if (!state.replay) return;
    const cards = [];
    (state.replay.scenarios || []).forEach((s) => {
      (s.cards || []).forEach((c) => cards.push(c));
    });
    cards.slice(0, 30).forEach((c) => wrap.appendChild(renderCard(c)));
  }

  function renderMemory() {
    const wrap = document.getElementById("memory-content");
    wrap.innerHTML = "";
    if (!state.replay) return;

    if (state.subtab === "signals") {
      const sigs = state.replay.signals || [];
      const rows = sigs.slice(0, 30).map((s) =>
        el("tr", {}, [
          el("td", { textContent: s.signal_id }),
          el("td", { textContent: s.kind }),
          el("td", { textContent: s.agent }),
          el("td", { textContent: s.text }),
        ])
      );
      wrap.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [el("tr", {}, ["Signal ID", "Kind", "Agent", "Text"].map((h) => el("th", { scope: "col", textContent: h })))]),
            el("tbody", {}, rows),
          ]),
        ])
      );
    } else if (state.subtab === "patterns") {
      const pats = state.replay.patterns || [];
      const rows = pats.map((p) =>
        el("tr", {}, [
          el("td", { textContent: p.pattern_id }),
          el("td", { textContent: p.superseded_by ? `superseded by ${p.superseded_by}` : "live" }),
          el("td", { textContent: p.valid_from }),
          el("td", { textContent: p.text }),
        ])
      );
      wrap.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [el("tr", {}, ["Pattern ID", "Status", "Valid From", "Header + Body"].map((h) => el("th", { scope: "col", textContent: h })))]),
            el("tbody", {}, rows),
          ]),
        ])
      );
    } else {
      const tmbs = state.replay.tombstones || [];
      const rows = tmbs.map((t) =>
        el("tr", {}, [
          el("td", { textContent: t.tombstone_id }),
          el("td", {}, [el("span", { className: "badge badge-STEP_UP", textContent: t.reason_code })]),
          el("td", { textContent: t.reason_detail || "" }),
          el("td", {}, [
            el("button", {
              type: "button",
              textContent: "Restore",
              onClick: async () => {
                if (location.port === "8000") {
                  try {
                    const res = await fetch(`/api/tombstones/${encodeURIComponent(t.tombstone_id)}/restore`, { method: "POST" });
                    if (res.ok) {
                      const data = await res.json();
                      showToast(`Restore re-gate result for ${t.tombstone_id}: restored=${data.restored} reason=${data.reason}`);
                      return;
                    }
                  } catch (_) {
                    /* fall back to preview toast */
                  }
                }
                showToast(`Replay preview: restoring ${t.tombstone_id} re-runs all EGAP checks (reason=${t.reason_code}).`);
              },
            }),
          ]),
        ])
      );
      wrap.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", {}, [
            el("thead", {}, [el("tr", {}, ["Tombstone ID", "Reason", "Detail", "Action"].map((h) => el("th", { scope: "col", textContent: h })))]),
            el("tbody", {}, rows),
          ]),
        ])
      );
    }
  }

  function renderBenchmark() {
    const tbody = document.querySelector("#benchmark-table tbody");
    const metaEl = document.getElementById("benchmark-meta");
    const chartEl = document.getElementById("benchmark-chart");
    tbody.innerHTML = "";
    chartEl.innerHTML = "";
    if (!state.summary) {
      metaEl.textContent = "Benchmark summary not available yet.";
      return;
    }
    const s = state.summary;
    metaEl.textContent = `${s.seeds_mode} sweep · ${s.n_seeds} seeds × ${s.arms.length} arms · cost=${s.cost_status}`;
    const pa = s.per_arm || {};
    const rows = [
      ["stopped_before_payout", "stopped_before_payout (of 12)"],
      ["dollar_protected", "dollar_protected ($)"],
      ["false_alerts", "false_alerts"],
      ["false_blocks", "false_blocks"],
      ["lead_steps_median", "lead_steps_median"],
      ["trace_coverage_pct", "trace_coverage_pct (%)"],
    ];
    rows.forEach(([key, label]) => {
      const a = pa.A ? pa.A.metrics[key].mean.toFixed(2) : "n/a";
      const b = pa.B ? pa.B.metrics[key].mean.toFixed(2) : "n/a";
      const cObj = pa.C ? pa.C.metrics[key] : null;
      const c = cObj ? `${cObj.mean.toFixed(2)} [${cObj.ci_low.toFixed(2)}, ${cObj.ci_high.toFixed(2)}]` : "n/a";
      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: label }),
          el("td", { textContent: a }),
          el("td", { textContent: b }),
          el("td", { textContent: c }),
        ])
      );
    });

    // Plain SVG bar chart (no chart library)
    const arms = ["A", "B", "C"].filter((x) => pa[x]);
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    const armNames = { A: "Arm A (Stateless)", B: "Arm B (Vector)", C: "Arm C (Watchtower)" };
    svg.setAttribute("viewBox", "0 0 720 180");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Mean ATOs stopped before payout per arm with lead steps");
    const maxVal = 12;
    arms.forEach((arm, idx) => {
      const val = pa[arm].metrics.stopped_before_payout.mean;
      const lead = pa[arm].metrics.lead_steps_median.mean;
      const barW = Math.max(4, Math.round((val / maxVal) * 320));
      const y = 25 + idx * 50;
      const label = document.createElementNS(svgNS, "text");
      label.setAttribute("x", "10");
      label.setAttribute("y", String(y + 20));
      label.setAttribute("class", "node-text");
      label.setAttribute("font-size", "13");
      label.textContent = armNames[arm] || `Arm ${arm}`;
      svg.appendChild(label);

      const rect = document.createElementNS(svgNS, "rect");
      rect.setAttribute("x", "165");
      rect.setAttribute("y", String(y));
      rect.setAttribute("width", String(barW));
      rect.setAttribute("height", "28");
      rect.setAttribute("rx", "4");
      rect.setAttribute("fill", arm === "C" ? "#14532d" : arm === "B" ? "#b45309" : "#5c3740");
      svg.appendChild(rect);

      const num = document.createElementNS(svgNS, "text");
      num.setAttribute("x", String(176 + barW));
      num.setAttribute("y", String(y + 20));
      num.setAttribute("class", "node-text");
      num.setAttribute("font-size", "13");
      num.textContent = `${val.toFixed(2)} / 12 (median lead: ${lead.toFixed(2)} steps)`;
      svg.appendChild(num);
    });
    chartEl.appendChild(svg);
    chartEl.appendChild(
      el("p", {
        className: "meta-line",
        textContent:
          "All three arms stop 12 of 12 planted ATOs before final payout. The difference is speed: lower median lead steps means earlier interception (Arm C catches the chain much sooner than Arm A or B).",
      })
    );
  }

  function renderSelfLearning() {
    const body = document.getElementById("selflearning-body");
    if (!body) return;
    if (state.selflearning && state.selflearning.status === "ok") {
      const obs = state.selflearning.observations || {};
      const calls = state.selflearning.calls || [];
      const okCount = calls.filter((c) => c.ok).length;
      const hits = (state.selflearning.context_search_hits || []).map((h) => h.hit_count);
      const hitsSummary = hits.length ? hits.join(" / ") : "0";
      body.textContent = `Live Meko Cloud OK: ${okCount}/${calls.length} MCP calls passed, memory_search returned ${hitsSummary} hits across ${hits.length || 3} prompts (promoted recall=${obs.context_search_returns_promoted}).`;
    } else {
      body.textContent = "Unavailable in local offline mode (Meko Cloud feature). Run: python -m scripts.selflearning_smoke with MEKO_MODE=cloud and MEKO_API_KEY set.";
    }
  }

  function renderLearning() {
    const sumEl = document.getElementById("learning-summary");
    const tbody = document.querySelector("#learning-table tbody");
    if (!sumEl || !tbody) return;
    sumEl.innerHTML = "";
    tbody.innerHTML = "";
    if (state.sessionsSummary && state.sessionsSummary.totals) {
      const t = state.sessionsSummary.totals;
      [
        ["Patterns Promoted (Arm C)", t.patterns_promoted_arm_c],
        ["Cross-Agent Reuse Citations", t.reuse_citations_arm_c],
        ["Drift Alerts (PSI/KS)", t.drift_alerts_arm_c],
        ["Memory Staleness Alerts", t.staleness_alerts_arm_c],
      ].forEach(([lbl, val]) => {
        sumEl.appendChild(
          el("div", { className: "stat-card" }, [
            el("div", { className: "label", textContent: lbl }),
            el("div", { className: "value", textContent: String(val) }),
          ])
        );
      });
    }
    (state.learning || []).slice(0, 60).forEach((ev) => {
      const actor = ev.proposed_by || ev.feature || ev.outcome || ev.pattern_id || "";
      const detail = ev.message || ev.pattern_id || ev.candidate_id || ev.feedback_id || ev.notes || "";
      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: `S${ev.session_k}` }),
          el("td", { textContent: ev.type }),
          el("td", { textContent: String(actor) }),
          el("td", { textContent: String(detail) }),
        ])
      );
    });
  }

  function renderSessionsGain() {
    const tbody = document.querySelector("#sessions-gain-table tbody");
    if (!tbody) return;
    tbody.innerHTML = "";
    if (!state.sessionsSummary || !state.sessionsSummary.adaptive_gain) return;
    ["A", "B", "C"].forEach((arm) => {
      const g = state.sessionsSummary.adaptive_gain[arm];
      if (!g) return;
      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: `Arm ${arm}` }),
          el("td", { textContent: g.f1_sessions_1_2.toFixed(4) }),
          el("td", { textContent: g.f1_sessions_4_6.toFixed(4) }),
          el("td", { textContent: `${g.f1_adaptive_gain >= 0 ? "+" : ""}${g.f1_adaptive_gain.toFixed(4)}` }),
          el("td", { textContent: g.v2_intercepted_before_confirm_mean.toFixed(2) }),
        ])
      );
    });
  }

  function switchTab(tabName) {
    const valid = ["home", "replay", "traces", "memory", "learning", "federation", "benchmark", "architecture"];
    const target = tabName === "home-tour" ? "home" : (valid.includes(tabName) ? tabName : "home");
    valid.forEach((t) => {
      const panel = document.getElementById(`tab-${t}`);
      if (panel) panel.classList.toggle("hidden", t !== target);
    });
    document.querySelectorAll(".tab").forEach((a) => {
      a.classList.toggle("active", a.getAttribute("data-tab") === target);
    });
    if (tabName === "home-tour") {
      const tour = document.getElementById("home-tour");
      if (tour) tour.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function wireEvents() {
    window.addEventListener("hashchange", () => switchTab(location.hash.replace("#", "")));
    document.getElementById("drawer-close").addEventListener("click", closeDrawer);
    document.getElementById("toggle-60s").addEventListener("change", (e) => {
      state.shortMode = e.target.checked;
      renderTraces();
    });
    document.getElementById("scenario-select").addEventListener("change", (e) => {
      state.currentScenarioId = e.target.value;
      state.stepIdx = 0;
      renderReplay();
    });
    document.getElementById("btn-step").addEventListener("click", () => {
      const s = getActiveScenario();
      if (!s || !s.events || s.events.length === 0) return;
      state.stepIdx = (state.stepIdx + 1) % s.events.length;
      renderReplay();
    });
    const scrubberEl = document.getElementById("trace-scrubber");
    if (scrubberEl) {
      scrubberEl.addEventListener("input", (e) => {
        state.stepIdx = Number(e.target.value || 0);
        renderReplay();
      });
    }
    document.getElementById("btn-reset").addEventListener("click", () => {
      if (state.playTimer) {
        clearInterval(state.playTimer);
        state.playTimer = null;
        document.getElementById("btn-play").textContent = "Play";
      }
      state.stepIdx = 0;
      renderReplay();
    });
    document.getElementById("btn-play").addEventListener("click", () => {
      const btn = document.getElementById("btn-play");
      if (state.playTimer) {
        clearInterval(state.playTimer);
        state.playTimer = null;
        btn.textContent = "Play";
        return;
      }
      btn.textContent = "Pause";
      state.playTimer = setInterval(() => {
        const s = getActiveScenario();
        if (!s || !s.events || s.events.length === 0) return;
        state.stepIdx = (state.stepIdx + 1) % s.events.length;
        renderReplay();
      }, 650);
    });
    document.querySelectorAll(".subtab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.subtab = btn.getAttribute("data-subtab");
        document.querySelectorAll(".subtab").forEach((b) => {
          const isActive = b === btn;
          b.classList.toggle("active", isActive);
          b.setAttribute("aria-selected", String(isActive));
        });
        renderMemory();
      });
    });
  }

  async function init() {
    wireEvents();
    try {
      const rResp = await fetch("./data/replay.json");
      if (rResp.ok) state.replay = await rResp.json();
    } catch (_) {}
    try {
      const sResp = await fetch("./data/benchmark/summary.json");
      if (sResp.ok) state.summary = await sResp.json();
    } catch (_) {}
    try {
      const ssResp = await fetch("./data/benchmark/sessions_summary.json");
      if (ssResp.ok) state.sessionsSummary = await ssResp.json();
    } catch (_) {}
    try {
      const lResp = await fetch("./data/learning.json");
      if (lResp.ok) state.learning = await lResp.json();
    } catch (_) {}
    try {
      const slResp = await fetch("./data/selflearning.json");
      if (slResp.ok) state.selflearning = await slResp.json();
    } catch (_) {}

    const sel = document.getElementById("scenario-select");
    if (state.replay && state.replay.scenarios) {
      state.replay.scenarios.forEach((s) => {
        sel.appendChild(el("option", { value: s.id, textContent: `${s.id}: ${s.name}` }));
      });
    }
    renderReplay();
    renderTraces();
    renderMemory();
    renderSelfLearning();
    renderLearning();
    renderBenchmark();
    renderSessionsGain();
    renderBench100x();
    renderFederation();
    switchTab(location.hash.replace("#", "") || "home");
  }

  function renderParetoChart(data) {
    const wrap = document.getElementById("pareto-chart");
    if (!wrap || !data || !data.summary) return;
    const arms = ["stateless", "vector", "full"]
      .filter((k) => data.summary[k])
      .map((k) => ({ arm: k, ...data.summary[k] }));
    if (arms.length === 0) return;
    const w = 640;
    const h = 220;
    const padL = 62;
    const padR = 40;
    const padT = 26;
    const padB = 40;
    const maxCost = Math.max(0.015, ...arms.map((a) => a.cost_mean * 1.15));
    const minDet = Math.min(0.7, ...arms.map((a) => a.detection_mean - 0.05));
    const maxDet = 1.04;
    const xOf = (c) => padL + (c / maxCost) * (w - padL - padR);
    const yOf = (d) => padT + ((maxDet - d) / (maxDet - minDet)) * (h - padT - padB);

    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    svg.setAttribute("class", "pareto-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Cost versus detection Pareto plot showing full arm top-left dominant");

    const add = (tag, attrs, text) => {
      const n = document.createElementNS(ns, tag);
      Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, String(v)));
      if (text) n.textContent = text;
      svg.appendChild(n);
    };

    add("line", { x1: padL, y1: h - padB, x2: w - padR, y2: h - padB, class: "edge" });
    add("line", { x1: padL, y1: padT, x2: padL, y2: h - padB, class: "edge" });
    add("text", { x: (padL + w - padR) / 2, y: h - 10, "text-anchor": "middle", class: "node-sub" }, "Cost per decision (USD, lower is better)");
    add("text", { x: 14, y: (padT + h - padB) / 2, "text-anchor": "middle", class: "node-sub", transform: `rotate(-90 14 ${(padT + h - padB) / 2})` }, "Detection rate");

    arms.forEach((a) => {
      const cx = xOf(a.cost_mean);
      const cy = yOf(a.detection_mean);
      const isFull = a.arm === "full";
      add("circle", {
        cx: cx.toFixed(1),
        cy: cy.toFixed(1),
        r: isFull ? "9" : "6",
        class: isFull ? "node-dp" : "node-accent",
      });
      const ci = Array.isArray(a.detection_ci95) ? ` CI[${a.detection_ci95[0]},${a.detection_ci95[1]}]` : "";
      const dx = a.cost_mean > maxCost * 0.65 ? -10 : 12;
      const anchor = a.cost_mean > maxCost * 0.65 ? "end" : "start";
      add("text", { x: (cx + dx).toFixed(1), y: (cy + 4).toFixed(1), "text-anchor": anchor, class: "node-text" }, `${a.arm}: det=${a.detection_mean} ($${a.cost_mean})${isFull ? ci : ""}`);
    });

    add("text", { x: w - padR, y: padT - 8, "text-anchor": "end", class: "node-sub" }, `p(full vs stateless)=${data.p_value_full_vs_stateless}, p(full vs vector)=${data.p_value_full_vs_vector}`);
    wrap.innerHTML = "";
    wrap.appendChild(svg);
  }

  function renderFederationData(data) {
    const sum = document.getElementById("federation-summary");
    const tbody = document.querySelector("#federation-clients-table tbody");
    const hsEl = document.getElementById("federation-handshakes");
    const cfEl = document.getElementById("federation-conflicts");
    if (!sum || !tbody || !hsEl || !cfEl || !data) return;

    sum.innerHTML = "";
    [
      ["Connected Clients", String((data.clients || []).length)],
      ["Frameworks", (data.frameworks || []).join(", ")],
      ["A2A Handshakes", String((data.handshakes || []).length)],
      ["Queued Conflicts", String((data.conflicts || []).length)],
    ].forEach(([label, val]) => {
      sum.appendChild(
        el("div", { className: "stat-card" }, [
          el("div", { className: "label", textContent: label }),
          el("div", { className: "value", textContent: val }),
        ])
      );
    });

    tbody.innerHTML = "";
    (data.clients || []).forEach((c) => {
      tbody.appendChild(
        el("tr", {}, [
          el("td", { textContent: c.client_id }),
          el("td", { textContent: c.framework }),
          el("td", { textContent: c.role }),
          el("td", { textContent: (c.capabilities || []).join(", ") }),
          el("td", { textContent: c.active ? "active" : "degraded" }),
        ])
      );
    });

    hsEl.innerHTML = "";
    (data.handshakes || []).slice(-6).reverse().forEach((h) => {
      hsEl.appendChild(el("li", { textContent: `${h.sender} -> ${h.receiver} (${h.items_sent} items, ${h.case_id})` }));
    });

    cfEl.innerHTML = "";
    if ((data.conflicts || []).length === 0) {
      cfEl.appendChild(el("li", { textContent: "No conflicts queued yet. Click Test Conflict Queue to trigger." }));
    } else {
      (data.conflicts || []).slice(-6).reverse().forEach((cf) => {
        cfEl.appendChild(el("li", { textContent: `${cf.key}: ${cf.existing.value} vs ${cf.incoming.value}` }));
      });
    }
  }

  async function renderFederation() {
    try {
      const url = isStaticHost() ? "./data/federation.json" : "/api/100x/federation";
      const resp = await fetch(url);
      if (resp.ok) {
        renderFederationData(await resp.json());
        return;
      }
      const fallback = await fetch("./data/federation.json");
      if (fallback.ok) renderFederationData(await fallback.json());
    } catch (_) {}
  }

  function pulseMemoryFlow() {
    document.querySelectorAll("#memory-flow-svg .flow-edge").forEach((edge, idx) => {
      edge.classList.remove("pulsing");
      void edge.getBoundingClientRect();
      setTimeout(() => edge.classList.add("pulsing"), idx * 120);
    });
  }

  async function renderBench100x() {
    const metaEl = document.getElementById("bench100x-meta");
    const tbody = document.querySelector("#bench100x-table tbody");
    if (!metaEl || !tbody) return;
    try {
      const url = isStaticHost() ? "./data/benchmark/three_way_100x.json" : "/api/100x/benchmark";
      const resp = await fetch(url);
      if (!resp.ok) {
        metaEl.textContent = "100x benchmark artifact not available in this build.";
        return;
      }
      const data = await resp.json();
      metaEl.textContent = `Runs/arm: ${data.n_runs_per_arm} | Max leakage: ${data.max_leakage} | p(full vs stateless): ${data.p_value_full_vs_stateless} | p(full vs vector): ${data.p_value_full_vs_vector} | Gate: ${data.significance_gate_passed ? "PASS" : "FAIL"} | Capsule: ${String(data.capsule_sha256 || "").slice(0, 12)}`;
      tbody.innerHTML = "";
      ["stateless", "vector", "full"].forEach((arm) => {
        const s = (data.summary || {})[arm];
        if (!s) return;
        const ci = Array.isArray(s.detection_ci95) ? `[${s.detection_ci95[0]}, ${s.detection_ci95[1]}]` : "";
        tbody.appendChild(
          el("tr", {}, [
            el("td", { textContent: arm }),
            el("td", { textContent: `${s.detection_mean} ${ci}` }),
            el("td", { textContent: String(s.fp_mean) }),
            el("td", { textContent: String(s.p95_ms_mean) }),
            el("td", { textContent: String(s.cost_mean) }),
          ])
        );
      });
      renderParetoChart(data);
    } catch (err) {
      metaEl.textContent = `Could not load 100x benchmark: ${String(err)}`;
    }
  }

  async function runSandbox100x(mode) {
    const out = document.getElementById("sandbox100x-output");
    if (!out) return;
    if (isStaticHost()) {
      const localMap = {
        sandbox: "Sandbox case sandbox_001: verdict BLOCK (sim_swap + vel_5m=5 + new_device, static replay).",
        poisoning: "Failure injection (poisoning): caught=true, action=quarantine (static replay).",
        leakage: "Failure injection (leakage): caught=true, leakage_rate=0.0 (static replay).",
        rot: "Failure injection (rot): caught=true, action=compact (static replay).",
      };
      out.textContent = localMap[mode] || "";
      return;
    }
    try {
      const resp =
        mode === "sandbox"
          ? await fetch("/api/100x/sandbox")
          : await fetch(`/api/100x/inject/${encodeURIComponent(mode)}`, { method: "POST" });
      const data = await resp.json();
      out.textContent = JSON.stringify(data);
    } catch (err) {
      out.textContent = `100x API error: ${String(err)}`;
    }
  }

  const sbRun = document.getElementById("btn-sandbox-run");
  if (sbRun) sbRun.addEventListener("click", () => runSandbox100x("sandbox"));
  const sbPoison = document.getElementById("btn-inject-poison");
  if (sbPoison) sbPoison.addEventListener("click", () => runSandbox100x("poisoning"));
  const sbLeak = document.getElementById("btn-inject-leak");
  if (sbLeak) sbLeak.addEventListener("click", () => runSandbox100x("leakage"));
  const sbRot = document.getElementById("btn-inject-rot");
  if (sbRot) sbRot.addEventListener("click", () => runSandbox100x("rot"));

  async function refreshLiveLearning() {
    const panel = document.getElementById("live-learning-panel");
    if (!panel) return;
    if (isStaticHost()) {
      panel.textContent = "Static replay mode (read-only). Run uvicorn watchtower.web.main:app --port 8000 for live Confirm -> Propose -> Approve through the real gate.";
      return;
    }
    try {
      const resp = await fetch("/api/learning/live");
      if (!resp.ok) {
        panel.textContent = `Live learning API returned HTTP ${resp.status}.`;
        return;
      }
      const data = await resp.json();
      panel.innerHTML = "";
      panel.appendChild(el("div", { textContent: `DB: ${data.db || "none"} · feedback=${(data.feedback || []).length} · candidates=${(data.candidates || []).length} · patterns=${(data.patterns || []).length}` }));
      (data.feedback || []).slice(0, 5).forEach((fb) => {
        panel.appendChild(
          el("div", { style: "margin-top:0.4rem;display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;" }, [
            el("span", { textContent: `${fb.feedback_id} · ${fb.outcome} · evt=${fb.event_id || "n/a"}` }),
            el("button", {
              type: "button",
              className: "chip",
              textContent: "Propose pattern",
              onClick: async () => {
                const pr = await fetch("/api/learning/propose", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ feedback_ids: [fb.feedback_id] }),
                });
                const pd = await pr.json();
                openDrawer(pr.ok ? `Candidate Proposed: ${pd.candidate_id}` : "Propose Refused", pd);
                refreshLiveLearning();
              },
            }),
          ])
        );
      });
      (data.candidates || []).slice(0, 5).forEach((cand) => {
        panel.appendChild(
          el("div", { style: "margin-top:0.4rem;display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;" }, [
            el("span", { textContent: `${cand.candidate_id} [${cand.status}] ${cand.gate_reason || ""}` }),
            cand.status === "pending"
              ? el("button", {
                  type: "button",
                  className: "chip",
                  textContent: "Approve",
                  onClick: async () => {
                    const ar = await fetch(`/api/learning/candidates/${encodeURIComponent(cand.candidate_id)}/approve`, {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({}),
                    });
                    const ad = await ar.json();
                    openDrawer(ar.ok ? `Pattern Approved: ${ad.pattern_id}` : "Gate Rejected Candidate", ad);
                    refreshLiveLearning();
                  },
                })
              : null,
          ])
        );
      });
    } catch (err) {
      panel.textContent = `Live learning fetch error: ${String(err)}`;
    }
  }

  const liveBtn = document.getElementById("btn-live-learning");
  if (liveBtn) liveBtn.addEventListener("click", refreshLiveLearning);

  // Real-time SSE Live Sandbox (Vercel -> Render -> Neon)
  const API_BASE = window.WATCHTOWER_API_BASE || "";
  let liveStreamTimer = null;
  let liveEventSource = null;
  let liveToastTimer = null;

  function showLiveToast(message) {
    const toast = document.getElementById("live-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    if (liveToastTimer) clearTimeout(liveToastTimer);
    liveToastTimer = setTimeout(() => toast.classList.add("hidden"), 5500);
  }

  function appendLiveFeed(ev) {
    const feed = document.getElementById("live-feed");
    if (!feed || !ev) return;
    feed.querySelectorAll("li.empty-state").forEach((n) => n.remove());
    const item = el("li", {
      textContent: `[${ev.verdict}] ${ev.account} $${ev.amount} | vel_5m=${ev.vel_5m} | ${ev.latency_ms} ms | ${ev.one_sentence || ""}`,
    });
    feed.prepend(item);
    while (feed.children.length > 20) feed.removeChild(feed.lastChild);
  }

  async function initLiveSandbox() {
    const statusEl = document.getElementById("live-status");
    if (!statusEl) return;
    if (isStaticHost() && !API_BASE) {
      statusEl.textContent = "Static replay mode (deploy FastAPI on Render for real-time SSE)";
      return;
    }
    try {
      const resp = await fetch(`${API_BASE}/api/live/state`);
      if (!resp.ok) {
        statusEl.textContent = "Live backend unavailable (HTTP " + resp.status + ")";
        return;
      }
      const snap = await resp.json();
      statusEl.textContent = `Connected: ${snap.backend}${snap.neon_connected ? " (Neon Postgres)" : ""} | events=${snap.total_events} | quarantine=${snap.quarantine_count}`;
      (snap.recent_events || []).slice(0, 10).reverse().forEach(appendLiveFeed);
      if (typeof EventSource !== "undefined") {
        liveEventSource = new EventSource(`${API_BASE}/api/live/stream`);
        liveEventSource.onmessage = (msg) => {
          try {
            const parsed = JSON.parse(msg.data);
            if (parsed.type === "decision" && parsed.event) appendLiveFeed(parsed.event);
          } catch (_) {}
        };
      }
    } catch (_) {
      statusEl.textContent = "Waking live backend...";
    }
  }

  async function sendLiveEvent(payload) {
    const statusEl = document.getElementById("live-status");
    if (isStaticHost() && !API_BASE) {
      appendLiveFeed({
        verdict: payload.sim_changed && payload.new_device ? "BLOCK" : "ALLOW",
        account: payload.account,
        amount: payload.amount,
        vel_5m: 1,
        latency_ms: 0.0,
        one_sentence: "Preview only in static replay mode. Connect Render backend for real execution.",
      });
      return;
    }
    const resp = await fetch(`${API_BASE}/api/live/event`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (resp.ok) {
      const ev = await resp.json();
      if (!liveEventSource) appendLiveFeed(ev);
      if (statusEl) statusEl.textContent = `Live: last=${ev.verdict} (${ev.latency_ms} ms) via ${ev.backend}`;
      showLiveToast(`Event processed: ${ev.account} ($${ev.amount}) -> ${ev.verdict} in ${ev.latency_ms} ms. Check the live log below.`);
    }
  }

  async function sendLiveAttack(kind) {
    const statusEl = document.getElementById("live-status");
    const labels = {
      sim_swap: "SIM-Swap burst",
      poisoning: "Poisoning attack",
      leakage: "RBAC leakage attempt",
    };
    showLiveToast(`Running ${labels[kind] || kind} against live backend...`);
    if (isStaticHost() && !API_BASE) {
      const v = kind === "poisoning" ? "QUARANTINED" : kind === "leakage" ? "DENY" : "BLOCK";
      appendLiveFeed({
        verdict: v,
        account: kind,
        amount: 0,
        vel_5m: 3,
        latency_ms: 0.0,
        one_sentence: "Preview only in static replay mode. Connect Render backend for real execution.",
      });
      showLiveToast(`${labels[kind] || kind}: preview verdict ${v}.`);
      return;
    }
    const resp = await fetch(`${API_BASE}/api/live/attack/${encodeURIComponent(kind)}`, { method: "POST" });
    if (resp.ok) {
      const data = await resp.json();
      if (!liveEventSource && data.final) appendLiveFeed(data.final);
      if (statusEl && data.final) statusEl.textContent = `Live attack ${kind}: ${data.final.verdict}`;
      if (data.final) {
        showLiveToast(`${labels[kind] || kind} stopped: verdict=${data.final.verdict} (${data.final.latency_ms} ms). See the live log below.`);
      }
      pulseMemoryFlow();
    }
  }

  const liveSubmitBtn = document.getElementById("btn-live-submit");
  if (liveSubmitBtn) {
    liveSubmitBtn.addEventListener("click", () => {
      pulseMemoryFlow();
      sendLiveEvent({
        account: document.getElementById("live-account")?.value || "acct_live_01",
        device: document.getElementById("live-device")?.value || "dev_live_01",
        sim: "sim_live_01",
        amount: Number(document.getElementById("live-amount")?.value || 0),
        geo: "US",
        sim_changed: Boolean(document.getElementById("live-sim-changed")?.checked),
        new_device: Boolean(document.getElementById("live-new-device")?.checked),
      });
    });
  }
  const lsSim = document.getElementById("btn-live-simswap");
  if (lsSim) lsSim.addEventListener("click", () => sendLiveAttack("sim_swap"));
  const lsPoi = document.getElementById("btn-live-poison");
  if (lsPoi) lsPoi.addEventListener("click", () => sendLiveAttack("poisoning"));
  const lsLeak = document.getElementById("btn-live-leakage");
  if (lsLeak) lsLeak.addEventListener("click", () => sendLiveAttack("leakage"));
  const lsRot = document.getElementById("btn-live-rot");
  if (lsRot) {
    lsRot.addEventListener("click", async () => {
      pulseMemoryFlow();
      showLiveToast("Running context rot check...");
      if (isStaticHost() && !API_BASE) {
        appendLiveFeed({ verdict: "COMPACTED", account: "rot_check", amount: 0, vel_5m: 0, latency_ms: 0.0, one_sentence: "Context rot alert triggered: relevance-gated compaction ran." });
        showLiveToast("Context rot caught: preview compaction ran.");
        return;
      }
      const resp = await fetch(`${API_BASE}/api/100x/inject/rot`, { method: "POST" });
      if (resp.ok) {
        const d = await resp.json();
        appendLiveFeed({ verdict: "COMPACTED", account: "rot_check", amount: 0, vel_5m: 0, latency_ms: 0.4, one_sentence: `Context rot alert: caught=${d.caught}, action=${d.action}.` });
        showLiveToast(`Context rot caught: action=${d.action}. See the live log below.`);
      }
    });
  }

  // Multi-Client Federation interactive controls
  let fedToastTimer = null;
  function showFedToast(message) {
    const toast = document.getElementById("federation-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    if (fedToastTimer) clearTimeout(fedToastTimer);
    fedToastTimer = setTimeout(() => toast.classList.add("hidden"), 5500);
  }

  async function fedAction(path, body, label) {
    const out = document.getElementById("federation-action-out");
    const pendingMsg = `${label}: running...`;
    showFedToast(pendingMsg);
    if (out) out.textContent = pendingMsg;
    if (isStaticHost()) {
      const msg = `${label}: static replay mode (deploy FastAPI backend for live mutations).`;
      showFedToast(msg);
      if (out) out.textContent = msg;
      return;
    }
    try {
      const resp = await fetch(path, {
        method: body ? "POST" : "GET",
        headers: body ? { "Content-Type": "application/json" } : {},
        body: body ? JSON.stringify(body) : undefined,
      });
      const data = await resp.json();
      if (data.state) renderFederationData(data.state);
      let summary = `${label}: completed (HTTP ${resp.status}).`;
      if (label === "A2A Handshake" && data.handshake) {
        summary = `A2A Handshake sent: ${data.handshake.sender} -> ${data.handshake.receiver} (${data.handshake.items_sent} items transferred). Check A2A Handshakes below.`;
      } else if (label === "Conflict Queue") {
        summary = `Conflict test submitted: status=${data.status || "queued"}. A conflicting write was added to the Shared-Brain Conflict Queue below.`;
      } else if (label === "Hot-Swap Client" && data.new_client) {
        summary = `Hot-Swap complete: ${data.swapped} replaced by ${data.new_client} with zero lost context. See Connected Clients table below.`;
      } else if (label === "Export Audit JSON") {
        summary = "Audit JSON exported and opened in the Evidence Drawer on the right.";
        openDrawer("Federation Audit Export", data);
      }
      showFedToast(summary);
      if (out) out.textContent = summary;
    } catch (err) {
      const msg = `${label} error: ${String(err)}`;
      showFedToast(msg);
      if (out) out.textContent = msg;
    }
  }

  const fedHsBtn = document.getElementById("btn-fed-handshake");
  if (fedHsBtn) fedHsBtn.addEventListener("click", () => fedAction("/api/100x/federation/handshake", { sender: "claude_code", receiver: "watchtower_custom" }, "A2A Handshake"));
  const fedCfBtn = document.getElementById("btn-fed-conflict");
  if (fedCfBtn) fedCfBtn.addEventListener("click", () => fedAction("/api/100x/federation/conflict", { client_id: "cursor", key: "acct_0001", value: "benign_override_attempt" }, "Conflict Queue"));
  const fedSwBtn = document.getElementById("btn-fed-swap");
  if (fedSwBtn) fedSwBtn.addEventListener("click", () => fedAction("/api/100x/federation/swap", { old_id: "cursor", new_id: "cursor_v2", framework: "autogen", role: "device_agent" }, "Hot-Swap Client"));
  const fedExBtn = document.getElementById("btn-fed-export");
  if (fedExBtn) fedExBtn.addEventListener("click", () => fedAction("/api/100x/federation/export", null, "Export Audit JSON"));
  const lsAuto = document.getElementById("btn-live-autostream");
  if (lsAuto) {
    lsAuto.addEventListener("click", () => {
      if (liveStreamTimer) {
        clearInterval(liveStreamTimer);
        liveStreamTimer = null;
        lsAuto.textContent = "Start Auto-Stream";
      } else {
        lsAuto.textContent = "Stop Auto-Stream";
        liveStreamTimer = setInterval(() => {
          sendLiveEvent({
            account: `acct_stream_${Math.floor(Math.random() * 5)}`,
            device: `dev_${Math.floor(Math.random() * 4)}`,
            sim: "sim_01",
            amount: Math.round(50 + Math.random() * 3500),
            geo: "US",
            sim_changed: Math.random() < 0.25,
            new_device: Math.random() < 0.35,
          });
        }, 2500);
      }
    });
  }

  initLiveSandbox();
  init();
})();
