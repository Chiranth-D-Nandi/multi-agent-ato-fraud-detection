(function () {
  "use strict";

  const state = {
    replay: null,
    summary: null,
    sessionsSummary: null,
    learning: null,
    selflearning: null,
    currentScenarioId: "S1",
    stepIdx: 0,
    playTimer: null,
    subtab: "signals",
    shortMode: false,
    agents: [],
    selectedAgent: null,
    lastLiveEvent: null,
    lastAttackKind: "sim_swap",
    frameworks: { langgraph: "offline", autogen: "offline", crewai: "offline" },
    federationClients: [],
    demoPlaying: false,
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

  const VERDICT_WORD = {
    BLOCK: "BLOCKED",
    ALLOW: "ALLOWED",
    STEP_UP: "STEP-UP",
    QUARANTINED: "QUARANTINED",
    DENY: "DENIED",
    COMPACTED: "COMPACTED",
    LEAK: "LEAK",
  };

  const AGENT_RECT_ID = {
    login_agent: "ag-login",
    device_agent: "ag-device",
    support_agent: "ag-support",
    transaction_agent: "ag-transaction",
    lead_investigator: "ag-lead",
  };

  const AGENT_COUNT_ID = {
    login_agent: "cnt-login",
    device_agent: "cnt-device",
    support_agent: "cnt-support",
    transaction_agent: "cnt-transaction",
    lead_investigator: "cnt-lead",
  };

  const AGENT_EDGE_ID = {
    login_agent: "edge-login-sig",
    device_agent: "edge-dev-sig",
    support_agent: "edge-sup-sig",
    transaction_agent: "edge-txn-sig",
    lead_investigator: "edge-sig-lead",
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

  function formatUsd(val) {
    const n = Number(val || 0);
    if (!Number.isFinite(n)) return "$0";
    return n >= 1000 ? `$${Math.round(n).toLocaleString()}` : `$${n.toFixed(n % 1 === 0 ? 0 : 2)}`;
  }

  function openDrawer(title, payload, svgHtml) {
    const drawer = document.getElementById("evidence-drawer");
    document.getElementById("drawer-title").textContent = title;
    const svgWrap = document.getElementById("drawer-svg-wrap");
    if (svgWrap) svgWrap.innerHTML = svgHtml || "";
    document.getElementById("drawer-body").textContent =
      typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
    drawer.classList.remove("hidden");
  }

  function closeDrawer() {
    document.getElementById("evidence-drawer").classList.add("hidden");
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
        `Action: ${outcome} on ${card.decision_id}.\nStatic mode is read-only. Connect the FastAPI backend to execute live POST /api/feedback -> propose -> approve.`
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
      openDrawer(resp.ok ? "Feedback Recorded" : "Feedback Rejected (Anti-Forgery Gate)", data);
    } catch (err) {
      openDrawer("Feedback Error", String(err));
    }
  }

  function showToast(msg) {
    const toast = document.getElementById("toast");
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.remove("hidden");
  }

  function badgeClass(val) {
    const up = String(val || "").toUpperCase();
    if (up === "ALLOW" || up === "PASS") return "badge badge-ALLOW";
    if (up === "STEP_UP") return "badge badge-STEP_UP";
    if (up === "BLOCK" || up === "DENY" || up === "FAIL" || up === "QUARANTINED") return "badge badge-BLOCK";
    return "badge badge-NEUTRAL";
  }

  function humanCardTitle(card) {
    const action = String(card.action || "ALLOW").toUpperCase();
    const who = card.account_id ? `Account ${card.account_id.slice(-4)}` : "Case decision";
    if (card.rings && card.rings.length > 0) return `Fraud ring check on ${who}`;
    if (action === "BLOCK") return `Blocked takeover attempt on ${who}`;
    if (action === "STEP_UP") return `Extra verification on ${who}`;
    if (action === "DENY") return `Access denied on ${who}`;
    return `Reviewed activity on ${who}`;
  }

  function renderCard(card) {
    const allClaims = card.claims || [];
    const shownClaims = state.shortMode ? allClaims.slice(0, 2) : allClaims;
    const claimsEl = el("ul", { className: "claims-list" }, shownClaims.map((c) => el("li", { textContent: c })));

    // Humanized primary chips (max 3 proof chips)
    const primaryChips = [];
    const evIds = card.evidence_event_ids || [];
    const sqlChecks = card.sql_checks || [];
    const memIds = card.memory_ids || [];
    const rings = card.rings || [];

    if (rings.length > 0) {
      const rg = rings[0];
      primaryChips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `ring:${rg.key} (${rg.accounts})`,
          onClick: () => openDrawer(`Fraud Ring ${rg.ring_id}`, rg, rg.svg || ""),
        })
      );
    }
    if (evIds.length > 0 && primaryChips.length < 3) {
      primaryChips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: `${evIds.length} event clue${evIds.length === 1 ? "" : "s"}`,
          onClick: () => openDrawer(`Event clues (${evIds.length})`, evIds.map((eid) => findEvent(eid))),
        })
      );
    }
    if (sqlChecks.length > 0 && primaryChips.length < 3) {
      primaryChips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: "SQL velocity check",
          onClick: () => openDrawer(`SQL Checks`, sqlChecks),
        })
      );
    }
    if (memIds.length > 0 && primaryChips.length < 3) {
      primaryChips.push(
        el("button", {
          type: "button",
          className: "chip",
          textContent: "Shared memory hit",
          onClick: () => openDrawer(`Shared Memory (${memIds.length})`, { memory_ids: memIds, datapack: "signals" }),
        })
      );
    }

    primaryChips.push(
      el("button", {
        type: "button",
        className: "chip chip-primary",
        textContent: "Fork this decision",
        onClick: () => openForkPanel(card),
      })
    );
    primaryChips.push(
      el("button", {
        type: "button",
        className: "chip",
        textContent: "Confirm fraud",
        onClick: () => submitCardFeedback(card, "confirmed_fraud"),
      })
    );
    primaryChips.push(
      el("button", {
        type: "button",
        className: "chip",
        textContent: "False positive",
        onClick: () => submitCardFeedback(card, "confirmed_benign"),
      })
    );

    // Raw audit chips tucked cleanly inside an expander
    const rawChips = [];
    evIds.forEach((eid) => {
      rawChips.push(
        el("button", {
          type: "button",
          className: "chip chip-mono",
          textContent: `event:${eid}`,
          onClick: () => openDrawer(`Event ${eid}`, { event_id: eid, source: "synthetic stream", scenario_event: findEvent(eid) }),
        })
      );
    });
    sqlChecks.forEach((sq) => {
      rawChips.push(
        el("button", {
          type: "button",
          className: "chip chip-mono",
          textContent: `sql:${sq.query}`,
          onClick: () => openDrawer(`SQL ${sq.query}`, sq),
        })
      );
    });
    memIds.forEach((mid) => {
      rawChips.push(
        el("button", {
          type: "button",
          className: "chip chip-mono",
          textContent: `memory:${mid}`,
          onClick: () => openDrawer(`Memory ${mid}`, { memory_id: mid, datapack: "signals" }),
        })
      );
    });
    if (card.artifact_id) {
      rawChips.push(
        el("button", {
          type: "button",
          className: "chip chip-mono",
          textContent: `artifact:${card.artifact_id}`,
          onClick: () => openDrawer(`Artifact ${card.artifact_id}`, card),
        })
      );
    }
    if (card.account_id) {
      rawChips.push(
        el("button", {
          type: "button",
          className: "chip chip-mono",
          textContent: `acct:${card.account_id}`,
          onClick: () => openCaseTimeline(card.account_id),
        })
      );
    }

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

    const cardChildren = [
      el("div", { className: "card-head" }, [
        el("span", { className: "card-title-human", textContent: humanCardTitle(card) }),
        el("span", {}, headBadges),
      ]),
      el("p", { style: "margin:0.2rem 0 0.35rem 0;font-weight:500;", textContent: card.summary || card.primary_reason || "" }),
      claimsEl,
      el("div", { className: "chips" }, primaryChips),
    ];

    if (rawChips.length > 0) {
      cardChildren.push(
        el("details", { className: "raw-details" }, [
          el("summary", { textContent: `+${rawChips.length} raw IDs & audit links (${card.decision_id})` }),
          el("div", { className: "chips", style: "margin-top:0.35rem;" }, rawChips),
        ])
      );
    }

    return el("article", { className: "trace-card" }, cardChildren);
  }

  async function openForkPanel(card) {
    const isBlock = ["BLOCK", "QUARANTINED"].includes(String(card.action || "").toUpperCase());
    const payload = {
      decision_id: card.decision_id || "live_fork",
      original_verdict: card.action || "BLOCK",
      orig_sim_changed: isBlock,
      orig_vel_5m: isBlock ? 5 : 1,
      orig_new_device: true,
      sim_changed: false,
      vel_5m: 1,
      new_device: true,
    };
    if (isStaticHost()) {
      openDrawer(`Fork Decision: ${payload.decision_id}`, {
        decision_id: payload.decision_id,
        original: { verdict: payload.original_verdict },
        forked: { verdict: "ALLOW", score: 0.2 },
        changed: payload.original_verdict !== "ALLOW",
        note: "Static replay preview. Connect FastAPI backend for live counterfactual rerun.",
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
        `Fork Diff (${data.original.verdict} -> ${data.forked.verdict})`,
        data
      );
    } catch (err) {
      openDrawer(`Fork Error`, { error: String(err) });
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
          ? `Step ${ev.seq || idx + 1}: ${human} (${ev.channel || "gov"})`
          : `Step ${idx + 1}: ${human}`;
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
        ? `At this step: ${humanEventLabel(curEv)} via ${curEv.channel || "governance"}`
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
                  } catch (_) {}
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
    metaEl.textContent = `${s.seeds_mode} sweep · ${s.n_seeds} seeds x ${s.arms.length} arms · cost=${s.cost_status}`;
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
          "All three arms stop 12 of 12 planted ATOs before final payout. The difference is speed: lower median lead steps means earlier interception.",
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
    const target = tabName === "home-tour" ? "home" : (valid.includes(tabName) ? tabName : "replay");
    const isDocs = ["home", "memory", "learning", "architecture"].includes(target);
    valid.forEach((t) => {
      const panel = document.getElementById(`tab-${t}`);
      if (panel) panel.classList.toggle("hidden", t !== target);
    });
    document.querySelectorAll(".tab").forEach((a) => {
      const dt = a.getAttribute("data-tab");
      const active = dt === target || (dt === "docs" && isDocs);
      a.classList.toggle("active", active);
    });
    if (tabName === "home-tour") {
      const tour = document.getElementById("home-tour");
      if (tour) tour.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  // =========================================================
  // LIVE 5-AGENT STAGE, INSPECTOR, VERDICT PANEL & DEMO
  // =========================================================
  function renderClientsStrip() {
    const strip = document.getElementById("clients-strip");
    if (!strip) return;
    const rows = [
      { name: "Claude Code", role: "Login watcher", fw: "langgraph", fwLabel: "LangGraph" },
      { name: "Cursor", role: "Device watcher", fw: "autogen", fwLabel: "AutoGen" },
      { name: "Watchtower Agent", role: "Lead Investigator", fw: "crewai", fwLabel: "CrewAI" },
    ];
    strip.innerHTML = "";
    rows.forEach((r) => {
      const st = state.frameworks[r.fw] || "offline";
      const isOnline = st === "available";
      const cls = isOnline ? "fw-pill online" : "fw-pill offline";
      strip.appendChild(
        el("div", { className: "client-chip" }, [
          el("div", { className: "cc-top" }, [
            el("span", { className: "cc-name", textContent: r.name }),
            el("span", { className: cls, textContent: isOnline ? "online" : st }),
          ]),
          el("span", { className: "cc-fw", textContent: `${r.role} · ${r.fwLabel}` }),
        ])
      );
    });
  }

  function renderAgentInspector(codeName) {
    const ag = state.agents.find((a) => a.code_name === codeName);
    const nameEl = document.getElementById("insp-name");
    const descEl = document.getElementById("insp-desc");
    const badgeEl = document.getElementById("insp-badge");
    if (!ag || !nameEl || !descEl || !badgeEl) return;
    state.selectedAgent = codeName;
    document.querySelectorAll(".agent-node rect").forEach((r) => r.classList.remove("is-selected"));
    const rectId = AGENT_RECT_ID[codeName];
    const rect = rectId ? document.getElementById(rectId) : null;
    if (rect) rect.classList.add("is-selected");

    const fedText = ag.federation && ag.federation.client_id
      ? `Federated via ${ag.federation.client_id} (${ag.federation.framework})`
      : "Runs inside the fraud pipeline";
    nameEl.textContent = `${ag.plain_name} (${ag.channel} channel)`;
    descEl.textContent = `${ag.job} Last signal: ${ag.last_signal}. ${fedText}.`;
    badgeEl.textContent = `${ag.signals_emitted} signal${ag.signals_emitted === 1 ? "" : "s"}`;
  }

  function updateAgentSvgCounts() {
    state.agents.forEach((ag) => {
      const cid = AGENT_COUNT_ID[ag.code_name];
      const node = cid ? document.getElementById(cid) : null;
      if (!node) return;
      node.textContent = ag.code_name === "lead_investigator"
        ? `${ag.signals_emitted} decision${ag.signals_emitted === 1 ? "" : "s"}`
        : String(ag.signals_emitted);
    });
    if (state.selectedAgent) renderAgentInspector(state.selectedAgent);
  }

  async function refreshAgents() {
    if (isStaticHost()) return;
    try {
      const resp = await fetch(`${API_BASE}/api/agents`);
      if (!resp.ok) return;
      state.agents = await resp.json();
      updateAgentSvgCounts();
    } catch (_) {}
  }

  function highlightAgentStep(agentCode, humanText) {
    const cap = document.getElementById("stage-caption");
    if (cap && humanText) cap.textContent = humanText;
    const rectId = AGENT_RECT_ID[agentCode];
    const edgeId = AGENT_EDGE_ID[agentCode];
    if (rectId) {
      const rect = document.getElementById(rectId);
      if (rect) {
        rect.classList.add("is-active");
        setTimeout(() => rect.classList.remove("is-active"), 900);
      }
    }
    if (edgeId) {
      const edge = document.getElementById(edgeId);
      if (edge) {
        edge.classList.remove("pulsing");
        void edge.getBoundingClientRect();
        edge.classList.add("pulsing");
      }
    }
  }

  function pulseMemoryFlow() {
    document.querySelectorAll("#memory-flow-svg .flow-edge").forEach((edge, idx) => {
      edge.classList.remove("pulsing");
      void edge.getBoundingClientRect();
      setTimeout(() => edge.classList.add("pulsing"), idx * 90);
    });
  }

  function updateVerdictPanel(ev) {
    if (!ev) return;
    state.lastLiveEvent = ev;
    const panel = document.getElementById("verdict-panel");
    const wordEl = document.getElementById("verdict-word");
    const sentEl = document.getElementById("verdict-sentence");
    const amtEl = document.getElementById("verdict-amount");
    const latEl = document.getElementById("verdict-latency");
    const caughtEl = document.getElementById("verdict-caught-by");
    const memBanner = document.getElementById("memory-banner");

    const v = String(ev.verdict || "ALLOW").toUpperCase();
    if (panel) panel.className = `verdict-panel state-${v}`;
    if (wordEl) wordEl.textContent = VERDICT_WORD[v] || v;
    if (sentEl) sentEl.textContent = ev.one_sentence || "Decision completed.";
    if (amtEl) amtEl.textContent = formatUsd(ev.amount);
    if (latEl) latEl.textContent = ev.latency_ms !== undefined ? `${ev.latency_ms} ms` : "-";
    if (caughtEl) {
      caughtEl.innerHTML = "";
      (ev.caught_by || ["Lead Investigator"]).forEach((name) => {
        caughtEl.appendChild(el("span", { className: "caught-chip", textContent: name }));
      });
    }
    if (memBanner) {
      if (ev.memory_active === false) {
        memBanner.className = "memory-banner";
        memBanner.textContent = "Shared memory erased for this account: watch the verdict weaken.";
      } else if (ev.demo_beat === "memory_restored") {
        memBanner.className = "memory-banner restored";
        memBanner.textContent = "Shared memory restored: full protection is back.";
      } else {
        memBanner.className = "memory-banner hidden";
      }
    }
  }

  function updateHeaderCounters(snap) {
    if (!snap) return;
    const evEl = document.getElementById("hdr-events");
    const stEl = document.getElementById("hdr-stopped");
    if (evEl && snap.total_events !== undefined) evEl.textContent = String(snap.total_events);
    if (stEl && snap.stopped_amount_usd !== undefined) stEl.textContent = formatUsd(snap.stopped_amount_usd);
    if (snap.frameworks) {
      state.frameworks = snap.frameworks;
      renderClientsStrip();
    }
  }

  function appendLiveFeed(ev) {
    const feed = document.getElementById("live-feed");
    if (!feed || !ev) return;
    feed.querySelectorAll("li.empty-state").forEach((n) => n.remove());
    const acct = ev.account_masked || (ev.account ? `Account ending ${String(ev.account).slice(-4)}` : "Account");
    const rawBlock = el("details", { className: "raw-details" }, [
      el("summary", { textContent: "Raw data" }),
      el("pre", { textContent: JSON.stringify(ev, null, 2) }),
    ]);
    const item = el("li", {}, [
      el("div", { className: "lf-row" }, [
        el("div", { className: "lf-main" }, [
          el("span", { className: badgeClass(ev.verdict), textContent: VERDICT_WORD[ev.verdict] || ev.verdict }),
          el("strong", { textContent: acct }),
          el("span", { textContent: formatUsd(ev.amount) }),
          el("span", { textContent: ev.one_sentence || "" }),
        ]),
        el("span", { className: "meta-line", style: "margin:0;", textContent: `${ev.latency_ms ?? 0} ms` }),
      ]),
      rawBlock,
    ]);
    feed.prepend(item);
    while (feed.children.length > 15) feed.removeChild(feed.lastChild);
  }

  // =========================================================
  // FEDERATION & EXECUTIONS VIEWER
  // =========================================================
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
    state.federationClients = data.clients || [];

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

  async function renderFederationExecutions() {
    const grid = document.getElementById("fed-exec-grid");
    if (!grid) return;
    if (isStaticHost()) {
      grid.innerHTML = "";
      ["langgraph", "autogen", "crewai"].forEach((fw) => {
        grid.appendChild(
          el("div", { className: "exec-card" }, [
            el("div", { className: "ex-head" }, [
              el("strong", { textContent: fw }),
              el("span", { className: "badge badge-NEUTRAL", textContent: "offline" }),
            ]),
            el("div", { className: "meta-line", textContent: "Static replay mode: connect FastAPI backend to probe optional runtimes." }),
          ])
        );
      });
      return;
    }
    try {
      const resp = await fetch(`${API_BASE}/api/100x/federation/executions`);
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.frameworks) {
        state.frameworks = data.frameworks;
        renderClientsStrip();
      }
      grid.innerHTML = "";
      ["langgraph", "autogen", "crewai"].forEach((fw) => {
        const st = (data.frameworks && data.frameworks[fw]) || "offline";
        const runs = data[fw] || [];
        const latest = runs[0];
        let detail = st === "available"
          ? "Runtime active and ready. Click Run above to execute a deterministic trace."
          : "Runtime offline in this environment.";
        if (latest) {
          if (fw === "langgraph") {
            detail = `Latest run: ${latest.verdict} (score=${latest.score}) across ${(latest.nodes || []).length} graph nodes in ${latest.duration_ms} ms.`;
          } else if (fw === "autogen") {
            detail = `Latest run: ${(latest.messages || []).length} round-robin messages in ${latest.duration_ms} ms. Verdict: ${latest.verdict || "BLOCK"}.`;
          } else if (fw === "crewai") {
            detail = `Latest run: ${(latest.tasks || []).length} sequential tasks in ${latest.duration_ms} ms. ${latest.summary || ""}`;
          }
        }
        grid.appendChild(
          el("div", { className: "exec-card" }, [
            el("div", { className: "ex-head" }, [
              el("strong", { textContent: fw }),
              el("span", { className: st === "available" ? "badge badge-ALLOW" : "badge badge-STEP_UP", textContent: st === "available" ? "online" : st }),
            ]),
            el("div", { className: "meta-line", textContent: detail }),
            latest
              ? el("details", { className: "raw-details" }, [
                  el("summary", { textContent: "View execution trace" }),
                  el("pre", { textContent: JSON.stringify(latest, null, 2) }),
                ])
              : null,
          ])
        );
      });
    } catch (_) {}
  }

  async function renderFederation() {
    try {
      const url = isStaticHost() ? "./data/federation.json" : "/api/100x/federation";
      const resp = await fetch(url);
      if (resp.ok) {
        renderFederationData(await resp.json());
      } else {
        const fallback = await fetch("./data/federation.json");
        if (fallback.ok) renderFederationData(await fallback.json());
      }
    } catch (_) {}
    renderFederationExecutions();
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
        sandbox: "Sandbox case: verdict BLOCK (static replay).",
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
      out.textContent = JSON.stringify(await resp.json());
    } catch (err) {
      out.textContent = `100x API error: ${String(err)}`;
    }
  }

  async function refreshLiveLearning() {
    const panel = document.getElementById("live-learning-panel");
    if (!panel) return;
    if (isStaticHost()) {
      panel.textContent = "Static replay mode (read-only). Connect FastAPI backend for live Confirm -> Propose -> Approve.";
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
            el("span", { textContent: `${fb.feedback_id} · ${fb.outcome}` }),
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

  // =========================================================
  // LIVE ENGINE, SSE, 60-SECOND DEMO & EVENT WIRING
  // =========================================================
  const API_BASE = window.WATCHTOWER_API_BASE || "";
  let liveStreamTimer = null;
  let liveEventSource = null;
  let liveToastTimer = null;
  let fedToastTimer = null;

  function showLiveToast(message) {
    const toast = document.getElementById("live-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    if (liveToastTimer) clearTimeout(liveToastTimer);
    liveToastTimer = setTimeout(() => toast.classList.add("hidden"), 4500);
  }

  function showFedToast(message) {
    const toast = document.getElementById("federation-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    if (fedToastTimer) clearTimeout(fedToastTimer);
    fedToastTimer = setTimeout(() => toast.classList.add("hidden"), 5500);
  }

  async function initLiveSandbox() {
    const statusEl = document.getElementById("live-status");
    const dotEl = document.getElementById("live-dot");
    renderClientsStrip();
    if (!statusEl) return;
    if (isStaticHost() && !API_BASE) {
      statusEl.textContent = "Static replay";
      if (dotEl) dotEl.classList.add("warn");
      return;
    }
    try {
      const resp = await fetch(`${API_BASE}/api/live/state`);
      if (!resp.ok) {
        statusEl.textContent = `HTTP ${resp.status}`;
        if (dotEl) dotEl.classList.add("warn");
        return;
      }
      const snap = await resp.json();
      statusEl.textContent = snap.neon_connected ? "Neon Postgres" : snap.backend;
      if (dotEl) dotEl.classList.remove("warn");
      updateHeaderCounters(snap);
      (snap.recent_events || []).slice(0, 8).reverse().forEach(appendLiveFeed);
      if (snap.recent_events && snap.recent_events.length > 0) {
        updateVerdictPanel(snap.recent_events[0]);
      }
      refreshAgents();
      if (typeof EventSource !== "undefined") {
        liveEventSource = new EventSource(`${API_BASE}/api/live/stream`);
        liveEventSource.onmessage = (msg) => {
          try {
            const parsed = JSON.parse(msg.data);
            if (parsed.type === "agent_step") {
              highlightAgentStep(parsed.agent, parsed.human_text);
            } else if (parsed.type === "decision" && parsed.event) {
              appendLiveFeed(parsed.event);
              updateVerdictPanel(parsed.event);
              refreshAgents();
            }
          } catch (_) {}
        };
      }
    } catch (_) {
      statusEl.textContent = "Waking backend";
      if (dotEl) dotEl.classList.add("warn");
    }
  }

  async function refreshLiveStateOnly() {
    if (isStaticHost() && !API_BASE) return;
    try {
      const resp = await fetch(`${API_BASE}/api/live/state`);
      if (resp.ok) updateHeaderCounters(await resp.json());
    } catch (_) {}
  }

  async function sendLiveEvent(payload) {
    pulseMemoryFlow();
    if (isStaticHost() && !API_BASE) {
      const preview = {
        verdict: payload.sim_changed && payload.new_device ? "BLOCK" : "ALLOW",
        account_masked: "Preview account",
        amount: payload.amount,
        latency_ms: 0,
        caught_by: ["Lead Investigator"],
        one_sentence: "Preview only in static replay mode. Connect the FastAPI backend for live execution.",
      };
      appendLiveFeed(preview);
      updateVerdictPanel(preview);
      return;
    }
    const resp = await fetch(`${API_BASE}/api/live/event`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (resp.ok) {
      const ev = await resp.json();
      if (!liveEventSource) {
        appendLiveFeed(ev);
        updateVerdictPanel(ev);
      }
      refreshLiveStateOnly();
      refreshAgents();
      showLiveToast(`Verdict: ${VERDICT_WORD[ev.verdict] || ev.verdict} (${ev.latency_ms} ms)`);
    }
  }

  async function sendLiveAttack(kind) {
    state.lastAttackKind = kind;
    document.querySelectorAll(".scenario-btn").forEach((b) => {
      b.classList.toggle("active-scenario", b.getAttribute("data-attack") === kind);
    });
    pulseMemoryFlow();
    const cap = document.getElementById("stage-caption");
    const labels = {
      sim_swap: "SIM-swap attack",
      poisoning: "Poison the memory",
      leakage: "Sneak a peek",
      normal: "Normal customer",
    };
    if (cap) cap.textContent = `Running ${labels[kind] || kind}...`;

    if (isStaticHost() && !API_BASE) {
      const v = kind === "poisoning" ? "QUARANTINED" : kind === "leakage" ? "DENY" : kind === "normal" ? "ALLOW" : "BLOCK";
      const preview = {
        verdict: v,
        account_masked: kind === "normal" ? "Account ending 0104" : "Preview account",
        amount: kind === "normal" ? 120 : kind === "sim_swap" ? 3250 : 0,
        latency_ms: 0,
        caught_by: kind === "sim_swap" ? ["Login watcher", "Device watcher", "Transaction watcher"] : ["Lead Investigator"],
        one_sentence: `Static preview verdict: ${VERDICT_WORD[v] || v}. Connect the FastAPI backend for real execution.`,
      };
      appendLiveFeed(preview);
      updateVerdictPanel(preview);
      return;
    }

    const resp = await fetch(`${API_BASE}/api/live/attack/${encodeURIComponent(kind)}`, { method: "POST" });
    if (resp.ok) {
      const data = await resp.json();
      if (data.final) {
        if (!liveEventSource) {
          appendLiveFeed(data.final);
          updateVerdictPanel(data.final);
        }
        if (cap) cap.textContent = `${labels[kind] || kind}: ${VERDICT_WORD[data.final.verdict] || data.final.verdict}`;
        showLiveToast(`${labels[kind] || kind} -> ${VERDICT_WORD[data.final.verdict] || data.final.verdict} (${data.final.latency_ms} ms)`);
      }
      refreshLiveStateOnly();
      refreshAgents();
    }
  }

  async function run60SecondDemo() {
    if (state.demoPlaying) return;
    const btn = document.getElementById("btn-demo-60s");
    const stepper = document.getElementById("demo-stepper");
    if (!stepper) return;
    state.demoPlaying = true;
    if (btn) btn.textContent = "Running demo...";
    stepper.classList.remove("hidden");
    stepper.innerHTML = "";

    let beats = [];
    if (isStaticHost() && !API_BASE) {
      beats = [
        { beat: 1, label: "Normal customer", verdict: "ALLOW", event: { verdict: "ALLOW", amount: 120, latency_ms: 0, one_sentence: "Preview: normal customer allowed.", caught_by: ["Lead Investigator"], memory_active: true } },
        { beat: 2, label: "SIM-swap attack", verdict: "BLOCK", event: { verdict: "BLOCK", amount: 3250, latency_ms: 0, one_sentence: "Preview: SIM-swap burst blocked.", caught_by: ["Login watcher", "Device watcher"], memory_active: true } },
        { beat: 3, label: "Poisoning attempt", verdict: "QUARANTINED", event: { verdict: "QUARANTINED", amount: 500, latency_ms: 0, one_sentence: "Preview: poisoned rule quarantined.", caught_by: ["Lead Investigator"], memory_active: true } },
        { beat: 4, label: "Leakage attempt", verdict: "DENY", event: { verdict: "DENY", amount: 0, latency_ms: 0, one_sentence: "Preview: unauthorized read denied.", caught_by: ["Lead Investigator"], memory_active: true } },
        { beat: 5, label: "Memory erased", verdict: "ALLOW", event: { verdict: "ALLOW", amount: 3250, latency_ms: 0, one_sentence: "Preview: memory erased so replay slips through.", caught_by: ["Lead Investigator"], memory_active: false } },
        { beat: 6, label: "Memory restored", verdict: "BLOCK", event: { verdict: "BLOCK", amount: 3250, latency_ms: 0, one_sentence: "Preview: memory restored so takeover is blocked again.", caught_by: ["Login watcher", "Device watcher"], memory_active: true, demo_beat: "memory_restored" } },
      ];
    } else {
      try {
        const resp = await fetch(`${API_BASE}/api/100x/demo/run`, { method: "POST" });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const data = await resp.json();
        beats = data.beats || [];
      } catch (err) {
        showLiveToast(`Demo error: ${String(err)}`);
        state.demoPlaying = false;
        if (btn) btn.textContent = "Run the 60-second demo";
        return;
      }
    }

    beats.forEach((b) => {
      stepper.appendChild(
        el("div", { className: "beat-pill", id: `beat-pill-${b.beat}` }, [
          el("span", { className: "bt-num", textContent: `Beat ${b.beat}` }),
          el("span", { className: "bt-name", textContent: b.label }),
          el("span", { className: badgeClass(b.verdict), textContent: VERDICT_WORD[b.verdict] || b.verdict }),
        ])
      );
    });

    for (let i = 0; i < beats.length; i += 1) {
      const b = beats[i];
      document.querySelectorAll(".beat-pill").forEach((n) => n.classList.remove("active"));
      const activePill = document.getElementById(`beat-pill-${b.beat}`);
      if (activePill) activePill.classList.add("active");
      const cap = document.getElementById("stage-caption");
      if (cap) cap.textContent = `Beat ${b.beat}/6: ${b.label} -> ${VERDICT_WORD[b.verdict] || b.verdict}`;
      pulseMemoryFlow();
      if (b.event) updateVerdictPanel(b.event);
      await new Promise((res) => setTimeout(res, 900));
    }

    refreshLiveStateOnly();
    refreshAgents();
    showLiveToast("60-second demo complete: watch Beat 5 (memory erased) vs Beat 6 (memory restored).");
    state.demoPlaying = false;
    if (btn) btn.textContent = "Run the 60-second demo";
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
        summary = `A2A Handshake sent: ${data.handshake.sender} -> ${data.handshake.receiver} (${data.handshake.items_sent} items).`;
      } else if (label === "Conflict Queue") {
        summary = `Conflict test submitted: status=${data.status || "queued"}.`;
      } else if (label === "Hot-Swap Client" && data.new_client) {
        summary = `Hot-Swap complete: ${data.swapped} replaced by ${data.new_client}.`;
      } else if (label === "Export Audit JSON") {
        summary = "Audit JSON exported and opened in the Evidence Drawer.";
        openDrawer("Federation Audit Export", data);
      } else if (data.reason) {
        summary = `${label}: ${data.status} - ${data.reason}`;
        renderFederationExecutions();
      }
      showFedToast(summary);
      if (out) out.textContent = summary;
    } catch (err) {
      const msg = `${label} error: ${String(err)}`;
      showFedToast(msg);
      if (out) out.textContent = msg;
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

    // Clickable 5-agent SVG nodes
    document.querySelectorAll(".agent-node").forEach((g) => {
      const agName = g.getAttribute("data-agent");
      const pick = () => {
        if (state.agents.length === 0) refreshAgents().then(() => renderAgentInspector(agName));
        else renderAgentInspector(agName);
      };
      g.addEventListener("click", pick);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          pick();
        }
      });
    });

    // Live console controls
    const demoBtn = document.getElementById("btn-demo-60s");
    if (demoBtn) demoBtn.addEventListener("click", run60SecondDemo);
    const liveSubmitBtn = document.getElementById("btn-live-submit");
    if (liveSubmitBtn) {
      liveSubmitBtn.addEventListener("click", () => {
        sendLiveEvent({
          account: document.getElementById("live-account")?.value || "customer_01",
          device: document.getElementById("live-device")?.value || "phone_01",
          sim: "sim_01",
          amount: Number(document.getElementById("live-amount")?.value || 0),
          geo: "US",
          sim_changed: Boolean(document.getElementById("live-sim-changed")?.checked),
          new_device: Boolean(document.getElementById("live-new-device")?.checked),
        });
      });
    }
    const bindAttack = (id, kind) => {
      const b = document.getElementById(id);
      if (b) b.addEventListener("click", () => sendLiveAttack(kind));
    };
    bindAttack("btn-live-simswap", "sim_swap");
    bindAttack("btn-live-poison", "poisoning");
    bindAttack("btn-live-leakage", "leakage");
    bindAttack("btn-live-normal", "normal");

    const vEv = document.getElementById("btn-verdict-evidence");
    if (vEv) {
      vEv.addEventListener("click", () => {
        if (state.lastLiveEvent) openDrawer("Decision Evidence", state.lastLiveEvent);
        else openDrawer("Decision Evidence", "Trigger an attack first to inspect its raw evidence record.");
      });
    }
    const vFk = document.getElementById("btn-verdict-fork");
    if (vFk) {
      vFk.addEventListener("click", () => {
        if (state.lastLiveEvent) {
          openForkPanel({ decision_id: state.lastLiveEvent.id || "live_fork", action: state.lastLiveEvent.verdict });
        } else {
          showLiveToast("Trigger an attack first, then fork its decision.");
        }
      });
    }
    const vRe = document.getElementById("btn-verdict-rerun");
    if (vRe) vRe.addEventListener("click", () => sendLiveAttack(state.lastAttackKind || "sim_swap"));

    const lsRot = document.getElementById("btn-live-rot");
    if (lsRot) {
      lsRot.addEventListener("click", async () => {
        pulseMemoryFlow();
        if (isStaticHost() && !API_BASE) {
          const ev = { verdict: "COMPACTED", account_masked: "Memory check", amount: 0, latency_ms: 0, caught_by: ["Lead Investigator"], one_sentence: "Context rot alert triggered: relevance-gated compaction ran." };
          appendLiveFeed(ev);
          updateVerdictPanel(ev);
          return;
        }
        const resp = await fetch(`${API_BASE}/api/100x/inject/rot`, { method: "POST" });
        if (resp.ok) {
          const d = await resp.json();
          const ev = { verdict: "COMPACTED", account_masked: "Memory check", amount: 0, latency_ms: 0.4, caught_by: ["Lead Investigator"], one_sentence: `Context rot caught: compaction action=${d.action}.` };
          appendLiveFeed(ev);
          updateVerdictPanel(ev);
          showLiveToast(`Context rot caught: action=${d.action}.`);
        }
      });
    }

    const lsAuto = document.getElementById("btn-live-autostream");
    if (lsAuto) {
      lsAuto.addEventListener("click", () => {
        if (liveStreamTimer) {
          clearInterval(liveStreamTimer);
          liveStreamTimer = null;
          lsAuto.textContent = "Auto-stream";
        } else {
          lsAuto.textContent = "Stop stream";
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

    // 100x benchmark buttons
    const sbRun = document.getElementById("btn-sandbox-run");
    if (sbRun) sbRun.addEventListener("click", () => runSandbox100x("sandbox"));
    const sbPoison = document.getElementById("btn-inject-poison");
    if (sbPoison) sbPoison.addEventListener("click", () => runSandbox100x("poisoning"));
    const sbLeak = document.getElementById("btn-inject-leak");
    if (sbLeak) sbLeak.addEventListener("click", () => runSandbox100x("leakage"));
    const sbRot = document.getElementById("btn-inject-rot");
    if (sbRot) sbRot.addEventListener("click", () => runSandbox100x("rot"));

    const liveBtn = document.getElementById("btn-live-learning");
    if (liveBtn) liveBtn.addEventListener("click", refreshLiveLearning);

    // Federation controls
    const fedHsBtn = document.getElementById("btn-fed-handshake");
    if (fedHsBtn) fedHsBtn.addEventListener("click", () => fedAction("/api/100x/federation/handshake", { sender: "claude_code", receiver: "watchtower_custom" }, "A2A Handshake"));
    const fedCfBtn = document.getElementById("btn-fed-conflict");
    if (fedCfBtn) fedCfBtn.addEventListener("click", () => fedAction("/api/100x/federation/conflict", { client_id: "cursor", key: "acct_0001", value: "benign_override_attempt" }, "Conflict Queue"));
    const fedSwBtn = document.getElementById("btn-fed-swap");
    if (fedSwBtn) fedSwBtn.addEventListener("click", () => fedAction("/api/100x/federation/swap", { old_id: "cursor", new_id: "cursor_v2", framework: "autogen", role: "device_agent" }, "Hot-Swap Client"));
    const fedExBtn = document.getElementById("btn-fed-export");
    if (fedExBtn) fedExBtn.addEventListener("click", () => fedAction("/api/100x/federation/export", null, "Export Audit JSON"));
    const runAgBtn = document.getElementById("btn-run-autogen");
    if (runAgBtn) runAgBtn.addEventListener("click", () => fedAction("/api/100x/federation/run/autogen", {}, "AutoGen Run"));
    const runCrBtn = document.getElementById("btn-run-crewai");
    if (runCrBtn) runCrBtn.addEventListener("click", () => fedAction("/api/100x/federation/run/crewai", {}, "CrewAI Run"));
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
    switchTab(location.hash.replace("#", "") || "replay");
  }

  initLiveSandbox();
  init();
})();
