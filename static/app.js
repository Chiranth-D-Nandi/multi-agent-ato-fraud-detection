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
    selectedAgent: "login_agent",
    lastLiveEvent: null,
    lastAttackKind: "sim_swap",
    execTab: "langgraph",
    executions: { langgraph: [], autogen: [], crewai: [] },
    execErrors: {},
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

  const DEFAULT_AGENTS = [
    { code_name: "login_agent", plain_name: "Login watcher", channel: "login", signals_emitted: 0, last_signal: "Idle", job: "Failed-login velocity (Q1)." },
    { code_name: "device_agent", plain_name: "Device watcher", channel: "device", signals_emitted: 0, last_signal: "Idle", job: "Device fan-out & geo (Q2/Q5)." },
    { code_name: "support_agent", plain_name: "Support watcher", channel: "support", signals_emitted: 0, last_signal: "Idle", job: "Reset chain & keywords (Q3)." },
    { code_name: "transaction_agent", plain_name: "Transaction watcher", channel: "transaction", signals_emitted: 0, last_signal: "Idle", job: "Small-txn velocity (Q4)." },
    { code_name: "lead_investigator", plain_name: "Lead Investigator", channel: "all", signals_emitted: 0, last_signal: "Idle", job: "Composite verdict (Q6)." },
  ];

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

  function badgeClass(val) {
    const up = String(val || "").toUpperCase();
    if (up === "ALLOW" || up === "PASS") return "badge badge-ALLOW";
    if (up === "STEP_UP") return "badge badge-STEP_UP";
    if (up === "BLOCK" || up === "DENY" || up === "FAIL" || up === "QUARANTINED") return "badge badge-BLOCK";
    return "badge badge-NEUTRAL";
  }

  function showToast(msg) {
    const toast = document.getElementById("toast");
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.remove("hidden");
  }

  function showLiveToast(message) {
    const toast = document.getElementById("live-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    setTimeout(() => toast.classList.add("hidden"), 5000);
  }

  function showFedToast(message) {
    const toast = document.getElementById("federation-toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    setTimeout(() => toast.classList.add("hidden"), 5500);
  }

  const API_BASE = window.WATCHTOWER_API_BASE || "";
  let liveStreamTimer = null;
  let liveEventSource = null;

  // =========================================================
  // L3 REAL LLM EXPLAINER (HTTP 502 + Retry on provider/env error)
  // =========================================================
  async function explainDecisionRequest(payload, onDone) {
    try {
      const resp = await fetch(`${API_BASE}/api/explain`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        onDone(false, data.error || `HTTP ${resp.status}`);
        return;
      }
      onDone(true, data);
    } catch (err) {
      onDone(false, String(err));
    }
  }

  async function explainLatestVerdict() {
    const box = document.getElementById("explain-box");
    if (!box) return;
    const ev = state.lastLiveEvent;
    if (!ev) {
      box.className = "explain-box";
      box.textContent = "Run an attack first to explain its verdict.";
      return;
    }
    box.className = "explain-box";
    box.textContent = "Calling LLM...";
    explainDecisionRequest(
      {
        verdict: ev.verdict || "ALLOW",
        evidence: ev.evidence || ev.human_evidence || [],
        context: { account: ev.account_masked, amount: ev.amount, id: ev.id },
      },
      (ok, res) => {
        box.innerHTML = "";
        if (!ok) {
          box.className = "explain-box is-error";
          box.appendChild(el("div", { textContent: `Error: ${res}` }));
          box.appendChild(
            el("button", {
              type: "button",
              className: "chip",
              style: "margin-top:0.35rem;",
              textContent: "Retry",
              onClick: explainLatestVerdict,
            })
          );
          return;
        }
        box.className = "explain-box";
        box.appendChild(el("div", { textContent: res.text }));
        box.appendChild(
          el("div", {
            className: "meta-line",
            style: "margin:0.25rem 0 0 0;font-size:0.72rem;",
            textContent: `${res.model} | in:${res.tokens_in} out:${res.tokens_out} tok | ${res.latency_ms} ms`,
          })
        );
      }
    );
  }

  // =========================================================
  // L4 AGENT LAB (REAL PER-AGENT EXECUTION)
  // =========================================================
  async function runAgentAlone(codeName) {
    const out = document.getElementById("agent-lab-out");
    if (!out) return;
    out.classList.remove("hidden");
    out.textContent = `Running ${codeName} on ${state.currentScenarioId}...`;
    try {
      const resp = await fetch(`${API_BASE}/api/agents/${encodeURIComponent(codeName)}/test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario_id: state.currentScenarioId || "S1" }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        out.textContent = `Error: ${data.detail || resp.status}`;
        return;
      }
      out.innerHTML = "";
      out.appendChild(
        el("div", {
          textContent: `${data.plain_name} | ${data.execution_id} | ${data.duration_ms} ms | ${data.signals_count} signal(s)`,
        })
      );
      out.appendChild(el("div", { className: "insp-meta", textContent: data.input_summary }));
      (data.signals_human || []).slice(0, 3).forEach((s) => {
        out.appendChild(el("div", { style: "margin-top:0.2rem;font-size:0.76rem;", textContent: s }));
      });
      out.appendChild(
        el("details", { className: "raw-details" }, [
          el("summary", { textContent: "Raw agent output" }),
          el("pre", { textContent: JSON.stringify(data, null, 2) }),
        ])
      );
    } catch (err) {
      out.textContent = `Error: ${String(err)}`;
    }
  }

  // =========================================================
  // TELEMETRY-ONLY CLIENTS STRIP (ZERO BARE ONLINE PILLS)
  // =========================================================
  function renderClientsStrip() {
    const strip = document.getElementById("clients-strip");
    if (!strip) return;
    const rows = [
      { fw: "langgraph", name: "Login MCP Client", role: "LangGraph · Groq", agent: "login_agent" },
      { fw: "autogen", name: "Device MCP Client", role: "AutoGen · Groq", agent: "device_agent" },
      { fw: "crewai", name: "Lead MCP Client", role: "CrewAI · Groq", agent: "lead_investigator" },
    ];
    strip.innerHTML = "";
    rows.forEach((r) => {
      const latest = (state.executions[r.fw] || [])[0];
      let tel = "Not run yet this session";
      if (latest && latest.executed) {
        tel = `Ran in ${latest.duration_ms}ms · session started`;
      } else if (state.execErrors[r.fw]) {
        tel = "Error - inspect Federation";
      }
      strip.appendChild(
        el("div", { className: "client-chip" }, [
          el("div", { className: "cc-top" }, [
            el("span", { className: "cc-name", textContent: r.name }),
            el("button", {
              type: "button",
              className: "cc-run-btn",
              textContent: "Run",
              title: `Run ${r.agent} (${r.fw})`,
              onClick: () => runAgentAlone(r.agent),
            }),
          ]),
          el("span", { className: "cc-fw", textContent: r.role }),
          el("span", { className: "cc-tel", textContent: tel }),
        ])
      );
    });
  }

  function renderMobileAgentList() {
    const wrap = document.getElementById("mobile-agent-list");
    if (!wrap) return;
    const list = state.agents.length ? state.agents : DEFAULT_AGENTS;
    wrap.innerHTML = "";
    list.forEach((ag) => {
      wrap.appendChild(
        el("div", { className: "mob-agent-row" }, [
          el("div", { className: "mob-agent-info" }, [
            el("div", { className: "mob-agent-name", textContent: `${ag.plain_name} (${ag.signals_emitted})` }),
            el("div", { className: "mob-agent-meta", textContent: ag.last_signal || ag.job || "" }),
          ]),
          el("button", {
            type: "button",
            className: "btn-stage",
            textContent: "Run alone",
            onClick: () => runAgentAlone(ag.code_name),
          }),
        ])
      );
    });
  }

  function renderAgentInspector(codeName) {
    const list = state.agents.length ? state.agents : DEFAULT_AGENTS;
    const ag = list.find((a) => a.code_name === codeName) || list[0];
    const nameEl = document.getElementById("insp-name");
    const descEl = document.getElementById("insp-desc");
    if (!ag || !nameEl || !descEl) return;
    state.selectedAgent = ag.code_name;
    document.querySelectorAll(".agent-node rect").forEach((r) => r.classList.remove("is-selected"));
    const rect = document.getElementById(AGENT_RECT_ID[ag.code_name]);
    if (rect) rect.classList.add("is-selected");
    nameEl.textContent = `${ag.plain_name} (${ag.signals_emitted})`;
    descEl.textContent = ag.last_signal || ag.job || "";
  }

  function updateAgentSvgCounts() {
    const list = state.agents.length ? state.agents : DEFAULT_AGENTS;
    list.forEach((ag) => {
      const node = document.getElementById(AGENT_COUNT_ID[ag.code_name]);
      if (node) node.textContent = String(ag.signals_emitted);
    });
    renderAgentInspector(state.selectedAgent);
    renderMobileAgentList();
  }

  async function refreshAgents() {
    if (isStaticHost()) {
      updateAgentSvgCounts();
      return;
    }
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
    const rect = document.getElementById(AGENT_RECT_ID[agentCode]);
    if (rect) {
      rect.classList.add("is-active");
      setTimeout(() => rect.classList.remove("is-active"), 850);
    }
    const edge = document.getElementById(AGENT_EDGE_ID[agentCode]);
    if (edge) {
      edge.classList.remove("pulsing");
      void edge.getBoundingClientRect();
      edge.classList.add("pulsing");
    }
  }

  function pulseMemoryFlow() {
    document.querySelectorAll("#memory-flow-svg .flow-edge").forEach((edge, idx) => {
      edge.classList.remove("pulsing");
      void edge.getBoundingClientRect();
      setTimeout(() => edge.classList.add("pulsing"), idx * 90);
    });
  }

  function setVerdictActionsEnabled(hasDecision) {
    window.__wtHasDecision = Boolean(hasDecision);
    const ids = [
      "btn-verdict-explain",
      "btn-verdict-crossexam",
      "btn-verdict-fork",
      "btn-verdict-evidence",
      "btn-verdict-rerun",
      "btn-p15-shapley",
      "btn-p15-merkle",
      "btn-od-sar",
      "btn-od-loss",
      "btn-od-scenarios",
    ];
    ids.forEach((id) => {
      const b = document.getElementById(id);
      if (!b) return;
      b.disabled = !hasDecision;
      if (!hasDecision) b.title = "Run the demo or an attack first";
      else b.removeAttribute("title");
    });
  }
  window.setVerdictActionsEnabled = setVerdictActionsEnabled;

  function updateVerdictPanel(ev) {
    if (!ev) return;
    state.lastLiveEvent = ev;
    setVerdictActionsEnabled(true);
    const panel = document.getElementById("verdict-panel");
    const wordEl = document.getElementById("verdict-word");
    const sentEl = document.getElementById("verdict-sentence");
    const amtEl = document.getElementById("verdict-amount");
    const latEl = document.getElementById("verdict-latency");
    const caughtEl = document.getElementById("verdict-caught-by");
    const memBanner = document.getElementById("memory-banner");
    const explainBox = document.getElementById("explain-box");

    const v = String(ev.verdict || "ALLOW").toUpperCase();
    if (panel) panel.className = `verdict-panel state-${v}`;
    if (wordEl) wordEl.textContent = VERDICT_WORD[v] || v;
    if (sentEl) sentEl.textContent = ev.one_sentence || "Decision completed.";
    if (amtEl) amtEl.textContent = formatUsd(ev.amount);
    if (latEl) latEl.textContent = ev.latency_ms !== undefined ? `${ev.latency_ms} ms` : "-";
    if (explainBox) explainBox.classList.add("hidden");
    if (caughtEl) {
      caughtEl.innerHTML = "";
      (ev.caught_by || ["Lead Investigator"]).forEach((name) => {
        caughtEl.appendChild(el("span", { className: "caught-chip", textContent: name }));
      });
    }
    if (memBanner) {
      if (ev.memory_active === false) {
        memBanner.className = "memory-banner";
        memBanner.textContent = "Shared memory erased for this account.";
      } else if (ev.demo_beat === "memory_restored") {
        memBanner.className = "memory-banner restored";
        memBanner.textContent = "Shared memory restored.";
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
  }

  function appendLiveFeed(ev) {
    const feed = document.getElementById("live-feed");
    if (!feed || !ev) return;
    feed.querySelectorAll("li.empty-state").forEach((n) => n.remove());
    const acct = ev.account_masked || (ev.account ? `Account ending ${String(ev.account).slice(-4)}` : "Account");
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
      el("details", { className: "raw-details" }, [
        el("summary", { textContent: "Raw data" }),
        el("pre", { textContent: JSON.stringify(ev, null, 2) }),
      ]),
    ]);
    feed.prepend(item);
    while (feed.children.length > 15) feed.removeChild(feed.lastChild);
  }

  // =========================================================
  // TRACES & REPLAY CARDS (MAX 3 PROOF CHIPS + EXPLAIN WITH AI)
  // =========================================================
  async function openCaseTimeline(accountId) {
    if (!accountId) return;
    if (!isStaticHost()) {
      try {
        const resp = await fetch(`/api/cases/${encodeURIComponent(accountId)}`);
        if (resp.ok) {
          openDrawer(`Case Timeline: ${accountId}`, await resp.json());
          return;
        }
      } catch (_) {}
    }
    const nodes = [];
    for (const s of (state.replay && state.replay.scenarios) || []) {
      for (const ev of s.events || []) {
        if (ev.account_id === accountId) nodes.push({ ts: ev.ts || "", type: "event", label: ev.event_type || "event", why: ev.payload_text || "", scenario_id: s.id });
      }
      for (const c of s.cards || []) {
        if (c.account_id === accountId) nodes.push({ ts: c.ts || "", type: "decision", label: c.action || "ALLOW", why: c.summary || c.primary_reason || "", scenario_id: s.id });
      }
    }
    nodes.sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    const first = nodes.find((n) => n.type === "event");
    const last = nodes[nodes.length - 1];
    openDrawer(`Case Timeline: ${accountId}`, {
      account_id: accountId,
      node_count: nodes.length,
      summary: `first signal: ${first ? first.label : "n/a"} -> ${last ? last.label : "ALLOW"}`,
      nodes,
    });
  }

  async function submitCardFeedback(card, outcome) {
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
      openDrawer(resp.ok ? "Feedback Recorded" : "Feedback Rejected", data);
    } catch (err) {
      openDrawer("Feedback Error", String(err));
    }
  }

  async function openForkPanel(card) {
    const isBlock = ["BLOCK", "QUARANTINED"].includes(String(card.action || "").toUpperCase());
    try {
      const resp = await fetch("/api/100x/fork", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision_id: card.decision_id || "live_fork",
          original_verdict: card.action || "BLOCK",
          orig_sim_changed: isBlock,
          orig_vel_5m: isBlock ? 5 : 1,
          orig_new_device: true,
          sim_changed: false,
          vel_5m: 1,
          new_device: true,
        }),
      });
      const data = await resp.json();
      openDrawer(`Fork Diff (${data.original.verdict} -> ${data.forked.verdict})`, data);
    } catch (err) {
      openDrawer("Fork Error", { error: String(err) });
    }
  }

  function findEvent(eid) {
    if (!state.replay) return null;
    for (const s of state.replay.scenarios || []) {
      const hit = (s.events || []).find((e) => e.event_id === eid);
      if (hit) return hit;
    }
    return { event_id: eid };
  }

  function humanCardTitle(card) {
    const action = String(card.action || "ALLOW").toUpperCase();
    const who = card.account_id ? `Account ${card.account_id.slice(-4)}` : "Case decision";
    if (card.rings && card.rings.length > 0) return `Fraud ring check on ${who}`;
    if (action === "BLOCK") return `Blocked takeover on ${who}`;
    if (action === "STEP_UP") return `Verification requested on ${who}`;
    if (action === "DENY") return `Access denied on ${who}`;
    return `Reviewed activity on ${who}`;
  }

  function renderCard(card) {
    const allClaims = card.claims || [];
    const shownClaims = state.shortMode ? allClaims.slice(0, 2) : allClaims;
    const claimsEl = el("ul", { className: "claims-list" }, shownClaims.map((c) => el("li", { textContent: c })));

    const evIds = card.evidence_event_ids || [];
    const sqlChecks = card.sql_checks || [];
    const memIds = card.memory_ids || [];
    const rings = card.rings || [];
    const primaryChips = [];

    if (rings.length > 0) {
      const rg = rings[0];
      primaryChips.push(
        el("button", { type: "button", className: "chip", textContent: `ring:${rg.key} (${rg.accounts})`, onClick: () => openDrawer(`Fraud Ring ${rg.ring_id}`, rg, rg.svg || "") })
      );
    }
    if (evIds.length > 0 && primaryChips.length < 3) {
      primaryChips.push(
        el("button", { type: "button", className: "chip", textContent: `${evIds.length} event clue${evIds.length === 1 ? "" : "s"}`, onClick: () => openDrawer("Event clues", evIds.map((eid) => findEvent(eid))) })
      );
    }
    if (sqlChecks.length > 0 && primaryChips.length < 3) {
      primaryChips.push(el("button", { type: "button", className: "chip", textContent: "SQL velocity check", onClick: () => openDrawer("SQL Checks", sqlChecks) }));
    }
    if (memIds.length > 0 && primaryChips.length < 3) {
      primaryChips.push(el("button", { type: "button", className: "chip", textContent: "Shared memory hit", onClick: () => openDrawer("Shared Memory", { memory_ids: memIds }) }));
    }

    primaryChips.push(
      el("button", {
        type: "button",
        className: "chip chip-primary",
        textContent: "Explain with AI",
        onClick: () => {
          openDrawer("Calling LLM...", "Requesting real LLM explanation...");
          explainDecisionRequest(
            { verdict: String(card.action || "ALLOW").toUpperCase(), evidence: allClaims, context: { decision_id: card.decision_id } },
            (ok, res) => {
              if (!ok) openDrawer("Explain with AI Error", { error: res });
              else openDrawer(`AI Explanation (${res.model})`, res);
            }
          );
        },
      })
    );
    primaryChips.push(el("button", { type: "button", className: "chip", textContent: "Fork this decision", onClick: () => openForkPanel(card) }));
    primaryChips.push(el("button", { type: "button", className: "chip", textContent: "Confirm fraud", onClick: () => submitCardFeedback(card, "confirmed_fraud") }));
    primaryChips.push(el("button", { type: "button", className: "chip", textContent: "False positive", onClick: () => submitCardFeedback(card, "confirmed_benign") }));

    const rawChips = [];
    evIds.forEach((eid) => rawChips.push(el("button", { type: "button", className: "chip chip-mono", textContent: `event:${eid}`, onClick: () => openDrawer(`Event ${eid}`, findEvent(eid)) })));
    sqlChecks.forEach((sq) => rawChips.push(el("button", { type: "button", className: "chip chip-mono", textContent: `sql:${sq.query}`, onClick: () => openDrawer(`SQL ${sq.query}`, sq) })));
    memIds.forEach((mid) => rawChips.push(el("button", { type: "button", className: "chip chip-mono", textContent: `memory:${mid}`, onClick: () => openDrawer(`Memory ${mid}`, { memory_id: mid }) })));
    if (card.artifact_id) rawChips.push(el("button", { type: "button", className: "chip chip-mono", textContent: `artifact:${card.artifact_id}`, onClick: () => openDrawer(`Artifact ${card.artifact_id}`, card) }));
    if (card.account_id) rawChips.push(el("button", { type: "button", className: "chip chip-mono", textContent: `acct:${card.account_id}`, onClick: () => openCaseTimeline(card.account_id) }));

    const headBadges = [el("span", { className: badgeClass(card.action), textContent: String(card.action || "ALLOW").toUpperCase() })];
    const children = [
      el("div", { className: "card-head" }, [
        el("span", { className: "card-title-human", textContent: humanCardTitle(card) }),
        el("span", {}, headBadges),
      ]),
      el("p", { style: "margin:0.18rem 0 0.3rem 0;font-weight:500;", textContent: card.summary || card.primary_reason || "" }),
      claimsEl,
      el("div", { className: "chips" }, primaryChips),
    ];
    if (rawChips.length > 0) {
      children.push(
        el("details", { className: "raw-details" }, [
          el("summary", { textContent: `+${rawChips.length} raw IDs (${card.decision_id})` }),
          el("div", { className: "chips", style: "margin-top:0.35rem;" }, rawChips),
        ])
      );
    }
    return el("article", { className: "trace-card" }, children);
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
    const passedCount = Object.values(scenario.assertions || {}).filter(Boolean).length;
    const totalCount = Object.keys(scenario.assertions || {}).length;
    [
      ["Scenario", `${scenario.id}: ${scenario.name}`],
      ["Outcome", scenario.passed ? "PASS" : "FAIL"],
      ["Assertions", `${passedCount} / ${totalCount} passed`],
    ].forEach(([lbl, val]) => {
      statusGrid.appendChild(
        el("div", { className: "stat-card" }, [
          el("div", { className: "label", textContent: lbl }),
          el("div", { className: "value" }, [lbl === "Outcome" ? el("span", { className: badgeClass(val), textContent: val }) : el("span", { textContent: val })]),
        ])
      );
    });

    const tl = document.getElementById("timeline-list");
    tl.innerHTML = "";
    const evs = scenario.events || [];
    if (evs.length === 0) tl.appendChild(el("li", { textContent: "Governance scenario: see cards on the right." }));
    else evs.forEach((ev, idx) => tl.appendChild(el("li", { className: idx === state.stepIdx ? "current" : "", textContent: `Step ${ev.seq || idx + 1}: ${humanEventLabel(ev)} (${ev.channel || "gov"})` })));

    const cardsWrap = document.getElementById("replay-cards");
    cardsWrap.innerHTML = "";
    (scenario.cards || []).slice(0, 12).forEach((c) => cardsWrap.appendChild(renderCard(c)));

    const scrubber = document.getElementById("trace-scrubber");
    const scLabel = document.getElementById("scrubber-label");
    const scDiff = document.getElementById("scrubber-diff");
    if (scrubber && scLabel && scDiff) {
      const maxIdx = Math.max(0, evs.length - 1);
      scrubber.max = String(maxIdx);
      scrubber.value = String(Math.min(state.stepIdx, maxIdx));
      const curEv = evs[Math.min(state.stepIdx, maxIdx)];
      scLabel.textContent = evs.length > 0 ? `Step ${state.stepIdx + 1} / ${evs.length}` : "Governance";
      scDiff.textContent = curEv ? `At this step: ${humanEventLabel(curEv)} via ${curEv.channel || "governance"}` : "Governance assertions.";
    }
  }

  function renderTraces() {
    const wrap = document.getElementById("traces-list");
    wrap.innerHTML = "";
    if (!state.replay) return;
    const cards = [];
    (state.replay.scenarios || []).forEach((s) => (s.cards || []).forEach((c) => cards.push(c)));
    cards.slice(0, 30).forEach((c) => wrap.appendChild(renderCard(c)));
  }

  function renderMemory() {
    const wrap = document.getElementById("memory-content");
    wrap.innerHTML = "";
    if (!state.replay) return;
    if (state.subtab === "signals") {
      const rows = (state.replay.signals || []).slice(0, 30).map((s) => el("tr", {}, [el("td", { textContent: s.signal_id }), el("td", { textContent: s.kind }), el("td", { textContent: s.agent }), el("td", { textContent: s.text })]));
      wrap.appendChild(el("div", { className: "table-wrap" }, [el("table", {}, [el("thead", {}, [el("tr", {}, ["Signal ID", "Kind", "Agent", "Text"].map((h) => el("th", { scope: "col", textContent: h })))]), el("tbody", {}, rows)])]));
    } else if (state.subtab === "patterns") {
      const rows = (state.replay.patterns || []).map((p) => el("tr", {}, [el("td", { textContent: p.pattern_id }), el("td", { textContent: p.superseded_by ? `superseded by ${p.superseded_by}` : "live" }), el("td", { textContent: p.valid_from }), el("td", { textContent: p.text })]));
      wrap.appendChild(el("div", { className: "table-wrap" }, [el("table", {}, [el("thead", {}, [el("tr", {}, ["Pattern ID", "Status", "Valid From", "Header + Body"].map((h) => el("th", { scope: "col", textContent: h })))]), el("tbody", {}, rows)])]));
    } else {
      const rows = (state.replay.tombstones || []).map((t) => el("tr", {}, [el("td", { textContent: t.tombstone_id }), el("td", {}, [el("span", { className: "badge badge-STEP_UP", textContent: t.reason_code })]), el("td", { textContent: t.reason_detail || "" }), el("td", {}, [el("button", { type: "button", textContent: "Restore", onClick: async () => showToast(`Re-gate triggered for ${t.tombstone_id}.`) })])]));
      wrap.appendChild(el("div", { className: "table-wrap" }, [el("table", {}, [el("thead", {}, [el("tr", {}, ["Tombstone ID", "Reason", "Detail", "Action"].map((h) => el("th", { scope: "col", textContent: h })))]), el("tbody", {}, rows)])]));
    }
  }

  function renderBenchmark() {
    const tbody = document.querySelector("#benchmark-table tbody");
    const metaEl = document.getElementById("benchmark-meta");
    const chartEl = document.getElementById("benchmark-chart");
    tbody.innerHTML = "";
    chartEl.innerHTML = "";
    if (!state.summary) return;
    const s = state.summary;
    metaEl.textContent = `${s.seeds_mode} sweep · ${s.n_seeds} seeds x ${s.arms.length} arms · cost=${s.cost_status}`;
    const pa = s.per_arm || {};
    [["stopped_before_payout", "stopped_before_payout (of 12)"], ["dollar_protected", "dollar_protected ($)"], ["false_alerts", "false_alerts"], ["false_blocks", "false_blocks"], ["lead_steps_median", "lead_steps_median"], ["trace_coverage_pct", "trace_coverage_pct (%)"]].forEach(([key, label]) => {
      const cObj = pa.C ? pa.C.metrics[key] : null;
      tbody.appendChild(el("tr", {}, [el("td", { textContent: label }), el("td", { textContent: pa.A ? pa.A.metrics[key].mean.toFixed(2) : "n/a" }), el("td", { textContent: pa.B ? pa.B.metrics[key].mean.toFixed(2) : "n/a" }), el("td", { textContent: cObj ? `${cObj.mean.toFixed(2)} [${cObj.ci_low.toFixed(2)}, ${cObj.ci_high.toFixed(2)}]` : "n/a" })]));
    });
    const arms = ["A", "B", "C"].filter((x) => pa[x]);
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 720 180");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Mean ATOs stopped before payout per arm with lead steps");
    const names = { A: "Arm A (Stateless)", B: "Arm B (Vector)", C: "Arm C (Watchtower)" };
    arms.forEach((arm, idx) => {
      const val = pa[arm].metrics.stopped_before_payout.mean;
      const lead = pa[arm].metrics.lead_steps_median.mean;
      const barW = Math.max(4, Math.round((val / 12) * 320));
      const y = 25 + idx * 50;
      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", "10"); lbl.setAttribute("y", String(y + 20)); lbl.setAttribute("class", "node-text"); lbl.textContent = names[arm];
      svg.appendChild(lbl);
      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("x", "165"); rect.setAttribute("y", String(y)); rect.setAttribute("width", String(barW)); rect.setAttribute("height", "28"); rect.setAttribute("rx", "4");
      rect.setAttribute("fill", arm === "C" ? "#14532d" : arm === "B" ? "#b45309" : "#5c3740");
      svg.appendChild(rect);
      const num = document.createElementNS(ns, "text");
      num.setAttribute("x", String(176 + barW)); num.setAttribute("y", String(y + 20)); num.setAttribute("class", "node-text"); num.textContent = `${val.toFixed(2)} / 12 (median lead: ${lead.toFixed(2)} steps)`;
      svg.appendChild(num);
    });
    chartEl.appendChild(svg);
  }

  function renderSelfLearning() {
    const body = document.getElementById("selflearning-body");
    if (!body) return;
    if (state.selflearning && state.selflearning.status === "ok") {
      const calls = state.selflearning.calls || [];
      const okCount = calls.filter((c) => c.ok).length;
      const hits = (state.selflearning.context_search_hits || []).map((h) => h.hit_count).join(" / ");
      body.textContent = `Live Meko Cloud: ${okCount}/${calls.length} MCP calls passed, search hits ${hits}.`;
    } else {
      body.textContent = "Run scripts/selflearning_smoke.py with Meko Cloud credentials to populate live smoke metrics.";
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
      [["Patterns Promoted", t.patterns_promoted_arm_c], ["Reuse Citations", t.reuse_citations_arm_c], ["Drift Alerts", t.drift_alerts_arm_c], ["Staleness Alerts", t.staleness_alerts_arm_c]].forEach(([lbl, val]) => {
        sumEl.appendChild(el("div", { className: "stat-card" }, [el("div", { className: "label", textContent: lbl }), el("div", { className: "value", textContent: String(val) })]));
      });
    }
    (state.learning || []).slice(0, 60).forEach((ev) => {
      tbody.appendChild(el("tr", {}, [el("td", { textContent: `S${ev.session_k}` }), el("td", { textContent: ev.type }), el("td", { textContent: String(ev.proposed_by || ev.feature || ev.outcome || "") }), el("td", { textContent: String(ev.message || ev.pattern_id || ev.notes || "") })]));
    });
  }

  function renderSessionsGain() {
    const tbody = document.querySelector("#sessions-gain-table tbody");
    if (!tbody || !state.sessionsSummary || !state.sessionsSummary.adaptive_gain) return;
    tbody.innerHTML = "";
    ["A", "B", "C"].forEach((arm) => {
      const g = state.sessionsSummary.adaptive_gain[arm];
      if (!g) return;
      tbody.appendChild(el("tr", {}, [el("td", { textContent: `Arm ${arm}` }), el("td", { textContent: g.f1_sessions_1_2.toFixed(4) }), el("td", { textContent: g.f1_sessions_4_6.toFixed(4) }), el("td", { textContent: `${g.f1_adaptive_gain >= 0 ? "+" : ""}${g.f1_adaptive_gain.toFixed(4)}` }), el("td", { textContent: g.v2_intercepted_before_confirm_mean.toFixed(2) })]));
    });
  }

  function renderParetoChart(data) {
    const wrap = document.getElementById("pareto-chart");
    if (!wrap || !data || !data.summary) return;
    const arms = ["stateless", "vector", "full"].filter((k) => data.summary[k]).map((k) => ({ arm: k, ...data.summary[k] }));
    const w = 640, h = 220, padL = 62, padR = 40, padT = 26, padB = 40;
    const maxCost = Math.max(0.015, ...arms.map((a) => a.cost_mean * 1.15));
    const minDet = Math.min(0.7, ...arms.map((a) => a.detection_mean - 0.05));
    const xOf = (c) => padL + (c / maxCost) * (w - padL - padR);
    const yOf = (d) => padT + ((1.04 - d) / (1.04 - minDet)) * (h - padT - padB);
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`); svg.setAttribute("class", "pareto-svg"); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Cost versus detection Pareto plot");
    const add = (tag, attrs, text) => { const n = document.createElementNS(ns, tag); Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, String(v))); if (text) n.textContent = text; svg.appendChild(n); };
    add("line", { x1: padL, y1: h - padB, x2: w - padR, y2: h - padB, class: "edge" });
    add("line", { x1: padL, y1: padT, x2: padL, y2: h - padB, class: "edge" });
    arms.forEach((a) => {
      const cx = xOf(a.cost_mean), cy = yOf(a.detection_mean), isFull = a.arm === "full";
      add("circle", { cx: cx.toFixed(1), cy: cy.toFixed(1), r: isFull ? "9" : "6", class: isFull ? "node-dp" : "node-accent" });
      add("text", { x: (cx + (a.cost_mean > maxCost * 0.65 ? -10 : 12)).toFixed(1), y: (cy + 4).toFixed(1), "text-anchor": a.cost_mean > maxCost * 0.65 ? "end" : "start", class: "node-text" }, `${a.arm}: det=${a.detection_mean} ($${a.cost_mean})`);
    });
    wrap.innerHTML = ""; wrap.appendChild(svg);
  }

  async function renderBench100x() {
    const metaEl = document.getElementById("bench100x-meta");
    const tbody = document.querySelector("#bench100x-table tbody");
    if (!metaEl || !tbody) return;
    try {
      const resp = await fetch(isStaticHost() ? "./data/benchmark/three_way_100x.json" : "/api/100x/benchmark");
      if (!resp.ok) return;
      const data = await resp.json();
      metaEl.textContent = `Runs/arm: ${data.n_runs_per_arm} | Max leakage: ${data.max_leakage} | p(full vs stateless): ${data.p_value_full_vs_stateless} | p(full vs vector): ${data.p_value_full_vs_vector}`;
      tbody.innerHTML = "";
      ["stateless", "vector", "full"].forEach((arm) => {
        const s = (data.summary || {})[arm];
        if (!s) return;
        tbody.appendChild(el("tr", {}, [el("td", { textContent: arm }), el("td", { textContent: String(s.detection_mean) }), el("td", { textContent: String(s.fp_mean) }), el("td", { textContent: String(s.p95_ms_mean) }), el("td", { textContent: String(s.cost_mean) })]));
      });
      renderParetoChart(data);
    } catch (_) {}
  }

  // =========================================================
  // FEDERATION EXECUTIONS VIEWER (REAL MCP + LLM ARTIFACTS)
  // =========================================================
  function renderExecPanel() {
    const panel = document.getElementById("fed-exec-panel");
    if (!panel) return;
    const fw = state.execTab;
    const err = state.execErrors[fw];
    const latest = (state.executions[fw] || [])[0];
    panel.innerHTML = "";

    if (err) {
      panel.className = "exec-panel is-error";
      panel.appendChild(el("div", { textContent: `Error running ${fw}: ${err}` }));
      panel.appendChild(
        el("button", {
          type: "button",
          className: "chip",
          style: "margin-top:0.35rem;",
          textContent: "Retry",
          onClick: () => runFramework(fw),
        })
      );
      return;
    }

    panel.className = "exec-panel";
    if (!latest) {
      panel.textContent = "No run yet - press Run";
      return;
    }

    const tok = latest.usage ? `in:${latest.usage.tokens_in || 0} out:${latest.usage.tokens_out || 0} tok` : "no LLM tokens";
    panel.appendChild(
      el("div", {
        style: "font-weight:700;",
        textContent: `session:${latest.mcp_session_id || "none"} | ${latest.endpoint || ""} | ${latest.duration_ms} ms | ${latest.model || "sql+graph"} (${tok})`,
      })
    );
    if (latest.tool_calls && latest.tool_calls.length > 0) {
      panel.appendChild(
        el("div", {
          className: "meta-line",
          textContent: "Tools: " + latest.tool_calls.map((t) => `${t.name} (${t.latency_ms} ms, ${(t.result_ids || []).length} ids)`).join(" | "),
        })
      );
    }
    panel.appendChild(el("pre", { textContent: JSON.stringify(latest, null, 2) }));
  }

  async function refreshExecutions() {
    if (isStaticHost()) {
      renderClientsStrip();
      renderExecPanel();
      return;
    }
    try {
      const resp = await fetch(`${API_BASE}/api/100x/federation/executions`);
      if (!resp.ok) return;
      const data = await resp.json();
      state.executions = {
        langgraph: data.langgraph || [],
        autogen: data.autogen || [],
        crewai: data.crewai || [],
      };
      renderClientsStrip();
      renderExecPanel();
    } catch (_) {}
  }

  async function runFramework(fw) {
    state.execTab = fw;
    document.querySelectorAll("[data-exectab]").forEach((b) => b.classList.toggle("active", b.getAttribute("data-exectab") === fw));
    const panel = document.getElementById("fed-exec-panel");
    if (panel) panel.textContent = `Running ${fw}...`;
    delete state.execErrors[fw];
    try {
      const resp = await fetch(`${API_BASE}/api/100x/federation/run/${encodeURIComponent(fw)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ account: "acct_0001" }),
      });
      const data = await resp.json();
      if (!resp.ok || data.status === "error" || !data.executed) {
        state.execErrors[fw] = data.error || `HTTP ${resp.status}`;
        showFedToast(`${fw} error: ${state.execErrors[fw]}`);
      } else {
        state.executions[fw] = [data, ...(state.executions[fw] || [])].slice(0, 20);
        showFedToast(`${fw} completed (sid=${String(data.mcp_session_id || "").slice(0, 8)}, ${data.duration_ms} ms).`);
      }
      renderClientsStrip();
      renderExecPanel();
    } catch (err) {
      state.execErrors[fw] = String(err);
      renderExecPanel();
    }
  }

  function renderFederationData(data) {
    const sum = document.getElementById("federation-summary");
    const tbody = document.querySelector("#federation-clients-table tbody");
    const hsEl = document.getElementById("federation-handshakes");
    const cfEl = document.getElementById("federation-conflicts");
    if (!sum || !tbody || !hsEl || !cfEl || !data) return;
    sum.innerHTML = "";
    [["Clients", String((data.clients || []).length)], ["Frameworks", (data.frameworks || []).join(", ")], ["A2A Handshakes", String((data.handshakes || []).length)], ["Conflicts", String((data.conflicts || []).length)]].forEach(([l, v]) => {
      sum.appendChild(el("div", { className: "stat-card" }, [el("div", { className: "label", textContent: l }), el("div", { className: "value", textContent: v })]));
    });
    tbody.innerHTML = "";
    (data.clients || []).forEach((c) => tbody.appendChild(el("tr", {}, [el("td", { textContent: c.client_id }), el("td", { textContent: c.framework }), el("td", { textContent: c.role }), el("td", { textContent: (c.capabilities || []).join(", ") }), el("td", { textContent: c.active ? "active" : "degraded" })])));
    hsEl.innerHTML = "";
    (data.handshakes || []).slice(-6).reverse().forEach((h) => hsEl.appendChild(el("li", { textContent: `${h.sender} -> ${h.receiver} (${h.items_sent} items)` })));
    cfEl.innerHTML = "";
    if ((data.conflicts || []).length === 0) cfEl.appendChild(el("li", { textContent: "No conflicts queued yet." }));
    else (data.conflicts || []).slice(-6).reverse().forEach((cf) => cfEl.appendChild(el("li", { textContent: `${cf.key}: ${cf.existing.value} vs ${cf.incoming.value}` })));
  }

  async function renderFederation() {
    try {
      const resp = await fetch(isStaticHost() ? "./data/federation.json" : "/api/100x/federation");
      if (resp.ok) renderFederationData(await resp.json());
    } catch (_) {}
    refreshExecutions();
  }

  async function fedAction(path, body, label) {
    try {
      const resp = await fetch(path, { method: body ? "POST" : "GET", headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
      const data = await resp.json();
      if (data.state) renderFederationData(data.state);
      if (label === "Export Audit JSON") openDrawer("Federation Audit Export", data);
      showFedToast(`${label}: HTTP ${resp.status}`);
    } catch (err) {
      showFedToast(`${label} error: ${String(err)}`);
    }
  }

  // =========================================================
  // LIVE ENGINE, SSE & 60s DEMO
  // =========================================================
  async function initLiveSandbox() {
    const statusEl = document.getElementById("live-status");
    renderClientsStrip();
    renderMobileAgentList();
    if (!statusEl || isStaticHost()) {
      if (statusEl) statusEl.textContent = "Local replay";
      return;
    }
    try {
      const resp = await fetch(`${API_BASE}/api/live/state`);
      if (!resp.ok) {
        statusEl.textContent = `HTTP ${resp.status}`;
        return;
      }
      const snap = await resp.json();
      statusEl.textContent = snap.neon_connected ? "Neon Postgres" : snap.backend;
      updateHeaderCounters(snap);
      (snap.recent_events || []).slice(0, 8).reverse().forEach(appendLiveFeed);
      if (snap.recent_events && snap.recent_events.length > 0) updateVerdictPanel(snap.recent_events[0]);
      else setVerdictActionsEnabled(false);
      refreshAgents();
      const refreshHeaderState = () =>
        fetch(`${API_BASE}/api/live/state`)
          .then((r) => (r.ok ? r.json().then(updateHeaderCounters) : null))
          .catch(() => {});
      if (typeof EventSource !== "undefined") {
        liveEventSource = new EventSource(`${API_BASE}/api/live/stream`);
        liveEventSource.onmessage = (msg) => {
          try {
            const parsed = JSON.parse(msg.data);
            if (parsed.type === "agent_step") highlightAgentStep(parsed.agent, parsed.human_text);
            else if (parsed.type === "decision" && parsed.event) {
              appendLiveFeed(parsed.event);
              updateVerdictPanel(parsed.event);
              refreshAgents();
              refreshHeaderState();
            }
          } catch (_) {}
        };
      } else {
        const pollId = setInterval(() => {
          const panel = document.getElementById("tab-replay");
          if (panel && !panel.classList.contains("hidden")) refreshHeaderState();
        }, 5000);
        window.addEventListener("pagehide", () => clearInterval(pollId), { once: true });
      }
    } catch (_) {
      statusEl.textContent = "Waking API";
    }
  }

  async function sendLiveEvent(payload) {
    pulseMemoryFlow();
    const resp = await fetch(`${API_BASE}/api/live/event`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    if (resp.ok) {
      const ev = await resp.json();
      if (!liveEventSource) { appendLiveFeed(ev); updateVerdictPanel(ev); }
      refreshAgents();
      refreshExecutions();
      fetch(`${API_BASE}/api/live/state`).then((r) => r.ok && r.json().then(updateHeaderCounters)).catch(() => {});
    }
  }

  async function sendLiveAttack(kind) {
    state.lastAttackKind = kind;
    document.querySelectorAll(".scenario-btn").forEach((b) => b.classList.toggle("active-scenario", b.getAttribute("data-attack") === kind));
    pulseMemoryFlow();
    const cap = document.getElementById("stage-caption");
    if (cap) cap.textContent = `Running ${kind}...`;
    const resp = await fetch(`${API_BASE}/api/live/attack/${encodeURIComponent(kind)}`, { method: "POST" });
    if (resp.ok) {
      const data = await resp.json();
      if (data.final) {
        if (!liveEventSource) { appendLiveFeed(data.final); updateVerdictPanel(data.final); }
        if (cap) cap.textContent = `${kind}: ${VERDICT_WORD[data.final.verdict] || data.final.verdict}`;
        showLiveToast(`${kind} -> ${VERDICT_WORD[data.final.verdict] || data.final.verdict} (${data.final.latency_ms} ms)`);
      }
      refreshAgents();
      refreshExecutions();
      fetch(`${API_BASE}/api/live/state`).then((r) => r.ok && r.json().then(updateHeaderCounters)).catch(() => {});
    }
  }

  async function run60SecondDemo() {
    if (state.demoPlaying) return;
    const btn = document.getElementById("btn-demo-60s");
    const stepper = document.getElementById("demo-stepper");
    if (!stepper) return;
    state.demoPlaying = true;
    if (btn) btn.textContent = "Running...";
    stepper.classList.remove("hidden");
    stepper.innerHTML = "";
    try {
      const resp = await fetch(`${API_BASE}/api/100x/demo/run`, { method: "POST" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const beats = (await resp.json()).beats || [];
      beats.forEach((b) => {
        stepper.appendChild(el("div", { className: "beat-pill", id: `beat-pill-${b.beat}` }, [el("span", { className: "bt-num", textContent: `Beat ${b.beat}` }), el("span", { className: "bt-name", textContent: b.label }), el("span", { className: badgeClass(b.verdict), textContent: VERDICT_WORD[b.verdict] || b.verdict })]));
      });
      for (const b of beats) {
        document.querySelectorAll(".beat-pill").forEach((n) => n.classList.remove("active"));
        const p = document.getElementById(`beat-pill-${b.beat}`);
        if (p) p.classList.add("active");
        pulseMemoryFlow();
        if (b.event) updateVerdictPanel(b.event);
        await new Promise((r) => setTimeout(r, 850));
      }
      refreshAgents();
      refreshExecutions();
    } catch (err) {
      showLiveToast(`Demo error: ${String(err)}`);
    } finally {
      state.demoPlaying = false;
      if (btn) btn.textContent = "Run 60s demo";
      if (!isStaticHost()) {
        fetch(`${API_BASE}/api/live/state`)
          .then((r) => (r.ok ? r.json().then(updateHeaderCounters) : null))
          .catch(() => {});
      }
    }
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
      a.classList.toggle("active", dt === target || (dt === "docs" && isDocs));
    });
    if (tabName === "home-tour") {
      const tour = document.getElementById("home-tour");
      if (tour) tour.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function wireEvents() {
    window.addEventListener("hashchange", () => switchTab(location.hash.replace("#", "")));
    document.getElementById("drawer-close").addEventListener("click", closeDrawer);
    document.getElementById("toggle-60s").addEventListener("change", (e) => { state.shortMode = e.target.checked; renderTraces(); });
    document.getElementById("scenario-select").addEventListener("change", (e) => { state.currentScenarioId = e.target.value; state.stepIdx = 0; renderReplay(); });
    document.getElementById("btn-step").addEventListener("click", () => { const s = getActiveScenario(); if (s && s.events && s.events.length) { state.stepIdx = (state.stepIdx + 1) % s.events.length; renderReplay(); } });
    const sc = document.getElementById("trace-scrubber");
    if (sc) sc.addEventListener("input", (e) => { state.stepIdx = Number(e.target.value || 0); renderReplay(); });
    document.getElementById("btn-reset").addEventListener("click", () => { if (state.playTimer) { clearInterval(state.playTimer); state.playTimer = null; document.getElementById("btn-play").textContent = "Play"; } state.stepIdx = 0; renderReplay(); });
    document.getElementById("btn-play").addEventListener("click", () => {
      const btn = document.getElementById("btn-play");
      if (state.playTimer) { clearInterval(state.playTimer); state.playTimer = null; btn.textContent = "Play"; return; }
      btn.textContent = "Pause";
      state.playTimer = setInterval(() => { const s = getActiveScenario(); if (s && s.events && s.events.length) { state.stepIdx = (state.stepIdx + 1) % s.events.length; renderReplay(); } }, 650);
    });
    document.querySelectorAll(".subtab[data-subtab]").forEach((btn) => btn.addEventListener("click", () => {
      state.subtab = btn.getAttribute("data-subtab");
      document.querySelectorAll(".subtab[data-subtab]").forEach((b) => { b.classList.toggle("active", b === btn); b.setAttribute("aria-selected", String(b === btn)); });
      renderMemory();
    }));
    document.querySelectorAll("[data-exectab]").forEach((btn) => btn.addEventListener("click", () => {
      state.execTab = btn.getAttribute("data-exectab");
      document.querySelectorAll("[data-exectab]").forEach((b) => b.classList.toggle("active", b === btn));
      renderExecPanel();
    }));
    document.querySelectorAll(".agent-node").forEach((g) => {
      const ag = g.getAttribute("data-agent");
      const pick = () => renderAgentInspector(ag);
      g.addEventListener("click", pick);
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    });
    const runAloneBtn = document.getElementById("btn-agent-run-alone");
    if (runAloneBtn) runAloneBtn.addEventListener("click", () => runAgentAlone(state.selectedAgent || "login_agent"));
    const demoBtn = document.getElementById("btn-demo-60s");
    if (demoBtn) demoBtn.addEventListener("click", run60SecondDemo);
    const subBtn = document.getElementById("btn-live-submit");
    if (subBtn) subBtn.addEventListener("click", () => sendLiveEvent({ account: document.getElementById("live-account")?.value || "customer_01", device: document.getElementById("live-device")?.value || "phone_01", sim: "sim_01", amount: Number(document.getElementById("live-amount")?.value || 0), geo: "US", sim_changed: Boolean(document.getElementById("live-sim-changed")?.checked), new_device: Boolean(document.getElementById("live-new-device")?.checked) }));
    [["btn-live-simswap", "sim_swap"], ["btn-live-normal", "normal"], ["btn-live-poison", "poisoning"], ["btn-live-leakage", "leakage"]].forEach(([id, k]) => {
      const b = document.getElementById(id);
      if (b) b.addEventListener("click", () => sendLiveAttack(k));
    });
    const lsRot = document.getElementById("btn-live-rot");
    if (lsRot) lsRot.addEventListener("click", async () => { const r = await fetch(`${API_BASE}/api/100x/inject/rot`, { method: "POST" }); if (r.ok) { const d = await r.json(); updateVerdictPanel({ verdict: "COMPACTED", amount: 0, latency_ms: 0.4, caught_by: ["Lead Investigator"], one_sentence: `Context rot compacted (${d.action}).` }); } });
    const lsAuto = document.getElementById("btn-live-autostream");
    if (lsAuto) lsAuto.addEventListener("click", () => { if (liveStreamTimer) { clearInterval(liveStreamTimer); liveStreamTimer = null; return; } liveStreamTimer = setInterval(() => sendLiveEvent({ account: `acct_s_${Math.floor(Math.random() * 5)}`, device: `dev_${Math.floor(Math.random() * 4)}`, sim: "sim_01", amount: Math.round(50 + Math.random() * 3000), geo: "US", sim_changed: Math.random() < 0.25, new_device: Math.random() < 0.35 }), 2500); });
    const vExp = document.getElementById("btn-verdict-explain");
    if (vExp) vExp.addEventListener("click", explainLatestVerdict);
    const vEv = document.getElementById("btn-verdict-evidence");
    if (vEv) vEv.addEventListener("click", () => openDrawer("Decision Evidence", state.lastLiveEvent || "Trigger an attack first."));
    const vFk = document.getElementById("btn-verdict-fork");
    if (vFk) vFk.addEventListener("click", () => state.lastLiveEvent ? openForkPanel({ decision_id: state.lastLiveEvent.id || "live_fork", action: state.lastLiveEvent.verdict }) : showLiveToast("Trigger an attack first."));
    const vRe = document.getElementById("btn-verdict-rerun");
    if (vRe) vRe.addEventListener("click", () => sendLiveAttack(state.lastAttackKind || "sim_swap"));
    const runLg = document.getElementById("btn-run-langgraph");
    if (runLg) runLg.addEventListener("click", () => runFramework("langgraph"));
    const runAg = document.getElementById("btn-run-autogen");
    if (runAg) runAg.addEventListener("click", () => runFramework("autogen"));
    const runCr = document.getElementById("btn-run-crewai");
    if (runCr) runCr.addEventListener("click", () => runFramework("crewai"));
    [["btn-fed-handshake", "/api/100x/federation/handshake", { sender: "claude_code", receiver: "watchtower_custom" }, "A2A Handshake"], ["btn-fed-conflict", "/api/100x/federation/conflict", { client_id: "cursor", key: "acct_0001", value: "override" }, "Conflict Queue"], ["btn-fed-swap", "/api/100x/federation/swap", { old_id: "cursor", new_id: "cursor_v2", framework: "autogen", role: "device_agent" }, "Hot-Swap Client"], ["btn-fed-export", "/api/100x/federation/export", null, "Export Audit JSON"]].forEach(([id, p, b, lbl]) => {
      const btn = document.getElementById(id);
      if (btn) btn.addEventListener("click", () => fedAction(p, b, lbl));
    });
    [["btn-sandbox-run", "/api/100x/sandbox", "GET"], ["btn-inject-poison", "/api/100x/inject/poisoning", "POST"], ["btn-inject-leak", "/api/100x/inject/leakage", "POST"], ["btn-inject-rot", "/api/100x/inject/rot", "POST"]].forEach(([id, p, m]) => {
      const b = document.getElementById(id);
      if (b) b.addEventListener("click", async () => { const out = document.getElementById("sandbox100x-output"); const r = await fetch(p, { method: m }); if (out) out.textContent = JSON.stringify(await r.json()); });
    });
    const lr = document.getElementById("btn-live-learning");
    if (lr) lr.addEventListener("click", async () => { const p = document.getElementById("live-learning-panel"); if (isStaticHost()) { if (p) p.textContent = "Connect FastAPI backend to execute live Confirm -> Propose -> Approve."; return; } const r = await fetch("/api/learning/live"); if (p) p.textContent = JSON.stringify(await r.json()); });
  }

  async function init() {
    wireEvents();
    for (const [k, u] of [["replay", "./data/replay.json"], ["summary", "./data/benchmark/summary.json"], ["sessionsSummary", "./data/benchmark/sessions_summary.json"], ["learning", "./data/learning.json"], ["selflearning", "./data/selflearning.json"]]) {
      try { const r = await fetch(u); if (r.ok) state[k] = await r.json(); } catch (_) {}
    }
    const sel = document.getElementById("scenario-select");
    if (state.replay && state.replay.scenarios) state.replay.scenarios.forEach((s) => sel.appendChild(el("option", { value: s.id, textContent: `${s.id}: ${s.name}` })));
    renderReplay(); renderTraces(); renderMemory(); renderSelfLearning(); renderLearning(); renderBenchmark(); renderSessionsGain(); renderBench100x(); renderFederation(); renderAgentInspector("login_agent");
    switchTab(location.hash.replace("#", "") || "replay");
  }

  initLiveSandbox();
  init();
})();
