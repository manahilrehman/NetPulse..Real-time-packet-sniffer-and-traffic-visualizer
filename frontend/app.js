(() => {
  "use strict";

  const PROTOCOL_ORDER = ["HTTPS/TLS", "TCP", "UDP", "DNS", "ICMP", "Other"];
  const PROTOCOL_COLORS = {
    "HTTPS/TLS": "#22c55e",
    TCP: "#38bdf8",
    UDP: "#a855f7",
    DNS: "#f59e0b",
    ICMP: "#14b8a6",
    Other: "#94a3b8",
  };
  const MAX_CLIENT_PACKETS = 500;
  const MAX_RATE_POINTS = 30;

  const state = {
    packets: [],
    alerts: [],
    stats: null,
    captureStatus: null,
    selectedPacketId: null,
    inspectorTab: "preview",
    rateHistory: [],
    ws: null,
    reconnectTimer: null,
    reconnectDelayMs: 1000,
    rateChart: null,
    protocolChart: null,
    topology3d: null,
    currentUser: null,
    authMode: "login",
    activeView: "overview",
    isServerless: false,
  };

  // DOM References
  const el = {
    wsBadge: document.getElementById("wsBadge"),
    wsLabel: document.getElementById("wsLabel"),
    captureBadge: document.getElementById("captureBadge"),
    captureLabel: document.getElementById("captureLabel"),
    ifaceSelect: document.getElementById("ifaceSelect"),
    bpfPresetSelect: document.getElementById("bpfPresetSelect"),
    bpfCustomInput: document.getElementById("bpfCustomInput"),
    captureBtn: document.getElementById("captureBtn"),
    demoBtn: document.getElementById("demoBtn"),
    sampleBtn: document.getElementById("sampleBtn"),
    clearBtn: document.getElementById("clearBtn"),
    exportCsvBtn: document.getElementById("exportCsvBtn"),
    exportJsonBtn: document.getElementById("exportJsonBtn"),
    exportReportBtn: document.getElementById("exportReportBtn"),
    guideBtn: document.getElementById("guideBtn"),
    guideModal: document.getElementById("guideModal"),
    guideCloseBtn: document.getElementById("guideCloseBtn"),
    noticeBanner: document.getElementById("noticeBanner"),
    noticeTitle: document.getElementById("noticeTitle"),
    noticeMessage: document.getElementById("noticeMessage"),
    noticeSampleBtn: document.getElementById("noticeSampleBtn"),
    noticeCloseBtn: document.getElementById("noticeCloseBtn"),
    kpiPackets: document.getElementById("kpiPackets"),
    kpiPacketsSub: document.getElementById("kpiPacketsSub"),
    kpiBytes: document.getElementById("kpiBytes"),
    kpiBytesSub: document.getElementById("kpiBytesSub"),
    kpiPps: document.getElementById("kpiPps"),
    kpiPpsSub: document.getElementById("kpiPpsSub"),
    kpiTls: document.getElementById("kpiTls"),
    kpiTlsSub: document.getElementById("kpiTlsSub"),
    healthGradeBadge: document.getElementById("healthGradeBadge"),
    kpiHealthScore: document.getElementById("kpiHealthScore"),
    kpiHealthSub: document.getElementById("kpiHealthSub"),
    rateWindowTag: document.getElementById("rateWindowTag"),
    topSrcTag: document.getElementById("topSrcTag"),
    rateChartCanvas: document.getElementById("rateChart"),
    rateChartFallback: document.getElementById("rateChartFallback"),
    protocolChartCanvas: document.getElementById("protocolChart"),
    protocolChartFallback: document.getElementById("protocolChartFallback"),
    protocolLegend: document.getElementById("protocolLegend"),
    domainCountTag: document.getElementById("domainCountTag"),
    topDomainsList: document.getElementById("topDomainsList"),
    talkerCountTag: document.getElementById("talkerCountTag"),
    topTalkersList: document.getElementById("topTalkersList"),
    convCountTag: document.getElementById("convCountTag"),
    topConversationsList: document.getElementById("topConversationsList"),
    alertCountBadge: document.getElementById("alertCountBadge"),
    latestAlertBanner: document.getElementById("latestAlertBanner"),
    latestAlertSeverity: document.getElementById("latestAlertSeverity"),
    latestAlertText: document.getElementById("latestAlertText"),
    filterLatestAlertIpBtn: document.getElementById("filterLatestAlertIpBtn"),
    alertsFeed: document.getElementById("alertsFeed"),
    packetCountTag: document.getElementById("packetCountTag"),
    protocolFilter: document.getElementById("protocolFilter"),
    searchInput: document.getElementById("searchInput"),
    clearFiltersBtn: document.getElementById("clearFiltersBtn"),
    autoScrollToggle: document.getElementById("autoScrollToggle"),
    packetTableScroll: document.getElementById("packetTableScroll"),
    packetTableBody: document.getElementById("packetTableBody"),
    inspectorSubtitle: document.getElementById("inspectorSubtitle"),
    closeInspectorBtn: document.getElementById("closeInspectorBtn"),
    inspectorEmpty: document.getElementById("inspectorEmpty"),
    inspectorContent: document.getElementById("inspectorContent"),
    tlsEncryptionBanner: document.getElementById("tlsEncryptionBanner"),
    tlsEncryptionNote: document.getElementById("tlsEncryptionNote"),
    inspectorHeadersGrid: document.getElementById("inspectorHeadersGrid"),
    payloadStatusBadge: document.getElementById("payloadStatusBadge"),
    payloadContentType: document.getElementById("payloadContentType"),
    payloadSize: document.getElementById("payloadSize"),
    imagePreviewBox: document.getElementById("imagePreviewBox"),
    imagePreviewEl: document.getElementById("imagePreviewEl"),
    imagePreviewCaption: document.getElementById("imagePreviewCaption"),
    tabPreviewBtn: document.getElementById("tabPreviewBtn"),
    tabHexBtn: document.getElementById("tabHexBtn"),
    payloadPreview: document.getElementById("payloadPreview"),
    payloadHexDump: document.getElementById("payloadHexDump"),
    payloadMetadataGrid: document.getElementById("payloadMetadataGrid"),
    toastContainer: document.getElementById("toastContainer"),
    navOverviewBtn: document.getElementById("navOverviewBtn"),
    navTrafficBtn: document.getElementById("navTrafficBtn"),
    navIntelBtn: document.getElementById("navIntelBtn"),
    navToolsBtn: document.getElementById("navToolsBtn"),
    navHistoryBtn: document.getElementById("navHistoryBtn"),
    navAgentBtn: document.getElementById("navAgentBtn"),
    navAlertBadge: document.getElementById("navAlertBadge"),
    captureControlBar: document.getElementById("captureControlBar"),
    overviewView: document.getElementById("overviewView"),
    trafficView: document.getElementById("trafficView"),
    intelView: document.getElementById("intelView"),
    toolsView: document.getElementById("toolsView"),
    historyView: document.getElementById("historyView"),
    agentPlansView: document.getElementById("agentPlansView"),
    toolSslForm: document.getElementById("toolSslForm"),
    toolSslHost: document.getElementById("toolSslHost"),
    toolSslPort: document.getElementById("toolSslPort"),
    toolSslBtn: document.getElementById("toolSslBtn"),
    toolSslResult: document.getElementById("toolSslResult"),
    toolDnsForm: document.getElementById("toolDnsForm"),
    toolDnsQuery: document.getElementById("toolDnsQuery"),
    toolDnsBtn: document.getElementById("toolDnsBtn"),
    toolDnsResult: document.getElementById("toolDnsResult"),
    toolSubnetForm: document.getElementById("toolSubnetForm"),
    toolSubnetQuery: document.getElementById("toolSubnetQuery"),
    toolSubnetBtn: document.getElementById("toolSubnetBtn"),
    toolSubnetResult: document.getElementById("toolSubnetResult"),
    toolPortForm: document.getElementById("toolPortForm"),
    toolPortHost: document.getElementById("toolPortHost"),
    toolPortNum: document.getElementById("toolPortNum"),
    toolPortBtn: document.getElementById("toolPortBtn"),
    toolPortResult: document.getElementById("toolPortResult"),
    toolTransformForm: document.getElementById("toolTransformForm"),
    toolTransformInput: document.getElementById("toolTransformInput"),
    toolTransformOp: document.getElementById("toolTransformOp"),
    toolTransformBtn: document.getElementById("toolTransformBtn"),
    toolTransformResult: document.getElementById("toolTransformResult"),
    toolPcapForm: document.getElementById("toolPcapForm"),
    toolPcapFile: document.getElementById("toolPcapFile"),
    toolPcapBtn: document.getElementById("toolPcapBtn"),
    toolPcapResult: document.getElementById("toolPcapResult"),
    overviewAlertStrip: document.getElementById("overviewAlertStrip"),
    overviewAlertSeverity: document.getElementById("overviewAlertSeverity"),
    overviewAlertText: document.getElementById("overviewAlertText"),
    overviewViewAlertsBtn: document.getElementById("overviewViewAlertsBtn"),
    topology3dCanvas: document.getElementById("topology3dCanvas"),
    topologyHoverInfo: document.getElementById("topologyHoverInfo"),
    topologyRotateBtn: document.getElementById("topologyRotateBtn"),
    topologyResetBtn: document.getElementById("topologyResetBtn"),
    authGuestGroup: document.getElementById("authGuestGroup"),
    authUserGroup: document.getElementById("authUserGroup"),
    userPlanBadge: document.getElementById("userPlanBadge"),
    userNameLabel: document.getElementById("userNameLabel"),
    openLoginBtn: document.getElementById("openLoginBtn"),
    openSignupBtn: document.getElementById("openSignupBtn"),
    logoutBtn: document.getElementById("logoutBtn"),
    saveSessionBtn: document.getElementById("saveSessionBtn"),
    historyTitleInput: document.getElementById("historyTitleInput"),
    historySaveBtn: document.getElementById("historySaveBtn"),
    historyRefreshBtn: document.getElementById("historyRefreshBtn"),
    savedSessionsBody: document.getElementById("savedSessionsBody"),
    agentGuestPrompt: document.getElementById("agentGuestPrompt"),
    agentOpenSignupBtn: document.getElementById("agentOpenSignupBtn"),
    agentTokenBox: document.getElementById("agentTokenBox"),
    agentTokenValue: document.getElementById("agentTokenValue"),
    copyAgentTokenBtn: document.getElementById("copyAgentTokenBtn"),
    rotateAgentTokenBtn: document.getElementById("rotateAgentTokenBtn"),
    agentCmdPreview: document.getElementById("agentCmdPreview"),
    copyAgentCmdBtn: document.getElementById("copyAgentCmdBtn"),
    plansCurrentBadge: document.getElementById("plansCurrentBadge"),
    selectFreePlanBtn: document.getElementById("selectFreePlanBtn"),
    selectProPlanBtn: document.getElementById("selectProPlanBtn"),
    authModal: document.getElementById("authModal"),
    authCloseBtn: document.getElementById("authCloseBtn"),
    authTabLoginBtn: document.getElementById("authTabLoginBtn"),
    authTabSignupBtn: document.getElementById("authTabSignupBtn"),
    authForm: document.getElementById("authForm"),
    authNameRow: document.getElementById("authNameRow"),
    authNameInput: document.getElementById("authNameInput"),
    authEmailInput: document.getElementById("authEmailInput"),
    authPasswordInput: document.getElementById("authPasswordInput"),
    authErrorMsg: document.getElementById("authErrorMsg"),
    authSubmitBtn: document.getElementById("authSubmitBtn"),
  };

  function formatBytes(bytes) {
    const val = Number(bytes || 0);
    if (val < 1024) return `${val} B`;
    if (val < 1024 * 1024) return `${(val / 1024).toFixed(2)} KB`;
    return `${(val / (1024 * 1024)).toFixed(2)} MB`;
  }

  function protocolBadgeClass(protocol) {
    switch (protocol) {
      case "HTTPS/TLS":
        return "badge badge-https";
      case "TCP":
        return "badge badge-tcp";
      case "UDP":
        return "badge badge-udp";
      case "DNS":
        return "badge badge-dns";
      case "ICMP":
        return "badge badge-icmp";
      default:
        return "badge badge-other";
    }
  }

  function payloadStatusClass(status) {
    switch (status) {
      case "ENCRYPTED":
        return "badge badge-https";
      case "IMAGE":
        return "badge badge-udp";
      case "PLAINTEXT":
        return "badge badge-tcp";
      case "BINARY":
        return "badge badge-dns";
      default:
        return "badge badge-neutral";
    }
  }

  function showToast(
    title,
    message,
    { variant = "info", durationMs = 5500, actionLabel = "", onAction = null } = {}
  ) {
    if (!el.toastContainer) return;

    const toast = document.createElement("div");
    toast.className = `toast toast-${variant}`;

    const body = document.createElement("div");
    body.className = "toast-body";
    const strong = document.createElement("strong");
    strong.textContent = title;
    const p = document.createElement("p");
    p.textContent = message;
    body.append(strong, p);

    const actions = document.createElement("div");
    actions.className = "toast-actions";

    if (actionLabel && typeof onAction === "function") {
      const actionBtn = document.createElement("button");
      actionBtn.type = "button";
      actionBtn.className = "btn btn-secondary btn-sm";
      actionBtn.textContent = actionLabel;
      actionBtn.addEventListener("click", () => {
        onAction();
        toast.remove();
      });
      actions.appendChild(actionBtn);
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-ghost btn-sm";
    closeBtn.textContent = "×";
    closeBtn.ariaLabel = "Close notification";
    closeBtn.addEventListener("click", () => toast.remove());
    actions.appendChild(closeBtn);

    toast.append(body, actions);
    el.toastContainer.appendChild(toast);

    while (el.toastContainer.children.length > 4) {
      el.toastContainer.removeChild(el.toastContainer.firstElementChild);
    }

    window.setTimeout(() => {
      if (toast.isConnected) toast.remove();
    }, durationMs);
  }

  function showNotice(title, message, showSampleAction = false) {
    el.noticeTitle.textContent = title;
    el.noticeMessage.textContent = message;
    el.noticeSampleBtn.classList.toggle("hidden", !showSampleAction);
    el.noticeBanner.classList.remove("hidden");
  }

  function hideNotice() {
    el.noticeBanner.classList.add("hidden");
  }

  async function apiRequest(url, options = {}) {
    const response = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = payload.detail || `Request failed (${response.status})`;
      throw new Error(detail);
    }
    return payload;
  }

  function setWsStatus(mode, label) {
    el.wsBadge.className = `status-pill status-${mode}`;
    el.wsLabel.textContent = label;
  }

  function updateCaptureStatusUI(status) {
    if (!status) return;
    state.captureStatus = status;

    const isCapturing = Boolean(status.is_capturing);
    const mode = status.mode || "idle";

    if (isCapturing) {
      const bpfHint = status.bpf_filter ? ` [${status.bpf_filter}]` : "";
      el.captureBadge.className = "status-pill status-live";
      el.captureLabel.textContent = `Capturing: ${status.interface || "Live"}${bpfHint}`;
      el.captureBtn.textContent = "Stop Capture";
      el.captureBtn.className = "btn btn-danger";
      el.ifaceSelect.disabled = true;
      el.bpfPresetSelect.disabled = true;
      el.bpfCustomInput.disabled = true;
      el.sampleBtn.disabled = true;
    } else if (mode === "sample") {
      el.captureBadge.className = "status-pill status-sample";
      el.captureLabel.textContent = "Sample Mode";
      el.captureBtn.textContent = "Start Capture";
      el.captureBtn.className = "btn btn-primary";
      el.ifaceSelect.disabled = false;
      el.bpfPresetSelect.disabled = false;
      el.bpfCustomInput.disabled = false;
      el.sampleBtn.disabled = false;
    } else {
      el.captureBadge.className = "status-pill status-idle";
      el.captureLabel.textContent = "Idle";
      el.captureBtn.textContent = "Start Capture";
      el.captureBtn.className = "btn btn-primary";
      el.ifaceSelect.disabled = false;
      el.bpfPresetSelect.disabled = false;
      el.bpfCustomInput.disabled = false;
      el.sampleBtn.disabled = false;
    }
  }

  function initCharts() {
    if (typeof window.Chart === "undefined") {
      el.rateChartCanvas.classList.add("hidden");
      el.protocolChartCanvas.classList.add("hidden");
      el.rateChartFallback.classList.remove("hidden");
      el.protocolChartFallback.classList.remove("hidden");
      return;
    }

    const rateCtx = el.rateChartCanvas.getContext("2d");
    state.rateChart = new window.Chart(rateCtx, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          {
            label: "Packets / sec",
            data: [],
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.16)",
            borderWidth: 2,
            fill: true,
            tension: 0.3,
            pointRadius: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            ticks: { color: "#64748b", maxTicksLimit: 6, font: { size: 11 } },
            grid: { color: "rgba(35, 48, 70, 0.45)" },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#94a3b8", font: { size: 11 } },
            grid: { color: "rgba(35, 48, 70, 0.45)" },
          },
        },
      },
    });

    const protoCtx = el.protocolChartCanvas.getContext("2d");
    state.protocolChart = new window.Chart(protoCtx, {
      type: "doughnut",
      data: {
        labels: PROTOCOL_ORDER,
        datasets: [
          {
            data: PROTOCOL_ORDER.map(() => 0),
            backgroundColor: PROTOCOL_ORDER.map((p) => PROTOCOL_COLORS[p]),
            borderColor: "#111827",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        cutout: "66%",
        plugins: {
          legend: { display: false },
        },
      },
    });
  }

  function pushRateSample(stats) {
    if (!stats) return;
    const nowLabel = new Date().toLocaleTimeString([], {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    state.rateHistory.push({ label: nowLabel, pps: Number(stats.rolling_pps || 0) });
    if (state.rateHistory.length > MAX_RATE_POINTS) {
      state.rateHistory.shift();
    }

    if (state.rateChart) {
      state.rateChart.data.labels = state.rateHistory.map((item) => item.label);
      state.rateChart.data.datasets[0].data = state.rateHistory.map((item) => item.pps);
      state.rateChart.update("none");
    }
  }

  function renderProtocolLegend(breakdown, totalPackets) {
    el.protocolLegend.replaceChildren();
    const total = Math.max(1, Number(totalPackets || 0));

    for (const proto of PROTOCOL_ORDER) {
      const count = Number((breakdown && breakdown[proto]) || 0);
      const pct = totalPackets > 0 ? ((count / total) * 100).toFixed(1) : "0.0";

      const li = document.createElement("li");
      const left = document.createElement("span");
      left.className = "legend-left";

      const swatch = document.createElement("span");
      swatch.className = "legend-swatch";
      swatch.style.backgroundColor = PROTOCOL_COLORS[proto];

      const name = document.createElement("span");
      name.textContent = proto;

      left.append(swatch, name);

      const right = document.createElement("span");
      right.className = "legend-count";
      right.textContent = `${count} (${pct}%)`;

      li.append(left, right);
      el.protocolLegend.appendChild(li);
    }
  }

  function renderIntelligenceLists(stats) {
    const domains = (stats && stats.top_domains) || [];
    el.domainCountTag.textContent = `${domains.length} domain${domains.length === 1 ? "" : "s"}`;
    el.topDomainsList.replaceChildren();

    if (domains.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state compact-empty";
      empty.textContent = "No TLS SNI or DNS hostnames observed yet.";
      el.topDomainsList.appendChild(empty);
    } else {
      const maxDomainHits = Math.max(1, ...domains.map((d) => Number(d.count || 0)));
      for (const item of domains) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "rank-item";
        btn.title = `Filter packet stream to ${item.domain}`;
        btn.addEventListener("click", () => {
          el.searchInput.value = item.domain;
          renderPacketsTable();
          switchView("traffic");
        });

        const topRow = document.createElement("div");
        topRow.className = "rank-row-top";
        const name = document.createElement("span");
        name.className = "rank-name";
        name.textContent = item.domain;
        const meta = document.createElement("span");
        meta.className = "rank-meta";
        meta.textContent = `${item.count} hit${item.count === 1 ? "" : "s"}`;
        topRow.append(name, meta);

        const track = document.createElement("div");
        track.className = "rank-bar-track";
        const fill = document.createElement("div");
        fill.className = "rank-bar-fill";
        fill.style.width = `${Math.max(8, Math.round((item.count / maxDomainHits) * 100))}%`;
        track.appendChild(fill);

        btn.append(topRow, track);
        el.topDomainsList.appendChild(btn);
      }
    }

    const talkers = (stats && stats.top_source_ips) || [];
    el.talkerCountTag.textContent = `${talkers.length} host${talkers.length === 1 ? "" : "s"}`;
    el.topTalkersList.replaceChildren();

    if (talkers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state compact-empty";
      empty.textContent = "No source IPs recorded yet.";
      el.topTalkersList.appendChild(empty);
    } else {
      const maxPkts = Math.max(1, ...talkers.map((t) => Number(t.packets || 0)));
      for (const item of talkers) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "rank-item";
        btn.title = `Filter packet stream to ${item.ip}`;
        btn.addEventListener("click", () => {
          el.searchInput.value = item.ip;
          renderPacketsTable();
          switchView("traffic");
        });

        const topRow = document.createElement("div");
        topRow.className = "rank-row-top";
        const name = document.createElement("span");
        name.className = "rank-name";
        name.textContent = item.ip;

        const meta = document.createElement("span");
        meta.className = "rank-meta";
        if (item.scope) {
          const scopeBadge = document.createElement("span");
          scopeBadge.className = "badge badge-neutral";
          scopeBadge.textContent = item.scope;
          meta.appendChild(scopeBadge);
        }
        const pktCount = document.createElement("span");
        pktCount.textContent = `${item.packets} pkts`;
        meta.appendChild(pktCount);

        topRow.append(name, meta);

        const track = document.createElement("div");
        track.className = "rank-bar-track";
        const fill = document.createElement("div");
        fill.className = "rank-bar-fill";
        fill.style.width = `${Math.max(8, Math.round((item.packets / maxPkts) * 100))}%`;
        track.appendChild(fill);

        btn.append(topRow, track);
        el.topTalkersList.appendChild(btn);
      }
    }

    const conversations = (stats && stats.top_conversations) || [];
    el.convCountTag.textContent = `${conversations.length} flow${conversations.length === 1 ? "" : "s"}`;
    el.topConversationsList.replaceChildren();

    if (conversations.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state compact-empty";
      empty.textContent = "No active conversations recorded yet.";
      el.topConversationsList.appendChild(empty);
    } else {
      const maxConvPkts = Math.max(1, ...conversations.map((c) => Number(c.packets || 0)));
      for (const conv of conversations) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "rank-item";
        btn.title = `Filter packets for ${conv.endpoint_a} or ${conv.domain || conv.endpoint_b}`;
        btn.addEventListener("click", () => {
          el.searchInput.value = conv.domain || conv.endpoint_b;
          renderPacketsTable();
          switchView("traffic");
        });

        const topRow = document.createElement("div");
        topRow.className = "rank-row-top";
        const name = document.createElement("span");
        name.className = "rank-name";
        const targetLabel = conv.domain ? `${conv.domain} (${conv.endpoint_b})` : conv.endpoint_b;
        name.textContent = `${conv.endpoint_a} ⇄ ${targetLabel}`;

        const meta = document.createElement("span");
        meta.className = "rank-meta";
        const encBadge = document.createElement("span");
        encBadge.className = conv.encrypted ? "badge badge-https" : "badge badge-neutral";
        encBadge.textContent = conv.encrypted ? "Encrypted" : (conv.protocols || []).join("/");
        meta.appendChild(encBadge);
        const pktCount = document.createElement("span");
        pktCount.textContent = `${conv.packets} pkts`;
        meta.appendChild(pktCount);

        topRow.append(name, meta);

        const track = document.createElement("div");
        track.className = "rank-bar-track";
        const fill = document.createElement("div");
        fill.className = "rank-bar-fill";
        fill.style.width = `${Math.max(8, Math.round((conv.packets / maxConvPkts) * 100))}%`;
        track.appendChild(fill);

        btn.append(topRow, track);
        el.topConversationsList.appendChild(btn);
      }
    }
  }

  function updateStatsUI(stats, { recordRatePoint = true } = {}) {
    if (!stats) return;
    state.stats = stats;

    const totalPackets = Number(stats.total_packets || 0);
    const totalBytes = Number(stats.total_bytes || 0);
    const rollingPps = Number(stats.rolling_pps || 0);
    const rollingBps = Number(stats.rolling_bytes_per_sec || 0);
    const kbps = (rollingBps * 8) / 1000;
    const breakdown = stats.protocol_breakdown || {};
    const tlsCount = Number(breakdown["HTTPS/TLS"] || 0);
    const tlsPct = totalPackets > 0 ? ((tlsCount / totalPackets) * 100).toFixed(1) : "0.0";

    el.kpiPackets.textContent = totalPackets.toLocaleString();
    el.kpiPacketsSub.textContent = `${Number(stats.elapsed_seconds || 0).toFixed(1)}s active span`;

    el.kpiBytes.textContent = formatBytes(totalBytes);
    el.kpiBytesSub.textContent = `${kbps.toFixed(2)} kbps rolling`;

    el.kpiPps.textContent = `${rollingPps.toFixed(1)} pkt/s`;
    el.kpiPpsSub.textContent = `${Number(stats.rolling_window_packets || 0)} pkts in ${Number(
      stats.rolling_window_seconds || 5
    ).toFixed(0)}s window`;
    el.rateWindowTag.textContent = `${Number(stats.rolling_window_seconds || 5).toFixed(0)}s window`;

    el.kpiTls.textContent = tlsCount.toLocaleString();
    el.kpiTlsSub.textContent = `${tlsPct}% encrypted • ${state.alerts.length} alert(s)`;

    const health = stats.security_health;
    if (health) {
      el.kpiHealthScore.textContent = `${health.score}/100`;
      el.kpiHealthSub.textContent = health.summary || "";
      el.healthGradeBadge.textContent = health.grade || "Ready";
      if (health.grade === "Under Threat") {
        el.healthGradeBadge.className = "badge badge-critical";
      } else if (health.grade === "Caution") {
        el.healthGradeBadge.className = "badge badge-warning";
      } else {
        el.healthGradeBadge.className = "badge badge-https";
      }
    }

    const topSources = stats.top_source_ips || [];
    el.topSrcTag.textContent =
      topSources.length > 0 ? `Top Src: ${topSources[0].ip} (${topSources[0].packets})` : "Top Src: —";

    if (state.protocolChart) {
      state.protocolChart.data.datasets[0].data = PROTOCOL_ORDER.map((p) => Number(breakdown[p] || 0));
      state.protocolChart.update("none");
    }
    renderProtocolLegend(breakdown, totalPackets);
    renderIntelligenceLists(stats);

    if (state.topology3d) {
      state.topology3d.updateFromStats(stats, state.alerts);
    }

    if (recordRatePoint) {
      pushRateSample(stats);
    }
  }

  function renderAlertsUI() {
    const count = state.alerts.length;
    el.alertCountBadge.textContent = `${count} alert${count === 1 ? "" : "s"}`;
    el.alertCountBadge.className = count > 0 ? "badge badge-critical" : "badge badge-neutral";

    if (el.navAlertBadge) {
      el.navAlertBadge.textContent = String(count);
      el.navAlertBadge.classList.toggle("hidden", count === 0);
    }

    if (state.stats) {
      const totalPackets = Number(state.stats.total_packets || 0);
      const tlsCount = Number((state.stats.protocol_breakdown || {})["HTTPS/TLS"] || 0);
      const tlsPct = totalPackets > 0 ? ((tlsCount / totalPackets) * 100).toFixed(1) : "0.0";
      el.kpiTlsSub.textContent = `${tlsPct}% encrypted • ${count} alert(s)`;
    }

    if (count === 0) {
      el.latestAlertBanner.classList.add("hidden");
      if (el.overviewAlertStrip) el.overviewAlertStrip.classList.add("hidden");
      el.alertsFeed.replaceChildren();
      const empty = document.createElement("div");
      empty.className = "empty-state compact-empty";
      empty.textContent = "No alerts detected.";
      el.alertsFeed.appendChild(empty);
      return;
    }

    const latest = state.alerts[0];
    el.latestAlertBanner.classList.remove("hidden");
    el.latestAlertSeverity.textContent = latest.severity || "WARNING";
    el.latestAlertSeverity.className =
      latest.severity === "CRITICAL" ? "badge badge-critical" : "badge badge-warning";
    el.latestAlertText.textContent = `${latest.alert_type} — ${latest.reason}`;
    el.filterLatestAlertIpBtn.dataset.ip = latest.src_ip || "";

    if (el.overviewAlertStrip) {
      el.overviewAlertStrip.classList.remove("hidden");
      el.overviewAlertSeverity.textContent = latest.severity || "WARNING";
      el.overviewAlertSeverity.className =
        latest.severity === "CRITICAL" ? "badge badge-critical" : "badge badge-warning";
      el.overviewAlertText.textContent = `${latest.alert_type} — ${latest.reason}`;
    }

    el.alertsFeed.replaceChildren();
    for (const alert of state.alerts.slice(0, 30)) {
      const row = document.createElement("div");
      row.className = "alert-row";

      const left = document.createElement("div");
      left.className = "alert-row-left";

      const sev = document.createElement("span");
      sev.className = alert.severity === "CRITICAL" ? "badge badge-critical" : "badge badge-warning";
      sev.textContent = alert.severity;

      const typeBadge = document.createElement("span");
      typeBadge.className = "badge badge-neutral";
      typeBadge.textContent = alert.alert_type;

      const ts = document.createElement("span");
      ts.className = "mono";
      ts.textContent = alert.timestamp;

      const ipBtn = document.createElement("button");
      ipBtn.type = "button";
      ipBtn.className = "alert-ip-btn";
      ipBtn.textContent = alert.src_ip;
      ipBtn.title = "Filter packet table to this source IP";
      ipBtn.addEventListener("click", () => {
        el.searchInput.value = alert.src_ip;
        renderPacketsTable();
        switchView("traffic");
      });

      const reason = document.createElement("span");
      reason.textContent = alert.reason;

      left.append(sev, typeBadge, ts, ipBtn, reason);

      const meta = document.createElement("span");
      meta.className = "chip";
      const unitLabel = alert.alert_type === "PORT_SCAN" ? "ports" : "pkts";
      meta.textContent = `${alert.packet_count} ${unitLabel} / ${Number(alert.window_seconds).toFixed(1)}s`;

      row.append(left, meta);
      el.alertsFeed.appendChild(row);
    }
  }

  function packetMatchesClientFilters(pkt) {
    const protoVal = el.protocolFilter.value;
    if (protoVal && protoVal !== "ALL" && pkt.protocol !== protoVal) {
      return false;
    }
    const query = el.searchInput.value.trim().toLowerCase();
    if (!query) return true;

    const payload = pkt.payload || {};
    const haystack = [
      pkt.src_ip,
      pkt.dst_ip,
      pkt.src_port,
      pkt.dst_port,
      pkt.protocol,
      pkt.info,
      pkt.sni || "",
      payload.status || "",
      payload.content_type || "",
      payload.preview || "",
    ]
      .join(" ")
      .toLowerCase();

    return haystack.includes(query);
  }

  function createPacketRowElement(pkt) {
    const tr = document.createElement("tr");
    tr.dataset.packetId = String(pkt.id);
    if (pkt.id === state.selectedPacketId) {
      tr.classList.add("selected");
    }

    const tdId = document.createElement("td");
    tdId.className = "mono";
    tdId.textContent = String(pkt.id);

    const tdTime = document.createElement("td");
    tdTime.className = "mono";
    tdTime.textContent = pkt.timestamp;

    const tdSrc = document.createElement("td");
    tdSrc.className = "mono";
    tdSrc.textContent = pkt.src_port && pkt.src_port !== "-" ? `${pkt.src_ip}:${pkt.src_port}` : pkt.src_ip;

    const tdDst = document.createElement("td");
    tdDst.className = "mono";
    tdDst.textContent = pkt.dst_port && pkt.dst_port !== "-" ? `${pkt.dst_ip}:${pkt.dst_port}` : pkt.dst_ip;

    const tdProto = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = protocolBadgeClass(pkt.protocol);
    badge.textContent = pkt.protocol;
    tdProto.appendChild(badge);

    const tdBytes = document.createElement("td");
    tdBytes.className = "mono";
    tdBytes.textContent = `${pkt.size_bytes}`;

    const tdInfo = document.createElement("td");
    tdInfo.className = "cell-details";
    tdInfo.title = pkt.info || "";
    tdInfo.textContent = pkt.info || "";

    tr.append(tdId, tdTime, tdSrc, tdDst, tdProto, tdBytes, tdInfo);
    tr.addEventListener("click", () => selectPacket(pkt));
    return tr;
  }

  function renderPacketsTable() {
    const filtered = state.packets.filter(packetMatchesClientFilters);
    el.packetCountTag.textContent = `${filtered.length} shown (${state.packets.length} buffered)`;

    el.packetTableBody.replaceChildren();
    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty-cell";
      td.textContent =
        state.packets.length === 0
          ? "No packets captured yet. Start Capture (Administrator), Send Demo, or Load Sample."
          : "No packets match the active protocol or search filter.";
      tr.appendChild(td);
      el.packetTableBody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const pkt of filtered) {
      fragment.appendChild(createPacketRowElement(pkt));
    }
    el.packetTableBody.appendChild(fragment);

    if (el.autoScrollToggle.checked) {
      el.packetTableScroll.scrollTop = el.packetTableScroll.scrollHeight;
    }
  }

  function appendPacketToTable(pkt) {
    state.packets.push(pkt);
    if (state.packets.length > MAX_CLIENT_PACKETS) {
      state.packets.shift();
    }

    const filtersActive =
      el.protocolFilter.value !== "ALL" || el.searchInput.value.trim() !== "";
    if (filtersActive) {
      renderPacketsTable();
      return;
    }

    if (
      el.packetTableBody.children.length === 1 &&
      el.packetTableBody.firstElementChild.querySelector(".empty-cell")
    ) {
      el.packetTableBody.replaceChildren();
    }

    el.packetTableBody.appendChild(createPacketRowElement(pkt));
    while (el.packetTableBody.children.length > MAX_CLIENT_PACKETS) {
      el.packetTableBody.removeChild(el.packetTableBody.firstElementChild);
    }

    el.packetCountTag.textContent = `${state.packets.length} shown (${state.packets.length} buffered)`;

    if (el.autoScrollToggle.checked) {
      el.packetTableScroll.scrollTop = el.packetTableScroll.scrollHeight;
    }
  }

  function renderKeyValueGrid(container, entries) {
    container.replaceChildren();
    for (const [key, val] of entries) {
      if (val === undefined || val === null || val === "") continue;
      const wrapper = document.createElement("div");
      wrapper.className = "kv-item";
      const dt = document.createElement("dt");
      dt.textContent = key;
      const dd = document.createElement("dd");
      dd.textContent = String(val);
      dd.title = String(val);
      wrapper.append(dt, dd);
      container.appendChild(wrapper);
    }
  }

  function setInspectorTab(tab) {
    state.inspectorTab = tab;
    const isHex = tab === "hex";
    el.tabPreviewBtn.classList.toggle("active", !isHex);
    el.tabHexBtn.classList.toggle("active", isHex);
    el.payloadPreview.classList.toggle("hidden", isHex);
    el.payloadHexDump.classList.toggle("hidden", !isHex);
  }

  function selectPacket(pkt) {
    state.selectedPacketId = pkt.id;
    for (const row of el.packetTableBody.querySelectorAll("tr")) {
      row.classList.toggle("selected", Number(row.dataset.packetId) === pkt.id);
    }

    el.inspectorEmpty.classList.add("hidden");
    el.inspectorContent.classList.remove("hidden");
    el.closeInspectorBtn.classList.remove("hidden");
    el.inspectorSubtitle.textContent = `Packet #${pkt.id} • ${pkt.protocol} • ${pkt.size_bytes} bytes @ ${pkt.timestamp}`;

    const isEncrypted = Boolean(pkt.is_encrypted);
    el.tlsEncryptionBanner.classList.toggle("hidden", !isEncrypted);
    if (isEncrypted) {
      const sniNote = pkt.sni ? ` Detected SNI hostname: ${pkt.sni}.` : "";
      el.tlsEncryptionNote.textContent =
        `Payload content is encrypted/protected (HTTPS/TLS). Plaintext application bytes cannot be decrypted.${sniNote}`;
    }

    const headers = pkt.headers || {};
    renderKeyValueGrid(el.inspectorHeadersGrid, [
      ["Source IP", headers.src_ip || pkt.src_ip],
      ["Source Scope", headers.src_scope],
      ["Source Port", headers.src_port || pkt.src_port],
      ["Destination IP", headers.dst_ip || pkt.dst_ip],
      ["Destination Scope", headers.dst_scope],
      ["Destination Port", headers.dst_port || pkt.dst_port],
      ["IP Version", headers.ip_version ? `IPv${headers.ip_version}` : "—"],
      ["TTL / Hop Limit", headers.ttl ?? headers.hop_limit ?? "—"],
      ["Transport", headers.transport || pkt.protocol],
      ["TCP Flags", headers.tcp_flags],
      ["ICMP Type / Code", headers.icmp_type !== undefined ? `${headers.icmp_type} / ${headers.icmp_code}` : undefined],
      ["TLS SNI", pkt.sni],
    ]);

    const payload = pkt.payload || {};
    const status = payload.status || "EMPTY";
    const meta = payload.metadata || {};
    el.payloadStatusBadge.textContent = status;
    el.payloadStatusBadge.className = payloadStatusClass(status);
    el.payloadContentType.textContent = payload.content_type || "none/empty";
    el.payloadSize.textContent = `${Number(payload.size_bytes || 0)} B`;
    el.payloadPreview.textContent = payload.preview || "No payload preview available.";

    if (isEncrypted) {
      el.payloadHexDump.textContent =
        "Hex/ASCII dump is redacted for encrypted HTTPS/TLS application payloads.";
    } else if (meta.hex_dump) {
      el.payloadHexDump.textContent = meta.hex_dump;
    } else {
      el.payloadHexDump.textContent = "No payload bytes to dump.";
    }

    if (meta.image_data_uri) {
      el.imagePreviewEl.src = meta.image_data_uri;
      const dims = meta.width && meta.height ? `${meta.width}x${meta.height} px` : "decoded image";
      el.imagePreviewCaption.textContent = `Decoded ${meta.format || "Image"} payload (${dims}) rendered from captured bytes.`;
      el.imagePreviewBox.classList.remove("hidden");
    } else {
      el.imagePreviewBox.classList.add("hidden");
      el.imagePreviewEl.removeAttribute("src");
    }

    setInspectorTab(state.inspectorTab);

    const metaEntries = Object.entries(meta)
      .filter(([k]) => k !== "hex_dump" && k !== "image_data_uri")
      .map(([k, v]) => [k, v]);
    renderKeyValueGrid(el.payloadMetadataGrid, metaEntries);
  }

  function clearInspector() {
    state.selectedPacketId = null;
    for (const row of el.packetTableBody.querySelectorAll("tr.selected")) {
      row.classList.remove("selected");
    }
    el.inspectorContent.classList.add("hidden");
    el.inspectorEmpty.classList.remove("hidden");
    el.closeInspectorBtn.classList.add("hidden");
    el.inspectorSubtitle.textContent = "Select any packet row to inspect headers & payload";
  }

  async function loadInterfaces() {
    try {
      const data = await apiRequest("/api/interfaces");
      state.isServerless = Boolean(data.is_serverless);
      el.ifaceSelect.replaceChildren();
      const interfaces = data.interfaces || [];
      if (interfaces.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = data.is_cloud ? "Cloud Mode (Demo / PCAP / Sample)" : "No interfaces detected";
        el.ifaceSelect.appendChild(opt);
      } else {
        for (const iface of interfaces) {
          const opt = document.createElement("option");
          opt.value = String(iface.index);
          const ipHint = iface.ips && iface.ips.length > 0 ? ` (${iface.ips[0]})` : "";
          const autoTag = iface.recommended ? " [AUTO]" : "";
          opt.textContent = `${iface.friendly_name}${ipHint}${autoTag}`;
          if (iface.recommended) {
            opt.selected = true;
          }
          el.ifaceSelect.appendChild(opt);
        }
      }

      if (data.is_cloud) {
        showNotice(
          "Cloud Mode Active:",
          "Test live 3D inspection with Send Demo, Sample, Diagnostic Tools, PCAP Analyzer, or Saved History.",
          true
        );
      } else if (!data.can_live_capture) {
        const reasons = [];
        if (!data.npcap_installed) reasons.push("Npcap is not installed");
        if (!data.is_admin) reasons.push("server is not running as Administrator");
        showNotice(
          "Live Capture Restricted:",
          `${reasons.join(" and ")}. You can still inspect the dashboard using Send Demo or Load Sample, or restart the server in an Administrator PowerShell.`,
          true
        );
      }
    } catch (err) {
      showNotice("Interface Discovery Failed:", err.message, true);
    }
  }

  function applySnapshot(snapshot) {
    if (!snapshot) return;
    updateCaptureStatusUI(snapshot.status);
    state.packets = Array.isArray(snapshot.packets) ? snapshot.packets.slice(-MAX_CLIENT_PACKETS) : [];
    state.alerts = Array.isArray(snapshot.alerts) ? snapshot.alerts.slice(0, 100) : [];
    updateStatsUI(snapshot.stats, { recordRatePoint: true });
    renderAlertsUI();
    renderPacketsTable();

    if (state.selectedPacketId !== null) {
      const match = state.packets.find((p) => p.id === state.selectedPacketId);
      if (match) {
        selectPacket(match);
      } else {
        clearInspector();
      }
    }
  }

  function connectWebSocket() {
    if (state.isServerless) {
      setWsStatus("connected", "Cloud Mode Ready");
      return;
    }

    if (state.reconnectTimer) {
      window.clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${window.location.host}/ws`;
    setWsStatus("connecting", "Connecting...");

    const ws = new WebSocket(wsUrl);
    state.ws = ws;

    ws.addEventListener("open", () => {
      state.reconnectDelayMs = 1000;
      setWsStatus("connected", "Live WS Connected");
    });

    ws.addEventListener("message", (event) => {
      if (state.ws !== ws) return;
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }

      if (msg.type === "snapshot" || msg.type === "cleared") {
        if (msg.type === "cleared") {
          state.rateHistory = [];
          clearInspector();
        }
        applySnapshot(msg.data);
      } else if (msg.type === "packet") {
        appendPacketToTable(msg.data);
        if (state.topology3d) state.topology3d.emitPacket(msg.data);
      } else if (msg.type === "alert") {
        state.alerts.unshift(msg.data);
        if (state.alerts.length > 100) state.alerts.pop();
        renderAlertsUI();
      } else if (msg.type === "stats") {
        if (msg.status) updateCaptureStatusUI(msg.status);
        updateStatsUI(msg.data, { recordRatePoint: true });
      } else if (msg.type === "status") {
        updateCaptureStatusUI(msg.data);
      }
    });

    ws.addEventListener("close", () => {
      if (state.ws !== ws) return;
      setWsStatus("disconnected", "Disconnected — retrying...");
      const delay = state.reconnectDelayMs;
      state.reconnectDelayMs = Math.min(8000, state.reconnectDelayMs * 1.5);
      state.reconnectTimer = window.setTimeout(connectWebSocket, delay);
    });

    ws.addEventListener("error", () => {
      ws.close();
    });
  }

  function reconnectWebSocketNow() {
    state.rateHistory = [];
    clearInspector();
    if (state.reconnectTimer) {
      window.clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    const prev = state.ws;
    state.ws = null;
    if (prev && prev.readyState !== WebSocket.CLOSED) {
      try {
        prev.close();
      } catch {
        // ignore close errors
      }
    }
    state.reconnectDelayMs = 1000;
    connectWebSocket();
  }

  function getSelectedBpfFilter() {
    if (el.bpfPresetSelect.value === "__custom__") {
      return el.bpfCustomInput.value.trim();
    }
    return el.bpfPresetSelect.value.trim();
  }

  async function handleToggleCapture() {
    const isCapturing = Boolean(state.captureStatus && state.captureStatus.is_capturing);
    el.captureBtn.disabled = true;
    try {
      if (isCapturing) {
        const status = await apiRequest("/api/capture/stop", { method: "POST" });
        updateCaptureStatusUI(status);
        showToast("Capture Stopped", "Live packet sniffing paused.", { variant: "info" });
      } else {
        hideNotice();
        const bpfFilter = getSelectedBpfFilter();
        const status = await apiRequest("/api/capture/start", {
          method: "POST",
          body: JSON.stringify({
            iface: el.ifaceSelect.value || null,
            bpf_filter: bpfFilter,
            reset: false,
          }),
        });
        updateCaptureStatusUI(status);
        const filterMsg = bpfFilter ? ` with filter '${bpfFilter}'` : "";
        showToast("Live Capture Started", `Sniffing on ${status.interface}${filterMsg}.`, {
          variant: "success",
        });
      }
    } catch (err) {
      showNotice("Capture Control:", err.message, true);
      showToast("Capture Unavailable", err.message, { variant: "warning" });
    } finally {
      el.captureBtn.disabled = false;
    }
  }

  async function handleSendDemo() {
    el.demoBtn.disabled = true;
    const isCapturing = Boolean(state.captureStatus && state.captureStatus.is_capturing);
    try {
      const res = await apiRequest("/api/demo/send", {
        method: "POST",
        body: JSON.stringify({
          burst_count: 20,
          include_tls: !isCapturing,
          include_port_scan: true,
          reset: false,
        }),
      });
      if (res.snapshot && (!state.ws || state.ws.readyState !== WebSocket.OPEN)) {
        applySnapshot(res.snapshot);
      } else {
        if (res.status) updateCaptureStatusUI(res.status);
        if (res.stats) updateStatsUI(res.stats, { recordRatePoint: true });
      }

      const sent = Number(res.sent_packets || 0);
      const alertCount = Number(res.alerts_triggered || 0);
      showToast(
        "Demo Traffic Sent",
        `Injected ${sent} packets (Plaintext, 64x64 PNG, Burst & Port Scan) • ${alertCount} alert(s) triggered.`,
        {
          variant: "success",
          durationMs: 7000,
          actionLabel: "Inspect PNG",
          onAction: () => {
            el.protocolFilter.value = "ALL";
            el.searchInput.value = "image/png";
            renderPacketsTable();
            switchView("traffic");
            const pngPkt = [...state.packets].reverse().find(
              (p) => p.payload && p.payload.content_type === "image/png"
            );
            if (pngPkt) selectPacket(pngPkt);
          },
        }
      );
    } catch (err) {
      showNotice("Demo Traffic Error:", err.message, false);
      showToast("Demo Failed", err.message, { variant: "warning" });
    } finally {
      el.demoBtn.disabled = false;
    }
  }

  async function handleLoadSample() {
    el.sampleBtn.disabled = true;
    el.noticeSampleBtn.disabled = true;
    try {
      const res = await apiRequest("/api/capture/sample", {
        method: "POST",
        body: JSON.stringify({ reset: true }),
      });
      if (res.snapshot && (!state.ws || state.ws.readyState !== WebSocket.OPEN)) {
        applySnapshot(res.snapshot);
      } else {
        if (res.status) updateCaptureStatusUI(res.status);
        if (res.stats) updateStatsUI(res.stats, { recordRatePoint: true });
      }
      hideNotice();
      showToast(
        "Sample Session Loaded",
        `Replayed ${res.loaded_packets || 32} packets across HTTPS/TLS, DNS, HTTP, Images & Burst.`,
        { variant: "success" }
      );
    } catch (err) {
      showNotice("Sample Replay Error:", err.message, false);
    } finally {
      el.sampleBtn.disabled = false;
      el.noticeSampleBtn.disabled = false;
    }
  }

  async function handleClearSession() {
    try {
      const snapshot = await apiRequest("/api/capture/clear", { method: "POST" });
      state.rateHistory = [];
      clearInspector();
      applySnapshot(snapshot);
      showToast("Session Cleared", "Packet buffer, charts, and alerts reset.", { variant: "info" });
    } catch (err) {
      showNotice("Clear Failed:", err.message, false);
    }
  }

  async function triggerExport(format) {
    if (state.isServerless || !state.ws || state.ws.readyState !== WebSocket.OPEN) {
      try {
        const filtered = state.packets.filter(packetMatchesClientFilters);
        const resp = await fetch("/api/export", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            format,
            status: state.captureStatus || { mode: "cloud", interface: "Vercel Cloud" },
            stats: state.stats || {},
            alerts: state.alerts || [],
            packets: filtered,
          }),
        });
        if (!resp.ok) throw new Error("Export failed");
        const blob = await resp.blob();
        const blobUrl = URL.createObjectURL(blob);
        if (format === "html") {
          window.open(blobUrl, "_blank", "noopener");
          showToast("Audit Report Opened", "Printable HTML session report opened in a new tab.", {
            variant: "success",
          });
        } else {
          const a = document.createElement("a");
          a.href = blobUrl;
          a.download = `netpulse_session.${format}`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          showToast(`Exporting ${format.toUpperCase()}`, "Downloading session data file...", {
            variant: "info",
          });
        }
        window.setTimeout(() => URL.revokeObjectURL(blobUrl), 30000);
        return;
      } catch (err) {
        showToast("Export Failed", err.message, { variant: "warning" });
        return;
      }
    }

    const params = new URLSearchParams({ format });
    const proto = el.protocolFilter.value;
    const search = el.searchInput.value.trim();
    if (proto && proto !== "ALL") params.set("protocol", proto);
    if (search) params.set("search", search);

    const url = `/api/export?${params.toString()}`;
    if (format === "html") {
      window.open(url, "_blank", "noopener");
      showToast("Audit Report Opened", "Printable HTML session report opened in a new tab.", {
        variant: "success",
      });
      return;
    }

    window.location.href = url;
    showToast(`Exporting ${format.toUpperCase()}`, "Downloading session data file...", {
      variant: "info",
    });
  }

  function setActiveNavTab(viewName) {
    state.activeView = viewName;
    el.navOverviewBtn.classList.toggle("active", viewName === "overview");
    el.navTrafficBtn.classList.toggle("active", viewName === "traffic");
    el.navIntelBtn.classList.toggle("active", viewName === "intel");
    el.navToolsBtn.classList.toggle("active", viewName === "tools");
    el.navHistoryBtn.classList.toggle("active", viewName === "history");
    el.navAgentBtn.classList.toggle("active", viewName === "agent");
  }

  function switchView(viewName) {
    setActiveNavTab(viewName);
    const sectionMap = {
      overview: el.overviewView,
      traffic: el.trafficView,
      intel: el.intelView,
      tools: el.toolsView,
      history: el.historyView,
      agent: el.agentPlansView,
    };
    const target = sectionMap[viewName];
    if (target) {
      if (viewName === "overview") {
        window.scrollTo({ top: 0, behavior: "smooth" });
      } else {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }

    if (viewName === "history") {
      loadSavedSessions();
    }
  }

  function initScrollSpy() {
    const sections = [
      { id: "overview", el: el.overviewView },
      { id: "traffic", el: el.trafficView },
      { id: "intel", el: el.intelView },
      { id: "tools", el: el.toolsView },
      { id: "history", el: el.historyView },
      { id: "agent", el: el.agentPlansView },
    ].filter((item) => item.el);

    if (typeof window.IntersectionObserver === "undefined") return;

    const observer = new window.IntersectionObserver(
      (entries) => {
        let best = null;
        for (const entry of entries) {
          if (entry.isIntersecting) {
            if (!best || entry.intersectionRatio > best.intersectionRatio) {
              best = entry;
            }
          }
        }
        if (best) {
          const matched = sections.find((s) => s.el === best.target);
          if (matched) setActiveNavTab(matched.id);
        }
      },
      {
        rootMargin: "-90px 0px -55% 0px",
        threshold: [0.1, 0.35, 0.6],
      }
    );

    for (const item of sections) {
      observer.observe(item.el);
    }
  }

  function updateAuthUI(user) {
    state.currentUser = user || null;
    const loggedIn = Boolean(user);

    el.authGuestGroup.classList.toggle("hidden", loggedIn);
    el.authUserGroup.classList.toggle("hidden", !loggedIn);
    el.agentGuestPrompt.classList.toggle("hidden", loggedIn);
    el.agentTokenBox.classList.toggle("hidden", !loggedIn);

    if (loggedIn) {
      const plan = String(user.plan || "free").toUpperCase();
      el.userNameLabel.textContent = user.name;
      el.userPlanBadge.textContent = plan;
      el.userPlanBadge.className = plan === "PRO" ? "badge badge-tcp" : "badge badge-https";
      el.plansCurrentBadge.textContent = `${user.name} (${plan})`;
      el.plansCurrentBadge.className = plan === "PRO" ? "badge badge-tcp" : "badge badge-https";

      el.agentTokenValue.value = user.agent_token || "";
      el.agentCmdPreview.value = `python scripts/netpulse_agent.py --server ${window.location.origin} --token ${user.agent_token}`;

      el.selectFreePlanBtn.textContent = plan === "FREE" ? "Current Plan (Free)" : "Switch to Free";
      el.selectFreePlanBtn.disabled = plan === "FREE";
      el.selectProPlanBtn.textContent = plan === "PRO" ? "Current Plan (Pro)" : "Upgrade to Pro";
      el.selectProPlanBtn.disabled = plan === "PRO";
    } else {
      el.plansCurrentBadge.textContent = "Guest";
      el.plansCurrentBadge.className = "badge badge-neutral";
      el.selectFreePlanBtn.textContent = "Log in to Select Free";
      el.selectFreePlanBtn.disabled = false;
      el.selectProPlanBtn.textContent = "Upgrade to Pro";
      el.selectProPlanBtn.disabled = false;
    }
  }

  async function loadCurrentUser() {
    try {
      const res = await apiRequest("/api/auth/me");
      updateAuthUI(res.authenticated ? res.user : null);
    } catch {
      updateAuthUI(null);
    }
  }

  function setAuthMode(mode) {
    state.authMode = mode;
    const isSignup = mode === "signup";
    el.authTabLoginBtn.classList.toggle("active", !isSignup);
    el.authTabSignupBtn.classList.toggle("active", isSignup);
    el.authNameRow.classList.toggle("hidden", !isSignup);
    el.authNameInput.required = isSignup;
    el.authSubmitBtn.textContent = isSignup ? "Create Account" : "Log In";
    el.authErrorMsg.classList.add("hidden");
  }

  function openAuthModal(mode = "login") {
    setAuthMode(mode);
    el.authModal.classList.remove("hidden");
    if (mode === "signup") {
      el.authNameInput.focus();
    } else {
      el.authEmailInput.focus();
    }
  }

  async function handleAuthSubmit(evt) {
    evt.preventDefault();
    el.authErrorMsg.classList.add("hidden");
    el.authSubmitBtn.disabled = true;

    const isSignup = state.authMode === "signup";
    const endpoint = isSignup ? "/api/auth/signup" : "/api/auth/login";
    const body = isSignup
      ? {
          name: el.authNameInput.value.trim(),
          email: el.authEmailInput.value.trim(),
          password: el.authPasswordInput.value,
        }
      : {
          email: el.authEmailInput.value.trim(),
          password: el.authPasswordInput.value,
        };

    try {
      const res = await apiRequest(endpoint, {
        method: "POST",
        body: JSON.stringify(body),
      });
      updateAuthUI(res.user);
      el.authModal.classList.add("hidden");
      el.authForm.reset();
      reconnectWebSocketNow();
      loadSavedSessions();
      showToast(
        isSignup ? "Account Created" : "Welcome Back",
        `Signed in as ${res.user.name} (${res.user.plan.toUpperCase()} plan).`,
        { variant: "success" }
      );
    } catch (err) {
      el.authErrorMsg.textContent = err.message;
      el.authErrorMsg.classList.remove("hidden");
    } finally {
      el.authSubmitBtn.disabled = false;
    }
  }

  async function handleLogout() {
    try {
      await apiRequest("/api/auth/logout", { method: "POST" });
      updateAuthUI(null);
      reconnectWebSocketNow();
      loadSavedSessions();
      showToast("Logged Out", "Switched back to Guest Mode.", { variant: "info" });
    } catch (err) {
      showToast("Logout Error", err.message, { variant: "warning" });
    }
  }

  async function handleSaveSession(customTitle = "") {
    try {
      const title = customTitle || el.historyTitleInput.value.trim();
      const payload = { title };
      if (state.isServerless && state.packets.length > 0) {
        payload.mode = (state.captureStatus && state.captureStatus.mode) || "cloud";
        payload.interface_name = (state.captureStatus && state.captureStatus.interface) || "Vercel Cloud";
        payload.stats = state.stats;
        payload.alerts = state.alerts;
        payload.packets = state.packets;
      }
      const res = await apiRequest("/api/sessions/save", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      el.historyTitleInput.value = "";
      showToast("Session Saved", `Saved '${res.session.title}' to database.`, {
        variant: "success",
        actionLabel: "View History",
        onAction: () => switchView("history"),
      });
      if (state.activeView === "history") {
        loadSavedSessions();
      }
    } catch (err) {
      showToast("Cannot Save Session", err.message, { variant: "warning" });
    }
  }

  async function loadSavedSessions() {
    try {
      const res = await apiRequest("/api/sessions");
      const sessions = res.sessions || [];
      el.savedSessionsBody.replaceChildren();

      if (sessions.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 10;
        td.className = "empty-cell";
        td.textContent =
          "No saved sessions yet. Capture or send demo traffic and click Save Session.";
        tr.appendChild(td);
        el.savedSessionsBody.appendChild(tr);
        return;
      }

      for (const s of sessions) {
        const tr = document.createElement("tr");
        const cells = [
          `#${s.id}`,
          s.title,
          `${s.mode} (${s.interface_name || "N/A"})`,
          String(s.total_packets),
          formatBytes(s.total_bytes),
          `${Number(s.encrypted_pct || 0).toFixed(1)}%`,
          String(s.alert_count),
          `${s.health_score}/100 (${s.health_grade})`,
          new Date(s.created_at).toLocaleString(),
        ];
        cells.forEach((txt, idx) => {
          const td = document.createElement("td");
          if (idx === 0 || idx >= 3) td.className = "mono";
          td.textContent = txt;
          tr.appendChild(td);
        });

        const actionTd = document.createElement("td");
        const actionWrap = document.createElement("div");
        actionWrap.className = "action-cell";

        const loadBtn = document.createElement("button");
        loadBtn.type = "button";
        loadBtn.className = "btn btn-secondary btn-sm";
        loadBtn.textContent = "Load";
        loadBtn.addEventListener("click", async () => {
          try {
            const snap = await apiRequest(`/api/sessions/${s.id}/load`, { method: "POST" });
            applySnapshot(snap);
            switchView("overview");
            showToast("Session Restored", `Loaded '${s.title}'.`, { variant: "success" });
          } catch (err) {
            showToast("Load Failed", err.message, { variant: "warning" });
          }
        });

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-ghost btn-sm";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
          try {
            await apiRequest(`/api/sessions/${s.id}`, { method: "DELETE" });
            loadSavedSessions();
            showToast("Session Deleted", `Removed '${s.title}'.`, { variant: "info" });
          } catch (err) {
            showToast("Delete Failed", err.message, { variant: "warning" });
          }
        });

        actionWrap.append(loadBtn, delBtn);
        actionTd.appendChild(actionWrap);
        tr.appendChild(actionTd);
        el.savedSessionsBody.appendChild(tr);
      }
    } catch (err) {
      showToast("History Error", err.message, { variant: "warning" });
    }
  }

  async function copyToClipboard(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied", `${label} copied to clipboard.`, { variant: "success" });
    } catch {
      showToast("Copy Manual", `Copy ${label} from the input box.`, { variant: "info" });
    }
  }

  async function handleRotateAgentToken() {
    try {
      const res = await apiRequest("/api/auth/rotate-token", { method: "POST" });
      updateAuthUI(res.user);
      showToast("Token Rotated", "New Agent Token generated.", { variant: "success" });
    } catch (err) {
      showToast("Rotate Failed", err.message, { variant: "warning" });
    }
  }

  async function handleSelectPlan(plan) {
    if (!state.currentUser) {
      openAuthModal("signup");
      return;
    }
    try {
      const res = await apiRequest("/api/auth/upgrade", {
        method: "POST",
        body: JSON.stringify({ plan }),
      });
      updateAuthUI(res.user);
      showToast(
        "Plan Updated",
        `Account updated to ${plan.toUpperCase()} tier.`,
        { variant: "success" }
      );
    } catch (err) {
      showToast("Plan Update Failed", err.message, { variant: "warning" });
    }
  }

  function renderToolResult(container, pairs) {
    container.replaceChildren();
    container.classList.remove("hidden");
    for (const [label, val] of pairs) {
      if (val === undefined || val === null || val === "") continue;
      const item = document.createElement("div");
      item.className = "tool-kv";
      const sp = document.createElement("span");
      sp.textContent = label;
      const st = document.createElement("strong");
      const text = Array.isArray(val) ? (val.length ? val.join(", ") : "None") : String(val);
      st.textContent = text;
      st.title = text;
      item.append(sp, st);
      container.appendChild(item);
    }
  }

  function renderToolError(container, message) {
    container.replaceChildren();
    container.classList.remove("hidden");
    const err = document.createElement("div");
    err.className = "tool-error";
    err.textContent = message;
    container.appendChild(err);
  }

  async function handleToolSsl(evt) {
    evt.preventDefault();
    el.toolSslBtn.disabled = true;
    try {
      const data = await apiRequest("/api/tools/ssl", {
        method: "POST",
        body: JSON.stringify({
          host: el.toolSslHost.value.trim(),
          port: Number(el.toolSslPort.value || 443),
        }),
      });
      renderToolResult(el.toolSslResult, [
        ["Status", `${data.status} (${data.days_remaining ?? "?"}d left)`],
        ["TLS / Cipher", `${data.tls_version} • ${data.cipher_suite}`],
        ["Common Name", data.common_name],
        ["Issuer", data.issuer],
        ["Valid Until", data.valid_until],
        ["Handshake", `${data.handshake_ms} ms`],
        ["SAN Domains", data.san_domains],
      ]);
    } catch (err) {
      renderToolError(el.toolSslResult, err.message);
    } finally {
      el.toolSslBtn.disabled = false;
    }
  }

  async function handleToolDns(evt) {
    evt.preventDefault();
    el.toolDnsBtn.disabled = true;
    try {
      const data = await apiRequest("/api/tools/dns", {
        method: "POST",
        body: JSON.stringify({ query: el.toolDnsQuery.value.trim() }),
      });
      renderToolResult(el.toolDnsResult, [
        ["Query Type", data.query_type],
        ["Canonical", data.canonical_name],
        ["IPv4 (A)", data.ipv4_addresses],
        ["IPv6 (AAAA)", data.ipv6_addresses],
        ["Reverse PTR", data.reverse_ptr || "None"],
        ["Lookup Time", data.lookup_ms !== undefined ? `${data.lookup_ms} ms` : undefined],
      ]);
    } catch (err) {
      renderToolError(el.toolDnsResult, err.message);
    } finally {
      el.toolDnsBtn.disabled = false;
    }
  }

  async function handleToolSubnet(evt) {
    evt.preventDefault();
    el.toolSubnetBtn.disabled = true;
    try {
      const data = await apiRequest("/api/tools/ip-subnet", {
        method: "POST",
        body: JSON.stringify({ query: el.toolSubnetQuery.value.trim() }),
      });
      if (data.kind === "CIDR Subnet") {
        renderToolResult(el.toolSubnetResult, [
          ["Subnet", `${data.input} (${data.ip_version})`],
          ["Scope", data.scope],
          ["Network", data.network_address],
          ["Broadcast", data.broadcast_address],
          ["Netmask", data.netmask],
          ["Usable Range", `${data.first_usable_host} – ${data.last_usable_host}`],
          ["Usable Hosts", data.usable_hosts],
          ["Wildcard", data.wildcard_mask],
        ]);
      } else {
        renderToolResult(el.toolSubnetResult, [
          ["IP", `${data.input} (${data.ip_version})`],
          ["Scope", data.scope],
          ["Reverse PTR", data.reverse_pointer],
          ["Hex", data.hex],
        ]);
      }
    } catch (err) {
      renderToolError(el.toolSubnetResult, err.message);
    } finally {
      el.toolSubnetBtn.disabled = false;
    }
  }

  async function handleToolPort(evt) {
    evt.preventDefault();
    el.toolPortBtn.disabled = true;
    try {
      const data = await apiRequest("/api/tools/port-check", {
        method: "POST",
        body: JSON.stringify({
          host: el.toolPortHost.value.trim(),
          port: Number(el.toolPortNum.value || 443),
        }),
      });
      renderToolResult(el.toolPortResult, [
        ["Status", data.status],
        ["Latency", `${data.latency_ms} ms`],
        ["Resolved IP", `${data.resolved_ip} (${data.scope})`],
        ["Detail", data.detail],
      ]);
    } catch (err) {
      renderToolError(el.toolPortResult, err.message);
    } finally {
      el.toolPortBtn.disabled = false;
    }
  }

  async function handleToolTransform(evt) {
    evt.preventDefault();
    el.toolTransformBtn.disabled = true;
    try {
      const data = await apiRequest("/api/tools/transform", {
        method: "POST",
        body: JSON.stringify({
          text: el.toolTransformInput.value,
          operation: el.toolTransformOp.value,
        }),
      });
      el.toolTransformResult.textContent = data.output;
      el.toolTransformResult.classList.remove("hidden");
    } catch (err) {
      el.toolTransformResult.textContent = `Error: ${err.message}`;
      el.toolTransformResult.classList.remove("hidden");
    } finally {
      el.toolTransformBtn.disabled = false;
    }
  }

  async function handleToolPcap(evt) {
    evt.preventDefault();
    const file = el.toolPcapFile.files && el.toolPcapFile.files[0];
    if (!file) return;
    el.toolPcapBtn.disabled = true;
    try {
      const formData = new FormData();
      formData.append("file", file);
      const resp = await fetch("/api/tools/pcap", { method: "POST", body: formData });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) throw new Error(data.detail || "PCAP import failed");

      if (data.snapshot && (!state.ws || state.ws.readyState !== WebSocket.OPEN)) {
        applySnapshot(data.snapshot);
      } else {
        if (data.status) updateCaptureStatusUI(data.status);
        if (data.stats) updateStatsUI(data.stats, { recordRatePoint: true });
      }
      renderToolResult(el.toolPcapResult, [
        ["File", data.filename],
        ["Loaded Packets", `${data.ingested_packets} / ${data.total_in_file}`],
      ]);
      showToast(
        "PCAP Imported",
        `Loaded ${data.ingested_packets} packets from ${data.filename}.`,
        {
          variant: "success",
          actionLabel: "Open Traffic",
          onAction: () => switchView("traffic"),
        }
      );
    } catch (err) {
      renderToolError(el.toolPcapResult, err.message);
    } finally {
      el.toolPcapBtn.disabled = false;
    }
  }

  function bindEvents() {
    el.navOverviewBtn.addEventListener("click", () => switchView("overview"));
    el.navTrafficBtn.addEventListener("click", () => switchView("traffic"));
    el.navIntelBtn.addEventListener("click", () => switchView("intel"));
    el.navToolsBtn.addEventListener("click", () => switchView("tools"));
    el.navHistoryBtn.addEventListener("click", () => switchView("history"));
    el.navAgentBtn.addEventListener("click", () => switchView("agent"));
    el.toolSslForm.addEventListener("submit", handleToolSsl);
    el.toolDnsForm.addEventListener("submit", handleToolDns);
    el.toolSubnetForm.addEventListener("submit", handleToolSubnet);
    el.toolPortForm.addEventListener("submit", handleToolPort);
    el.toolTransformForm.addEventListener("submit", handleToolTransform);
    el.toolPcapForm.addEventListener("submit", handleToolPcap);
    if (el.overviewViewAlertsBtn) {
      el.overviewViewAlertsBtn.addEventListener("click", () => switchView("intel"));
    }

    el.openLoginBtn.addEventListener("click", () => openAuthModal("login"));
    el.openSignupBtn.addEventListener("click", () => openAuthModal("signup"));
    el.agentOpenSignupBtn.addEventListener("click", () => openAuthModal("signup"));
    el.logoutBtn.addEventListener("click", handleLogout);
    el.authCloseBtn.addEventListener("click", () => el.authModal.classList.add("hidden"));
    el.authModal.addEventListener("click", (evt) => {
      if (evt.target === el.authModal) el.authModal.classList.add("hidden");
    });
    el.authTabLoginBtn.addEventListener("click", () => setAuthMode("login"));
    el.authTabSignupBtn.addEventListener("click", () => setAuthMode("signup"));
    el.authForm.addEventListener("submit", handleAuthSubmit);

    el.saveSessionBtn.addEventListener("click", () => handleSaveSession(""));
    el.historySaveBtn.addEventListener("click", () => handleSaveSession(""));
    el.historyRefreshBtn.addEventListener("click", loadSavedSessions);

    el.copyAgentTokenBtn.addEventListener("click", () =>
      copyToClipboard(el.agentTokenValue.value, "Agent Token")
    );
    el.copyAgentCmdBtn.addEventListener("click", () =>
      copyToClipboard(el.agentCmdPreview.value, "Agent command")
    );
    el.rotateAgentTokenBtn.addEventListener("click", handleRotateAgentToken);
    el.selectFreePlanBtn.addEventListener("click", () => handleSelectPlan("free"));
    el.selectProPlanBtn.addEventListener("click", () => handleSelectPlan("pro"));

    el.bpfPresetSelect.addEventListener("change", () => {
      const isCustom = el.bpfPresetSelect.value === "__custom__";
      el.bpfCustomInput.classList.toggle("hidden", !isCustom);
      if (isCustom) el.bpfCustomInput.focus();
    });

    el.captureBtn.addEventListener("click", handleToggleCapture);
    el.demoBtn.addEventListener("click", handleSendDemo);
    el.sampleBtn.addEventListener("click", handleLoadSample);
    el.noticeSampleBtn.addEventListener("click", handleLoadSample);
    el.clearBtn.addEventListener("click", handleClearSession);
    el.noticeCloseBtn.addEventListener("click", hideNotice);
    el.exportCsvBtn.addEventListener("click", () => triggerExport("csv"));
    el.exportJsonBtn.addEventListener("click", () => triggerExport("json"));
    el.exportReportBtn.addEventListener("click", () => triggerExport("html"));
    el.guideBtn.addEventListener("click", () => el.guideModal.classList.remove("hidden"));
    el.guideCloseBtn.addEventListener("click", () => el.guideModal.classList.add("hidden"));
    el.guideModal.addEventListener("click", (evt) => {
      if (evt.target === el.guideModal) el.guideModal.classList.add("hidden");
    });
    document.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape") {
        if (!el.guideModal.classList.contains("hidden")) el.guideModal.classList.add("hidden");
        if (!el.authModal.classList.contains("hidden")) el.authModal.classList.add("hidden");
      }
    });
    el.protocolFilter.addEventListener("change", renderPacketsTable);
    el.searchInput.addEventListener("input", renderPacketsTable);
    el.clearFiltersBtn.addEventListener("click", () => {
      el.protocolFilter.value = "ALL";
      el.searchInput.value = "";
      renderPacketsTable();
    });
    el.closeInspectorBtn.addEventListener("click", clearInspector);
    el.tabPreviewBtn.addEventListener("click", () => setInspectorTab("preview"));
    el.tabHexBtn.addEventListener("click", () => setInspectorTab("hex"));
    el.filterLatestAlertIpBtn.addEventListener("click", () => {
      const ip = el.filterLatestAlertIpBtn.dataset.ip;
      if (ip) {
        el.searchInput.value = ip;
        renderPacketsTable();
        switchView("traffic");
      }
    });

    if (el.topologyRotateBtn) {
      el.topologyRotateBtn.addEventListener("click", () => {
        if (!state.topology3d) return;
        const next = !state.topology3d.autoRotate;
        state.topology3d.setAutoRotate(next);
        el.topologyRotateBtn.textContent = next ? "Pause 3D" : "Resume 3D";
      });
    }
    if (el.topologyResetBtn) {
      el.topologyResetBtn.addEventListener("click", () => {
        if (state.topology3d) state.topology3d.resetView();
      });
    }
    window.addEventListener("resize", () => {
      if (state.topology3d) state.topology3d.resize();
    });
  }

  function init3DTopology() {
    if (!el.topology3dCanvas || typeof window.NetPulse3DScene === "undefined") return;
    state.topology3d = new window.NetPulse3DScene(el.topology3dCanvas, {
      onHoverChange: (node) => {
        if (!el.topologyHoverInfo) return;
        if (!node) {
          el.topologyHoverInfo.textContent = "Drag to rotate • Click node to filter";
          return;
        }
        const statusTag = node.isAlert ? " [ALERT]" : node.encrypted ? " [Encrypted]" : "";
        el.topologyHoverInfo.textContent = `${node.label} (${node.packets} pkts)${statusTag}`;
      },
      onNodeClick: (filterKey) => {
        el.protocolFilter.value = "ALL";
        el.searchInput.value = filterKey;
        renderPacketsTable();
        switchView("traffic");
      },
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    initCharts();
    init3DTopology();
    bindEvents();
    initScrollSpy();
    loadCurrentUser();
    loadSavedSessions();
    await loadInterfaces();
    connectWebSocket();
  });
})();
