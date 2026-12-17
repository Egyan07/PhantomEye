/* PhantomEye — local watch frontend (vanilla JS, no build step) */
(function () {
  "use strict";

  const TOKEN = document.querySelector('meta[name="phantom-token"]').content;
  const VIEWS = ["overview", "lookup", "email", "alerts", "feeds", "connections", "events", "machines", "settings", "about"];
  const PAGE_TITLES = {
    overview: "Threat overview",
    lookup: "IP / Domain Lookup",
    email: "Email Header Analyser",
    alerts: "Alert History",
    feeds: "Feed Status",
    connections: "Connection Monitor",
    events: "Event Timeline",
    machines: "Machines",
    settings: "Settings",
    about: "About",
  };
  const FEED_TYPE_LABEL = { ip: "IP", domain: "Domain" };

  const ICONS = {
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4"/>',
    download: '<path d="M12 3v12M7 10l5 5 5-5M4 20h16"/>',
    upload: '<path d="M12 17V5M7 10l5-5 5 5M4 20h16"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
    close: '<path d="M6 6l12 12M18 6 6 18"/>',
    shield: '<path d="M12 3 4 7v6c0 4.5 3.4 7.2 8 8 4.6-.8 8-3.5 8-8V7l-8-4Z"/><path d="M12 8v5M12 16h.01"/>',
    activity: '<path d="M3 12h4l2.5-7 5 14L17 12h4"/>',
    mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 7 8.5 6 8.5-6"/>',
    database: '<ellipse cx="12" cy="5.5" rx="8" ry="2.8"/><path d="M4 5.5v6c0 1.5 3.6 2.8 8 2.8s8-1.3 8-2.8v-6"/><path d="M4 11.5v6c0 1.5 3.6 2.8 8 2.8s8-1.3 8-2.8v-6"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 2.5 3 15 0 18M12 3c-3 2.5-3 15 0 18"/>',
    link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.5 1.5"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.5-1.5"/>',
    arrowRight: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    chevronRight: '<path d="m9 6 6 6-6 6"/>',
    alert: '<path d="M12 4 2.5 20h19L12 4Z"/><path d="M12 10v4M12 17h.01"/>',
    check: '<path d="m5 12 4 4L19 6"/>',
    play: '<path d="M7 5v14l12-7-7-7Z"/>',
    stop: '<rect x="6" y="6" width="12" height="12" rx="1"/>',
    eye: '<path d="M2 12c3-4.5 6.3-6.8 10-6.8S19 7.5 22 12c-3 4.5-6.3 6.8-10 6.8S5 16.5 2 12Z"/><circle cx="12" cy="12" r="2.8"/>',
    ban: '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  };

  const state = {
    view: null,
    feedsCache: {},
    jobTimer: null,
    overviewJobKind: null,
    monitoring: false,
    monitorTimer: null,
    monBusy: false,
    alertsCache: [],
    alertsSearch: "",
    alertsStatus: "all",
    lookupAuto: null,
    lookupResult: null,
    lookupBulk: null,
    emailReport: null,
    connections: null,
  };

  // -------------------------------------------------------------------------
  //   Small helpers
  // -------------------------------------------------------------------------

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function icon(name, size) {
    const s = size || 15;
    return (
      '<svg width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
      'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      (ICONS[name] || "") +
      "</svg>"
    );
  }

  function fmtNumber(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function fmtTime(value) {
    if (!value) return "—";
    const s = String(value);
    return s.length >= 16 ? s.slice(0, 16) : s;
  }

  function timeAgo(value) {
    if (!value) return "Never";
    const t = new Date(String(value).replace(" ", "T"));
    if (isNaN(t.getTime())) return value;
    const diff = Math.max(0, (Date.now() - t.getTime()) / 1000);
    if (diff < 60) return "just now";
    if (diff < 3600) return Math.floor(diff / 60) + "m ago";
    if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
    if (diff < 86400 * 30) return Math.floor(diff / 86400) + "d ago";
    return fmtTime(value).slice(0, 10);
  }

  function severityBadge(severity) {
    const s = String(severity || "").toUpperCase();
    const cls = s === "CRITICAL" ? "crit" : s === "HIGH" ? "high" : "neutral";
    return '<span class="badge ' + cls + '">' + esc(s || "INFO") + "</span>";
  }

  function feedStateInfo(feed) {
    switch (feed.state) {
      case "healthy":
        return { cls: "", statusCls: "", label: "Healthy" };
      case "stale":
        return { cls: "amber", statusCls: "amber", label: "Stale" };
      case "failed":
        return { cls: "red", statusCls: "red", label: "Failed" };
      default:
        return { cls: "idle", statusCls: "idle", label: "Pending" };
    }
  }

  function feedLabel(key) {
    return state.feedsCache[key] || String(key || "").replace(/_/g, " ");
  }

  function loadingRow(text) {
    return '<div class="loading-row">' + esc(text || "Loading…") + "</div>";
  }

  function loadingTableRow(colspan, text) {
    return '<tr><td colspan="' + colspan + '">' + loadingRow(text) + "</td></tr>";
  }

  function emptyState(iconName, title, note, extraHtml) {
    return (
      '<div class="empty">' +
      icon(iconName, 24) +
      '<div class="empty-title">' + esc(title) + "</div>" +
      (note ? '<div class="empty-note">' + esc(note) + "</div>" : "") +
      (extraHtml || "") +
      "</div>"
    );
  }

  function toast(message, kind) {
    const host = $("#toasts");
    if (!host) return;
    const el = document.createElement("div");
    el.className = "toast " + (kind || "ok");
    el.innerHTML =
      '<span class="dot ' + (kind === "error" ? "red" : kind === "warn" ? "amber" : "") + '"></span>' +
      "<span>" + esc(message) + "</span>";
    host.appendChild(el);
    window.setTimeout(function () {
      el.remove();
    }, 4200);
  }

  async function api(path, options) {
    const opts = options || {};
    const init = { method: opts.method || "GET", headers: {} };
    if (init.method !== "GET") {
      init.headers["X-Phantom-Token"] = TOKEN;
      if (opts.body !== undefined) {
        init.headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(opts.body);
      }
    }
    const res = await fetch(path, init);
    let payload = null;
    try {
      payload = await res.json();
    } catch (e) {
      payload = null;
    }
    if (!res.ok) {
      const msg = (payload && (payload.error || payload.message)) || "Request failed (" + res.status + ")";
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return payload;
  }

  async function copyText(value) {
    try {
      await navigator.clipboard.writeText(value);
      toast("Copied " + value);
    } catch (e) {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        toast("Copied " + value);
      } catch (err) {
        toast("Could not copy to clipboard", "error");
      }
      ta.remove();
    }
  }

  function setButtonLoading(btn, loading) {
    if (!btn) return;
    if (loading) {
      btn.classList.add("is-loading");
      btn.disabled = true;
    } else {
      btn.classList.remove("is-loading");
      btn.disabled = false;
    }
  }

  // -------------------------------------------------------------------------
  //   Modal dialogs
  // -------------------------------------------------------------------------

  function closeModal() {
    $("#modal-root").innerHTML = "";
  }

  function openTimeline(alertId) {
    const root = $("#modal-root");
    root.innerHTML =
      '<div class="modal-backdrop" data-role="backdrop">' +
      '<div class="modal modal-wide" role="dialog" aria-modal="true" aria-label="Alert timeline">' +
      '<div class="modal-head"><span class="modal-title">Alert timeline</span>' +
      '<button class="mini-btn" type="button" data-role="close" aria-label="Close">' + icon("close", 13) + "</button></div>" +
      '<div class="modal-body" id="timeline-body">' + loadingRow("Loading events…") + "</div></div></div>";
    function onKey(e) {
      if (e.key === "Escape") close();
    }
    function close() {
      closeModal();
      document.removeEventListener("keydown", onKey);
    }
    document.addEventListener("keydown", onKey);
    root.querySelector('[data-role="close"]').addEventListener("click", close);
    root.querySelector('[data-role="backdrop"]').addEventListener("click", function (e) {
      if (e.target === e.currentTarget) close();
    });
    api("/api/events/correlate?alert_id=" + encodeURIComponent(alertId)).then(function (data) {
      const body = $("#timeline-body");
      if (!body) return;
      const a = data.alert || {};
      const events = data.events || [];
      const head =
        '<div class="note-box" style="margin-top:0"><b>' + esc(a.severity || "") + "</b> · " + esc(a.alert_type || "") +
        '<div class="mono" style="font-size:10.5px;margin-top:4px">' + esc(a.timestamp || "") + " · " + esc(a.ioc_value || "") + "</div>" +
        '<div style="margin-top:4px">' + esc(a.context || "") + "</div></div>";
      const rows = events.length
        ? events.map(function (ev) {
            return '<div class="log-line' + (ev.match ? " hit" : "") + '"><span class="t">' +
              esc(String(ev.timestamp || "").slice(11, 19)) + '</span><span class="m">[' +
              esc(ev.log || "") + " #" + esc(ev.event_id == null ? "" : ev.event_id) + "] " +
              esc(ev.provider || "") + " — " + esc(ev.message || "") + "</span></div>";
          }).join("")
        : emptyState("database", "No events around this alert", "Collect Windows Event Log events from the Events view to build a timeline.");
      body.innerHTML =
        head + '<div class="card" style="background:#101010;border:1px solid var(--border)"><div style="max-height:45vh;overflow:auto">' +
        rows + "</div></div>";
    }).catch(function (e) {
      const body = $("#timeline-body");
      if (body) body.innerHTML = emptyState("alert", "Could not load timeline", e.message);
    });
  }

  function confirmDialog(opts) {
    return new Promise(function (resolve) {
      const root = $("#modal-root");
      root.innerHTML =
        '<div class="modal-backdrop" data-role="backdrop">' +
        '<div class="modal" role="dialog" aria-modal="true" aria-label="' + esc(opts.title) + '">' +
        '<div class="modal-head"><span class="modal-title">' + esc(opts.title) + "</span>" +
        '<button class="mini-btn" type="button" data-role="close" aria-label="Close">' + icon("close", 13) + "</button></div>" +
        '<div class="modal-body"><div style="font-size:12.5px;color:var(--text-2);line-height:1.55">' + esc(opts.message) + "</div></div>" +
        '<div class="modal-foot"><button class="btn btn-ghost btn-sm" type="button" data-role="cancel">Cancel</button>' +
        '<button class="btn ' + (opts.danger ? "btn-danger" : "btn-primary") + ' btn-sm" type="button" data-role="confirm">' +
        esc(opts.confirmLabel || "Confirm") + "</button></div></div></div>";
      function finish(val) {
        closeModal();
        document.removeEventListener("keydown", onKey);
        resolve(val);
      }
      function onKey(e) {
        if (e.key === "Escape") finish(false);
      }
      document.addEventListener("keydown", onKey);
      root.querySelector('[data-role="close"]').addEventListener("click", function () { finish(false); });
      root.querySelector('[data-role="cancel"]').addEventListener("click", function () { finish(false); });
      root.querySelector('[data-role="backdrop"]').addEventListener("click", function (e) {
        if (e.target === e.currentTarget) finish(false);
      });
      root.querySelector('[data-role="confirm"]').addEventListener("click", function () { finish(true); });
    });
  }

  // -------------------------------------------------------------------------
  //   Chrome (sidebar status + topbar chip + nav alert count)
  // -------------------------------------------------------------------------

  function applyChrome(data) {
    const healthy = data.feeds_healthy;
    const total = data.feeds_total;
    const stale = Math.max(0, total - healthy);
    const sideText = $("#side-feeds");
    const sideDot = $("#side-dot");
    if (sideText) sideText.textContent = healthy + " of " + total + " feeds healthy";
    if (sideDot) sideDot.className = "dot" + (stale > 0 ? " amber" : "");

    const chipText = $("#top-chip-text");
    const chipDot = $("#top-chip-dot");
    if (chipText && chipDot) {
      if (data.critical_24h > 0) {
        chipText.textContent = data.critical_24h + " critical alert" + (data.critical_24h === 1 ? "" : "s") + " in 24h";
        chipDot.className = "dot red";
      } else if (stale > 0) {
        chipText.textContent = stale + " feed" + (stale === 1 ? "" : "s") + " need" + (stale === 1 ? "s" : "") + " attention";
        chipDot.className = "dot amber";
      } else {
        chipText.textContent = "All feeds healthy";
        chipDot.className = "dot";
      }
    }

    const navCount = $("#nav-alert-count");
    if (navCount) {
      const count = data.open_alerts != null ? data.open_alerts : (data.alert_count || 0);
      navCount.hidden = count === 0;
      navCount.textContent = count > 99 ? "99+" : String(count);
      navCount.title = count + " open alert(s)";
    }
  }

  async function refreshChrome() {
    try {
      const data = await api("/api/overview");
      applyChrome(data);
      if (data.feeds) {
        data.feeds.forEach(function (f) {
          state.feedsCache[f.key] = f.label;
        });
      }
      return data;
    } catch (e) {
      return null;
    }
  }

  // -------------------------------------------------------------------------
  //   Job polling (feeds update + scans run on the server thread)
  // -------------------------------------------------------------------------

  function stopJobTimer() {
    if (state.jobTimer) {
      window.clearInterval(state.jobTimer);
      state.jobTimer = null;
    }
  }

  function pollJob(onUpdate, onDone) {
    stopJobTimer();
    async function tick() {
      let job;
      try {
        job = await api("/api/job");
      } catch (e) {
        stopJobTimer();
        return;
      }
      if (onUpdate) onUpdate(job);
      if (!job.running) {
        stopJobTimer();
        if (onDone) onDone(job);
      }
    }
    tick();
    state.jobTimer = window.setInterval(tick, 650);
  }

  function renderJobLog(messages) {
    return messages
      .map(function (m) {
        return '<div class="' + esc(m.level || "dim") + '">' + esc(m.ts + "  " + m.message) + "</div>";
      })
      .join("");
  }

  // -------------------------------------------------------------------------
  //   Overview
  // -------------------------------------------------------------------------

  function pulseSvg(data) {
    const buckets = (data.pulse && data.pulse.length ? data.pulse : new Array(24).fill(0)).slice(0, 24);
    const W = 320;
    const H = 52;
    const base = 42;
    const max = Math.max(1, Math.max.apply(null, buckets));
    const pts = buckets.map(function (v, i) {
      const x = (i / (buckets.length - 1)) * W;
      const y = base - (v / max) * (base - 12);
      return [x, y];
    });
    const line = pts.map(function (p, i) {
      return (i === 0 ? "M" : "L") + p[0].toFixed(1) + "," + p[1].toFixed(1);
    }).join(" ");
    const area = line + " L" + W + "," + H + " L0," + H + " Z";

    let markers = "";
    const now = Date.now();
    (data.alerts_24h || []).forEach(function (item) {
      const t = new Date(String(item.timestamp).replace(" ", "T"));
      if (isNaN(t.getTime())) return;
      const hoursAgo = (now - t.getTime()) / 3600000;
      const idx = Math.max(0, Math.min(23, Math.round(23 - hoursAgo)));
      const x = (idx / 23) * W;
      const y = base - (buckets[idx] / max) * (base - 12);
      markers +=
        '<circle cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="3.2" fill="#121212" stroke="#f16a6a" stroke-width="1.8"/>';
    });

    return (
      '<svg viewBox="0 0 320 52" preserveAspectRatio="none" aria-hidden="true">' +
      '<defs><linearGradient id="pulseGrad" x1="0" y1="0" x2="0" y2="1">' +
      '<stop offset="0" stop-color="#3ecf8e" stop-opacity=".28"/>' +
      '<stop offset="1" stop-color="#3ecf8e" stop-opacity="0"/></linearGradient></defs>' +
      '<g stroke="#242424" stroke-width="1"><line x1="0" y1="13" x2="320" y2="13"/>' +
      '<line x1="0" y1="26" x2="320" y2="26"/><line x1="0" y1="39" x2="320" y2="39"/></g>' +
      '<path d="' + area + '" fill="url(#pulseGrad)"/>' +
      '<path d="' + line + '" fill="none" stroke="#3ecf8e" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round"/>' +
      markers +
      "</svg>"
    );
  }

  function overviewStatus(data) {
    const stale = Math.max(0, data.feeds_total - data.feeds_healthy);
    if (data.critical_24h > 0) {
      return {
        tone: "tone-red",
        dot: "red",
        title: "Attention",
        tag: "ACTIVE",
        note: data.critical_24h + " critical alert" + (data.critical_24h === 1 ? "" : "s") + " in the last 24 hours. Review Alert History and check the affected host.",
      };
    }
    if (data.feeds_total === 0 || (data.feeds_healthy === 0 && data.total_iocs === 0)) {
      return {
        tone: "tone-amber",
        dot: "amber",
        title: "Not ready",
        tag: "NO FEEDS",
        note: "No threat feeds are loaded yet. Run Update feeds before trusting clean verdicts.",
      };
    }
    if (stale > 0) {
      return {
        tone: "tone-amber",
        dot: "amber",
        title: "Attention",
        tag: "STALE",
        note: stale === data.feeds_total
          ? "No critical alerts right now, but all " + stale + " feeds are stale (last update " + timeAgo(data.last_feed_time) + "). Run Update feeds before trusting clean verdicts."
          : "No critical alerts right now. " + stale + " feed" + (stale === 1 ? " is" : "s are") + " stale — update feeds before trusting new clean verdicts.",
      };
    }
    return {
      tone: "",
      dot: "",
      title: "Watch active",
      tag: "LOCAL",
      note: "No critical alerts in the last 24 hours. All " + data.feeds_total + " feeds are current.",
    };
  }

  function overviewHtml(data) {
    const st = overviewStatus(data);
    const alerts = data.alerts || [];
    const alertRows = alerts.length
      ? alerts.map(function (a) {
          return (
            '<tr class="clickable" data-ioc="' + esc(a.ioc_value) + '">' +
            "<td>" + severityBadge(a.severity) + "</td>" +
            '<td><span class="ioc">' + esc(a.ioc_value) + '</span><div class="cell-sub">' +
            esc((a.ioc_type || "").toUpperCase()) + "</div></td>" +
            '<td><div style="max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' +
            esc(a.alert_type) + '">' + esc(a.alert_type) + "</div></td>" +
            "<td>" + esc(a.source_label || feedLabel(a.source_feed)) + "</td>" +
            '<td><span class="mono" style="color:var(--text-2)">' + esc(timeAgo(a.timestamp)) + "</span></td>" +
            "</tr>"
          );
        }).join("")
      : '<tr><td colspan="5">' + emptyState("shield", "No alerts yet", "Run a scan below or wait for the scheduled morning scan.") + "</td></tr>";

    const feedRows = (data.feeds || []).map(function (f) {
      const info = feedStateInfo(f);
      const typeNote = f.custom ? "custom" : (FEED_TYPE_LABEL[f.type] || f.type);
      return (
        '<div class="feed-row">' +
        '<span class="dot ' + info.cls + '"></span>' +
        '<span class="feed-name"><b>' + esc(f.label.replace(/^\[Custom\]\s*/, "")) + "</b><span>" + esc(typeNote) + "</span></span>" +
        '<span class="num">' + fmtNumber(f.ioc_count) + "</span>" +
        '<span class="feed-time">' + esc(f.last_updated ? fmtTime(f.last_updated) : "—") + "</span>" +
        '<span class="feed-status ' + info.statusCls + '">' + esc(info.label) + "</span>" +
        "</div>"
      );
    }).join("");

    const activity = data.activity || [];
    const activityHtml = activity.length
      ? activity.map(function (a) {
          return (
            '<div class="log-line ' + esc(a.level || "dim") + '">' +
            '<span class="t">' + esc(a.ts) + '</span><span class="m">' + esc(a.message) + "</span></div>"
          );
        }).join("")
      : emptyState("activity", "Quiet so far", "Scans and feed updates appear here.");

    const scanKindLabel = { firewall: "Firewall", dns: "DNS cache", connections: "Connections" };
    const scans = data.scans || [];
    const scanRows = scans.length
      ? scans.map(function (s) {
          const hits = Number(s.hits || 0);
          const summary = s.kind === "connections"
            ? fmtNumber(s.total || 0) + " public · " + fmtNumber(hits) + " malicious"
            : fmtNumber(hits) + " hit" + (hits === 1 ? "" : "s");
          return (
            '<div class="log-line ' + (hits > 0 ? "hit" : "dim") + '">' +
            '<span class="t">' + esc(String(s.timestamp || "").slice(11, 16)) + '</span>' +
            '<span class="m">' + esc(scanKindLabel[s.kind] || s.kind) + " scan — " + esc(summary) + "</span></div>"
          );
        }).join("")
      : emptyState("activity", "No scans yet", "Run a firewall or DNS scan to start history.");

    const conn = data.connections;
    const connRunning = !!(conn && conn.running);
    const connState = conn
      ? (connRunning ? "Monitor running" : "Monitor stopped") +
        (conn.scanned_at ? " · last check " + timeAgo(conn.scanned_at) : "")
      : "";
    const connHtml = conn
      ? '<div class="lookup" style="display:flex;align-items:center;gap:12px">' +
        '<span class="dot ' + (conn.threats > 0 ? "red" : (connRunning ? "" : "idle")) + '"></span>' +
        '<div style="flex:1"><div style="font-size:12.5px;font-weight:500">' +
        fmtNumber(conn.count) + " public TCP connection" + (conn.count === 1 ? "" : "s") + "</div>" +
        '<div style="font-size:11.5px;color:var(--muted);margin-top:1px">' +
        esc(connState) + " · " +
        (conn.threats > 0 ? conn.threats + " match known-bad indicators" : "0 match known-bad indicators") +
        "</div></div>" +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="open-monitor">Open</button></div>'
      : '<div class="lookup" style="display:flex;align-items:center;gap:12px">' +
        '<span class="dot idle"></span><div style="flex:1"><div style="font-size:12.5px;font-weight:500">Not scanned yet</div>' +
        '<div style="font-size:11.5px;color:var(--muted);margin-top:1px">Check live TCP peers against the feeds.</div></div>' +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="open-monitor">Open</button></div>';

    const scanDisabled = data.job && data.job.running ? " disabled" : "";
    const pulseCount = (data.alerts_24h || []).length;
    const cl = data.checklist;
    const checklistHtml = cl && !cl.complete
      ? '<section class="card" style="margin-bottom:14px"><div class="card-head"><span class="card-title">First-run checklist</span>' +
        '<span class="card-meta">' + cl.items.filter(function (i) { return i.ok; }).length + " of " + cl.items.length + " ready</span>" +
        '<a class="card-link" href="#/settings">Open settings ' + icon("chevronRight", 12) + "</a></div>" +
        '<div class="card-body">' + cl.items.map(function (i) {
          return '<div class="feed-row" style="grid-template-columns:12px 1fr auto;gap:10px">' +
            '<span class="dot ' + (i.ok ? "" : "amber") + '"></span>' +
            '<span class="feed-name"><b>' + esc(i.label) + (i.optional ? " <span style=\"color:var(--muted);font-weight:400\">(optional)</span>" : "") + '</b><span>' + esc(i.detail) + "</span></span>" +
            '<span class="feed-status ' + (i.ok ? "" : "amber") + '">' + (i.ok ? "Ready" : "Needs attention") + "</span></div>";
        }).join("") + "</div></section>"
      : "";

    return (
      '<div class="page-head"><div><h1>Threat overview</h1>' +
      '<div class="sub">' + esc(new Date().toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric" })) +
      ' <span style="color:var(--faint)">·</span> Last scan <span class="mono">' +
      esc(data.last_scan ? timeAgo(data.last_scan) : "not yet") + "</span></div></div>" +
      '<div class="head-actions">' +
      '<button class="btn btn-ghost" type="button" data-scan="firewall"' + scanDisabled + ">" + icon("activity", 14) + " Scan firewall</button>" +
      '<button class="btn btn-ghost" type="button" data-scan="dns"' + scanDisabled + ">" + icon("globe", 14) + " Scan DNS cache</button>" +
      "</div></div>" +
      '<div id="overview-job" class="card" style="margin-bottom:14px" hidden><div class="card-body">' +
      '<div class="progress-label"><span id="ov-job-label">Working…</span><span id="ov-job-pct" class="mono">0%</span></div>' +
      '<div class="progress"><i id="ov-job-fill" style="width:0%"></i></div>' +
      '<div class="job-console" id="ov-job-console" hidden></div>' +
      "</div></div>" +
      '<section class="status ' + st.tone + '">' +
      '<div class="status-left"><span class="dot ' + st.dot + ' status-dot"></span><div>' +
      '<div class="status-title">' + esc(st.title) + '<span class="status-tag">' + esc(st.tag) + "</span></div>" +
      '<div class="status-note">' + esc(st.note) + "</div></div></div>" +
      '<div class="pulse"><div class="pulse-head"><span>24h signal</span><span>' + pulseCount +
      " alert" + (pulseCount === 1 ? "" : "s") + "</span></div>" + pulseSvg(data) +
      '<div class="pulse-foot"><span>-24h</span><span>-18h</span><span>-12h</span><span>-6h</span><span>now</span></div></div>' +
      "</section>" +
      checklistHtml +
      '<section class="stats">' +
      '<div class="stat"><div class="stat-label">Indicators loaded</div><div class="stat-value">' + fmtNumber(data.total_iocs) +
      ' <small>' + esc(data.last_feed_time && data.last_feed_time !== "Never" ? "updated " + timeAgo(data.last_feed_time) : "no feed data") + "</small></div></div>" +
      '<div class="stat"><div class="stat-label">Feeds healthy</div><div class="stat-value">' + data.feeds_healthy +
      " <small" + (data.feeds_healthy < data.feeds_total ? ' class="warn"' : "") + ">of " + data.feeds_total +
      (data.feeds_healthy < data.feeds_total ? " · " + (data.feeds_total - data.feeds_healthy) + " stale" : "") + "</small></div></div>" +
      '<div class="stat"><div class="stat-label">Alerts on record</div><div class="stat-value">' + fmtNumber(data.alert_count) +
      " <small" + (data.critical_24h > 0 ? ' style="color:var(--red)"' : "") + ">" + (data.open_alerts || 0) + " open · " + data.critical_24h + " critical 24h</small></div></div>" +
      '<div class="stat"><div class="stat-label">Last scan</div><div class="stat-value">' +
      (data.last_scan ? esc(String(data.last_scan).slice(11, 16)) : "Not yet") +
      ' <small>' + (data.last_scan ? esc(String(data.last_scan).slice(0, 10)) : "run a scan") + "</small></div></div>" +
      "</section>" +
      '<div class="grid"><div class="col">' +
      '<section class="card"><div class="card-head"><span class="card-title">Recent alerts</span><span class="card-meta">newest first</span>' +
      '<a class="card-link" href="#/alerts">View all ' + icon("chevronRight", 12) + "</a></div>" +
      '<div class="table-scroll"><table><thead><tr><th>Severity</th><th>Indicator</th><th>Alert</th><th>Source feed</th><th>Detected</th></tr></thead>' +
      "<tbody>" + alertRows + "</tbody></table></div></section>" +
      '<section class="card"><div class="card-head"><span class="card-title">Feed health</span><span class="card-meta">' + data.feeds_total + " sources</span>" +
      '<a class="card-link" href="#/feeds">Manage feeds ' + icon("chevronRight", 12) + "</a></div>" +
      '<div class="feed-row head"><span></span><span>Feed</span><span style="text-align:right">IOCs</span><span>Updated</span><span>Status</span></div>' +
      (feedRows || emptyState("database", "No feeds configured")) + "</section>" +
      "</div><div class=\"col\">" +
      '<section class="card"><div class="card-head"><span class="card-title">Quick lookup</span><span class="card-meta">all feeds</span></div>' +
      '<div class="lookup"><p>Check any IP, domain, or URL against ' + fmtNumber(data.total_iocs) + " indicators.</p>" +
      '<form class="input-row" id="quick-lookup-form"><input class="input" id="quick-lookup-input" type="text" placeholder="185.234.1.1 or evil-domain.ru" autocomplete="off" spellcheck="false">' +
      '<button class="btn btn-primary btn-sm" type="submit">Check</button></form>' +
      '<div class="lookup-hint"><span><b>IP</b> geolocation included</span><span><b>URL</b> auto-stripped</span></div></div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Recent scans</span><span class="card-meta">persisted</span></div>' +
      '<div class="log">' + scanRows + "</div></section>" +
      '<section class="card"><div class="card-head"><span class="card-title">Activity</span><span class="card-meta">persisted</span></div>' +
      '<div class="log">' + activityHtml + "</div></section>" +
      '<section class="card"><div class="card-head"><span class="card-title">Connection monitor</span><span class="card-meta">live</span></div>' + connHtml + "</section>" +
      "</div></div>"
    );
  }

  async function renderOverview() {
    const view = $("#view");
    view.innerHTML = loadingRow("Loading overview…");
    let data;
    try {
      data = await api("/api/overview");
    } catch (e) {
      view.innerHTML = '<section class="card">' + emptyState("alert", "Could not load overview", e.message) + "</section>";
      return;
    }
    (data.feeds || []).forEach(function (f) { state.feedsCache[f.key] = f.label; });
    applyChrome(data);
    view.innerHTML = overviewHtml(data);

    // pulse chart is inline; buttons and events
    $$("[data-scan]", view).forEach(function (btn) {
      btn.addEventListener("click", function () {
        startScan(btn.getAttribute("data-scan"), btn);
      });
    });
    const qlForm = $("#quick-lookup-form", view);
    if (qlForm) {
      qlForm.addEventListener("submit", function (e) {
        e.preventDefault();
        const val = $("#quick-lookup-input", view).value.trim();
        if (!val) { toast("Enter an IP, domain, or URL first", "warn"); return; }
        navigate("lookup", { lookupAuto: val });
      });
    }
    $$("tr[data-ioc]", view).forEach(function (row) {
      row.addEventListener("click", function () {
        state.alertsSearch = row.getAttribute("data-ioc");
        navigate("alerts");
      });
    });
    $$('[data-action="open-monitor"]', view).forEach(function (btn) {
      btn.addEventListener("click", function () { navigate("connections"); });
    });

    if (data.job && data.job.running) {
      attachOverviewJob(data.job.kind);
    }
  }

  function updateOverviewJobUi(job) {
    const host = $("#overview-job");
    if (!host) return;
    host.hidden = false;
    const pct = Math.max(0, Math.min(100, job.progress || 0));
    $("#ov-job-pct").textContent = pct + "%";
    $("#ov-job-fill").style.width = pct + "%";
    const label = job.kind === "update_feeds" ? "Updating feeds" :
      job.kind === "scan_firewall" ? "Scanning firewall log" :
      job.kind === "scan_dns" ? "Scanning DNS cache" : "Working";
    $("#ov-job-label").textContent = job.running ? label + "…" : label + " finished";
    const msgs = (job.messages || []).slice(-6);
    const con = $("#ov-job-console");
    if (msgs.length) {
      con.hidden = false;
      con.innerHTML = renderJobLog(msgs);
      con.scrollTop = con.scrollHeight;
    }
  }

  function attachOverviewJob(kind) {
    state.overviewJobKind = kind;
    pollJob(updateOverviewJobUi, function (job) {
      if (job.error) {
        toast("Job failed: " + job.error, "error");
      } else if (job.kind === "scan_firewall" || job.kind === "scan_dns") {
        const hits = job.result ? job.result.hits : 0;
        const name = job.kind === "scan_firewall" ? "Firewall scan" : "DNS scan";
        toast(name + " finished: " + hits + " hit" + (hits === 1 ? "" : "s"), hits > 0 ? "error" : "ok");
      } else if (job.kind === "update_feeds") {
        const total = job.result ? job.result.total_iocs : 0;
        toast("Feed update complete: " + fmtNumber(total) + " IOCs");
      }
      if (state.view === "overview") renderOverview();
    });
  }

  async function startScan(kind, btn) {
    const buttons = $$("[data-scan]");
    buttons.forEach(function (b) { b.disabled = true; });
    if (btn) setButtonLoading(btn, true);
    try {
      await api("/api/scan", { method: "POST", body: { kind: kind } });
      const host = $("#overview-job");
      if (host) host.hidden = false;
      attachOverviewJob(kind === "firewall" ? "scan_firewall" : "scan_dns");
      // restore button only if render did not already replace it
      if (btn && document.body.contains(btn)) setButtonLoading(btn, false);
    } catch (e) {
      toast(e.message, "error");
      buttons.forEach(function (b) { b.disabled = false; });
      if (btn) setButtonLoading(btn, false);
      if (e.status === 409) attachOverviewJob("scan_firewall");
    }
  }

  // -------------------------------------------------------------------------
  //   Lookup
  // -------------------------------------------------------------------------

  function renderLookupResultHtml(result) {
    if (!result) return "";
    if (result.error) {
      return (
        '<section class="card" id="lookup-result-card">' +
        '<div class="verdict error"><div><div class="verdict-label">Lookup result</div>' +
        '<div class="verdict-title">Could not check that value</div></div>' +
        (result.value ? '<span class="verdict-query">' + esc(result.value) + "</span>" : "") +
        '</div><div class="card-body"><div class="note-box">' + esc(result.error) + "</div></div></section>"
      );
    }

    const found = !!result.found;
    const allowlisted = !!result.allowlisted;
    const whitelisted = allowlisted || !!result.whitelisted;
    const matches = result.matches || [];
    const geo = result.geolocation;
    const kv =
      '<div class="kv-grid">' +
      '<div class="kv-item"><div class="k">Query</div><div class="v mono">' + esc(result.value) + "</div></div>" +
      '<div class="kv-item"><div class="k">Type</div><div class="v">' + esc(String(result.type || "unknown").toUpperCase()) + "</div></div>" +
      '<div class="kv-item"><div class="k">Database</div><div class="v mono">' + fmtNumber(result.total_iocs) + " indicators</div></div>" +
      '<div class="kv-item"><div class="k">Feeds updated</div><div class="v mono">' + esc(result.feeds_last_updated || "Never") + "</div></div>" +
      "</div>";

    const feedNotes = [];
    if (result.zero_feeds_warning) {
      feedNotes.push("No feeds are loaded yet. Every result shows Clean until you run Update feeds.");
    }
    if (allowlisted) {
      feedNotes.push("This indicator is on your allowlist. Remove it to alert on it again.");
    } else if (!found) {
      feedNotes.push("Absence from feeds does not guarantee safety. New or unknown threats may not yet appear in the feeds.");
    }

    let matchesHtml = "";
    if (found) {
      matchesHtml =
        '<div class="section-pad"><div class="section-title">Matched by ' + matches.length + " source" + (matches.length === 1 ? "" : "s") + "</div>" +
        (matches.length
          ? matches.map(function (m) {
              return (
                '<div class="match"><span class="m-title">' + esc(m.source_label || feedLabel(m.source)) + "</span>" +
                '<span class="badge neutral">' + esc(String(m.threat_type || "malicious").toUpperCase()) + "</span>" +
                (m.first_added ? '<span class="m-sub">first seen ' + esc(String(m.first_added).slice(0, 10)) + "</span>" : "") +
                (m.last_updated ? '<span class="m-right">updated ' + esc(String(m.last_updated).slice(0, 16)) + "</span>" : "") +
                (m.note ? '<div class="m-sub" style="width:100%">' + esc(m.note) + "</div>" : "") +
                "</div>"
              );
            }).join("")
          : '<div class="note-box">Matched the threat database, but no feed details were stored.</div>') +
        "</div>";
    }

    const geoHtml = geo
      ? '<div class="section-pad"><div class="section-title">Geolocation</div><div class="kv-grid" style="padding:0">' +
        '<div class="kv-item"><div class="k">Location</div><div class="v">' + esc(geo.city) + ", " + esc(geo.country) + "</div></div>" +
        '<div class="kv-item"><div class="k">ISP</div><div class="v">' + esc(geo.isp) + "</div></div>" +
        '<div class="kv-item"><div class="k">AS number</div><div class="v mono">' + esc(geo.as_number) + "</div></div>" +
        "</div></div>"
      : "";
    const vt = result.virustotal;
    let vtHtml = "";
    if (vt) {
      if (vt.error) {
        vtHtml = '<div class="section-pad"><div class="section-title">VirusTotal</div><div class="note-box">' + esc(vt.error) + "</div></div>";
      } else if (vt.found) {
        vtHtml =
          '<div class="section-pad"><div class="section-title">VirusTotal <span class="card-meta">external · indicator sent to virustotal.com</span></div>' +
          '<div class="kv-grid" style="padding:0">' +
          '<div class="kv-item"><div class="k">Malicious</div><div class="v mono">' + esc(vt.malicious) + "</div></div>" +
          '<div class="kv-item"><div class="k">Suspicious</div><div class="v mono">' + esc(vt.suspicious) + "</div></div>" +
          '<div class="kv-item"><div class="k">Harmless</div><div class="v mono">' + esc(vt.harmless) + "</div></div>" +
          '<div class="kv-item"><div class="k">Undetected</div><div class="v mono">' + esc(vt.undetected) + "</div></div>" +
          "</div>" +
          (vt.link
            ? '<div style="margin-top:10px"><a class="card-link" href="' + esc(vt.link) + '" target="_blank" rel="noopener noreferrer">Open on VirusTotal ' + icon("link", 12) + "</a></div>"
            : "") +
          "</div>";
      } else {
        vtHtml =
          '<div class="section-pad"><div class="section-title">VirusTotal</div><div class="note-box">' +
          esc(vt.note || "No VirusTotal report found for this indicator.") +
          (vt.link ? '<div style="margin-top:8px"><a class="card-link" href="' + esc(vt.link) + '" target="_blank" rel="noopener noreferrer">Open on VirusTotal ' + icon("link", 12) + "</a></div>" : "") +
          "</div></div>";
      }
    }

    const verdictClass = found && !allowlisted ? "malicious" : "clean";
    const verdictTitle = allowlisted
      ? "Allowlisted — suppressed from alerts"
      : found
        ? "Malicious — found in threat database"
        : whitelisted
          ? "Whitelisted — known safe"
          : "Clean — not found in any threat feed";
    const validType = result.type === "ip" || result.type === "domain";
    let allowAction = "";
    if (allowlisted) {
      allowAction =
        '<button class="btn btn-ghost btn-sm" type="button" data-allowlist-remove="' + esc(result.value) +
        '" data-allowlist-type="' + esc(result.type) + '">' + icon("ban", 13) + " Remove from allowlist</button>";
    } else if (validType && !whitelisted) {
      allowAction =
        '<button class="btn btn-ghost btn-sm" type="button" data-allowlist-add="' + esc(result.value) +
        '" data-allowlist-type="' + esc(result.type) + '">' + icon("ban", 13) + " Allowlist</button>";
    }

    return (
      '<section class="card" id="lookup-result-card" style="margin-bottom:14px">' +
      '<div class="verdict ' + verdictClass + '">' +
      "<div><div class=\"verdict-label\">Verdict</div><div class=\"verdict-title\">" +
      esc(verdictTitle) +
      "</div></div>" +
      '<span class="verdict-query">' + esc(result.value) + "</span></div>" +
      (allowAction
        ? '<div class="section-pad" style="display:flex;justify-content:flex-end;padding-top:10px;padding-bottom:0">' + allowAction + "</div>"
        : "") +
      kv + matchesHtml + geoHtml + vtHtml +
      (feedNotes.length ? '<div class="section-pad"><div class="note-box">' + feedNotes.map(esc).join("<br>") + "</div></div>" : "") +
      "</section>"
    );
  }

  function bindLookupActions() {
    const region = $("#lookup-result");
    if (!region) return;
    $$("[data-allowlist-add]", region).forEach(function (b) {
      b.addEventListener("click", async function () {
        const value = b.getAttribute("data-allowlist-add");
        const type = b.getAttribute("data-allowlist-type");
        const ok = await confirmDialog({
          title: "Allowlist " + value + "?",
          message: "Future alerts for " + value + " will be suppressed. Existing alerts for it are marked Ignored.",
          confirmLabel: "Allowlist",
        });
        if (!ok) return;
        try {
          await api("/api/allowlist", { method: "POST", body: { value: value, type: type } });
          toast("Allowlisted " + value);
          await refreshChrome();
          doLookup(value);
        } catch (e) {
          toast(e.message, "error");
        }
      });
    });
    $$("[data-allowlist-remove]", region).forEach(function (b) {
      b.addEventListener("click", async function () {
        const value = b.getAttribute("data-allowlist-remove");
        const type = b.getAttribute("data-allowlist-type");
        try {
          await api("/api/allowlist?value=" + encodeURIComponent(value) + "&type=" + encodeURIComponent(type), {
            method: "DELETE",
          });
          toast("Removed from allowlist: " + value);
          await refreshChrome();
          doLookup(value);
        } catch (e) {
          toast(e.message, "error");
        }
      });
    });
  }

  function renderBulkResultHtml(bulk) {
    if (!bulk) return "";
    const results = bulk.results || [];
    const threats = results.filter(function (r) { return r.found; }).length;
    const rows = results.map(function (r) {
      const verdict = r.error
        ? '<span class="badge high">Error</span> <span class="cell-sub">' + esc(r.error) + "</span>"
        : r.found
          ? '<span class="badge crit">Malicious</span>' + (r.sources && r.sources.length ? ' <span class="cell-sub">' + esc(r.sources.join(", ")) + "</span>" : "")
          : '<span class="badge ok">Clean</span>';
      return (
        "<tr><td><span class=\"type-pill\">" + esc(String(r.type || "?").toUpperCase()) + "</span></td>" +
        '<td><span class="ioc">' + esc(r.value) + "</span></td>" +
        "<td>" + verdict + "</td></tr>"
      );
    }).join("");
    return (
      '<section class="card" id="bulk-result-card"><div class="card-head"><span class="card-title">Bulk results</span>' +
      '<span class="card-meta">' + results.length + " checked · " + threats + " malicious</span></div>" +
      '<div class="table-scroll"><table><thead><tr><th>Type</th><th>Indicator</th><th>Verdict</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="3">' + emptyState("search", "No results") + "</td></tr>") +
      "</tbody></table></div></section>"
    );
  }

  function renderLookup() {
    const view = $("#view");
    const prefill = state.lookupAuto;
    state.lookupAuto = null;
    view.innerHTML =
      '<div class="page-head"><div><h1>IP / Domain Lookup</h1>' +
      '<div class="sub">Check one indicator against every loaded feed. IPs on a match include geolocation.</div></div></div>' +
      '<section class="card" style="margin-bottom:14px"><div class="card-body">' +
      '<form class="input-row" id="lookup-form">' +
      '<input class="input" id="lookup-input" type="text" placeholder="IP address, domain, URL, or file hash — e.g. 185.234.1.1" autocomplete="off" spellcheck="false" style="height:38px;font-size:12.5px">' +
      '<button class="btn btn-primary" id="lookup-btn" type="submit">' + icon("search", 14) + " Look up</button></form>" +
      '<div class="chips"><button class="chip-btn" type="button" data-example="8.8.8.8">8.8.8.8</button>' +
      '<button class="chip-btn" type="button" data-example="example.com">example.com</button>' +
      '<button class="chip-btn" type="button" data-example="https://example.com/file">https://example.com/file</button></div>' +
      '<div class="note-box" style="margin-top:10px">Optional VirusTotal lookup is off by default. When enabled in Settings, looked-up IPs, domains, and file hashes are sent to virustotal.com.</div>' +
      "</div></section>" +
      '<div id="lookup-result">' +
      (state.lookupResult
        ? renderLookupResultHtml(state.lookupResult)
        : '<section class="card" style="margin-bottom:14px">' +
          emptyState("search", "No lookup yet", "Enter an IP address, domain, hash, or URL above, or pick an example. Results show the verdict and every feed that matches.") +
          "</section>") +
      "</div>" +
      '<section class="card"><div class="card-head"><span class="card-title">Bulk lookup</span><span class="card-meta">up to 500 lines</span></div>' +
      '<div class="card-body"><textarea class="input" id="bulk-input" rows="5" placeholder="Paste multiple IPs or domains, one per line…" spellcheck="false"></textarea>' +
      '<div style="display:flex;align-items:center;gap:10px;margin-top:10px">' +
      '<button class="btn btn-primary btn-sm" id="bulk-btn" type="button">Bulk lookup</button>' +
      '<span class="faint" style="font-family:var(--mono);font-size:10px">one indicator per line · no geolocation</span></div>' +
      '<div id="bulk-result" style="margin-top:12px">' + renderBulkResultHtml(state.lookupBulk) + "</div></div></section>";

    $$("[data-example]", view).forEach(function (b) {
      b.addEventListener("click", function () {
        const input = $("#lookup-input", view);
        input.value = b.getAttribute("data-example");
        input.focus();
      });
    });

    $("#lookup-form", view).addEventListener("submit", function (e) {
      e.preventDefault();
      const input = $("#lookup-input", view);
      const val = input.value.trim();
      if (!val) { toast("Enter an IP address, domain, or URL", "warn"); input.focus(); return; }
      doLookup(val);
    });

    $("#bulk-btn", view).addEventListener("click", doBulkLookup);
    if (state.lookupResult) bindLookupActions();

    if (prefill) {
      const input = $("#lookup-input", view);
      input.value = prefill;
      doLookup(prefill);
    }
  }

  async function doLookup(value) {
    const btn = $("#lookup-btn");
    const region = $("#lookup-result");
    setButtonLoading(btn, true);
    region.innerHTML = loadingRow("Checking " + value + "…");
    try {
      const result = await api("/api/lookup?value=" + encodeURIComponent(value));
      state.lookupResult = result;
      region.innerHTML = renderLookupResultHtml(result);
      bindLookupActions();
    } catch (e) {
      region.innerHTML =
        '<section class="card"><div class="verdict error"><div><div class="verdict-label">Lookup result</div>' +
        '<div class="verdict-title">Lookup failed</div></div></div><div class="card-body"><div class="note-box">' +
        esc(e.message) + "</div></div></section>";
    } finally {
      setButtonLoading(btn, false);
    }
  }

  async function doBulkLookup() {
    const input = $("#bulk-input");
    const btn = $("#bulk-btn");
    const region = $("#bulk-result");
    const values = input.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    if (!values.length) { toast("Paste at least one IP or domain", "warn"); input.focus(); return; }
    setButtonLoading(btn, true);
    region.innerHTML = loadingRow("Checking " + values.length + " indicators…");
    try {
      const bulk = await api("/api/lookup/bulk", { method: "POST", body: { values: values.slice(0, 500) } });
      state.lookupBulk = bulk;
      region.innerHTML = renderBulkResultHtml(bulk);
    } catch (e) {
      region.innerHTML = '<div class="note-box">' + esc(e.message) + "</div>";
      toast(e.message, "error");
    } finally {
      setButtonLoading(btn, false);
    }
  }

  // -------------------------------------------------------------------------
  //   Email headers
  // -------------------------------------------------------------------------

  function renderEmailReportHtml() {
    const data = state.emailReport;
    if (!data) {
      return (
        '<section class="card"><div class="card-head"><span class="card-title">Analysis</span><span class="card-meta">results</span></div>' +
        emptyState("mail", "No headers analysed yet", "Paste raw email headers above and choose Analyse headers. Every relay IP and sender domain is checked against the loaded feeds.")
      );
    }
    return (
      '<section class="card"><div class="card-head"><span class="card-title">Analysis</span>' +
      '<span class="badge ' + (data.suspicious ? "crit" : "ok") + '" style="margin-left:auto">' +
      (data.suspicious ? "Suspicious" : "No known threats") + "</span></div>" +
      '<div class="card-body"><pre class="report">' + esc(data.report) + "</pre></div></section>"
    );
  }

  function renderEmail() {
    const view = $("#view");
    view.innerHTML =
      '<div class="page-head"><div><h1>Email Header Analyser</h1>' +
      '<div class="sub">Paste raw headers to extract relay IPs and sender domains, then check them against the feeds.</div></div></div>' +
      '<section class="card" style="margin-bottom:14px"><div class="card-body">' +
      '<div class="field"><label for="email-input">Raw headers</label>' +
      '<textarea class="input" id="email-input" rows="10" placeholder="Paste raw email headers here…" spellcheck="false"></textarea>' +
      '<div class="hint">In Outlook: open the message → File → Properties → copy the Internet Headers box.</div></div>' +
      '<div style="display:flex;gap:8px;margin-top:12px">' +
      '<button class="btn btn-primary" id="email-btn" type="button">' + icon("search", 14) + " Analyse headers</button>" +
      '<button class="btn btn-ghost" id="email-clear" type="button">Clear</button>' +
      '<span class="form-error" id="email-error" hidden></span></div>' +
      "</div></section>" +
      '<div id="email-result">' + renderEmailReportHtml() + "</div>";

    const input = $("#email-input", view);
    const btn = $("#email-btn", view);
    const err = $("#email-error", view);

    btn.addEventListener("click", async function () {
      const headers = input.value;
      if (!headers.trim()) {
        err.textContent = "Paste raw email headers first.";
        err.hidden = false;
        input.focus();
        return;
      }
      err.hidden = true;
      setButtonLoading(btn, true);
      $("#email-result", view).innerHTML = loadingRow("Analysing headers…");
      try {
        const data = await api("/api/email/analyse", { method: "POST", body: { headers: headers } });
        state.emailReport = data;
        $("#email-result", view).innerHTML = renderEmailReportHtml();
      } catch (e) {
        $("#email-result", view).innerHTML = renderEmailReportHtml();
        err.textContent = e.message;
        err.hidden = false;
        toast(e.message, "error");
      } finally {
        setButtonLoading(btn, false);
      }
    });

    $("#email-clear", view).addEventListener("click", function () {
      input.value = "";
      state.emailReport = null;
      err.hidden = true;
      $("#email-result", view).innerHTML = renderEmailReportHtml();
      input.focus();
    });
  }

  // -------------------------------------------------------------------------
  //   Alerts
  // -------------------------------------------------------------------------

  function alertRowsHtml(alerts, filtering) {
    if (!alerts.length) {
      if (filtering) {
        return '<tr><td colspan="7">' + emptyState("search", "No matching alerts", "Try a different search or status filter.") + "</td></tr>";
      }
      return '<tr><td colspan="7">' + emptyState("shield", "No alerts yet", "Run a firewall or DNS scan, or wait for the morning scan. New matches appear here.") + "</td></tr>";
    }
    const statuses = [
      ["new", "New"],
      ["resolved", "Resolved"],
      ["ignored", "Ignored"],
    ];
    return alerts.map(function (a) {
      const status = a.status || "new";
      const statusCell =
        '<select class="input status-select" data-status-id="' + esc(a.id) + '" aria-label="Alert status">' +
        statuses
          .map(function (o) {
            return '<option value="' + o[0] + '"' + (status === o[0] ? " selected" : "") + ">" + o[1] + "</option>";
          })
          .join("") +
        "</select>";
      return (
        '<tr data-alert-row="1">' +
        "<td>" + severityBadge(a.severity) + "</td>" +
        '<td><span class="ioc">' + esc(a.ioc_value) + '</span><div class="cell-sub">' +
        esc(String(a.ioc_type || "").toUpperCase()) + "</div></td>" +
        '<td><div style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(a.alert_type) + '">' +
        esc(a.alert_type) + '</div><div class="cell-sub" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' +
        esc(a.context || "") + '">' + esc(a.context || "") + "</div></td>" +
        "<td>" + esc(a.source_label || feedLabel(a.source_feed)) + "</td>" +
        '<td><span class="mono" style="color:var(--text-2)">' + esc(timeAgo(a.timestamp)) + "</span></td>" +
        "<td>" + statusCell + "</td>" +
        '<td><div class="row-actions">' +
        '<button class="mini-btn" type="button" title="Copy indicator" aria-label="Copy indicator" data-copy="' + esc(a.ioc_value) + '">' + icon("copy", 13) + "</button>" +
        '<button class="mini-btn" type="button" title="Alert timeline" aria-label="Alert timeline" data-timeline-id="' + esc(a.id) + '">' + icon("activity", 13) + "</button>" +
        '<button class="mini-btn" type="button" title="Look up indicator" aria-label="Look up indicator" data-lookup="' + esc(a.ioc_value) + '">' + icon("search", 13) + "</button>" +
        '<button class="mini-btn" type="button" title="Allowlist indicator" aria-label="Allowlist indicator" data-allowlist-alert="' + esc(a.ioc_value) + '" data-allowlist-type="' + esc(a.ioc_type) + '">' + icon("ban", 13) + "</button>" +
        "</div></td></tr>"
      );
    }).join("");
  }

  async function renderAlerts() {
    const view = $("#view");
    const searchVal = state.alertsSearch;
    state.alertsSearch = "";
    view.innerHTML =
      '<div class="page-head"><div><h1>Alert History</h1>' +
      '<div class="sub">Confirmed threats and heuristic suspicious activity from firewall, DNS, email, connection, and behavior checks. Same indicator deduplicated for 24 hours.</div></div></div>' +
      '<div class="toolbar">' +
      '<div class="search-inline">' + icon("search", 13) +
      '<input id="alerts-search" type="text" placeholder="Filter alerts…" value="' + esc(searchVal) + '" aria-label="Filter alerts"></div>' +
      '<select class="input status-filter" id="alerts-status" aria-label="Filter alerts by status">' +
      '<option value="all">All statuses</option><option value="new">New</option>' +
      '<option value="resolved">Resolved</option><option value="ignored">Ignored</option></select>' +
      '<button class="btn btn-ghost btn-sm" id="alerts-refresh" type="button">' + icon("refresh", 13) + " Refresh</button>" +
      '<a class="btn btn-ghost btn-sm" href="/api/alerts/export?format=csv">' + icon("download", 13) + " Export CSV</a>" +
      '<a class="btn btn-ghost btn-sm" href="/api/alerts/export?format=html">' + icon("download", 13) + " Export HTML</a>" +
      '<button class="btn btn-danger btn-sm" id="alerts-clear" type="button">' + icon("trash", 13) + " Clear all</button>" +
      '<span class="spacer"></span><span class="card-meta" id="alerts-count"></span></div>' +
      '<section class="card"><div class="table-scroll"><table><thead><tr>' +
      "<th>Severity</th><th>Indicator</th><th>Alert</th><th>Source feed</th><th>Detected</th><th>Status</th><th></th></tr></thead>" +
      '<tbody id="alerts-body">' + loadingTableRow(7, "Loading alerts…") + "</tbody></table></div></section>";

    const search = $("#alerts-search", view);
    const statusFilter = $("#alerts-status", view);
    statusFilter.value = state.alertsStatus || "all";

    async function loadAlerts() {
      try {
        const data = await api("/api/alerts?limit=500");
        state.alertsCache = data.alerts || [];
      } catch (e) {
        $("#alerts-body", view).innerHTML = '<tr><td colspan="7">' + emptyState("alert", "Could not load alerts", e.message) + "</td></tr>";
        return;
      }
      filterAlerts();
      await refreshChrome();
    }

    function filterAlerts() {
      const q = search.value.trim().toLowerCase();
      const statusVal = state.alertsStatus || "all";
      const list = state.alertsCache.filter(function (a) {
        if (statusVal !== "all" && (a.status || "new") !== statusVal) return false;
        if (!q) return true;
        return [a.timestamp, a.severity, a.alert_type, a.ioc_value, a.ioc_type, a.source_feed, a.source_label, a.context, a.details, a.status]
          .some(function (v) { return String(v || "").toLowerCase().indexOf(q) >= 0; });
      });
      $("#alerts-body", view).innerHTML = alertRowsHtml(list, Boolean(q || statusVal !== "all"));
      $("#alerts-count", view).textContent = "Showing " + list.length + " of " + state.alertsCache.length + " alerts";
      const clearBtn = $("#alerts-clear", view);
      if (clearBtn) clearBtn.disabled = state.alertsCache.length === 0;
      bindRowActions();
    }

    function bindRowActions() {
      $$("[data-copy]", view).forEach(function (b) {
        b.addEventListener("click", function () { copyText(b.getAttribute("data-copy")); });
      });
      $$("[data-timeline-id]", view).forEach(function (b) {
        b.addEventListener("click", function () { openTimeline(Number(b.getAttribute("data-timeline-id"))); });
      });
      $$("[data-lookup]", view).forEach(function (b) {
        b.addEventListener("click", function () { navigate("lookup", { lookupAuto: b.getAttribute("data-lookup") }); });
      });
      $$("[data-status-id]", view).forEach(function (sel) {
        sel.addEventListener("change", async function () {
          const id = Number(sel.getAttribute("data-status-id"));
          const next = sel.value;
          const item = state.alertsCache.find(function (a) { return a.id === id; });
          const prev = (item && item.status) || "new";
          try {
            await api("/api/alerts/status", { method: "POST", body: { id: id, status: next } });
            if (item) item.status = next;
            toast("Alert marked " + next, "ok");
            filterAlerts();
            await refreshChrome();
          } catch (e) {
            sel.value = prev;
            toast(e.message, "error");
          }
        });
      });
      $$("[data-allowlist-alert]", view).forEach(function (b) {
        b.addEventListener("click", async function () {
          const value = b.getAttribute("data-allowlist-alert");
          const type = b.getAttribute("data-allowlist-type");
          const ok = await confirmDialog({
            title: "Allowlist " + value + "?",
            message: "Future alerts for " + value + " will be suppressed. Existing alerts for it are marked Ignored.",
            confirmLabel: "Allowlist",
          });
          if (!ok) return;
          try {
            await api("/api/allowlist", { method: "POST", body: { value: value, type: type } });
            toast("Allowlisted " + value);
            await loadAlerts();
          } catch (e) {
            toast(e.message, "error");
          }
        });
      });
    }

    search.addEventListener("input", filterAlerts);
    statusFilter.addEventListener("change", function () {
      state.alertsStatus = statusFilter.value;
      filterAlerts();
    });
    $("#alerts-refresh", view).addEventListener("click", function () {
      $("#alerts-body", view).innerHTML = loadingRow("Loading alerts…");
      loadAlerts();
    });
    $("#alerts-clear", view).addEventListener("click", async function () {
      const ok = await confirmDialog({
        title: "Clear all alerts?",
        message: "This permanently deletes the alert history from the local database. It cannot be undone.",
        confirmLabel: "Clear all alerts",
        danger: true,
      });
      if (!ok) return;
      try {
        const res = await api("/api/alerts", { method: "DELETE" });
        toast("Cleared " + res.deleted + " alert" + (res.deleted === 1 ? "" : "s"));
        state.alertsCache = [];
        filterAlerts();
        await refreshChrome();
      } catch (e) {
        toast(e.message, "error");
      }
    });

    await loadAlerts();
  }

  // -------------------------------------------------------------------------
  //   Feeds
  // -------------------------------------------------------------------------

  function feedRowsHtml(feeds) {
    if (!feeds || !feeds.length) {
      return '<tr><td colspan="6">' + emptyState("database", "No feeds configured", "Run Update feeds to load the built-in sources, or add a custom feed below.") + "</td></tr>";
    }
    return feeds.map(function (f) {
      const info = feedStateInfo(f);
      const label = f.label.replace(/^\[Custom\]\s*/, "");
      return (
        "<tr>" +
        '<td><div style="display:flex;align-items:center;gap:8px">' + '<span class="dot ' + info.cls + '"></span>' +
        "<span style=\"font-weight:500\">" + esc(label) + "</span>" +
        (f.custom ? '<span class="badge custom">Custom</span>' : "") + "</div>" +
        '<div class="cell-sub mono">' + esc(f.key) + "</div></td>" +
        '<td><span class="type-pill">' + esc(FEED_TYPE_LABEL[f.type] || f.type) + "</span></td>" +
        '<td><span class="mono">' + fmtNumber(f.ioc_count) + "</span></td>" +
        '<td><span class="feed-time">' + esc(f.last_updated ? fmtTime(f.last_updated) : "—") + "</span></td>" +
        '<td><span class="badge ' + (f.state === "healthy" ? "ok" : f.state === "stale" ? "high" : f.state === "failed" ? "crit" : "neutral") + '">' +
        esc(info.label) + "</span></td>" +
        '<td><div class="row-actions">' +
        (f.custom
          ? '<button class="mini-btn danger" type="button" title="Remove custom feed" aria-label="Remove custom feed" data-remove-feed="' + esc(f.key) + '" data-feed-label="' + esc(label) + '">' + icon("trash", 13) + "</button>"
          : '<button class="mini-btn" type="button" disabled title="Built-in feed" aria-label="Built-in feed">' + icon("check", 13) + "</button>") +
        "</div></td></tr>"
      );
    }).join("");
  }

  function updateFeedProgress(job) {
    const card = $("#feed-job-card");
    if (!card) return;
    card.hidden = false;
    const pct = Math.max(0, Math.min(100, job.progress || 0));
    $("#feed-job-pct").textContent = pct + "%";
    $("#feed-job-fill").style.width = pct + "%";
    $("#feed-job-label").textContent = job.running ? "Updating feeds…" : (job.error ? "Feed update failed" : "Feed update finished");
    const con = $("#feed-job-console");
    con.innerHTML = renderJobLog((job.messages || []).slice(-80));
    con.scrollTop = con.scrollHeight;
  }

  async function renderFeeds() {
    const view = $("#view");
    view.innerHTML =
      '<div class="page-head"><div><h1>Feed Status</h1>' +
      '<div class="sub">Built-in and custom threat feeds. Updates run every 6 hours on the scheduled task, or on demand below.</div></div></div>' +
      '<div class="toolbar">' +
      '<button class="btn btn-primary btn-sm" id="feeds-update" type="button">' + icon("upload", 13) + " Update all feeds</button>" +
      '<button class="btn btn-ghost btn-sm" id="feeds-refresh" type="button">' + icon("refresh", 13) + " Refresh</button>" +
      '<button class="btn btn-ghost btn-sm" id="feeds-add" type="button">' + icon("plus", 13) + " Add feed</button>" +
      '<a class="btn btn-ghost btn-sm" href="/api/feeds/blocklist">' + icon("download", 13) + " Export blocklist</a>" +
      '<span class="spacer"></span><span class="card-meta" id="feeds-summary"></span></div>' +
      '<div class="card" id="feed-job-card" style="margin-bottom:14px" hidden><div class="card-body">' +
      '<div class="progress-label"><span id="feed-job-label">Updating feeds…</span><span id="feed-job-pct" class="mono">0%</span></div>' +
      '<div class="progress"><i id="feed-job-fill" style="width:0%"></i></div>' +
      '<div class="job-console" id="feed-job-console"></div></div></div>' +
      '<section class="card"><div class="table-scroll"><table><thead><tr>' +
      "<th>Feed</th><th>Type</th><th>IOCs</th><th>Last updated</th><th>Status</th><th></th></tr></thead>" +
      '<tbody id="feeds-body">' + loadingTableRow(6, "Loading feeds…") + "</tbody></table></div></section>";

    async function loadFeeds() {
      try {
        const data = await api("/api/feeds");
        data.feeds.forEach(function (f) { state.feedsCache[f.key] = f.label; });
        $("#feeds-body", view).innerHTML = feedRowsHtml(data.feeds);
        $("#feeds-summary", view).textContent =
          data.healthy + " of " + data.total + " healthy · " + fmtNumber(data.total_iocs) + " indicators";
        bindFeedRowActions();
        await refreshChrome();
      } catch (e) {
        $("#feeds-body", view).innerHTML = '<tr><td colspan="6">' + emptyState("alert", "Could not load feeds", e.message) + "</td></tr>";
      }
    }

    function bindFeedRowActions() {
      $$("[data-remove-feed]", view).forEach(function (b) {
        b.addEventListener("click", async function () {
          const key = b.getAttribute("data-remove-feed");
          const label = b.getAttribute("data-feed-label");
          const ok = await confirmDialog({
            title: "Remove custom feed?",
            message: "Remove '" + label + "' from the feed list. Its indicators stay in the database until the next feed update.",
            confirmLabel: "Remove feed",
            danger: true,
          });
          if (!ok) return;
          try {
            await api("/api/feeds/custom?key=" + encodeURIComponent(key), { method: "DELETE" });
            toast("Removed " + label);
            await loadFeeds();
          } catch (e) {
            toast(e.message, "error");
          }
        });
      });
    }

    $("#feeds-refresh", view).addEventListener("click", loadFeeds);
    $("#feeds-update", view).addEventListener("click", function () { startFeedsUpdate(); });
    $("#feeds-add", view).addEventListener("click", function () { openAddFeedModal(loadFeeds); });

    await loadFeeds();

    // Re-attach to a job already running (page reload / navigation back)
    try {
      const job = await api("/api/job");
      if (job.running && job.kind === "update_feeds") attachFeedsJob();
    } catch (e) { /* ignore */ }
  }

  function attachFeedsJob() {
    const btn = $("#feeds-update");
    if (btn) btn.disabled = true;
    pollJob(updateFeedProgress, async function (job) {
      const b = $("#feeds-update");
      if (b) b.disabled = false;
      if (job.error) {
        toast("Feed update failed: " + job.error, "error");
      } else {
        const total = job.result ? job.result.total_iocs : 0;
        toast("Feed update complete: " + fmtNumber(total) + " IOCs");
      }
      if (state.view === "feeds") {
        // reload the table without rebuilding the whole view
        try {
          const data = await api("/api/feeds");
          data.feeds.forEach(function (f) { state.feedsCache[f.key] = f.label; });
          const body = $("#feeds-body");
          if (body) {
            body.innerHTML = feedRowsHtml(data.feeds);
            const summary = $("#feeds-summary");
            if (summary) summary.textContent = data.healthy + " of " + data.total + " healthy · " + fmtNumber(data.total_iocs) + " indicators";
          }
          await refreshChrome();
        } catch (e) { /* ignore */ }
      }
    });
  }

  async function startFeedsUpdate() {
    let started = false;
    try {
      const res = await api("/api/feeds/update", { method: "POST" });
      started = !!res.started;
      if (started) toast("Feed update started");
    } catch (e) {
      if (e.status === 409) {
        toast("A job is already running", "warn");
      } else {
        toast(e.message, "error");
        return;
      }
    }
    if (state.view !== "feeds") {
      navigate("feeds");
      return;
    }
    const card = $("#feed-job-card");
    if (card) card.hidden = false;
    attachFeedsJob();
  }

  function openAddFeedModal(onAdded) {
    const root = $("#modal-root");
    const formats = ["plain_ip", "plain_domain", "url_extract", "feodo_csv", "abuse_ssl_csv"];
    root.innerHTML =
      '<div class="modal-backdrop" data-role="backdrop">' +
      '<div class="modal" role="dialog" aria-modal="true" aria-label="Add custom feed">' +
      '<div class="modal-head"><span class="modal-title">Add custom feed</span>' +
      '<button class="mini-btn" type="button" data-role="close" aria-label="Close">' + icon("close", 13) + "</button></div>" +
      '<form id="add-feed-form"><div class="modal-body">' +
      '<div class="form-grid">' +
      '<div class="field full"><label for="af-label">Feed name</label><input class="input" id="af-label" type="text" placeholder="e.g. Internal blocklist" required maxlength="80"></div>' +
      '<div class="field full"><label for="af-url">Feed URL</label><input class="input" id="af-url" type="url" placeholder="https://example.org/blocklist.txt" required></div>' +
      '<div class="field"><label for="af-type">Type</label><select class="input" id="af-type"><option value="ip">IP</option><option value="domain">Domain</option></select></div>' +
      '<div class="field"><label for="af-format">Format</label><select class="input" id="af-format">' +
      formats.map(function (f) { return '<option value="' + f + '">' + f + "</option>"; }).join("") +
      "</select></div></div>" +
      '<div class="form-error" id="af-error" hidden></div>' +
      '<div class="field"><span class="hint">Custom feeds use the same parser and whitelist as built-in feeds. They are fetched on the next feed update.</span></div>' +
      "</div>" +
      '<div class="modal-foot"><button class="btn btn-ghost btn-sm" type="button" data-role="cancel">Cancel</button>' +
      '<button class="btn btn-primary btn-sm" type="submit" id="af-submit">Add feed</button></div></form></div></div>';

    function close() {
      closeModal();
      document.removeEventListener("keydown", onKey);
    }
    function onKey(e) { if (e.key === "Escape") close(); }
    document.addEventListener("keydown", onKey);
    root.querySelector('[data-role="close"]').addEventListener("click", close);
    root.querySelector('[data-role="cancel"]').addEventListener("click", close);
    root.querySelector('[data-role="backdrop"]').addEventListener("click", function (e) {
      if (e.target === e.currentTarget) close();
    });
    const form = $("#add-feed-form", root);
    const err = $("#af-error", root);
    const submit = $("#af-submit", root);
    $("#af-label", root).focus();
    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      err.hidden = true;
      const body = {
        label: $("#af-label", root).value.trim(),
        url: $("#af-url", root).value.trim(),
        type: $("#af-type", root).value,
        format: $("#af-format", root).value,
      };
      if (!body.label) { err.textContent = "Give the feed a name."; err.hidden = false; return; }
      setButtonLoading(submit, true);
      try {
        await api("/api/feeds/custom", { method: "POST", body: body });
        close();
        toast("Custom feed added: " + body.label);
        if (onAdded) onAdded();
      } catch (ex) {
        setButtonLoading(submit, false);
        err.textContent = ex.message;
        err.hidden = false;
      }
    });
  }

  // -------------------------------------------------------------------------
  //   Connections
  // -------------------------------------------------------------------------

  function connectionRowsHtml(data) {
    const connections = (data && data.connections) || [];
    if (!connections.length) {
      return '<tr><td colspan="5">' + emptyState("activity", "No public TCP connections", "Run a scan to check active outbound and inbound TCP peers against the feeds. Private and loopback addresses are hidden.") + "</td></tr>";
    }
    return connections.map(function (c) {
      return (
        "<tr>" +
        '<td><span class="ioc">' + esc(c.remote_ip) + "</span></td>" +
        '<td><span class="mono">' + esc(c.remote_port) + "</span></td>" +
        '<td><span class="mono" style="color:var(--muted)">' + esc(c.state) + "</span></td>" +
        "<td>" + (c.threat ? '<span class="badge crit">Malicious</span>' : '<span class="badge ok">Clean</span>') + "</td>" +
        '<td><div class="row-actions"><button class="mini-btn" type="button" title="Look up indicator" aria-label="Look up indicator" data-lookup="' + esc(c.remote_ip) + '">' + icon("search", 13) + "</button></div></td>" +
        "</tr>"
      );
    }).join("");
  }

  function updateConnectionsUi() {
    const view = $("#view");
    if (state.view !== "connections" || !view) return;
    const data = state.connections;
    const body = $("#conn-body", view);
    if (body) body.innerHTML = connectionRowsHtml(data);
    const banner = $("#conn-banner", view);
    const pill = $("#conn-pill", view);
    const meta = $("#conn-meta", view);
    const toggle = $("#mon-toggle", view);
    const apiData = data || { connections: [], threat_count: 0, scanned_at: null };
    if (banner) {
      banner.hidden = !(apiData.threat_count > 0);
      if (apiData.threat_count > 0) {
        banner.innerHTML = icon("alert", 15) + " " + apiData.threat_count + " malicious connection" + (apiData.threat_count === 1 ? "" : "s") + " detected. Review the rows below and check the host.";
      }
    }
    if (pill) {
      if (apiData.threat_count > 0) {
        pill.className = "pill-live threat";
        pill.innerHTML = '<span class="dot red"></span>Threat · ' + apiData.threat_count + " malicious";
      } else if (state.monitoring) {
        pill.className = "pill-live live";
        pill.innerHTML = '<span class="dot"></span>Live · ' + apiData.connections.length + " peer" + (apiData.connections.length === 1 ? "" : "s");
      } else {
        pill.className = "pill-live";
        pill.innerHTML = '<span class="dot idle"></span>Idle';
      }
    }
    if (meta) meta.textContent = apiData.scanned_at ? "Last checked " + timeAgo(apiData.scanned_at) : "Not scanned yet";
    if (toggle) {
      toggle.className = "btn btn-sm " + (state.monitoring ? "btn-danger" : "btn-primary");
      toggle.innerHTML = state.monitoring ? icon("stop", 13) + " Stop monitoring" : icon("play", 13) + " Start monitoring";
    }
    $$("[data-lookup]", view).forEach(function (b) {
      b.addEventListener("click", function () { navigate("lookup", { lookupAuto: b.getAttribute("data-lookup") }); });
    });
  }

  function renderConnections() {
    const view = $("#view");
    const data = state.connections;
    view.innerHTML =
      '<div class="page-head"><div><h1>Connection Monitor</h1>' +
      '<div class="sub">Checks active public TCP connections against the threat feeds. Matches are written to Alert History with 24-hour deduplication.</div></div></div>' +
      '<div class="toolbar">' +
      '<button class="btn btn-sm ' + (state.monitoring ? "btn-danger" : "btn-primary") + '" id="mon-toggle" type="button">' +
      (state.monitoring ? icon("stop", 13) + " Stop monitoring" : icon("play", 13) + " Start monitoring") + "</button>" +
      '<button class="btn btn-ghost btn-sm" id="conn-scan" type="button">' + icon("activity", 13) + " Scan now</button>" +
      '<span class="pill-live" id="conn-pill"><span class="dot idle"></span>Idle</span>' +
      '<span class="spacer"></span><span class="card-meta" id="conn-meta">Not scanned yet</span></div>' +
      '<div class="conn-banner" id="conn-banner" hidden></div>' +
      '<section class="card"><div class="table-scroll"><table><thead><tr>' +
      "<th>Remote IP</th><th>Port</th><th>State</th><th>Status</th><th></th></tr></thead>" +
      '<tbody id="conn-body">' + connectionRowsHtml(data) + "</tbody></table></div></section>";

    $("#conn-scan", view).addEventListener("click", function () { scanConnections(true, this); });
    $("#mon-toggle", view).addEventListener("click", toggleMonitoring);
    updateConnectionsUi();
  }

  async function scanConnections(manual, btn) {
    if (state.monBusy) return;
    state.monBusy = true;
    if (btn) setButtonLoading(btn, true);
    try {
      const data = await api("/api/connections/scan", { method: "POST" });
      state.connections = data;
      if (data.threat_count > 0 && !state.monitoring) {
        toast(data.threat_count + " malicious connection" + (data.threat_count === 1 ? "" : "s") + " detected", "error");
      } else if (manual && data.threat_count === 0) {
        toast("Scan complete: " + data.connections.length + " public connection" + (data.connections.length === 1 ? "" : "s") + ", none malicious");
      }
      updateConnectionsUi();
      await refreshChrome();
    } catch (e) {
      if (manual) toast(e.message, "error");
    } finally {
      state.monBusy = false;
      if (btn && document.body.contains(btn)) setButtonLoading(btn, false);
    }
  }

  function toggleMonitoring() {
    if (state.monitoring) {
      stopMonitoring();
      updateConnectionsUi();
      return;
    }
    state.monitoring = true;
    updateConnectionsUi();
    scanConnections(false);
    state.monitorTimer = window.setInterval(function () {
      scanConnections(false);
    }, 10000);
  }

  function stopMonitoring() {
    state.monitoring = false;
    if (state.monitorTimer) {
      window.clearInterval(state.monitorTimer);
      state.monitorTimer = null;
    }
  }

  // -------------------------------------------------------------------------
  //   Events (local mini-SIEM)
  // -------------------------------------------------------------------------

  async function renderEvents() {
    const view = $("#view");
    view.innerHTML =
      '<div class="page-head"><div><h1>Event Timeline</h1>' +
      '<div class="sub">Local Windows Event Log and optional Sysmon events stored in SQLite. Filter by log, level, or time; save searches for reuse. Open Timeline on an alert to see nearby events.</div></div></div>' +
      '<div class="toolbar" style="flex-wrap:wrap">' +
      '<div class="search-inline">' + icon("search", 13) +
      '<input id="events-search" type="text" placeholder="Filter events…" aria-label="Filter events"></div>' +
      '<select class="input" id="events-log" aria-label="Filter by log" style="width:auto;height:32px;padding:0 8px;font-size:11.5px">' +
      '<option value="">All logs</option><option value="System">System</option><option value="Application">Application</option>' +
      '<option value="Security">Security</option><option value="Microsoft-Windows-Sysmon/Operational">Sysmon</option></select>' +
      '<select class="input" id="events-level" aria-label="Filter by level" style="width:auto;height:32px;padding:0 8px;font-size:11.5px">' +
      '<option value="">All levels</option><option value="Error">Error</option><option value="Warning">Warning</option><option value="Information">Information</option></select>' +
      '<select class="input" id="events-hours" aria-label="Filter by time" style="width:auto;height:32px;padding:0 8px;font-size:11.5px">' +
      '<option value="0">All time</option><option value="1">Last hour</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option></select>' +
      '<select class="input" id="events-saved" aria-label="Saved searches" style="width:auto;height:32px;padding:0 8px;font-size:11.5px">' +
      '<option value="">Saved searches…</option></select>' +
      '<button class="btn btn-ghost btn-sm" id="events-save" type="button">' + icon("plus", 13) + " Save search</button>" +
      '<button class="btn btn-ghost btn-sm" id="events-delete" type="button" title="Delete selected saved search" aria-label="Delete selected saved search" disabled>' + icon("trash", 13) + "</button>" +
      '<button class="btn btn-primary btn-sm" id="events-collect" type="button">' + icon("upload", 13) + " Collect events</button>" +
      '<button class="btn btn-ghost btn-sm" id="events-refresh" type="button">' + icon("refresh", 13) + " Refresh</button>" +
      '<span class="spacer"></span><span class="card-meta" id="events-summary"></span></div>' +
      '<section class="card"><div class="table-scroll"><table><thead><tr>' +
      "<th>Time</th><th>Log</th><th>Event</th><th>Provider</th><th>Level</th><th>Message</th></tr></thead>" +
      '<tbody id="events-body">' + loadingTableRow(6, "Loading events…") + "</tbody></table></div></section>";

    let cache = [];
    let searches = [];
    let searchTimer = null;
    const search = $("#events-search", view);
    const logSelect = $("#events-log", view);
    const levelSelect = $("#events-level", view);
    const hoursSelect = $("#events-hours", view);
    const savedSelect = $("#events-saved", view);
    const deleteSaved = $("#events-delete", view);
    const collectBtn = $("#events-collect", view);

    function rowsHtml(list) {
      if (!list.length) {
        const active = search.value.trim() || logSelect.value || levelSelect.value || Number(hoursSelect.value);
        return '<tr><td colspan="6">' + (active
          ? emptyState("search", "No matching events", "Try another search, log, level, or time range.")
          : emptyState("database", "No events yet", "Choose Collect events to read recent System, Application, Security, and Sysmon events.")) + "</td></tr>";
      }
      return list.map(function (e) {
        const msg = String(e.message || "");
        return "<tr>" +
          '<td class="mono" style="white-space:nowrap">' + esc(String(e.timestamp || "").slice(0, 19)) + "</td>" +
          '<td><span class="badge neutral">' + esc(e.log || "") + "</span></td>" +
          '<td class="mono">' + esc(e.event_id == null ? "" : e.event_id) + "</td>" +
          "<td>" + esc(e.provider || "") + "</td>" +
          "<td>" + esc(e.level || "") + "</td>" +
          '<td style="max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(msg) + '">' + esc(msg) + "</td></tr>";
      }).join("");
    }

    function renderSaved() {
      savedSelect.innerHTML = '<option value="">Saved searches…</option>' +
        searches.map(function (s) {
          return '<option value="' + esc(s.name) + '">' + esc(s.name) + "</option>";
        }).join("");
      savedSelect.value = "";
      deleteSaved.disabled = true;
    }

    async function loadEvents() {
      try {
        const params = new URLSearchParams();
        params.set("limit", "300");
        params.set("q", search.value.trim());
        params.set("log", logSelect.value);
        params.set("level", levelSelect.value);
        params.set("hours", hoursSelect.value || "0");
        const data = await api("/api/events?" + params.toString());
        cache = data.events || [];
        searches = data.searches || searches;
        if (!searches.length || searches.length !== $$("option", savedSelect).length - 1) {
          const selected = savedSelect.value;
          renderSaved();
          if (selected) savedSelect.value = selected;
          deleteSaved.disabled = !savedSelect.value;
        }
        $("#events-body", view).innerHTML = rowsHtml(cache);
        const stats = data.stats || {};
        $("#events-summary", view).textContent =
          fmtNumber(cache.length) + " shown · " + fmtNumber(stats.total) + " stored" +
          (stats.last_event ? " · newest " + timeAgo(stats.last_event) : "");
      } catch (e) {
        $("#events-body", view).innerHTML = '<tr><td colspan="6">' + emptyState("alert", "Could not load events", e.message) + "</td></tr>";
      }
    }

    search.addEventListener("input", function () {
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(loadEvents, 250);
    });
    [logSelect, levelSelect, hoursSelect].forEach(function (sel) {
      sel.addEventListener("change", loadEvents);
    });
    savedSelect.addEventListener("change", function () {
      deleteSaved.disabled = !savedSelect.value;
      const chosen = searches.find(function (s) { return s.name === savedSelect.value; });
      if (!chosen) return;
      search.value = chosen.q || "";
      logSelect.value = chosen.log || "";
      levelSelect.value = chosen.level || "";
      hoursSelect.value = String(chosen.hours || 0);
      loadEvents();
    });
    $("#events-refresh", view).addEventListener("click", loadEvents);
    $("#events-save", view).addEventListener("click", async function () {
      const name = window.prompt("Name this search:", search.value.trim() || "My search");
      if (!name || !name.trim()) return;
      try {
        await api("/api/events/searches", {
          method: "POST",
          body: {
            name: name.trim(),
            q: search.value.trim(),
            log: logSelect.value,
            level: levelSelect.value,
            hours: Number(hoursSelect.value || 0),
          },
        });
        toast("Saved search: " + name.trim());
        await loadEvents();
      } catch (e) {
        toast(e.message, "error");
      }
    });
    deleteSaved.addEventListener("click", async function () {
      const name = savedSelect.value;
      if (!name) return;
      const ok = await confirmDialog({
        title: "Delete saved search " + name + "?",
        message: "The saved event filter will be removed. Events are not deleted.",
        confirmLabel: "Delete",
        danger: true,
      });
      if (!ok) return;
      try {
        await api("/api/events/searches?name=" + encodeURIComponent(name), { method: "DELETE" });
        toast("Removed saved search: " + name);
        savedSelect.value = "";
        deleteSaved.disabled = true;
        await loadEvents();
      } catch (e) {
        toast(e.message, "error");
      }
    });
    collectBtn.addEventListener("click", async function () {
      setButtonLoading(collectBtn, true);
      try {
        await api("/api/events/collect", { method: "POST", body: {} });
        pollJob(null, async function (job) {
          setButtonLoading(collectBtn, false);
          collectBtn.innerHTML = icon("upload", 13) + " Collect events";
          if (job.error) {
            toast("Event collection failed: " + job.error, "error");
          } else if (job.kind === "collect_events") {
            const r = job.result || {};
            toast("Collected " + (r.new || 0) + " new event(s)");
            await loadEvents();
          }
        });
      } catch (e) {
        setButtonLoading(collectBtn, false);
        collectBtn.innerHTML = icon("upload", 13) + " Collect events";
        toast(e.message, "error");
      }
    });
    await loadEvents();
  }

  // -------------------------------------------------------------------------
  //   Machines (shared-folder multi-machine view)
  // -------------------------------------------------------------------------

  async function renderMachines() {
    const view = $("#view");
    view.innerHTML =
      '<div class="page-head"><div><h1>Machines</h1>' +
      '<div class="sub">Alerts shared by PCs through a shared folder. No server or account needed. Set the folder in Settings → Multi-machine alerts.</div></div></div>' +
      '<div class="toolbar">' +
      '<button class="btn btn-primary btn-sm" id="machines-sync" type="button">' + icon("refresh", 13) + " Sync now</button>" +
      '<button class="btn btn-ghost btn-sm" id="machines-refresh" type="button">' + icon("refresh", 13) + " Refresh</button>" +
      '<span class="spacer"></span><span class="card-meta" id="machines-summary"></span></div>' +
      '<div id="machines-content">' + loadingRow("Loading machines…") + "</div>";

    const syncBtn = $("#machines-sync", view);

    async function loadMachines() {
      try {
        const data = await api("/api/machines?limit=300");
        const content = $("#machines-content", view);
        const summary = $("#machines-summary", view);
        if (!data.enabled) {
          syncBtn.disabled = true;
          summary.textContent = "disabled";
          content.innerHTML = '<section class="card"><div class="card-body">' +
            emptyState("globe", "Multi-machine view is off", "Open Settings → Multi-machine alerts, tick the box, and enter a shared folder path. All PCs must use the same folder.") +
            '<div style="text-align:center;padding-bottom:16px"><a class="btn btn-primary btn-sm" href="#/settings">Open Settings</a></div></div></section>';
          return;
        }
        syncBtn.disabled = false;
        const machines = data.machines || [];
        const alerts = data.alerts || [];
        summary.textContent = machines.length + " machine(s) · " + alerts.length + " alert(s)";
        const machineRows = machines.length
          ? machines.map(function (m) {
              return "<tr><td><b>" + esc(m.machine) + "</b></td>" +
                '<td class="mono">' + esc(fmtTime(m.last_alert || m.updated_at || "")) + "</td>" +
                '<td class="mono">' + esc(m.alert_count) + "</td>" +
                '<td class="mono">' + esc(m.updated_at ? fmtTime(m.updated_at) : "—") + "</td></tr>";
            }).join("")
          : '<tr><td colspan="4">' + emptyState("database", "No machines in the shared folder yet", "Click Sync now to publish this PC's alerts and load other PCs.") + "</td></tr>";
        const alertRows = alerts.length
          ? alerts.map(function (a) {
              const sev = String(a.severity || "").toUpperCase();
              const cls = sev === "CRITICAL" ? "crit" : sev === "HIGH" ? "high" : sev === "MEDIUM" ? "amber" : "neutral";
              return "<tr><td class=\"mono\" style=\"white-space:nowrap\">" + esc(String(a.timestamp || "").slice(0, 19)) + "</td>" +
                "<td><b>" + esc(a.machine || "") + "</b></td>" +
                '<td><span class="badge ' + cls + '">' + esc(sev) + "</span></td>" +
                "<td>" + esc(a.alert_type || "") + "</td>" +
                '<td class="mono">' + esc(a.ioc_value || "") + "</td>" +
                '<td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(a.context || "") + '">' + esc(a.context || "") + "</td></tr>";
            }).join("")
          : '<tr><td colspan="6">' + emptyState("alert", "No shared alerts yet", "Alerts from each PC appear here after it runs Sync now.") + "</td></tr>";
        content.innerHTML =
          '<section class="card" style="margin-bottom:14px"><div class="card-head"><span class="card-title">Machines</span>' +
          '<span class="card-meta">shared folder</span></div><div class="table-scroll"><table><thead><tr>' +
          "<th>Machine</th><th>Last alert</th><th>Alerts</th><th>Last sync</th></tr></thead><tbody>" + machineRows + "</tbody></table></div></section>" +
          '<section class="card"><div class="card-head"><span class="card-title">Shared alerts</span>' +
          '<span class="card-meta">' + alerts.length + ' recent</span></div><div class="table-scroll"><table><thead><tr>' +
          "<th>Time</th><th>Machine</th><th>Severity</th><th>Alert</th><th>Indicator</th><th>Context</th></tr></thead><tbody>" +
          alertRows + "</tbody></table></div></section>";
      } catch (e) {
        const content = $("#machines-content", view);
        if (content) content.innerHTML = '<section class="card">' + emptyState("alert", "Could not load machines", e.message) + "</section>";
      }
    }

    syncBtn.addEventListener("click", async function () {
      setButtonLoading(syncBtn, true);
      try {
        const result = await api("/api/machines/sync", { method: "POST", body: {} });
        toast("Shared " + (result.synced || 0) + " local alert(s)");
        await loadMachines();
      } catch (e) {
        toast(e.message, "error");
      } finally {
        setButtonLoading(syncBtn, false);
      }
    });
    $("#machines-refresh", view).addEventListener("click", loadMachines);
    await loadMachines();
  }

  // -------------------------------------------------------------------------
  //   Settings
  // -------------------------------------------------------------------------

  function healthRow(label, ok, detail) {
    return '<div class="feed-row" style="grid-template-columns:12px 1fr auto;gap:10px">' +
      '<span class="dot ' + (ok ? "" : "amber") + '"></span>' +
      '<span class="feed-name"><b>' + esc(label) + '</b><span>' + esc(detail || "") + "</span></span>" +
      '<span class="feed-status ' + (ok ? "" : "amber") + '">' + (ok ? "OK" : "Check") + "</span></div>";
  }

  async function renderSettings() {
    const view = $("#view");
    view.innerHTML = loadingRow("Loading settings…");
    let data;
    try {
      data = await api("/api/settings");
    } catch (e) {
      view.innerHTML = '<section class="card">' + emptyState("alert", "Could not load settings", e.message) + "</section>";
      return;
    }
    const s = data.settings;
    const h = data.health;
    const paths = data.paths;
    const allowlist = data.allowlist || [];
    const allowRows = allowlist.length
      ? allowlist.map(function (a) {
          return '<div class="feed-row" style="grid-template-columns:1fr auto auto;gap:10px">' +
            '<span><b class="mono">' + esc(a.value) + '</b> <span class="cell-sub">' + esc(String(a.type || "").toUpperCase()) + "</span></span>" +
            '<span class="feed-time">' + esc(a.added_at ? fmtTime(a.added_at) : "—") + "</span>" +
            '<button class="mini-btn" type="button" data-allow-remove="' + esc(a.value) + '" data-allow-type="' + esc(a.type) + '" title="Remove from allowlist" aria-label="Remove from allowlist">' + icon("trash", 13) + "</button></div>";
        }).join("")
      : emptyState("ban", "Allowlist is empty", "Allowlist indicators from Alerts or Lookup to suppress future alerts.");

    view.innerHTML =
      '<div class="page-head"><div><h1>Settings</h1>' +
      '<div class="sub">Local configuration stored in SQLite. <span class="mono">phantomeye/core/config.py</span> remains the default.</div></div></div>' +
      '<form id="settings-form">' +
      '<div class="grid"><div class="col">' +
      '<section class="card"><div class="card-head"><span class="card-title">General</span><span class="card-meta">machine + port</span></div><div class="card-body">' +
      '<div class="field"><label for="set-admin-pc">Machine name</label><input class="input" id="set-admin-pc" type="text" value="' + esc(s.admin_pc) + '" maxlength="64" autocomplete="off"><div class="hint">Used for desktop alert popups (msg.exe).</div></div>' +
      '<div class="field"><label for="set-web-port">Web port</label><input class="input" id="set-web-port" type="number" min="1024" max="65535" value="' + esc(s.web_port) + '"><div class="hint">Restart PhantomEye to apply a new port.</div></div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Monitoring</span><span class="card-meta">live checks</span></div><div class="card-body">' +
      '<label style="display:flex;align-items:center;gap:10px;font-size:12.5px"><input type="checkbox" id="set-mon-enabled"' + (s.connection_monitor_enabled ? " checked" : "") + '> Enable background connection monitor</label>' +
      '<div class="field" style="margin-top:12px"><label for="set-mon-seconds">Check interval (seconds)</label><input class="input" id="set-mon-seconds" type="number" min="2" max="3600" value="' + esc(s.connection_monitor_seconds) + '"><div class="hint">Applies to the running monitor on its next cycle.</div></div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Email alerts</span><span class="card-meta">optional</span></div><div class="card-body">' +
      '<label style="display:flex;align-items:center;gap:10px;font-size:12.5px"><input type="checkbox" id="set-email-enabled"' + (s.email_enabled ? " checked" : "") + '> Enable email alerts</label>' +
      '<div class="field" style="margin-top:12px"><label for="set-email-from">From address</label><input class="input" id="set-email-from" type="email" value="' + esc(s.email_from) + '" autocomplete="off"></div>' +
      '<div class="field"><label for="set-email-to">To address</label><input class="input" id="set-email-to" type="email" value="' + esc(s.email_to) + '" autocomplete="off"></div>' +
      '<div class="field"><label for="set-email-smtp">SMTP server</label><input class="input" id="set-email-smtp" type="text" value="' + esc(s.email_smtp_server) + '" autocomplete="off"></div>' +
      '<div class="field"><label for="set-email-port">SMTP port</label><input class="input" id="set-email-port" type="number" min="1" max="65535" value="' + esc(s.email_smtp_port) + '"></div>' +
      '<div class="field" style="margin-top:12px"><label style="display:flex;align-items:center;gap:10px;font-size:12.5px"><input type="checkbox" id="set-report-enabled"' + (s.report_enabled ? " checked" : "") + '> Email a daily report summary (last 24 hours)</label></div>' +
      '<div class="note-box">' + (h.email_password_set ? "SMTP password found in the Windows environment variable." : "SMTP password is not set. Set PHANTOMEYE_EMAIL_PASSWORD in Windows before enabling email.") + '</div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Webhook alerts</span><span class="card-meta">optional</span></div><div class="card-body">' +
      '<label style="display:flex;align-items:center;gap:10px;font-size:12.5px"><input type="checkbox" id="set-webhook-enabled"' + (s.webhook_enabled ? " checked" : "") + '> Send new alerts to a webhook</label>' +
      '<div class="field" style="margin-top:12px"><label for="set-webhook-url">Webhook URL</label><input class="input" id="set-webhook-url" type="url" value="' + esc(s.webhook_url) + '" placeholder="https://hooks.slack.com/... or Discord/Teams URL" autocomplete="off"></div>' +
      '<div class="note-box">Slack, Teams, or Discord incoming webhook URL. The URL is stored locally; PHANTOMEYE_WEBHOOK_URL overrides it. Alert details leave the machine only when this is enabled.</div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">VirusTotal lookup</span><span class="card-meta">optional · free API key</span></div><div class="card-body">' +
      '<label style="display:flex;align-items:center;gap:10px;font-size:12.5px"><input type="checkbox" id="set-vt-enabled"' + (s.virustotal_enabled ? " checked" : "") + '> Enable VirusTotal lookup for IPs, domains, and file hashes</label>' +
      '<div class="note-box" style="margin-top:12px">' + (h.virustotal_key_set ? "API key found in PHANTOMEYE_VT_API_KEY." : "Set PHANTOMEYE_VT_API_KEY in Windows to the free API key from virustotal.com.") + ' When enabled, each lookup sends that indicator to virustotal.com.</div>' +
      '</div></section>' +
      '</div><div class="col">' +
      '<section class="card"><div class="card-head"><span class="card-title">Firewall and paths</span><span class="card-meta">restart for data paths</span></div><div class="card-body">' +
      '<div class="field"><label for="set-fw-path">Firewall log path</label><input class="input" id="set-fw-path" type="text" value="' + esc(s.firewall_log) + '"></div>' +
      '<div class="field"><label for="set-fw-days">Firewall log days</label><input class="input" id="set-fw-days" type="number" min="1" max="365" value="' + esc(s.firewall_log_days) + '"></div>' +
      '<div class="kv-grid" style="padding:0">' +
      '<div class="kv-item"><div class="k">Log folder (read-only)</div><div class="v mono" style="font-size:10.5px">' + esc(paths.log_dir) + '</div></div>' +
      '<div class="kv-item"><div class="k">Database path (read-only)</div><div class="v mono" style="font-size:10.5px">' + esc(paths.db_path) + '</div></div>' +
      '</div><div class="hint">Data paths stay in config.py so the app does not move the database by accident.</div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Multi-machine alerts</span><span class="card-meta">optional · shared folder</span></div><div class="card-body">' +
      '<label style="display:flex;align-items:center;gap:10px;font-size:12.5px"><input type="checkbox" id="set-multi-enabled"' + (s.multi_machine_enabled ? " checked" : "") + '> Share alerts through a shared folder</label>' +
      '<div class="field" style="margin-top:12px"><label for="set-shared-dir">Shared alerts folder</label><input class="input" id="set-shared-dir" type="text" value="' + esc(s.shared_alerts_dir) + '" placeholder="C:\\Shared\\PhantomEye or a network share path" autocomplete="off"></div>' +
      '<div class="note-box">Point every PC to the same folder (a network share or synced folder). Each PC writes its recent alerts there and the Machines view shows all of them. No server or paid service.</div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Health</span><span class="card-meta">live status</span></div><div class="card-body">' +
      healthRow("Database", h.database.ok, h.database.ok ? "Connected" : (h.database.error || "Error")) +
      healthRow("Feeds", h.feeds.healthy > 0 && h.feeds.total_iocs > 0, h.feeds.healthy + " of " + h.feeds.total + " healthy · " + fmtNumber(h.feeds.total_iocs) + " indicators") +
      healthRow("Live monitor", h.monitor.running, h.monitor.running ? "Running · last check " + (h.monitor.last_check ? timeAgo(h.monitor.last_check) : "now") : "Stopped · last check " + (h.monitor.last_check ? timeAgo(h.monitor.last_check) : "never")) +
      healthRow("Firewall log", h.firewall_log.exists && h.firewall_log.readable, h.firewall_log.readable ? "Found and readable" : (h.firewall_log.exists ? "Cannot read" : "Not found")) +
      healthRow("Administrator", h.admin, h.admin ? "Running with admin rights" : "Not running as administrator") +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Save</span><span class="card-meta">SQLite overrides</span></div><div class="card-body">' +
      '<div class="form-error" id="settings-error" hidden></div>' +
      '<button class="btn btn-primary" id="settings-save" type="submit">' + icon("check", 14) + ' Save settings</button>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Allowlist</span><span class="card-meta">' + allowlist.length + ' indicators</span></div><div class="card-body">' + allowRows + '</div></section>' +
      '</div></div></form>';

    const form = $("#settings-form", view);
    const err = $("#settings-error", view);
    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      err.hidden = true;
      const body = {
        admin_pc: $("#set-admin-pc", view).value.trim(),
        web_port: Number($("#set-web-port", view).value),
        connection_monitor_enabled: $("#set-mon-enabled", view).checked,
        connection_monitor_seconds: Number($("#set-mon-seconds", view).value),
        email_enabled: $("#set-email-enabled", view).checked,
        email_from: $("#set-email-from", view).value.trim(),
        email_to: $("#set-email-to", view).value.trim(),
        email_smtp_server: $("#set-email-smtp", view).value.trim(),
        email_smtp_port: Number($("#set-email-port", view).value),
        report_enabled: $("#set-report-enabled", view).checked,
        webhook_enabled: $("#set-webhook-enabled", view).checked,
        webhook_url: $("#set-webhook-url", view).value.trim(),
        virustotal_enabled: $("#set-vt-enabled", view).checked,
        multi_machine_enabled: $("#set-multi-enabled", view).checked,
        shared_alerts_dir: $("#set-shared-dir", view).value.trim(),
        firewall_log: $("#set-fw-path", view).value.trim(),
        firewall_log_days: Number($("#set-fw-days", view).value),
      };
      const oldPort = s.web_port;
      const btn = $("#settings-save", view);
      setButtonLoading(btn, true);
      try {
        await api("/api/settings", { method: "POST", body: body });
        toast(body.web_port !== oldPort ? "Settings saved. Restart PhantomEye to apply the new port." : "Settings saved");
        await renderSettings();
      } catch (ex) {
        setButtonLoading(btn, false);
        err.textContent = ex.message;
        err.hidden = false;
      }
    });

    $$("[data-allow-remove]", view).forEach(function (b) {
      b.addEventListener("click", async function () {
        const value = b.getAttribute("data-allow-remove");
        const type = b.getAttribute("data-allow-type");
        const ok = await confirmDialog({
          title: "Remove " + value + " from allowlist?",
          message: "Future alerts for this indicator will be enabled again.",
          confirmLabel: "Remove",
          danger: true,
        });
        if (!ok) return;
        try {
          await api("/api/allowlist?value=" + encodeURIComponent(value) + "&type=" + encodeURIComponent(type), { method: "DELETE" });
          toast("Removed from allowlist: " + value);
          await refreshChrome();
          await renderSettings();
        } catch (ex) {
          toast(ex.message, "error");
        }
      });
    });
  }

  // -------------------------------------------------------------------------
  //   About
  // -------------------------------------------------------------------------

  async function renderAbout() {
    const view = $("#view");
    view.innerHTML = loadingRow("Loading about…");
    let data;
    try {
      data = await api("/api/version");
    } catch (e) {
      view.innerHTML = '<section class="card">' + emptyState("alert", "Could not load about", e.message) + "</section>";
      return;
    }
    const logo =
      '<svg width="52" height="52" viewBox="0 0 32 32" fill="none" aria-hidden="true">' +
      '<rect width="32" height="32" rx="7" fill="#121212"/>' +
      '<path fill="#3ecf8e" d="M5 26V13L16 4l11 9v13l-5.5-5.2V13.6L16 9.2l-5.5 4.4v7.2z"/>' +
      '<path fill="#3ecf8e" d="M13 26l3-4 3 4-3 2z"/></svg>';
    view.innerHTML =
      '<div class="page-head"><div><h1>About</h1>' +
      '<div class="sub">PhantomEye v' + esc(data.version) + ' · local threat watch</div></div></div>' +
      '<div class="grid"><div class="col">' +
      '<section class="card"><div class="card-body" style="display:flex;gap:16px;align-items:flex-start">' +
      logo +
      '<div><div style="font-size:17px;font-weight:600;letter-spacing:-.02em">PhantomEye</div>' +
      '<div class="muted" style="font-size:12.5px;margin-top:4px">Known-bad threat intelligence for one Windows machine. Free, local, zero runtime dependencies.</div>' +
      '<div class="lookup-hint" style="margin-top:10px"><span><b>Version</b> ' + esc(data.version) + '</span><span><b>Author</b> ' + esc(data.author) + '</span><span><b>License</b> ' + esc(data.license) + '</span></div>' +
      '</div></div>' +
      '<div class="card-body" style="padding-top:0;display:flex;gap:8px;flex-wrap:wrap">' +
      '<a class="btn btn-ghost btn-sm" href="' + esc(data.project) + '" target="_blank" rel="noopener noreferrer">' + icon("link", 13) + ' Project on GitHub</a>' +
      '<a class="btn btn-ghost btn-sm" href="' + esc(data.project) + '/blob/main/PRIVACY.md" target="_blank" rel="noopener noreferrer">Privacy policy</a>' +
      '<a class="btn btn-ghost btn-sm" href="' + esc(data.project) + '/blob/main/SECURITY.md" target="_blank" rel="noopener noreferrer">Security policy</a>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Privacy</span><span class="card-meta">local only</span></div>' +
      '<div class="card-body"><ul class="about-list">' +
      '<li>No account, no telemetry, and no cloud service.</li>' +
      '<li>The dashboard listens on 127.0.0.1 only.</li>' +
      '<li>Threat feeds download over HTTPS; IP geolocation uses ipwho.is for looked-up IPs only.</li>' +
      '<li>Email alerts are optional and go through your own SMTP server.</li>' +
      '<li>Optional webhook alerts send alert text to the URL you configure.</li>' +
      '<li>Optional VirusTotal lookup sends looked-up IPs, domains, and file hashes to virustotal.com only when enabled.</li>' +
      '<li>Optional multi-machine sync shares alert JSON files through the folder you choose.</li>' +
      '<li>Alerts, logs, feeds, and settings stay in <span class="mono">' + esc(data.paths.log_dir) + '</span>.</li>' +
      '</ul></div></section>' +
      '</div><div class="col">' +
      '<section class="card"><div class="card-head"><span class="card-title">Runtime</span><span class="card-meta">this machine</span></div>' +
      '<div class="kv-grid" style="padding:16px;grid-template-columns:1fr 1fr">' +
      '<div class="kv-item"><div class="k">Version</div><div class="v mono">' + esc(data.version) + '</div></div>' +
      '<div class="kv-item"><div class="k">Python</div><div class="v mono">' + esc(data.python) + '</div></div>' +
      '</div></section>' +
      '<section class="card"><div class="card-head"><span class="card-title">Data folder</span><span class="card-meta">read-only</span></div>' +
      '<div class="card-body"><div class="kv-item"><div class="k">Data directory</div><div class="v mono" style="font-size:11px;word-break:break-all">' + esc(data.paths.log_dir) + '</div></div>' +
      '<div class="kv-item" style="margin-top:12px"><div class="k">Database</div><div class="v mono" style="font-size:11px;word-break:break-all">' + esc(data.paths.db_path) + '</div></div></div></section>' +
      '</div></div>';
  }

  // -------------------------------------------------------------------------
  //   Router + global events
  // -------------------------------------------------------------------------

  function currentView() {
    const raw = (location.hash || "").replace(/^#\/?/, "");
    return VIEWS.indexOf(raw) >= 0 ? raw : "overview";
  }

  function navigate(view, options) {
    const opts = options || {};
    if (opts.lookupAuto) state.lookupAuto = opts.lookupAuto;
    stopMonitoring();
    if (location.hash === "#/" + view) {
      renderView(view);
    } else {
      location.hash = "#/" + view;
    }
  }

  function setActiveNav(view) {
    $$(".nav-item").forEach(function (a) {
      const active = a.getAttribute("data-view") === view;
      a.classList.toggle("active", active);
      if (active) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }

  async function renderView(view) {
    stopJobTimer();
    state.view = view;
    if (view !== "connections") stopMonitoring();
    setActiveNav(view);
    document.title = "PhantomEye — " + (PAGE_TITLES[view] || "Overview");
    try {
      if (view === "overview") await renderOverview();
      else if (view === "lookup") { renderLookup(); refreshChrome(); }
      else if (view === "email") { renderEmail(); refreshChrome(); }
      else if (view === "alerts") await renderAlerts();
      else if (view === "feeds") await renderFeeds();
      else if (view === "connections") { renderConnections(); refreshChrome(); if (state.monitoring) { scanConnections(false); state.monitorTimer = window.setInterval(function () { scanConnections(false); }, 10000); } }
      else if (view === "events") await renderEvents();
      else if (view === "machines") await renderMachines();
      else if (view === "settings") await renderSettings();
      else if (view === "about") await renderAbout();
    } catch (e) {
      $("#view").innerHTML = '<section class="card">' + emptyState("alert", "Something went wrong", e.message) + "</section>";
    }
    $("#content").scrollTop = 0;
  }

  function looksLikeIndicator(value) {
    if (/^https?:\/\//i.test(value)) return true;
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(value)) return true;
    if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(value)) return true;
    if (/^[0-9a-f:]+$/i.test(value) && value.indexOf(":") >= 0) return true;
    if (/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(value)) return true;
    return false;
  }

  function init() {
    // Sidebar links are hash links, handle route changes
    window.addEventListener("hashchange", function () {
      renderView(currentView());
    });

    // Topbar refresh
    const refreshBtn = $("#btn-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", function () {
        renderView(currentView());
        toast("Refreshed");
      });
    }

    // Topbar update feeds
    const topUpdate = $("#btn-top-update");
    if (topUpdate) {
      topUpdate.addEventListener("click", function () { startFeedsUpdate(); });
    }

    // Global search
    const search = $("#global-search");
    if (search) {
      search.addEventListener("keydown", function (e) {
        if (e.key === "Enter") {
          e.preventDefault();
          const val = search.value.trim();
          if (!val) return;
          search.value = "";
          if (looksLikeIndicator(val)) {
            navigate("lookup", { lookupAuto: val });
          } else {
            state.alertsSearch = val;
            navigate("alerts");
          }
        } else if (e.key === "Escape") {
          search.value = "";
          search.blur();
        }
      });
      document.addEventListener("keydown", function (e) {
        const tag = (document.activeElement && document.activeElement.tagName) || "";
        const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (document.activeElement && document.activeElement.isContentEditable);
        if (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
          e.preventDefault();
          search.focus();
        }
      });
    }

    if (!location.hash) {
      location.hash = "#/overview";
    } else {
      renderView(currentView());
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
